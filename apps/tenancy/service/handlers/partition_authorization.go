// Copyright 2023-2026 Ant Investor Ltd
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package handlers

import (
	"context"
	"fmt"
	"maps"

	"buf.build/gen/go/antinvestor/tenancy/connectrpc/go/v2/tenancy/v1/tenancyv1connect"
	"connectrpc.com/connect/v2"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/authz"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/models"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/repository"
	"github.com/antinvestor/service-authentication/pkg/partitionpolicy"
	"github.com/pitabwire/frame/v3/data"
	"github.com/pitabwire/frame/v3/security"
	"github.com/pitabwire/frame/v3/security/authorizer"
)

// partitionAuthorizer authorises partition-mutating RPCs against the
// partition they act on. The function-access interceptor only proves the
// permission on the caller's own tenancy path, which for a platform-homed
// service account is the platform root, so on its own it would let that
// account act on any tenant.
//
// A caller holds a permission over a target partition when Keto grants it
// (service_tenancy, subject = the caller's profile id from verified claims)
// on one of:
//   - the target partition itself, or one of its ancestors in the same
//     tenant (a role on a parent covers its children);
//   - the tenant root partition, when the walk ends at a top-level
//     (parentless) partition other than the root: whoever may create
//     top-level partitions in a tenant may manage them;
//   - the platform root partition (platform administrators).
//
// An authority boundary (partition property authority_boundary=true, see
// partitionpolicy) stops the walk: authority above it, including the tenant
// root's, does not reach the boundary partition or its descendants. Only
// holders on the boundary or below it, and platform authority, do.
//
// Creating a child of a partition is also allowed to a service account whose
// policy grants partition_manage on that partition's descendants
// (partition_descendants): it manages what is below the anchor, new children
// included, but not the anchor itself. The policy store is authoritative for
// that grant (Keto holds no tuple on the anchor for it).
type partitionAuthorizer struct {
	authorizer    security.Authorizer
	partitionRepo repository.PartitionRepository
	policyRepo    repository.ServiceAccountAuthorizationPolicyRepository
}

func newPartitionAuthorizer(
	auth security.Authorizer,
	partitionRepo repository.PartitionRepository,
	policyRepo repository.ServiceAccountAuthorizationPolicyRepository,
) *partitionAuthorizer {
	return &partitionAuthorizer{authorizer: auth, partitionRepo: partitionRepo, policyRepo: policyRepo}
}

// authorizeCreate authorises creating a partition in tenantID. With a parent
// the caller must manage the parent, which must belong to tenantID; a
// top-level partition needs the permission on the tenant root partition (or
// platform authority when the tenant has none yet).
func (a *partitionAuthorizer) authorizeCreate(ctx context.Context, tenantID, parentID string) error {
	if parentID != "" {
		parent, err := a.partitionRepo.GetByID(authorityLookup(ctx), parentID)
		if err != nil {
			return a.missing(ctx, authz.PermissionPartitionManage, parentID, err)
		}
		if parent.TenantID != tenantID {
			return a.foreignParent(ctx, tenantID, parentID)
		}
		managesChildren, err := a.policyRepo.HasDescendantsGrant(
			authorityLookup(ctx), callerProfileID(ctx),
			authz.NamespaceTenancy, authz.PermissionPartitionManage, parent.GetID(),
		)
		if err != nil {
			return err
		}
		if managesChildren {
			return nil
		}
		return a.authorize(ctx, authz.PermissionPartitionManage, parent)
	}

	root, err := a.tenantRoot(ctx, tenantID)
	if err != nil {
		return err
	}
	if root != nil {
		return a.authorize(ctx, authz.PermissionPartitionManage, root)
	}
	return a.authorizePath(ctx, authz.PermissionPartitionManage, tenantID, "")
}

// authorizePartition loads partitionID and authorises permission over it.
func (a *partitionAuthorizer) authorizePartition(ctx context.Context, permission, partitionID string) error {
	target, err := a.partitionRepo.GetByID(authorityLookup(ctx), partitionID)
	if err != nil {
		return a.missing(ctx, permission, partitionID, err)
	}
	return a.authorize(ctx, permission, target)
}

// authorityLookup returns ctx for the reads the authorizer makes to decide a
// request: the target record, its partition and the partitions above it,
// which may lie outside the tenancy the caller's token binds. Nothing read
// through it reaches the caller: a refusal looks the same whether or not the
// target exists (see missing).
func authorityLookup(ctx context.Context) context.Context {
	return repository.PlatformScope(ctx)
}

// authorizedScope returns ctx for the data access of a request whose target
// the caller has just been authorised on. A partition manager's authority
// covers descendants outside the tenancy its token binds; queries keyed by
// the authorised target may reach them. Call it only after the check passed.
func authorizedScope(ctx context.Context) context.Context {
	return repository.PlatformScope(ctx)
}

// missing answers a target lookup that failed. A target that does not exist
// is NotFound only to platform authority; anyone else gets the denial it
// would get for an existing target it may not act on, so lookups made
// outside the caller's tenancy reveal nothing.
func (a *partitionAuthorizer) missing(ctx context.Context, permission, targetID string, err error) error {
	if !data.ErrorIsNoRows(err) {
		return err
	}
	platform, platformErr := a.platform(ctx, permission)
	if platformErr != nil {
		return platformErr
	}
	if platform {
		return err
	}
	return a.denied(ctx, permission, callerTenantID(ctx), targetID)
}

// foreignParent refuses a parent from another tenant: InvalidArgument for
// platform authority, the plain denial for anyone else.
func (a *partitionAuthorizer) foreignParent(ctx context.Context, tenantID, parentID string) error {
	platform, err := a.platform(ctx, authz.PermissionPartitionManage)
	if err != nil {
		return err
	}
	if platform {
		return connect.NewError(connect.CodeInvalidArgument, "parent partition must belong to the same tenant")
	}
	return a.denied(ctx, authz.PermissionPartitionManage, tenantID, parentID)
}

func callerTenantID(ctx context.Context) string {
	claims := security.ClaimsFromContext(ctx)
	if claims == nil {
		return ""
	}
	return claims.GetTenantID()
}

func (a *partitionAuthorizer) authorize(ctx context.Context, permission string, target *models.Partition) error {
	permitted, err := a.permits(ctx, permission, target)
	if err != nil || permitted {
		return err
	}
	return a.denied(ctx, permission, target.TenantID, target.GetID())
}

// maxAuthorityDepth bounds the ancestor walk; real partition trees are a few
// levels deep.
const maxAuthorityDepth = 16

// maxKetoBatch is Keto's batch-check size limit.
const maxKetoBatch = 10

// permits reports whether the caller holds permission over target. Holders on
// any of the target's authority partitions qualify (see authorityPartitions),
// as does platform authority. All of them are checked in one Keto batch.
func (a *partitionAuthorizer) permits(ctx context.Context, permission string, target *models.Partition) (bool, error) {
	return a.permitsCached(ctx, permission, target, map[string]*models.Partition{})
}

func (a *partitionAuthorizer) permitsCached(
	ctx context.Context, permission string, target *models.Partition, cache map[string]*models.Partition,
) (bool, error) {
	profileID := callerProfileID(ctx)
	if profileID == "" {
		return false, authorizer.ErrInvalidSubject
	}
	chain, err := a.authorityPartitions(ctx, target, cache)
	if err != nil {
		return false, err
	}
	requests := make([]security.CheckRequest, 0, len(chain)+1)
	for _, partition := range chain {
		requests = append(requests, checkRequest(permission, partition.TenantID, partition.GetID(), profileID))
	}
	requests = append(requests, checkRequest(permission, authz.RootTenantID, authz.RootPartitionID, profileID))
	for start := 0; start < len(requests); start += maxKetoBatch {
		batch := requests[start:min(start+maxKetoBatch, len(requests))]
		results, batchErr := a.authorizer.BatchCheck(ctx, batch)
		if batchErr != nil {
			return false, fmt.Errorf("check %s on %s/%s: %w", permission, target.TenantID, target.GetID(), batchErr)
		}
		for _, result := range results {
			if result.Allowed {
				return true, nil
			}
		}
	}
	return false, nil
}

// authorityPartitions lists the partitions whose permission holders hold it
// over target, nearest first:
//   - the target and its ancestors in the same tenant (a role on a parent
//     covers its children; the OPL has no parent-to-child role inheritance,
//     and SA grants are materialised per partition, so the walk does it);
//   - for a top-level partition other than the tenant root, the tenant root.
//
// The walk stops at an authority boundary (partitionpolicy.AuthorityBoundary):
// the boundary partition is included, nothing above it is, and no tenant-root
// fallback applies. cache holds partitions loaded during one request.
func (a *partitionAuthorizer) authorityPartitions(
	ctx context.Context, target *models.Partition, cache map[string]*models.Partition,
) ([]*models.Partition, error) {
	chain := []*models.Partition{target}
	seen := map[string]struct{}{target.GetID(): {}}
	current := target
	// topLevel: the walk ended at a partition GetTenantRoot would count as
	// top-level (no parent, itself as parent, or a parent outside the tenant).
	topLevel := false
	for range maxAuthorityDepth {
		if partitionpolicy.AuthorityBoundary(current.Properties) {
			break
		}
		if current.ParentID == "" || current.ParentID == current.GetID() {
			topLevel = true
			break
		}
		if _, loop := seen[current.ParentID]; loop {
			break // a longer ancestor cycle: no tenant-root fallback
		}
		seen[current.ParentID] = struct{}{}
		parent, err := a.cachedPartition(ctx, current.ParentID, cache)
		if err != nil {
			return nil, err
		}
		if parent == nil || parent.TenantID != target.TenantID {
			topLevel = true
			break
		}
		chain = append(chain, parent)
		current = parent
	}
	if !topLevel {
		return chain, nil
	}
	root, err := a.tenantRoot(ctx, target.TenantID)
	if err != nil {
		return nil, err
	}
	if root != nil && root.GetID() != current.GetID() {
		chain = append(chain, root)
	}
	return chain, nil
}

func (a *partitionAuthorizer) cachedPartition(
	ctx context.Context, partitionID string, cache map[string]*models.Partition,
) (*models.Partition, error) {
	if partition, ok := cache[partitionID]; ok {
		return partition, nil
	}
	partition, err := a.partitionRepo.GetByID(authorityLookup(ctx), partitionID)
	if err != nil {
		if data.ErrorIsNoRows(err) {
			cache[partitionID] = nil
			return nil, nil
		}
		return nil, fmt.Errorf("load partition %s: %w", partitionID, err)
	}
	cache[partitionID] = partition
	return partition, nil
}

func checkRequest(permission, tenantID, partitionID, profileID string) security.CheckRequest {
	return security.CheckRequest{
		Object:     security.ObjectRef{Namespace: authz.NamespaceTenancy, ID: tenancyPath(tenantID, partitionID)},
		Permission: permission,
		Subject:    security.SubjectRef{Namespace: security.NamespaceProfile, ID: profileID},
	}
}

// platform reports whether the caller holds permission on the platform root
// partition, which covers every tenant.
func (a *partitionAuthorizer) platform(ctx context.Context, permission string) (bool, error) {
	return a.allowed(ctx, permission, authz.RootTenantID, authz.RootPartitionID)
}

// authorizePath falls back to platform authority, reporting a denial on the
// target path.
func (a *partitionAuthorizer) authorizePath(ctx context.Context, permission, tenantID, partitionID string) error {
	allowed, err := a.platform(ctx, permission)
	if err != nil || allowed {
		return err
	}
	return a.denied(ctx, permission, tenantID, partitionID)
}

func (a *partitionAuthorizer) denied(ctx context.Context, permission, tenantID, partitionID string) error {
	return authorizer.NewPermissionDeniedError(
		security.ObjectRef{Namespace: authz.NamespaceTenancy, ID: tenancyPath(tenantID, partitionID)},
		permission,
		security.SubjectRef{Namespace: security.NamespaceProfile, ID: callerProfileID(ctx)},
		"caller holds no such permission over this partition or tenant",
	)
}

// authorizeTenant authorises permission over a tenant: on its root partition
// (or platform authority, which alone covers a tenant with no partition).
func (a *partitionAuthorizer) authorizeTenant(ctx context.Context, permission, tenantID string) error {
	root, err := a.tenantRoot(ctx, tenantID)
	if err != nil {
		return err
	}
	if root != nil {
		return a.authorize(ctx, permission, root)
	}
	return a.authorizePath(ctx, permission, tenantID, "")
}

// partitionFilter answers, per partition id, whether the caller holds
// permission over it. Platform authority is checked once; answers are cached.
type partitionFilter struct {
	authorizer *partitionAuthorizer
	permission string
	platform   bool
	answers    map[string]bool
	partitions map[string]*models.Partition
}

func (a *partitionAuthorizer) filter(ctx context.Context, permission string) (*partitionFilter, error) {
	platform, err := a.platform(ctx, permission)
	if err != nil {
		return nil, err
	}
	return &partitionFilter{
		authorizer: a, permission: permission, platform: platform,
		answers: map[string]bool{}, partitions: map[string]*models.Partition{},
	}, nil
}

func (f *partitionFilter) allows(ctx context.Context, partitionID string) (bool, error) {
	if f.platform {
		return true, nil
	}
	if answer, ok := f.answers[partitionID]; ok {
		return answer, nil
	}
	target, err := f.authorizer.cachedPartition(ctx, partitionID, f.partitions)
	if err != nil {
		return false, err
	}
	if target == nil {
		f.answers[partitionID] = false
		return false, nil
	}
	answer, err := f.authorizer.permitsCached(ctx, f.permission, target, f.partitions)
	if err != nil {
		return false, err
	}
	f.answers[partitionID] = answer
	return answer, nil
}

// allowsTenant reports whether the caller holds the permission over the
// tenant (its root partition, or platform authority).
func (f *partitionFilter) allowsTenant(ctx context.Context, tenantID string) (bool, error) {
	if f.platform {
		return true, nil
	}
	root, err := f.authorizer.tenantRoot(ctx, tenantID)
	if err != nil || root == nil {
		return false, err
	}
	return f.allows(ctx, root.GetID())
}

func (a *partitionAuthorizer) allowed(ctx context.Context, permission, tenantID, partitionID string) (bool, error) {
	profileID := callerProfileID(ctx)
	if profileID == "" {
		return false, authorizer.ErrInvalidSubject
	}
	result, err := a.authorizer.Check(ctx, security.CheckRequest{
		Object:     security.ObjectRef{Namespace: authz.NamespaceTenancy, ID: tenancyPath(tenantID, partitionID)},
		Permission: permission,
		Subject:    security.SubjectRef{Namespace: security.NamespaceProfile, ID: profileID},
	})
	if err != nil {
		return false, fmt.Errorf("check %s on %s/%s: %w", permission, tenantID, partitionID, err)
	}
	return result.Allowed, nil
}

func (a *partitionAuthorizer) tenantRoot(ctx context.Context, tenantID string) (*models.Partition, error) {
	root, err := a.partitionRepo.GetTenantRoot(authorityLookup(ctx), tenantID)
	if err != nil {
		if data.ErrorIsNoRows(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("load tenant %s root partition: %w", tenantID, err)
	}
	return root, nil
}

// callerProfileID is the acting principal: the profile id from the verified
// token, never a header-supplied tenancy value.
func callerProfileID(ctx context.Context) string {
	claims := security.ClaimsFromContext(ctx)
	if claims == nil {
		return ""
	}
	return claims.GetProfileID()
}

func tenancyPath(tenantID, partitionID string) string {
	return fmt.Sprintf("%s/%s", tenantID, partitionID)
}

// targetAuthorizedProcedures are authorised by partitionAuthorizer on the
// partition they act on, so the function-access interceptor (which checks the
// caller's own tenancy path) must not gate them: a caller may legitimately hold
// the permission only on the target.
var targetAuthorizedProcedures = []string{
	tenancyv1connect.TenancyServiceCreatePartitionProcedure,
	tenancyv1connect.TenancyServiceUpdatePartitionProcedure,
	tenancyv1connect.TenancyServiceRemovePartitionProcedure,
	tenancyv1connect.TenancyServiceCreatePartitionRoleProcedure,
	tenancyv1connect.TenancyServiceListPartitionRoleProcedure,
	tenancyv1connect.TenancyServiceUpdatePartitionRoleProcedure,
	tenancyv1connect.TenancyServiceRemovePartitionRoleProcedure,
	tenancyv1connect.TenancyServiceCheckPartitionSetupProcedure,
	// Access and member RPCs authorize in their handlers on the access's or
	// requested partition (access_manage / access_view / permission_grant).
	// A service account may hold those permissions only on a target subtree
	// (partition_descendants), not on its own tenancy path, so the caller-path
	// function-access check must not pre-empt the target check.
	tenancyv1connect.TenancyServiceCreateAccessProcedure,
	tenancyv1connect.TenancyServiceGetAccessProcedure,
	tenancyv1connect.TenancyServiceListAccessProcedure,
	tenancyv1connect.TenancyServiceRemoveAccessProcedure,
	tenancyv1connect.TenancyServiceCreateAccessRoleProcedure,
	tenancyv1connect.TenancyServiceListAccessRoleProcedure,
	tenancyv1connect.TenancyServiceRemoveAccessRoleProcedure,
	tenancyv1connect.TenancyServiceInviteMemberProcedure,
	tenancyv1connect.TenancyServiceSetAccessRolesProcedure,
}

// FunctionAccessProcedures removes the target-authorised procedures from a
// TenancyService procedure→permissions map built from the proto annotations.
func FunctionAccessProcedures(procedures map[string][]string) map[string][]string {
	filtered := maps.Clone(procedures)
	for _, procedure := range targetAuthorizedProcedures {
		delete(filtered, procedure)
	}
	return filtered
}

// authorizeBoundaryChange refuses a request that would set or clear a
// partition's authority boundary unless the caller has platform authority.
// A boundary removes authority from everyone above it, so a partition
// manager could otherwise lock fellow managers out of a subtree (by marking
// it) or reach into a protected one (by unmarking it). Restating the current
// value changes nothing and is allowed.
//
// The value must be a JSON boolean, for every caller: anything else (the
// string "true", a number, an object, null) would be stored but read as "no
// boundary", which a later reader of the row could take for a boundary. It is
// InvalidArgument, checked before authority.
func (a *partitionAuthorizer) authorizeBoundaryChange(
	ctx context.Context, requested, current map[string]any, tenantID, partitionID string,
) error {
	value, present := requested[partitionpolicy.PropertyAuthorityBoundary]
	if !present {
		return nil
	}
	if _, isBool := value.(bool); !isBool {
		return connect.NewError(connect.CodeInvalidArgument,
			fmt.Sprintf("properties.%s must be a boolean", partitionpolicy.PropertyAuthorityBoundary))
	}
	if partitionpolicy.AuthorityBoundary(requested) == partitionpolicy.AuthorityBoundary(current) {
		return nil
	}
	return a.authorizePath(ctx, authz.PermissionPartitionManage, tenantID, partitionID)
}
