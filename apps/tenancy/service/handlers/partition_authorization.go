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
//   - the target partition itself;
//   - the target's tenant root partition, when the target is a top-level
//     (parentless) partition other than the root: whoever may create
//     top-level partitions in a tenant may manage them;
//   - the platform root partition (platform administrators).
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
		parent, err := a.partitionRepo.GetByID(security.SkipTenancyChecksOnClaims(ctx), parentID)
		if err != nil {
			return fmt.Errorf("parent partition not found: %w", err)
		}
		if parent.TenantID != tenantID {
			return connect.NewError(connect.CodeInvalidArgument, "parent partition must belong to the same tenant")
		}
		managesChildren, err := a.policyRepo.HasDescendantsGrant(
			security.SkipTenancyChecksOnClaims(ctx), callerProfileID(ctx),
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
	target, err := a.partitionRepo.GetByID(security.SkipTenancyChecksOnClaims(ctx), partitionID)
	if err != nil {
		return err
	}
	return a.authorize(ctx, permission, target)
}

func (a *partitionAuthorizer) authorize(ctx context.Context, permission string, target *models.Partition) error {
	permitted, err := a.permits(ctx, permission, target)
	if err != nil || permitted {
		return err
	}
	return a.denied(ctx, permission, target.TenantID, target.GetID())
}

// permits reports whether the caller holds permission over target: on the
// target, on its tenant root when target is another top-level partition, or
// on the platform root.
func (a *partitionAuthorizer) permits(ctx context.Context, permission string, target *models.Partition) (bool, error) {
	allowed, err := a.allowed(ctx, permission, target.TenantID, target.GetID())
	if err != nil || allowed {
		return allowed, err
	}
	if target.ParentID == "" {
		root, rootErr := a.tenantRoot(ctx, target.TenantID)
		if rootErr != nil {
			return false, rootErr
		}
		if root != nil && root.GetID() != target.GetID() {
			allowed, err = a.allowed(ctx, permission, root.TenantID, root.GetID())
			if err != nil || allowed {
				return allowed, err
			}
		}
	}
	return a.platform(ctx, permission)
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
}

func (a *partitionAuthorizer) filter(ctx context.Context, permission string) (*partitionFilter, error) {
	platform, err := a.platform(ctx, permission)
	if err != nil {
		return nil, err
	}
	return &partitionFilter{authorizer: a, permission: permission, platform: platform, answers: map[string]bool{}}, nil
}

func (f *partitionFilter) allows(ctx context.Context, partitionID string) (bool, error) {
	if f.platform {
		return true, nil
	}
	if answer, ok := f.answers[partitionID]; ok {
		return answer, nil
	}
	target, err := f.authorizer.partitionRepo.GetByID(security.SkipTenancyChecksOnClaims(ctx), partitionID)
	if err != nil {
		if data.ErrorIsNoRows(err) {
			f.answers[partitionID] = false
			return false, nil
		}
		return false, err
	}
	answer, err := f.authorizer.permits(ctx, f.permission, target)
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
	root, err := a.partitionRepo.GetTenantRoot(security.SkipTenancyChecksOnClaims(ctx), tenantID)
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
