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

package events

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/antinvestor/service-authentication/apps/tenancy/service/authz"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/models"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/repository"
	"github.com/pitabwire/frame/v3/data"
	"github.com/pitabwire/frame/v3/security"
	"github.com/pitabwire/frame/v3/security/authorizer"
	"github.com/pitabwire/util"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

const EventKeyAuthzAccessSync = "authorization.access.sync"

// AuthzAccessSyncEvent writes Keto tuples for a user access record during
// bulk sync. This ensures that access records created outside the normal
// RPC flow (e.g. via SQL migrations) get their tenancy_access tuples
// written to Keto.
//
// For each access record and its roles it writes:
//   - tenancy_access:tenancyPath#member ← profile_user:profileID  (base data access)
//   - For each assigned role:
//   - <registered_namespace>:tenancyPath#role ← profile_user:profileID
//   - tenancy_access:tenancyPath#role ← profile_user:profileID
type AuthzAccessSyncEvent struct {
	accessRepo           repository.AccessRepository
	accessRoleRepo       repository.AccessRoleRepository
	roleRepo             repository.PartitionRoleRepository
	serviceNamespaceRepo repository.ServiceNamespaceRepository
	authorizer           security.Authorizer
}

// ErrAccessRolesNotSynced reports that an access's role tuples could not be
// built because its roles could not be loaded; only the member tuple was
// written.
var ErrAccessRolesNotSynced = errors.New("access roles not synced")

// NewAuthzAccessSync returns the access sync: the handler of access sync
// events, which callers can also run directly (SyncAccess, SyncLiveAccess).
func NewAuthzAccessSync(
	accessRepo repository.AccessRepository,
	accessRoleRepo repository.AccessRoleRepository,
	roleRepo repository.PartitionRoleRepository,
	serviceNamespaceRepo repository.ServiceNamespaceRepository,
	auth security.Authorizer,
) *AuthzAccessSyncEvent {
	return &AuthzAccessSyncEvent{
		accessRepo:           accessRepo,
		accessRoleRepo:       accessRoleRepo,
		roleRepo:             roleRepo,
		serviceNamespaceRepo: serviceNamespaceRepo,
		authorizer:           auth,
	}
}

func (e *AuthzAccessSyncEvent) Name() string {
	return EventKeyAuthzAccessSync
}

func (e *AuthzAccessSyncEvent) PayloadType() any {
	var payloadT map[string]any
	return &payloadT
}

func (e *AuthzAccessSyncEvent) Validate(_ context.Context, payload any) error {
	d, ok := payload.(*map[string]any)
	if !ok {
		return fmt.Errorf("invalid payload type, expected *map[string]any got %T", payload)
	}
	m := data.JSONMap(*d)
	if m.GetString("id") == "" {
		return errors.New("access id is required")
	}
	return nil
}

func (e *AuthzAccessSyncEvent) Execute(ictx context.Context, payload any) error {
	d, ok := payload.(*map[string]any)
	if !ok {
		return fmt.Errorf("invalid payload type, expected *map[string]any got %T", payload)
	}

	jsonPayload := data.JSONMap(*d)
	// Roles that could not be loaded (ErrAccessRolesNotSynced) fail the event
	// like any other error: grants rely on it, so it must be delivered again.
	return e.SyncAccess(ictx, jsonPayload.GetString("id"))
}

// SyncAccess writes every Keto tuple the access record and its roles imply.
// For an access that has been removed it deletes them instead, so an event
// delivered again finishes what a failed attempt left, and then syncs the
// access the person has to the partition now, if any. When the roles cannot be
// loaded it still writes the member tuple and returns an error wrapping
// ErrAccessRolesNotSynced.
func (e *AuthzAccessSyncEvent) SyncAccess(ictx context.Context, accessID string) error {
	ctx := security.SkipTenancyChecksOnClaims(ictx)
	access, err := e.accessRepo.GetIncludingRemoved(ctx, accessID)
	if err != nil {
		if isPermanentError(err) {
			util.Log(ctx).WithError(err).WithField("access_id", accessID).Warn("access record not found — skipping sync")
			return nil
		}
		return fmt.Errorf("failed to get access %s: %w", accessID, err)
	}
	return e.sync(ctx, access)
}

// SyncLiveAccess syncs the access the profile has to the partition now; with
// none there is nothing to do.
func (e *AuthzAccessSyncEvent) SyncLiveAccess(ictx context.Context, partitionID, profileID string) error {
	ctx := security.SkipTenancyChecksOnClaims(ictx)
	access, err := e.liveAccess(ctx, partitionID, profileID)
	if err != nil || access == nil {
		return err
	}
	return e.sync(ctx, access)
}

// sync settles access. When it turns out to be removed, its tuples are deleted
// and the sync goes on with the access that replaced it, if any.
//
// Tuples are keyed by profile and partition, not access id: deleting for the
// old access can take tuples the new one has just written, so the new one is
// synced after. The order matters. The live access is looked up after the
// delete, or one created in between would lose its tuples; and the delete is
// not skipped when there is a live access, or a role only the old access held
// could stay (the stale-role delete does not cover retired custom roles).
func (e *AuthzAccessSyncEvent) sync(ctx context.Context, access *models.Access) error {
	for range maxAccessSyncPasses {
		written, removed, err := e.settle(ctx, access)
		if err != nil || !removed {
			return err
		}
		util.Log(ctx).WithField("access_id", access.GetID()).Info("access removed — deleting its tuples")
		if err = e.deleteRemoved(ctx, access, written); err != nil {
			return err
		}
		next, err := e.liveAccess(ctx, access.PartitionID, access.ProfileID)
		if err != nil || next == nil {
			return err
		}
		access = next
	}
	return fmt.Errorf("access of the profile to partition %s: kept being removed and created during the sync", access.PartitionID)
}

func (e *AuthzAccessSyncEvent) liveAccess(ctx context.Context, partitionID, profileID string) (*models.Access, error) {
	access, err := e.accessRepo.GetLiveFromPrimary(ctx, partitionID, profileID)
	if err != nil {
		if data.ErrorIsNoRows(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("find live access to partition %s: %w", partitionID, err)
	}
	return access, nil
}

// settle applies the access's current roles to Keto. It reports removed, with
// the tuples it last wrote, when the access is gone.
//
// Syncs of one access are not ordered: one that read the roles before a
// change can finish after one that read them after it and undo its tuples.
// Each pass reads roles_version (primary) before the roles and again after
// applying them; a pass that raced a role write runs again, so whichever sync
// finishes last has applied the current roles. Every role write, the setup
// merges and role retirements bump roles_version.
//
// What an earlier pass wrote and the roles no longer imply is deleted (it may
// be a role the stale-role delete does not cover, such as a retired reserved
// or custom one).
func (e *AuthzAccessSyncEvent) settle(
	ctx context.Context, access *models.Access,
) (written []security.RelationTuple, removed bool, err error) {
	accessID := access.GetID()
	for range maxAccessSyncPasses {
		before, versionErr := e.accessRepo.RolesVersion(ctx, accessID)
		if versionErr != nil {
			if isPermanentError(versionErr) {
				return written, true, nil
			}
			return written, false, fmt.Errorf("read roles version of access %s: %w", accessID, versionErr)
		}
		tuples, syncErr := e.syncOnce(ctx, access)
		if leftoverErr := e.deleteWritten(ctx, tuplesMinus(written, tuples)); leftoverErr != nil {
			return written, false, leftoverErr
		}
		written = tuples
		if syncErr != nil {
			return written, false, syncErr
		}
		after, versionErr := e.accessRepo.RolesVersion(ctx, accessID)
		if versionErr != nil {
			if isPermanentError(versionErr) {
				return written, true, nil
			}
			return written, false, fmt.Errorf("read roles version of access %s: %w", accessID, versionErr)
		}
		if after == before {
			return written, false, nil
		}
	}
	return written, false, fmt.Errorf("access %s: roles kept changing during the sync", accessID)
}

// deleteRemoved deletes the tuples of a removed access: the member tuple and
// those of every assignable role, which an earlier attempt or the removal's
// own delete may have left, and whatever this sync wrote for it.
func (e *AuthzAccessSyncEvent) deleteRemoved(
	ctx context.Context, access *models.Access, written []security.RelationTuple,
) error {
	namespaces, err := e.serviceNamespaceRepo.ListAll(ctx)
	if err != nil {
		return fmt.Errorf("list registered service namespaces: %w", err)
	}
	path := fmt.Sprintf("%s/%s", access.TenantID, access.PartitionID)
	doomed := append([]security.RelationTuple{authz.BuildAccessTuple(path, access.ProfileID)},
		staleRoleTuples(path, access.ProfileID, nil, namespaces)...)
	return e.deleteWritten(ctx, append(doomed, tuplesMinus(written, doomed)...))
}

// deleteWritten deletes tuples a sync wrote or would write, except the service
// relation: a service account holds tenancy_access#service of its own, and
// the sync never deletes it (the removal and member paths do).
func (e *AuthzAccessSyncEvent) deleteWritten(ctx context.Context, tuples []security.RelationTuple) error {
	doomed := make([]security.RelationTuple, 0, len(tuples))
	for _, tuple := range tuples {
		if tuple.Object.Namespace == authz.NamespaceTenancyAccess && tuple.Relation == authz.RoleService {
			continue
		}
		doomed = append(doomed, tuple)
	}
	return writeTuplesSkippingUnknown(ctx, e.Name()+".undo", doomed, anyNamespace, e.authorizer.DeleteTuples)
}

// tuplesMinus returns the tuples of a not in b.
func tuplesMinus(a, b []security.RelationTuple) []security.RelationTuple {
	var out []security.RelationTuple
	for _, tuple := range a {
		if !slices.Contains(b, tuple) {
			out = append(out, tuple)
		}
	}
	return out
}

// maxAccessSyncPasses bounds the re-syncs of one event while the access's
// roles keep changing; past it the event fails and is retried.
const maxAccessSyncPasses = 5

func (e *AuthzAccessSyncEvent) syncOnce(ctx context.Context, access *models.Access) ([]security.RelationTuple, error) {
	var err error

	tenancyPath := fmt.Sprintf("%s/%s", access.TenantID, access.PartitionID)
	profileID := access.ProfileID

	// Base data-access tuple: tenancy_access#member
	tuples := []security.RelationTuple{
		authz.BuildAccessTuple(tenancyPath, profileID),
	}

	// Role tuples for each assigned access role
	var rolesErr error
	held, err := e.accessRoleRepo.LiveRoleNames(ctx, access.GetID())
	if err != nil {
		rolesErr = fmt.Errorf("%w: list access roles: %w", ErrAccessRolesNotSynced, err)
	}
	// A reserved role name (service, internal, ...) grants nothing: the
	// setup cleanup retires such roles, and a sync must not write their
	// tuples meanwhile (tenancy_access#service would make the holder a
	// service caller).
	held = slices.DeleteFunc(held, authz.IsReservedRoleName)

	registeredNS, nsErr := e.serviceNamespaceRepo.ListAll(ctx)
	if nsErr != nil {
		return nil, fmt.Errorf("list registered service namespaces: %w", nsErr)
	}
	for _, role := range held {
		tuples = append(tuples, authz.BuildRoleTuples(tenancyPath, profileID, role, registeredNS)...)
	}
	hasPrivilegedRole := slices.Contains(held, authz.RoleOwner) || slices.Contains(held, authz.RoleAdmin)
	rootPrivileged := authz.IsRootPartition(access.PartitionID) && hasPrivilegedRole

	// Root partition owner/admin users get the "internal" JWT role at login,
	// and Frame's TenancyAccessChecker checks the "service" relation for
	// internal callers. Only owner/admin need this — plain members never
	// receive the "internal" JWT role.
	if rootPrivileged {
		tuples = append(tuples, authz.BuildServiceAccessTuple(tenancyPath, profileID))
	}

	if err = writeTuplesSkippingUnknown(ctx, e.Name(), tuples, skippableServiceNamespaces(registeredNS), e.authorizer.WriteTuples); err != nil {
		return tuples, err
	}
	if rolesErr != nil {
		return tuples, rolesErr
	}

	// Delete the tuples of every role the access does not hold, so the sync
	// converges on the rows whatever order role changes were synced in. The
	// root bootstrap gives root owners and admins the member relation in
	// every namespace, so that is kept for them. The service relation is
	// never deleted here: service accounts hold it without access roles.
	keep := held
	if rootPrivileged {
		keep = append(slices.Clone(held), authz.RoleMember)
	}
	stale := staleRoleTuples(tenancyPath, profileID, keep, registeredNS)
	// Keto refuses to delete a tuple whose relation its schema lacks (a role
	// registered before the OPL defines it), in any namespace. Such a delete
	// is skipped (see writeTuplesSkippingUnknown) so it cannot keep the
	// others in place: deleting removes access, so skipping one never grants.
	return tuples, writeTuplesSkippingUnknown(ctx, e.Name()+".stale", stale, anyNamespace, e.authorizer.DeleteTuples)
}

// isUndefinedRelation reports a Keto refusal of the tuple itself (NotFound or
// InvalidArgument: a relation or namespace its schema lacks). Any other error,
// a credential or availability failure included, is returned so the event is
// retried.
// IsUndefinedInKeto reports a Keto refusal because its schema does not define
// the namespace or relation asked about (NotFound or InvalidArgument).
func IsUndefinedInKeto(err error) bool { return isUndefinedRelation(err) }

func isUndefinedRelation(err error) bool {
	st, ok := status.FromError(unwrapAuthzError(err))
	return ok && (st.Code() == codes.NotFound || st.Code() == codes.InvalidArgument)
}

// unwrapAuthzError returns the Keto status error inside an
// authorizer.AuthzServiceError, or err itself.
func unwrapAuthzError(err error) error {
	var authzErr *authorizer.AuthzServiceError
	if errors.As(err, &authzErr) {
		return authzErr.Unwrap()
	}
	return err
}

// staleRoleTuples lists the tuples of the assignable roles not in held, never
// the tenancy_access#member data-access tuple every access keeps.
func staleRoleTuples(
	tenancyPath, profileID string, held []string, namespaces []*models.ServiceNamespace,
) []security.RelationTuple {
	base := authz.BuildAccessTuple(tenancyPath, profileID)
	var stale []security.RelationTuple
	for _, role := range authz.AssignableRoles(namespaces) {
		if slices.Contains(held, role) {
			continue
		}
		for _, tuple := range authz.BuildRoleTuples(tenancyPath, profileID, role, namespaces) {
			if tuple != base {
				stale = append(stale, tuple)
			}
		}
	}
	return stale
}
