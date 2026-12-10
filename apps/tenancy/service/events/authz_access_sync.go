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
	fevents "github.com/pitabwire/frame/v3/events"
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

func NewAuthzAccessSyncEventHandler(
	accessRepo repository.AccessRepository,
	accessRoleRepo repository.AccessRoleRepository,
	roleRepo repository.PartitionRoleRepository,
	serviceNamespaceRepo repository.ServiceNamespaceRepository,
	auth security.Authorizer,
) fevents.EventI {
	return NewAuthzAccessSync(accessRepo, accessRoleRepo, roleRepo, serviceNamespaceRepo, auth)
}

// NewAuthzAccessSync returns the access sync handler as its concrete type,
// for callers that sync an access directly (SyncAccess).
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
	err := e.SyncAccess(ictx, jsonPayload.GetString("id"))
	if errors.Is(err, ErrAccessRolesNotSynced) {
		// The member tuple is written; the next bulk sync retries the roles.
		util.Log(ictx).WithError(err).Warn("access synced without its role tuples")
		return nil
	}
	return err
}

// SyncAccess writes every Keto tuple the access record and its roles imply.
// A missing access is skipped. When the roles cannot be loaded it still
// writes the member tuple and returns an error wrapping
// ErrAccessRolesNotSynced.
func (e *AuthzAccessSyncEvent) SyncAccess(ictx context.Context, accessID string) error {
	ctx := security.SkipTenancyChecksOnClaims(ictx)
	logger := util.Log(ctx).WithFields(map[string]any{
		"access_id": accessID,
		"type":      e.Name(),
	})

	access, err := e.accessRepo.GetByID(ctx, accessID)
	if err != nil {
		if isPermanentError(err) {
			logger.WithError(err).Warn("access record not found — skipping sync")
			return nil
		}
		return fmt.Errorf("failed to get access %s: %w", accessID, err)
	}

	// Syncs of one access are not ordered: one that read the roles before a
	// change can finish after one that read them after it and undo its
	// tuples. Each pass reads roles_version (primary) before the roles and
	// again after applying them; a pass that raced a role write runs again,
	// so whichever sync finishes last has applied the current roles.
	for range maxAccessSyncPasses {
		before, versionErr := e.accessRepo.RolesVersion(ctx, accessID)
		if versionErr != nil {
			if isPermanentError(versionErr) {
				logger.WithError(versionErr).Warn("access record removed — skipping sync")
				return nil
			}
			return fmt.Errorf("read roles version of access %s: %w", accessID, versionErr)
		}
		if err = e.syncOnce(ctx, access); err != nil {
			return err
		}
		after, versionErr := e.accessRepo.RolesVersion(ctx, accessID)
		if versionErr != nil {
			if isPermanentError(versionErr) {
				return nil // removed; the removal deletes its tuples
			}
			return fmt.Errorf("read roles version of access %s: %w", accessID, versionErr)
		}
		if after == before {
			return nil
		}
	}
	return fmt.Errorf("access %s: roles kept changing during the sync", accessID)
}

// maxAccessSyncPasses bounds the re-syncs of one event while the access's
// roles keep changing; past it the event fails and is retried.
const maxAccessSyncPasses = 5

func (e *AuthzAccessSyncEvent) syncOnce(ctx context.Context, access *models.Access) error {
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

	registeredNS, nsErr := e.serviceNamespaceRepo.ListAll(ctx)
	if nsErr != nil {
		return fmt.Errorf("list registered service namespaces: %w", nsErr)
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
		return err
	}
	if rolesErr != nil {
		return rolesErr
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
	return writeTuplesSkippingUnknown(ctx, e.Name()+".stale", stale, anyNamespace, e.authorizer.DeleteTuples)
}

// isUndefinedRelation reports a Keto refusal of the tuple itself (NotFound or
// InvalidArgument: a relation or namespace its schema lacks). Any other error,
// a credential or availability failure included, is returned so the event is
// retried.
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
