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

package business

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/antinvestor/service-authentication/apps/tenancy/service/authz"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/events"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/models"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/repository"
	"github.com/pitabwire/frame/v3/client"
	"github.com/pitabwire/frame/v3/security"
	"github.com/pitabwire/util"
	"gorm.io/gorm"
)

// SessionRevoker revokes every Hydra login and consent session of a subject,
// and with them the tokens issued under those sessions.
type SessionRevoker interface {
	RevokeSubjectSessions(ctx context.Context, subject string) error
}

// NewHydraSessionRevoker revokes through Hydra's admin API at adminURI.
func NewHydraSessionRevoker(cli client.Manager, adminURI string) SessionRevoker {
	return &hydraSessionRevoker{cli: cli, adminURI: strings.TrimRight(adminURI, "/")}
}

type hydraSessionRevoker struct {
	cli      client.Manager
	adminURI string
}

func (r *hydraSessionRevoker) RevokeSubjectSessions(ctx context.Context, subject string) error {
	subjectQuery := url.QueryEscape(subject)
	for _, endpoint := range []string{
		r.adminURI + "/admin/oauth2/auth/sessions/consent?all=true&subject=" + subjectQuery,
		r.adminURI + "/admin/oauth2/auth/sessions/login?subject=" + subjectQuery,
	} {
		resp, err := r.cli.Invoke(ctx, http.MethodDelete, endpoint, nil, nil)
		if err != nil {
			return fmt.Errorf("revoke hydra sessions: %w", err)
		}
		util.CloseAndLogOnError(ctx, resp)
		// 404: Hydra holds no session for the subject.
		if resp.StatusCode != http.StatusNotFound && (resp.StatusCode < 200 || resp.StatusCode > 299) {
			return fmt.Errorf("revoke hydra sessions: unexpected status %d", resp.StatusCode)
		}
	}
	return nil
}

// ReservedRoleCleanupDeps are the stores the reserved-role cleanup reads and changes.
type ReservedRoleCleanupDeps struct {
	PartitionRoleRepo    repository.PartitionRoleRepository
	AccessRepo           repository.AccessRepository
	AccessRoleRepo       repository.AccessRoleRepository
	ServiceNamespaceRepo repository.ServiceNamespaceRepository
	ServiceAccountRepo   repository.ServiceAccountRepository
	Authorizer           security.Authorizer
	Sessions             SessionRevoker
}

// ReservedRoleCleanupResult counts what one cleanup run retired.
type ReservedRoleCleanupResult struct {
	Roles    int
	Accesses int
}

// CleanupReservedRoles retires partition roles named after a platform role
// (authz.IsReservedRoleName), made before such names were refused. For each
// it logs the evidence at WARN, soft-deletes the access roles granting it,
// deletes the Keto tuples the name produced for each holder, rewrites the
// holder's remaining tuples, revokes the holder's Hydra sessions and tokens,
// and soft-deletes the role last. A run that stops part way is finished by
// the next one (the role stays live until the end); with no such role it
// changes nothing. Setup path only.
func CleanupReservedRoles(ictx context.Context, deps ReservedRoleCleanupDeps) (ReservedRoleCleanupResult, error) {
	ctx := repository.PlatformScope(ictx)
	var result ReservedRoleCleanupResult

	candidates, err := deps.PartitionRoleRepo.ListByNormalisedNames(ctx, authz.ReservedRoleNames(), authz.ReservedRolePrefix)
	if err != nil {
		return result, fmt.Errorf("list reserved-name partition roles: %w", err)
	}
	var roles []*models.PartitionRole
	for _, role := range candidates {
		if authz.IsReservedRoleName(role.Name) {
			roles = append(roles, role)
		}
	}
	if len(roles) == 0 {
		return result, nil
	}
	namespaces, err := deps.ServiceNamespaceRepo.ListAll(ctx)
	if err != nil {
		return result, fmt.Errorf("list service namespaces: %w", err)
	}
	sync := events.NewAuthzAccessSync(deps.AccessRepo, deps.AccessRoleRepo, deps.PartitionRoleRepo,
		deps.ServiceNamespaceRepo, deps.Authorizer)

	for _, role := range roles {
		accesses, retireErr := retireReservedRole(ctx, deps, sync, namespaces, role)
		if retireErr != nil {
			return result, retireErr
		}
		result.Roles++
		result.Accesses += accesses
	}
	return result, nil
}

func retireReservedRole(
	ctx context.Context,
	deps ReservedRoleCleanupDeps,
	sync *events.AuthzAccessSyncEvent,
	namespaces []*models.ServiceNamespace,
	role *models.PartitionRole,
) (int, error) {
	grants, err := deps.AccessRoleRepo.ListByPartitionRoleIncludingDeleted(ctx, role.GetID())
	if err != nil {
		return 0, fmt.Errorf("list access roles of partition role %s: %w", role.GetID(), err)
	}
	accessIDs := make([]string, 0, len(grants))
	for _, grant := range grants {
		if !slices.Contains(accessIDs, grant.AccessID) {
			accessIDs = append(accessIDs, grant.AccessID)
		}
	}
	util.Log(ctx).WithFields(map[string]any{
		"partition_role_id": role.GetID(),
		"role_name":         role.Name,
		"partition_id":      role.PartitionID,
		"tenant_id":         role.TenantID,
		"role_created_at":   role.CreatedAt,
		"role_created_by":   role.CreatedBy,
		"access_ids":        accessIDs,
		"access_count":      len(accessIDs),
	}).Warn("retiring partition role with a reserved name")

	if _, err = deps.AccessRoleRepo.SoftDeleteByPartitionRole(ctx, role.GetID()); err != nil {
		return 0, fmt.Errorf("retire access roles of partition role %s: %w", role.GetID(), err)
	}
	for _, accessID := range accessIDs {
		if err = retireHolder(ctx, deps, sync, namespaces, role, accessID); err != nil {
			return 0, err
		}
	}
	if err = deps.PartitionRoleRepo.Delete(ctx, role.GetID()); err != nil {
		return 0, fmt.Errorf("retire partition role %s: %w", role.GetID(), err)
	}
	return len(accessIDs), nil
}

// retireHolder deletes the tuples the reserved role produced for one access,
// rewrites the access's remaining tuples and revokes its subject's sessions.
func retireHolder(
	ctx context.Context,
	deps ReservedRoleCleanupDeps,
	sync *events.AuthzAccessSyncEvent,
	namespaces []*models.ServiceNamespace,
	role *models.PartitionRole,
	accessID string,
) error {
	access, err := deps.AccessRepo.GetByID(ctx, accessID)
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			util.Log(ctx).WithField("access_id", accessID).Warn("reserved role holder's access is gone; nothing to revoke")
			return nil
		}
		return fmt.Errorf("load access %s: %w", accessID, err)
	}
	path := access.TenantID + "/" + access.PartitionID
	tuples := authz.BuildRoleTuples(path, access.ProfileID, role.Name, namespaces)

	// A service account holds tenancy_access#service of its own; keep it.
	serviceAccounts, err := deps.ServiceAccountRepo.ListByProfileID(ctx, access.ProfileID)
	if err != nil {
		return fmt.Errorf("list service accounts of access %s: %w", accessID, err)
	}
	if len(serviceAccounts) > 0 {
		kept := tuples[:0]
		for _, tuple := range tuples {
			if tuple.Object.Namespace == authz.NamespaceTenancyAccess && tuple.Relation == authz.RoleService {
				continue
			}
			kept = append(kept, tuple)
		}
		tuples = kept
	}
	if err = events.DeleteTuplesSkippingUndefined(ctx, "reserved_role_cleanup", tuples, deps.Authorizer); err != nil {
		return fmt.Errorf("delete reserved role tuples of access %s: %w", accessID, err)
	}
	// Rewrite what the access still holds, e.g. a root owner's own service
	// relation, which shares the deleted tuple.
	if err = sync.SyncAccess(ctx, accessID); err != nil {
		return fmt.Errorf("resync access %s: %w", accessID, err)
	}
	if err = deps.Sessions.RevokeSubjectSessions(ctx, access.ProfileID); err != nil {
		return fmt.Errorf("revoke sessions of access %s: %w", accessID, err)
	}
	return nil
}
