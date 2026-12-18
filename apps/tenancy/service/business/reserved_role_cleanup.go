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

// Reserved-role cleanup modes (RESERVED_ROLES_CLEANUP).
const (
	// ReservedRoleCleanupReport logs the evidence and changes nothing. Any
	// mode other than enforce reports.
	ReservedRoleCleanupReport = "report"
	// ReservedRoleCleanupEnforce retires the roles, deletes their tuples and
	// revokes their holders' Hydra sessions.
	ReservedRoleCleanupEnforce = "enforce"
)

// ReservedRoleCleanupDeps are the stores the reserved-role cleanup reads and changes.
type ReservedRoleCleanupDeps struct {
	PartitionRoleRepo    repository.PartitionRoleRepository
	AccessRepo           repository.AccessRepository
	AccessRoleRepo       repository.AccessRoleRepository
	ServiceNamespaceRepo repository.ServiceNamespaceRepository
	ServiceAccountRepo   repository.ServiceAccountRepository
	Authorizer           security.Authorizer
	Sessions             SessionRevoker
	// Mode is ReservedRoleCleanupReport (the default) or ReservedRoleCleanupEnforce.
	Mode string
}

// ReservedRoleCleanupResult counts what one cleanup run found (report) or
// retired (enforce), and the holders it could not finish.
type ReservedRoleCleanupResult struct {
	Roles    int
	Accesses int
	Failures int
}

// CleanupReservedRoles finds partition roles named after a platform role
// (authz.IsReservedRoleName), made before such names were refused, and logs
// the evidence for each at WARN. In enforce mode it then soft-deletes the
// access roles granting it, deletes the Keto tuples the name produced for
// each holder, rewrites the holder's remaining tuples, revokes the holder's
// Hydra login and consent sessions (their refresh tokens with them; access
// JWTs already issued stay valid until they expire, 1h in production), and
// retires the role once every holder is done. A holder that fails is logged
// at ERROR and counted, and its role stays live, so the next run finishes
// the work; it never fails the run. Only listing the roles can return an
// error. Setup path only.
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

	enforce := deps.Mode == ReservedRoleCleanupEnforce
	for _, role := range roles {
		accesses, failures, retireErr := retireReservedRole(ctx, deps, sync, namespaces, role, enforce)
		if retireErr != nil {
			return result, retireErr
		}
		result.Roles++
		result.Accesses += accesses
		result.Failures += failures
	}
	return result, nil
}

// retireReservedRole logs the role's evidence and, when enforcing, retires
// it. It returns the holders found and the holders it could not finish; an
// error only when the holders cannot be listed.
func retireReservedRole(
	ctx context.Context,
	deps ReservedRoleCleanupDeps,
	sync *events.AuthzAccessSyncEvent,
	namespaces []*models.ServiceNamespace,
	role *models.PartitionRole,
	enforce bool,
) (int, int, error) {
	grants, err := deps.AccessRoleRepo.ListByPartitionRoleIncludingDeleted(ctx, role.GetID())
	if err != nil {
		return 0, 0, fmt.Errorf("list access roles of partition role %s: %w", role.GetID(), err)
	}
	accessIDs := make([]string, 0, len(grants))
	for _, grant := range grants {
		if !slices.Contains(accessIDs, grant.AccessID) {
			accessIDs = append(accessIDs, grant.AccessID)
		}
	}
	log := util.Log(ctx).WithFields(map[string]any{
		"partition_role_id": role.GetID(),
		"role_name":         role.Name,
		"partition_id":      role.PartitionID,
		"tenant_id":         role.TenantID,
		"role_created_at":   role.CreatedAt,
		"role_created_by":   role.CreatedBy,
		"access_ids":        accessIDs,
		"access_count":      len(accessIDs),
		"enforce":           enforce,
	})
	log.Warn("partition role with a reserved name")
	if !enforce {
		return len(accessIDs), 0, nil
	}

	// Bump each holder's roles_version with the retirement, so a sync already
	// in flight for a holder runs again instead of rewriting the role's tuples.
	if _, err = deps.PartitionRoleRepo.RetireGrants(ctx, role.GetID(), false); err != nil {
		log.WithError(err).Error("reserved role cleanup: could not retire the access roles; the next run retries")
		return len(accessIDs), len(accessIDs), nil
	}
	failures := 0
	for _, accessID := range accessIDs {
		if !retireHolder(ctx, deps, sync, namespaces, role, accessID) {
			failures++
		}
	}
	if failures > 0 {
		log.WithField("failures", failures).Error("reserved role cleanup: role kept live until every holder is done; the next run retries")
		return len(accessIDs), failures, nil
	}
	if err = deps.PartitionRoleRepo.Delete(ctx, role.GetID()); err != nil {
		log.WithError(err).Error("reserved role cleanup: could not retire the role; the next run retries")
		return len(accessIDs), 1, nil
	}
	return len(accessIDs), 0, nil
}

// retireHolder deletes the tuples the reserved role produced for one access,
// rewrites the access's remaining tuples and revokes its subject's sessions.
// A failure is logged at ERROR and reported as false.
func retireHolder(
	ctx context.Context,
	deps ReservedRoleCleanupDeps,
	sync *events.AuthzAccessSyncEvent,
	namespaces []*models.ServiceNamespace,
	role *models.PartitionRole,
	accessID string,
) bool {
	log := util.Log(ctx).WithFields(map[string]any{
		"partition_role_id": role.GetID(),
		"access_id":         accessID,
	})
	access, err := deps.AccessRepo.GetByID(ctx, accessID)
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			log.Warn("reserved role holder's access is gone; nothing to revoke")
			return true
		}
		log.WithError(err).Error("reserved role cleanup: could not load the access")
		return false
	}
	path := access.TenantID + "/" + access.PartitionID
	tuples := authz.BuildRoleTuples(path, access.ProfileID, role.Name, namespaces)
	// The access sync wrote tenancy_access#<role> for every held role before
	// it wrote only the roles that class defines; delete it whatever the name.
	legacy := security.RelationTuple{
		Object:   security.ObjectRef{Namespace: authz.NamespaceTenancyAccess, ID: path},
		Relation: role.Name,
		Subject:  security.SubjectRef{Namespace: authz.NamespaceProfile, ID: access.ProfileID},
	}
	if !slices.Contains(tuples, legacy) {
		tuples = append(tuples, legacy)
	}

	// A service account holds tenancy_access#service of its own; keep it.
	serviceAccounts, err := deps.ServiceAccountRepo.ListByProfileID(ctx, access.ProfileID)
	if err != nil {
		log.WithError(err).Error("reserved role cleanup: could not list the holder's service accounts")
		return false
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
		log.WithError(err).Error("reserved role cleanup: could not delete the role's Keto tuples")
		return false
	}
	// Rewrite what the access still holds, e.g. a root owner's own service
	// relation, which shares the deleted tuple.
	if err = sync.SyncAccess(ctx, accessID); err != nil {
		log.WithError(err).Error("reserved role cleanup: could not resync the access")
		return false
	}
	if err = deps.Sessions.RevokeSubjectSessions(ctx, access.ProfileID); err != nil {
		// The command names the access, never the profile: the operator
		// resolves the subject in the tenancy database.
		log.WithError(err).WithField("manual_revoke",
			"SUBJECT=$(psql \"$TENANCY_DATABASE_URL\" -Atc \"SELECT profile_id FROM accesses WHERE id = '"+accessID+"'\") && "+
				"curl -fsS -X DELETE \"$HYDRA_ADMIN_URI/admin/oauth2/auth/sessions/consent?all=true&subject=$SUBJECT\" && "+
				"curl -fsS -X DELETE \"$HYDRA_ADMIN_URI/admin/oauth2/auth/sessions/login?subject=$SUBJECT\"",
		).Error("reserved role cleanup: could not revoke the holder's Hydra sessions; run manual_revoke or the next setup run")
		return false
	}
	return true
}
