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

package business_test

import (
	"context"
	"slices"
	"time"

	"github.com/antinvestor/service-authentication/apps/tenancy/service/authz"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/events"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/models"
	"github.com/jackc/pgx/v5"
	"github.com/pitabwire/frame/v3/data"
	"github.com/pitabwire/frame/v3/security"
)

const geolocationTrustageMigration = "20261208_01_geolocation_trustage_schedules.sql"

const (
	geolocationTrustageAudience = "https://api.stawi.org/trustage"
	trustageGeolocationAudience = "https://api.stawi.org/geolocation"
)

// geolocationTrustageRowIDs are the rows 20261208_01 inserts.
var geolocationTrustageRowIDs = struct {
	recipients, grants, permissions []string
}{
	recipients: []string{"dcc8kfsumab10j0j81fg", "dcc8kfsumab10j0j81g0"},
	grants:     []string{"dcc8kfsumab10j0j81gg", "dcc8kfsumab10j0j81h0"},
	permissions: []string{
		"dcc8kfsumab10j0j81hg", "dcc8kfsumab10j0j81i0", "dcc8kfsumab10j0j81ig",
	},
}

// geolocationTrustageGrants are the permissions 20261208_01 adds, per client,
// on a partition_tree grant at the platform root.
var geolocationTrustageGrants = map[string]map[string][]string{
	"service-geolocation": {
		"service_trustage": {"workflow_manage", "workflow_view"},
	},
	"trustage": {
		"service_geolocation": {"scheduler_run"},
	},
}

// geolocationTrustageRefused are permissions in the same namespaces the
// schedules never call. scheduler_run is on geolocation's service role, and
// the migration still grants only that permission: Trustage holds no service
// relation on service_geolocation, the same way limits_job_run was granted
// explicitly because no role Trustage holds covers it.
var geolocationTrustageRefused = map[string]map[string][]string{
	"service-geolocation": {
		"service_trustage": {"event_ingest", "signal_send"},
	},
	"trustage": {
		"service_geolocation": {"area_manage", "location_ingest", "track_view"},
	},
}

var geolocationTrustageAudiences = map[string]string{
	"service-geolocation": geolocationTrustageAudience,
	"trustage":            trustageGeolocationAudience,
}

func geolocationTrustageClients() []string {
	return []string{"service-geolocation", "trustage"}
}

// TestGeolocationTrustageSchedules starts from production before 20261208_01
// (both policies applied, neither new audience nor grant present), runs it
// and tenancy's setup reconciliation, and checks that each client keeps its
// existing audiences and gains the one it was missing; that each policy moves
// to one new pending generation; that service_geolocation may manage and view
// Trustage workflows on the root and on a tenant partition, and nowhere else;
// that trustage may run geolocation's scheduler there and is refused the
// service role's other location permissions; that the materialised relation
// is granted_scheduler_run on profile_user, not the service relation; and
// that a re-run changes nothing.
func (s *BusinessTestSuite) TestGeolocationTrustageSchedules() {
	ctx := security.SkipTenancyChecksOnClaims(s.SuiteCtx)
	deps := s.SuiteDeps
	auth := s.SuiteSvc.SecurityManager().GetAuthorizer(ctx)
	under := s.createTestPartition(s.createTestTenant("geolocation-trustage-tenant").GetID())
	under.ParentID = authz.RootPartitionID
	_, err := deps.PartitionRepo.Update(ctx, under, "parent_id")
	s.Require().NoError(err)
	underPath := under.TenantID + "/" + under.GetID()
	outside := s.createTestPartition(s.createTestTenant("geolocation-trustage-outside").GetID())
	outsidePath := outside.TenantID + "/" + outside.GetID()

	s.registerPeerNamespaces(ctx)
	s.registerGeolocationNamespace(ctx)
	reconciler := events.NewAuthzServiceAccountSyncEventHandler(
		deps.ServiceAccountRepo, deps.PartitionRepo, deps.AuthorizationPolicyRepo,
		deps.ServiceNamespaceRepo, deps.AuthContractRepo, s.SuiteSvc.EventsManager(), auth,
	)

	// Production before the change.
	s.undoGeolocationTrustageMigration(ctx)
	beforeAudiences := map[string][]string{}
	for _, clientID := range geolocationTrustageClients() {
		audiences := s.clientAudiences(ctx, clientID)
		s.Require().NotContains(audiences, geolocationTrustageAudiences[clientID], clientID)
		s.Require().NotEmpty(audiences, "%s has its seeded audiences", clientID)
		beforeAudiences[clientID] = audiences
		s.assertGeolocationTrustageGrantRows(ctx, clientID, nil)
	}
	before := s.policyGenerations(ctx, geolocationTrustageClients())
	profiles := s.geolocationTrustageProfiles(ctx)
	for _, path := range []string{rootPath, underPath, outsidePath} {
		s.False(s.allowed(ctx, auth, "service_geolocation", path, "scheduler_run", profiles["trustage"]),
			"before the migration trustage is refused scheduler_run on %s", path)
	}

	s.runMigrations(ctx, []string{geolocationTrustageMigration})

	for _, clientID := range geolocationTrustageClients() {
		s.assertPendingGeneration(ctx, clientID, before[clientID]+1)
		s.assertGeolocationTrustageGrantRows(ctx, clientID, geolocationTrustageGrants[clientID])
		want := append(slices.Clone(beforeAudiences[clientID]), geolocationTrustageAudiences[clientID])
		slices.Sort(want)
		s.Equal(want, s.clientAudiences(ctx, clientID),
			"%s gains one audience and keeps the rest", clientID)
		s.Nil(s.clientSyncedAt(ctx, clientID), "%s is queued for Hydra re-sync", clientID)
	}

	s.reconcileGeolocationTrustage(ctx, reconciler)
	s.assertGeolocationTrustageAccess(ctx, auth, profiles, underPath, outsidePath)
	s.assertGeolocationSchedulerTuple(ctx, profiles["trustage"], []string{rootPath, underPath}, outsidePath)

	// A re-run inserts nothing, bumps no policy and does not re-queue Hydra.
	generations := s.policyGenerations(ctx, geolocationTrustageClients())
	s.markClientsSynced(ctx, geolocationTrustageClients())
	s.runMigrations(ctx, []string{geolocationTrustageMigration})
	s.Equal(generations, s.policyGenerations(ctx, geolocationTrustageClients()), "a re-run bumps no policy")
	for _, clientID := range geolocationTrustageClients() {
		s.NotNil(s.clientSyncedAt(ctx, clientID), "a re-run does not re-queue %s", clientID)
		s.assertGeolocationTrustageGrantRows(ctx, clientID, geolocationTrustageGrants[clientID])
	}
	s.reconcileGeolocationTrustage(ctx, reconciler)
	s.Equal(generations, s.policyGenerations(ctx, geolocationTrustageClients()))
	s.assertGeolocationTrustageAccess(ctx, auth, profiles, underPath, outsidePath)
}

// registerGeolocationNamespace registers service_geolocation the way
// geolocation's setup Job does. scheduler_run is bound to the service role
// and to no human role.
func (s *BusinessTestSuite) registerGeolocationNamespace(ctx context.Context) {
	now := time.Now().UTC()
	permissions := []string{"area_manage", "location_ingest", "scheduler_run", "track_view"}
	_, err := s.SuiteDeps.ServiceNamespaceRepo.RegisterOwned(ctx, &models.ServiceNamespace{
		Namespace:   "service_geolocation",
		Permissions: data.JSONMap{"values": permissions},
		RoleBindings: data.JSONMap{
			"owner":   []string{"area_manage", "location_ingest", "track_view"},
			"service": permissions,
		},
		RegisteredAt: &now,
	}, "test-service-account")
	s.Require().NoError(err)
}

func (s *BusinessTestSuite) geolocationTrustageProfiles(ctx context.Context) map[string]string {
	profiles := make(map[string]string, len(geolocationTrustageClients()))
	for _, clientID := range geolocationTrustageClients() {
		sa, err := s.SuiteDeps.ServiceAccountRepo.GetByClientID(ctx, clientID)
		s.Require().NoError(err, clientID)
		profiles[clientID] = sa.ProfileID
	}
	return profiles
}

func (s *BusinessTestSuite) assertGeolocationTrustageGrantRows(
	ctx context.Context,
	clientID string,
	want map[string][]string,
) {
	sa, err := s.SuiteDeps.ServiceAccountRepo.GetByClientID(ctx, clientID)
	s.Require().NoError(err, clientID)
	state, err := s.SuiteDeps.AuthorizationPolicyRepo.GetByServiceAccountID(ctx, sa.ID)
	s.Require().NoError(err)
	got := map[string][]string{}
	for _, grant := range state.Grants {
		if _, touched := geolocationTrustageGrants[clientID][grant.Namespace]; !touched {
			continue
		}
		s.Equal(models.AuthorizationScopePartitionTree, grant.Scope, clientID)
		s.Empty(grant.TargetPartitionID, clientID)
		got[grant.Namespace] = grant.Permissions
	}
	if want == nil {
		s.Empty(got, "%s has no schedule grant yet", clientID)
		return
	}
	s.Require().Len(got, len(want), "%s grants: %v", clientID, got)
	for namespace, permissions := range want {
		s.ElementsMatch(permissions, got[namespace], "%s %s", clientID, namespace)
	}
}

// reconcileGeolocationTrustage applies both policies. Each account also holds
// grants in namespaces this suite never registers (service_device,
// service_limits, and the rest); those stay pending, as in production until
// their manifests register, while the schedule grants are applied.
func (s *BusinessTestSuite) reconcileGeolocationTrustage(
	ctx context.Context,
	reconciler *events.AuthzServiceAccountSyncEvent,
) {
	for _, clientID := range geolocationTrustageClients() {
		sa, err := s.SuiteDeps.ServiceAccountRepo.GetByClientID(ctx, clientID)
		s.Require().NoError(err)
		state, err := s.SuiteDeps.AuthorizationPolicyRepo.GetByServiceAccountID(ctx, sa.ID)
		s.Require().NoError(err)
		payload := map[string]any{
			"id": sa.ID, "generation": float64(state.Policy.Generation), "reason": "startup_reconciliation",
		}
		execErr := reconciler.Execute(ctx, &payload)
		s.Require().Error(execErr, clientID)
		s.Contains(execErr.Error(), "invalid authorization policy grant",
			"%s: only grants in unregistered namespaces may stay pending", clientID)
	}
}

func (s *BusinessTestSuite) assertGeolocationTrustageAccess(
	ctx context.Context,
	auth security.Authorizer,
	profiles map[string]string,
	underPath, outsidePath string,
) {
	type accessCase struct {
		clientID   string
		namespace  string
		permission string
		path       string
		allowed    bool
	}
	var cases []accessCase
	for _, clientID := range geolocationTrustageClients() {
		for namespace, permissions := range geolocationTrustageGrants[clientID] {
			for _, permission := range permissions {
				for _, path := range []string{rootPath, underPath} {
					cases = append(cases, accessCase{clientID, namespace, permission, path, true})
				}
				cases = append(cases, accessCase{clientID, namespace, permission, outsidePath, false})
			}
		}
		for namespace, permissions := range geolocationTrustageRefused[clientID] {
			for _, permission := range permissions {
				for _, path := range []string{rootPath, underPath, outsidePath} {
					cases = append(cases, accessCase{clientID, namespace, permission, path, false})
				}
			}
		}
	}
	for _, tc := range cases {
		got := s.allowed(ctx, auth, tc.namespace, tc.path, tc.permission, profiles[tc.clientID])
		s.Equal(tc.allowed, got, "%s %s/%s on %s", tc.clientID, tc.namespace, tc.permission, tc.path)
	}
}

// assertGeolocationSchedulerTuple checks the tuple the reconciler wrote for
// trustage: object service_geolocation, relation granted_scheduler_run,
// subject profile_user. No service relation is written on that namespace.
func (s *BusinessTestSuite) assertGeolocationSchedulerTuple(
	ctx context.Context,
	profileID string,
	covered []string,
	outsidePath string,
) {
	conn, err := pgx.Connect(ctx, s.SuiteDeps.AdminDSN)
	s.Require().NoError(err)
	defer func() { _ = conn.Close(ctx) }()

	rows, err := conn.Query(ctx, `SELECT t.object, t.relation, t.subject_namespace, t.subject_object
		FROM service_account_applied_tuples t
		JOIN service_account_authorization_policies p ON p.id = t.policy_id
		JOIN service_accounts sa ON sa.id = p.service_account_id
		WHERE sa.client_id = 'trustage' AND t.namespace = 'service_geolocation'`)
	s.Require().NoError(err)
	type tuple struct {
		object, relation, subjectNS, subjectID string
	}
	got, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (tuple, error) {
		var item tuple
		scanErr := row.Scan(&item.object, &item.relation, &item.subjectNS, &item.subjectID)
		return item, scanErr
	})
	s.Require().NoError(err)
	s.NotEmpty(got, "trustage has a service_geolocation tuple")

	objects := map[string]struct{}{}
	for _, item := range got {
		s.Equal("granted_scheduler_run", item.relation)
		s.Equal(authz.NamespaceProfile, item.subjectNS)
		s.Equal(profileID, item.subjectID)
		s.NotEqual(outsidePath, item.object)
		objects[item.object] = struct{}{}
	}
	for _, path := range covered {
		_, ok := objects[path]
		s.True(ok, "granted_scheduler_run covers %s", path)
	}

	var serviceRelations int
	s.Require().NoError(conn.QueryRow(ctx, `SELECT count(*)
		FROM service_account_applied_tuples t
		JOIN service_account_authorization_policies p ON p.id = t.policy_id
		JOIN service_accounts sa ON sa.id = p.service_account_id
		WHERE sa.client_id = 'trustage' AND t.namespace = 'service_geolocation' AND t.relation = 'service'`,
	).Scan(&serviceRelations))
	s.Zero(serviceRelations, "trustage has no service relation on service_geolocation")
}

// undoGeolocationTrustageMigration removes the rows 20261208_01 inserted with
// the suite and marks both policies applied, as production holds them before
// the migration.
func (s *BusinessTestSuite) undoGeolocationTrustageMigration(ctx context.Context) {
	conn, err := pgx.Connect(ctx, s.SuiteDeps.AdminDSN)
	s.Require().NoError(err)
	defer func() { _ = conn.Close(ctx) }()

	ids := geolocationTrustageRowIDs
	_, err = conn.Exec(ctx, `DELETE FROM service_account_authorization_permissions WHERE id = ANY($1)`, ids.permissions)
	s.Require().NoError(err)
	_, err = conn.Exec(ctx, `DELETE FROM service_account_authorization_grants WHERE id = ANY($1)`, ids.grants)
	s.Require().NoError(err)
	_, err = conn.Exec(ctx, `DELETE FROM oauth_client_recipients WHERE id = ANY($1)`, ids.recipients)
	s.Require().NoError(err)
	_, err = conn.Exec(ctx, `UPDATE service_account_authorization_policies p
		SET applied_generation = p.generation, status = 'applied',
		    retry_count = 0, last_error_code = '', last_error = '', next_attempt_at = NULL
		FROM service_accounts sa
		WHERE p.service_account_id = sa.id AND sa.client_id = ANY($1)`, geolocationTrustageClients())
	s.Require().NoError(err)
	s.markClientsSynced(ctx, geolocationTrustageClients())
}
