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

	"github.com/antinvestor/service-authentication/apps/tenancy/service/events"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/models"
	"github.com/jackc/pgx/v5"
	"github.com/pitabwire/frame/v3/data"
	"github.com/pitabwire/frame/v3/security"
)

const geolocationTrustageMigration = "20261209_01_geolocation_trustage_schedules.sql"

// geolocationTrustageRowIDs are the rows 20261209_01 inserts.
var geolocationTrustageRowIDs = struct {
	recipients, grants, permissions []string
}{
	recipients:  []string{"dcc7jjspf2t33hgimo5g", "dcc7jjspf2t33hgimo60"},
	grants:      []string{"dcc7jjspf2t33hgimo6g", "dcc7jjspf2t33hgimo70"},
	permissions: []string{"dcc7jjspf2t33hgimo7g", "dcc7jjspf2t33hgimo80", "dcc7jjspf2t33hgimo8g"},
}

// geolocationTrustageGrants: what each client calls on the other.
var geolocationTrustageGrants = map[string]map[string][]string{
	"service-geolocation": {"service_trustage": {"workflow_manage", "workflow_view"}},
	"trustage":            {"service_geolocation": {"scheduler_run"}},
}

// geolocationTrustageRefused: permissions in the same namespaces the calls
// never need; the new grants must not reach them.
var geolocationTrustageRefused = map[string]map[string][]string{
	"service-geolocation": {"service_trustage": {"event_ingest", "instance_retry", "signal_send"}},
	"trustage":            {"service_geolocation": {"location_ingest", "track_view"}},
}

// geolocationTrustageAudiences: the audience each client gains.
var geolocationTrustageAudiences = map[string]string{
	"service-geolocation": "https://api.stawi.org/trustage",
	"trustage":            "https://api.stawi.org/geolocation",
}

func geolocationTrustageClients() []string {
	return []string{"service-geolocation", "trustage"}
}

// TestGeolocationTrustageSchedules starts from production before 20261209_01
// (both policies applied, no new rows), runs it and tenancy's setup
// reconciliation, and checks that each client gains exactly its audience and
// is queued for Hydra re-sync, that each policy moves to one new pending
// generation, that geolocation may then manage Trustage workflows and
// Trustage may run geolocation's scheduled jobs on the root while both are
// refused the rest of those namespaces, and that a re-run changes nothing.
func (s *BusinessTestSuite) TestGeolocationTrustageSchedules() {
	ctx := security.SkipTenancyChecksOnClaims(s.SuiteCtx)
	deps := s.SuiteDeps
	auth := s.SuiteSvc.SecurityManager().GetAuthorizer(ctx)
	clients := geolocationTrustageClients()

	s.registerPeerNamespaces(ctx)
	now := time.Now().UTC()
	geoPermissions := []string{"location_ingest", "scheduler_run", "track_view"}
	_, err := deps.ServiceNamespaceRepo.RegisterOwned(ctx, &models.ServiceNamespace{
		Namespace:    "service_geolocation",
		Permissions:  data.JSONMap{"values": geoPermissions},
		RoleBindings: data.JSONMap{"owner": geoPermissions},
		RegisteredAt: &now,
	}, "test-service-account")
	s.Require().NoError(err)
	reconciler := events.NewAuthzServiceAccountSyncEventHandler(
		deps.ServiceAccountRepo, deps.PartitionRepo, deps.AuthorizationPolicyRepo,
		deps.ServiceNamespaceRepo, deps.AuthContractRepo, s.SuiteSvc.EventsManager(), auth,
	)

	// Production before the change, reconciled: every call is refused.
	s.undoGeolocationTrustageMigration(ctx)
	audiences := map[string][]string{}
	for _, clientID := range clients {
		audiences[clientID] = s.clientAudiences(ctx, clientID)
		s.Require().NotContains(audiences[clientID], geolocationTrustageAudiences[clientID])
	}
	s.reconcileGeolocationTrustageAccounts(ctx, reconciler)
	before := s.policyGenerations(ctx, clients)
	s.assertGeolocationTrustageAccess(ctx, auth, false)

	s.runMigrations(ctx, []string{geolocationTrustageMigration})
	for _, clientID := range clients {
		want := append(slices.Clone(audiences[clientID]), geolocationTrustageAudiences[clientID])
		slices.Sort(want)
		s.Equal(want, s.clientAudiences(ctx, clientID), "%s gains its audience and keeps the rest", clientID)
		s.Nil(s.clientSyncedAt(ctx, clientID), "%s is queued for Hydra re-sync", clientID)
		s.assertPendingGeneration(ctx, clientID, before[clientID]+1)
	}

	s.reconcileGeolocationTrustageAccounts(ctx, reconciler)
	s.assertGeolocationTrustageAccess(ctx, auth, true)

	// A re-run inserts nothing, queues no client and bumps no policy.
	generations := s.policyGenerations(ctx, clients)
	s.markClientsSynced(ctx, clients)
	s.runMigrations(ctx, []string{geolocationTrustageMigration})
	s.Equal(generations, s.policyGenerations(ctx, clients), "a re-run bumps no policy")
	for _, clientID := range clients {
		s.NotNil(s.clientSyncedAt(ctx, clientID), "a re-run does not re-queue %s", clientID)
	}
	s.reconcileGeolocationTrustageAccounts(ctx, reconciler)
	s.assertGeolocationTrustageAccess(ctx, auth, true)
}

// assertGeolocationTrustageAccess checks the granted permissions pass (or,
// before the migration, are refused) on the root, and the refused ones never
// pass.
func (s *BusinessTestSuite) assertGeolocationTrustageAccess(ctx context.Context, auth security.Authorizer, granted bool) {
	for _, clientID := range geolocationTrustageClients() {
		sa, err := s.SuiteDeps.ServiceAccountRepo.GetByClientID(ctx, clientID)
		s.Require().NoError(err, clientID)
		for namespace, permissions := range geolocationTrustageGrants[clientID] {
			for _, permission := range permissions {
				s.Equal(granted, s.allowed(ctx, auth, namespace, rootPath, permission, sa.ProfileID),
					"%s on %s/%s (granted=%v)", clientID, namespace, permission, granted)
			}
		}
		for namespace, permissions := range geolocationTrustageRefused[clientID] {
			for _, permission := range permissions {
				s.False(s.allowed(ctx, auth, namespace, rootPath, permission, sa.ProfileID),
					"%s is refused %s/%s", clientID, namespace, permission)
			}
		}
	}
}

// reconcileGeolocationTrustageAccounts applies both policies. Trustage also
// holds grants in namespaces this suite never registers; those stay pending,
// as in production, while the rest is applied.
func (s *BusinessTestSuite) reconcileGeolocationTrustageAccounts(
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
		if execErr := reconciler.Execute(ctx, &payload); execErr != nil {
			s.Contains(execErr.Error(), "invalid authorization policy grant",
				"%s: only grants in unregistered namespaces may stay pending", clientID)
		}
	}
}

// undoGeolocationTrustageMigration removes the rows 20261209_01 inserted with
// the suite and leaves both policies pending a new generation, so the next
// reconciliation withdraws any tuple the suite's run applied.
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
		SET generation = CASE WHEN p.applied_generation >= p.generation THEN p.generation + 1 ELSE p.generation END,
		    status = 'pending'
		FROM service_accounts sa
		WHERE p.service_account_id = sa.id AND sa.client_id = ANY($1)`, geolocationTrustageClients())
	s.Require().NoError(err)
	s.markClientsSynced(ctx, geolocationTrustageClients())

}
