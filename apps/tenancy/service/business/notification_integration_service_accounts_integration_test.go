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

	"github.com/antinvestor/service-authentication/apps/tenancy/service/authz"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/events"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/models"
	"github.com/jackc/pgx/v5"
	"github.com/pitabwire/frame/v3/security"
)

const notificationIntegrationsMigration = "20261203_01_notification_integrations_least_privilege.sql"

// notificationIntegrationFlow is the permission checks both notification
// integrations' code makes on peers. They must keep passing on any tenant's
// partition.
var notificationIntegrationFlow = []security.CheckRequest{
	{Object: security.ObjectRef{Namespace: "service_notification"}, Permission: "notification_send"},
	{Object: security.ObjectRef{Namespace: "service_notification"}, Permission: "notification_status_update"},
	{Object: security.ObjectRef{Namespace: "service_profile"}, Permission: "contact_manage"},
	{Object: security.ObjectRef{Namespace: "service_profile"}, Permission: "profile_view"},
	{Object: security.ObjectRef{Namespace: "service_setting"}, Permission: "setting_view"},
	// 20261210_03_settings_secret_read_grants.sql: ResolveSecret.
	{Object: security.ObjectRef{Namespace: "service_setting"}, Permission: "setting_secret_read"},
}

var notificationIntegrationClients = []string{
	"service-notification-integration-whatsapp",
	"service-notification-integration-africastalking",
}

// notificationIntegrationEscalations are permissions the seeded grants carried
// that no integration code calls, by namespace. The tenancy ones let a holder
// make anyone an admin of a partition.
var notificationIntegrationEscalations = map[string][]string{
	"service_tenancy":      append([]string{"tenant_manage", "client_manage", "service_account_manage"}, tenancyEscalations...),
	"service_notification": {"template_manage", "notification_release"},
	"service_profile":      {"profile_create", "profile_merge", "profile_update"},
	"service_setting":      {"setting_manage", "setting_secret_manage"},
}

// notificationIntegrationAudiences are the audiences the integrations call;
// none is dropped.
var notificationIntegrationAudiences = []string{
	"https://api.stawi.org/notification",
	"https://api.stawi.org/profile",
	"https://api.stawi.org/settings",
	"https://api.stawi.org/tenancy",
}

// TestNotificationIntegrationServiceAccountsLeastPrivilege starts from the
// state production holds before the migration (both integration bots with
// root partition_tree tuples on every permission of service_tenancy,
// service_notification, service_profile and service_setting applied in Keto),
// runs tenancy's setup reconciliation, and checks that neither bot can
// escalate on another tenant's partition, that every check the integration
// code makes still passes and that every audience is kept. Re-running the
// migration and the reconciliation changes nothing.
func (s *BusinessTestSuite) TestNotificationIntegrationServiceAccountsLeastPrivilege() {
	ctx := security.SkipTenancyChecksOnClaims(s.SuiteCtx)
	deps := s.SuiteDeps
	auth := s.SuiteSvc.SecurityManager().GetAuthorizer(ctx)
	// A tenant partition under the platform root, as production's are: the
	// bots' partition_tree grants reach it.
	other := s.createTestPartition(s.createTestTenant("notification-tenant").GetID())
	other.ParentID = authz.RootPartitionID
	_, err := deps.PartitionRepo.Update(ctx, other, "parent_id")
	s.Require().NoError(err)
	otherPath := other.TenantID + "/" + other.GetID()

	s.registerPeerNamespaces(ctx)

	profiles := map[string]string{}
	for _, clientID := range notificationIntegrationClients {
		sa, getErr := deps.ServiceAccountRepo.GetByClientID(ctx, clientID)
		s.Require().NoError(getErr, clientID)
		profiles[clientID] = sa.ProfileID

		// The migrations ran with the suite: only the allow-list, and the
		// setting_secret_read 20261210_03 adds, are left in the policy.
		state, stateErr := deps.AuthorizationPolicyRepo.GetByServiceAccountID(ctx, sa.ID)
		s.Require().NoError(stateErr)
		granted := map[string][]string{}
		for _, grant := range state.Grants {
			s.Equal(models.AuthorizationScopePartitionTree, grant.Scope, "%s %s", clientID, grant.Namespace)
			granted[grant.Namespace] = append(granted[grant.Namespace], grant.Permissions...)
		}
		s.Equal(map[string][]string{
			"service_notification": {"notification_send", "notification_status_update"},
			"service_profile":      {"contact_manage", "profile_view"},
			"service_setting":      {"setting_secret_read", "setting_view"},
		}, sortedGrants(granted), clientID)
	}

	// Production before the change: the broad tuples applied under an earlier
	// generation, in Keto and in the applied-tuple ledger.
	for clientID, profileID := range profiles {
		var tuples []security.RelationTuple
		for _, path := range []string{rootPath, otherPath} {
			tuples = append(tuples, authz.BuildServiceAccessTuple(path, profileID))
			for namespace, permissions := range notificationIntegrationEscalations {
				tuples = append(tuples, authz.BuildServicePermissionTuples(path, profileID, namespace, permissions)...)
			}
			for _, check := range notificationIntegrationFlow {
				tuples = append(tuples, authz.BuildServicePermissionTuples(
					path, profileID, check.Object.Namespace, []string{check.Permission})...)
			}
		}
		s.seedAppliedTuples(ctx, clientID, tuples)
	}
	for clientID, profileID := range profiles {
		for _, permission := range tenancyEscalations {
			s.True(s.allowed(ctx, auth, "service_tenancy", otherPath, permission, profileID),
				"%s holds %s before the reconciliation", clientID, permission)
		}
	}

	reconciler := events.NewAuthzServiceAccountSyncEventHandler(
		deps.ServiceAccountRepo, deps.PartitionRepo, deps.AuthorizationPolicyRepo,
		deps.ServiceNamespaceRepo, deps.AuthContractRepo, s.SuiteSvc.EventsManager(), auth,
	)
	s.reconcileAccounts(ctx, reconciler, notificationIntegrationClients)
	s.assertNotificationIntegrationsLocked(ctx, auth, profiles, otherPath)

	generations := s.policyGenerations(ctx, notificationIntegrationClients)

	// Re-running the migrations and the reconciliation changes nothing, but
	// for one generation of each bot: replayed, 20261203_01 withdraws the
	// setting_secret_read 20261210_03 then restores.
	s.runMigrations(ctx, []string{notificationIntegrationsMigration, settingsSecretReadMigration})
	for _, clientID := range notificationIntegrationClients {
		generations[clientID]++
	}
	s.Equal(generations, s.policyGenerations(ctx, notificationIntegrationClients), "a re-run bumps no other generation")
	s.reconcileAccounts(ctx, reconciler, notificationIntegrationClients)
	s.Equal(generations, s.policyGenerations(ctx, notificationIntegrationClients))
	s.assertNotificationIntegrationsLocked(ctx, auth, profiles, otherPath)
}

func (s *BusinessTestSuite) assertNotificationIntegrationsLocked(
	ctx context.Context,
	auth security.Authorizer,
	profiles map[string]string,
	otherPath string,
) {
	deps := s.SuiteDeps
	for clientID, profileID := range profiles {
		sa, err := deps.ServiceAccountRepo.GetByClientID(ctx, clientID)
		s.Require().NoError(err, clientID)
		state, err := deps.AuthorizationPolicyRepo.GetByServiceAccountID(ctx, sa.ID)
		s.Require().NoError(err)
		s.Equal(models.AuthorizationPolicyApplied, state.Policy.Status, "%s: %s", clientID, state.Policy.LastError)
		s.Equal(state.Policy.Generation, state.Policy.AppliedGeneration, clientID)

		for _, path := range []string{rootPath, otherPath} {
			for namespace, permissions := range notificationIntegrationEscalations {
				for _, permission := range permissions {
					s.False(s.allowed(ctx, auth, namespace, path, permission, profileID),
						"%s is refused %s/%s on %s", clientID, namespace, permission, path)
				}
			}
		}
		for _, check := range notificationIntegrationFlow {
			s.True(s.allowed(ctx, auth, check.Object.Namespace, otherPath, check.Permission, profileID),
				"%s still passes %s/%s on a tenant partition", clientID, check.Object.Namespace, check.Permission)
		}
		s.Equal(notificationIntegrationAudiences, s.clientAudiences(ctx, clientID), "%s keeps every audience", clientID)
	}
}

// clientAudiences lists a client's recipient audiences, sorted.
func (s *BusinessTestSuite) clientAudiences(ctx context.Context, clientID string) []string {
	conn, err := pgx.Connect(ctx, s.SuiteDeps.AdminDSN)
	s.Require().NoError(err)
	defer func() { _ = conn.Close(ctx) }()
	rows, err := conn.Query(ctx, `SELECT r.resource_audience FROM oauth_client_recipients r
		JOIN clients c ON c.id = r.client_ref
		WHERE c.client_id = $1 AND r.deleted_at IS NULL
		ORDER BY r.resource_audience`, clientID)
	s.Require().NoError(err)
	audiences, err := pgx.CollectRows(rows, pgx.RowTo[string])
	s.Require().NoError(err)
	return audiences
}

func sortedGrants(grants map[string][]string) map[string][]string {
	for namespace, permissions := range grants {
		sorted := append([]string{}, permissions...)
		slices.Sort(sorted)
		grants[namespace] = sorted
	}
	return grants
}
