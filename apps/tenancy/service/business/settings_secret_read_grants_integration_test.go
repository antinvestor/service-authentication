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
	"github.com/jackc/pgx/v5"
	"github.com/pitabwire/frame/v3/security"
)

const settingsSecretReadMigration = "20261210_03_settings_secret_read_grants.sql"

// settingsSecretReadPermissionIDs are the rows 20261210_03 inserts.
var settingsSecretReadPermissionIDs = []string{
	"dcd5dh3fukkjmpuq5n2g", "dcd5dh3fukkjmpuq5n30", "dcd5dh3fukkjmpuq5n3g", "dcd5dh3fukkjmpuq5n40",
}

// settingsSecretReadClients are the only accounts 20261210_03 lets resolve
// secret settings.
var settingsSecretReadClients = []string{
	"service-payment-fincra",
	"service-payment-paysafe",
	"service-notification-integration-whatsapp",
	"service-notification-integration-africastalking",
}

const dodoSecretReadMigration = "20261218_01_service_payment_dodo_secret_read.sql"

// dodoSecretReadPermissionID is the row 20261218_01 inserts.
const dodoSecretReadPermissionID = "dcij4krfukko3hia17fg"

const dodoClientID = "service-payment-dodo"

// allSettingsSecretReadClients are every account that may resolve secret
// settings once all migrations ran.
func allSettingsSecretReadClients() []string {
	return append(slices.Clone(settingsSecretReadClients), dodoClientID)
}

// settingsSecretRefusedClients hold no setting_secret_read before or after:
// service-commerce reads only a non-secret currency setting with setting_view,
// and the other payment accounts read no credential from settings.
var settingsSecretRefusedClients = []string{
	"service-commerce",
	"service-payment",
	"service-payment-pawapay",
}

// TestSettingsSecretReadGrants starts from production before 20261210_03 (the
// four integration policies applied with setting_view alone in
// service_setting), runs it and tenancy's setup reconciliation, and checks
// that each policy moves to exactly one new pending generation, that the four
// accounts then resolve secrets on the root and on another tenant's partition
// while setting_secret_manage stays refused, that no other account holds
// setting_secret_read, and that a re-run of the migration and the
// reconciliation changes nothing.
func (s *BusinessTestSuite) TestSettingsSecretReadGrants() {
	ctx := security.SkipTenancyChecksOnClaims(s.SuiteCtx)
	deps := s.SuiteDeps
	auth := s.SuiteSvc.SecurityManager().GetAuthorizer(ctx)
	other := s.createTestPartition(s.createTestTenant("settings-secret-tenant").GetID())
	other.ParentID = authz.RootPartitionID
	_, err := deps.PartitionRepo.Update(ctx, other, "parent_id")
	s.Require().NoError(err)
	otherPath := other.TenantID + "/" + other.GetID()
	paths := []string{rootPath, otherPath}

	s.registerPeerNamespaces(ctx)
	reconciler := events.NewAuthzServiceAccountSyncEventHandler(
		deps.ServiceAccountRepo, deps.PartitionRepo, deps.AuthorizationPolicyRepo,
		deps.ServiceNamespaceRepo, deps.AuthContractRepo, s.SuiteSvc.EventsManager(), auth,
	)

	// Production before the change, reconciled: setting_secret_read is refused.
	s.undoSettingsSecretRead(ctx, settingsSecretReadClients, settingsSecretReadPermissionIDs)
	s.reconcileAccounts(ctx, reconciler, settingsSecretReadClients)
	for _, clientID := range settingsSecretReadClients {
		s.assertBillingGrantRows(ctx, clientID, map[string][]string{"service_setting": {"setting_view"}}, nil)
		s.Contains(s.clientAudiences(ctx, clientID), "https://api.stawi.org/settings",
			"%s already carries the settings audience", clientID)
	}
	s.assertSettingsSecretAccess(ctx, auth, paths, settingsSecretReadClients, false)
	before := s.policyGenerations(ctx, settingsSecretReadClients)
	s.markClientsSynced(ctx, settingsSecretReadClients)

	s.runMigrations(ctx, []string{settingsSecretReadMigration})
	for _, clientID := range settingsSecretReadClients {
		s.assertPendingGeneration(ctx, clientID, before[clientID]+1)
		s.assertBillingGrantRows(ctx, clientID,
			map[string][]string{"service_setting": {"setting_secret_read", "setting_view"}}, nil)
		s.NotNil(s.clientSyncedAt(ctx, clientID), "%s gains no audience", clientID)
	}
	s.Equal(allSettingsSecretReadClients(), s.settingsSecretReadHolders(ctx),
		"only the credential-reading integrations hold setting_secret_read")

	s.reconcileAccounts(ctx, reconciler, settingsSecretReadClients)
	s.assertSettingsSecretAccess(ctx, auth, paths, settingsSecretReadClients, true)

	// A re-run inserts nothing and bumps no policy.
	generations := s.policyGenerations(ctx, settingsSecretReadClients)
	s.runMigrations(ctx, []string{settingsSecretReadMigration})
	s.Equal(generations, s.policyGenerations(ctx, settingsSecretReadClients), "a re-run bumps no policy")
	s.Equal(allSettingsSecretReadClients(), s.settingsSecretReadHolders(ctx), "a re-run inserts nothing")
	s.reconcileAccounts(ctx, reconciler, settingsSecretReadClients)
	s.Equal(generations, s.policyGenerations(ctx, settingsSecretReadClients))
	s.assertSettingsSecretAccess(ctx, auth, paths, settingsSecretReadClients, true)
}

// TestDodoSettingsSecretReadGrant starts from production before 20261218_01
// (the Dodo policy applied with setting_view alone in service_setting), runs it
// and tenancy's setup reconciliation, and checks that the account then resolves
// secrets on the root and on another tenant's partition, gains nothing else,
// and that a re-run changes nothing.
func (s *BusinessTestSuite) TestDodoSettingsSecretReadGrant() {
	ctx := security.SkipTenancyChecksOnClaims(s.SuiteCtx)
	deps := s.SuiteDeps
	auth := s.SuiteSvc.SecurityManager().GetAuthorizer(ctx)
	other := s.createTestPartition(s.createTestTenant("dodo-settings-secret-tenant").GetID())
	other.ParentID = authz.RootPartitionID
	_, err := deps.PartitionRepo.Update(ctx, other, "parent_id")
	s.Require().NoError(err)
	paths := []string{rootPath, other.TenantID + "/" + other.GetID()}
	dodo := []string{dodoClientID}

	s.registerPeerNamespaces(ctx)
	reconciler := events.NewAuthzServiceAccountSyncEventHandler(
		deps.ServiceAccountRepo, deps.PartitionRepo, deps.AuthorizationPolicyRepo,
		deps.ServiceNamespaceRepo, deps.AuthContractRepo, s.SuiteSvc.EventsManager(), auth,
	)

	// Production before the change, reconciled: setting_secret_read is refused.
	s.undoSettingsSecretRead(ctx, dodo, []string{dodoSecretReadPermissionID})
	s.reconcileAccounts(ctx, reconciler, dodo)
	s.assertBillingGrantRows(ctx, dodoClientID, map[string][]string{"service_setting": {"setting_view"}}, nil)
	s.Contains(s.clientAudiences(ctx, dodoClientID), "https://api.stawi.org/settings")
	s.assertSettingsSecretAccess(ctx, auth, paths, dodo, false)
	before := s.policyGenerations(ctx, dodo)
	s.markClientsSynced(ctx, dodo)

	s.runMigrations(ctx, []string{dodoSecretReadMigration})
	s.assertPendingGeneration(ctx, dodoClientID, before[dodoClientID]+1)
	s.assertBillingGrantRows(ctx, dodoClientID,
		map[string][]string{"service_setting": {"setting_secret_read", "setting_view"}}, nil)
	s.NotNil(s.clientSyncedAt(ctx, dodoClientID), "no audience changes, so the client needs no re-sync")
	s.Equal(allSettingsSecretReadClients(), s.settingsSecretReadHolders(ctx))

	s.reconcileAccounts(ctx, reconciler, dodo)
	s.assertSettingsSecretAccess(ctx, auth, paths, dodo, true)

	generations := s.policyGenerations(ctx, dodo)
	s.runMigrations(ctx, []string{dodoSecretReadMigration})
	s.Equal(generations, s.policyGenerations(ctx, dodo), "a re-run bumps no policy")
	s.Equal(allSettingsSecretReadClients(), s.settingsSecretReadHolders(ctx), "a re-run inserts nothing")
}

// assertSettingsSecretAccess checks setting_secret_read passes for clients
// (granted) or is refused (!granted) on every path, while
// setting_secret_manage stays refused to them and setting_secret_read to the
// other accounts either way.
func (s *BusinessTestSuite) assertSettingsSecretAccess(
	ctx context.Context,
	auth security.Authorizer,
	paths []string,
	clients []string,
	granted bool,
) {
	for _, path := range paths {
		for _, clientID := range clients {
			profileID := s.serviceAccountProfile(ctx, clientID)
			s.Equal(granted, s.allowed(ctx, auth, "service_setting", path, "setting_secret_read", profileID),
				"%s setting_secret_read on %s (granted: %t)", clientID, path, granted)
			s.True(s.allowed(ctx, auth, "service_setting", path, "setting_view", profileID),
				"%s keeps setting_view on %s", clientID, path)
			s.False(s.allowed(ctx, auth, "service_setting", path, "setting_secret_manage", profileID),
				"%s is refused setting_secret_manage on %s", clientID, path)
			s.False(s.allowed(ctx, auth, "service_setting", path, "setting_manage", profileID),
				"%s is refused setting_manage on %s", clientID, path)
		}
		for _, clientID := range settingsSecretRefusedClients {
			profileID := s.serviceAccountProfile(ctx, clientID)
			s.False(s.allowed(ctx, auth, "service_setting", path, "setting_secret_read", profileID),
				"%s is refused setting_secret_read on %s", clientID, path)
		}
	}
}

func (s *BusinessTestSuite) serviceAccountProfile(ctx context.Context, clientID string) string {
	sa, err := s.SuiteDeps.ServiceAccountRepo.GetByClientID(ctx, clientID)
	s.Require().NoError(err, clientID)
	return sa.ProfileID
}

// settingsSecretReadHolders lists, in allSettingsSecretReadClients order, every
// live account holding a setting_secret_read permission row.
func (s *BusinessTestSuite) settingsSecretReadHolders(ctx context.Context) []string {
	conn, err := pgx.Connect(ctx, s.SuiteDeps.AdminDSN)
	s.Require().NoError(err)
	defer func() { _ = conn.Close(ctx) }()
	rows, err := conn.Query(ctx, `SELECT sa.client_id
		FROM service_account_authorization_permissions perm
		JOIN service_account_authorization_grants g ON g.id = perm.grant_id
		JOIN service_account_authorization_policies p ON p.id = g.policy_id
		JOIN service_accounts sa ON sa.id = p.service_account_id
		WHERE perm.permission = 'setting_secret_read'
		  AND perm.deleted_at IS NULL AND g.deleted_at IS NULL
		  AND p.deleted_at IS NULL AND sa.deleted_at IS NULL
		ORDER BY array_position($1::text[], sa.client_id::text), sa.client_id`, allSettingsSecretReadClients())
	s.Require().NoError(err)
	holders, err := pgx.CollectRows(rows, pgx.RowTo[string])
	s.Require().NoError(err)
	return holders
}

// undoSettingsSecretRead removes the setting_secret_read rows migrations
// inserted with the suite and leaves the clients' policies pending a new generation, so the
// next reconciliation withdraws any tuple an earlier test applied and leaves
// the policies as production holds them before the migration.
func (s *BusinessTestSuite) undoSettingsSecretRead(ctx context.Context, clients, permissionIDs []string) {
	conn, err := pgx.Connect(ctx, s.SuiteDeps.AdminDSN)
	s.Require().NoError(err)
	defer func() { _ = conn.Close(ctx) }()

	_, err = conn.Exec(ctx, `DELETE FROM service_account_authorization_permissions WHERE id = ANY($1)`,
		permissionIDs)
	s.Require().NoError(err)
	_, err = conn.Exec(ctx, `UPDATE service_account_authorization_policies p
		SET generation = CASE WHEN p.applied_generation >= p.generation THEN p.generation + 1 ELSE p.generation END,
		    status = 'pending'
		FROM service_accounts sa
		WHERE p.service_account_id = sa.id AND sa.client_id = ANY($1)`, clients)
	s.Require().NoError(err)
}
