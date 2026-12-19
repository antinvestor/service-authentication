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
	"maps"
	"slices"

	"github.com/antinvestor/service-authentication/apps/tenancy/service/authz"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/events"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/models"
	"github.com/jackc/pgx/v5"
	"github.com/pitabwire/frame/v3/security"
)

const checkoutSettingsViewMigration = "20261219_03_checkout_settings_view.sql"

const checkoutClientID = "service-payment-checkout"

const settingsAudience = "https://api.stawi.org/settings"

// checkoutSettingsViewRowIDs are the rows 20261219_03 inserts.
var checkoutSettingsViewRowIDs = struct {
	recipient, grant, permission string
}{
	recipient:  "dcj1ikjfukkjc9323q4g",
	grant:      "dcj1ikjfukkjc9323q50",
	permission: "dcj1ikjfukkjc9323q5g",
}

// TestCheckoutSettingsViewMigration starts from production before 20261219_03
// (the checkout policy applied, no settings audience, no service_setting
// grant), runs it and tenancy's setup reconciliation, and checks that the
// checkout client gains exactly the settings audience and is queued for Hydra
// re-sync, that its policy gains exactly one root partition_tree
// service_setting grant holding setting_view and moves to one new pending
// generation, that setting_view then passes on the root and on another
// tenant's partition while every other settings permission stays refused,
// and that a re-run of the migration and the reconciliation changes nothing.
func (s *BusinessTestSuite) TestCheckoutSettingsViewMigration() {
	ctx := security.SkipTenancyChecksOnClaims(s.SuiteCtx)
	deps := s.SuiteDeps
	auth := s.SuiteSvc.SecurityManager().GetAuthorizer(ctx)
	other := s.createTestPartition(s.createTestTenant("checkout-settings-tenant").GetID())
	other.ParentID = authz.RootPartitionID
	_, err := deps.PartitionRepo.Update(ctx, other, "parent_id")
	s.Require().NoError(err)
	paths := []string{rootPath, other.TenantID + "/" + other.GetID()}

	s.registerPeerNamespaces(ctx)
	reconciler := events.NewAuthzServiceAccountSyncEventHandler(
		deps.ServiceAccountRepo, deps.PartitionRepo, deps.AuthorizationPolicyRepo,
		deps.ServiceNamespaceRepo, deps.AuthContractRepo, s.SuiteSvc.EventsManager(), auth,
	)
	sa, err := deps.ServiceAccountRepo.GetByClientID(ctx, checkoutClientID)
	s.Require().NoError(err)
	settingKey := grantKey{"service_setting", models.AuthorizationScopePartitionTree, ""}

	// Production before the change, reconciled: settings reads are refused.
	s.undoCheckoutSettingsViewMigration(ctx)
	s.reconcileCheckoutAccount(ctx, reconciler)
	audiencesBefore := s.clientAudiences(ctx, checkoutClientID)
	s.NotContains(audiencesBefore, settingsAudience)
	grantsBefore := s.checkoutGrants(ctx)
	s.NotContains(grantsBefore, settingKey)
	s.assertCheckoutSettingsAccess(ctx, auth, sa.ProfileID, paths, false)
	before := s.policyGenerations(ctx, []string{checkoutClientID})[checkoutClientID]
	s.markClientsSynced(ctx, []string{checkoutClientID})

	s.runMigrations(ctx, []string{checkoutSettingsViewMigration})

	// Exactly the settings audience is added, and the client is queued for
	// Hydra re-sync.
	wantAudiences := append(slices.Clone(audiencesBefore), settingsAudience)
	slices.Sort(wantAudiences)
	s.Equal(wantAudiences, s.clientAudiences(ctx, checkoutClientID))
	s.Nil(s.clientSyncedAt(ctx, checkoutClientID), "checkout is queued for Hydra re-sync")

	// Exactly one grant is added, holding setting_view alone, and the policy
	// moves to one new pending generation.
	wantGrants := maps.Clone(grantsBefore)
	wantGrants[settingKey] = []string{"setting_view"}
	s.Equal(wantGrants, s.checkoutGrants(ctx))
	s.assertPendingGeneration(ctx, checkoutClientID, before+1)

	s.reconcileCheckoutAccount(ctx, reconciler)
	s.assertCheckoutSettingsAccess(ctx, auth, sa.ProfileID, paths, true)

	// A re-run inserts nothing, bumps no policy and queues no client.
	generation := s.policyGenerations(ctx, []string{checkoutClientID})[checkoutClientID]
	s.markClientsSynced(ctx, []string{checkoutClientID})
	s.runMigrations(ctx, []string{checkoutSettingsViewMigration})
	s.Equal(generation, s.policyGenerations(ctx, []string{checkoutClientID})[checkoutClientID],
		"a re-run bumps no policy")
	s.NotNil(s.clientSyncedAt(ctx, checkoutClientID), "a re-run queues no Hydra re-sync")
	s.Equal(wantAudiences, s.clientAudiences(ctx, checkoutClientID))
	s.Equal(wantGrants, s.checkoutGrants(ctx))
	s.reconcileCheckoutAccount(ctx, reconciler)
	s.Equal(generation, s.policyGenerations(ctx, []string{checkoutClientID})[checkoutClientID])
	s.assertCheckoutSettingsAccess(ctx, auth, sa.ProfileID, paths, true)
}

// checkoutGrants returns every grant of the checkout policy, keyed by
// namespace, scope and target, with its permissions sorted.
func (s *BusinessTestSuite) checkoutGrants(ctx context.Context) map[grantKey][]string {
	sa, err := s.SuiteDeps.ServiceAccountRepo.GetByClientID(ctx, checkoutClientID)
	s.Require().NoError(err)
	state, err := s.SuiteDeps.AuthorizationPolicyRepo.GetByServiceAccountID(ctx, sa.ID)
	s.Require().NoError(err)
	out := map[grantKey][]string{}
	for _, grant := range state.Grants {
		key := grantKey{grant.Namespace, grant.Scope, grant.TargetPartitionID}
		s.Require().NotContains(out, key, "duplicate grant %+v", key)
		permissions := slices.Clone(grant.Permissions)
		slices.Sort(permissions)
		out[key] = permissions
	}
	return out
}

// assertCheckoutSettingsAccess checks setting_view passes (granted) or is
// refused (!granted) on every path; the other settings permissions, the
// secret read and the secret write, are refused either way.
func (s *BusinessTestSuite) assertCheckoutSettingsAccess(
	ctx context.Context,
	auth security.Authorizer,
	profileID string,
	paths []string,
	granted bool,
) {
	for _, path := range paths {
		s.Equal(granted, s.allowed(ctx, auth, "service_setting", path, "setting_view", profileID),
			"checkout service_setting/setting_view on %s (granted: %t)", path, granted)
		for _, permission := range peerNamespacePermissions["service_setting"] {
			if permission == "setting_view" {
				continue
			}
			s.False(s.allowed(ctx, auth, "service_setting", path, permission, profileID),
				"checkout is refused service_setting/%s on %s", permission, path)
		}
	}
}

// undoCheckoutSettingsViewMigration removes the rows 20261219_03 inserted with
// the suite and leaves the checkout policy pending a new generation, so the
// next reconciliation withdraws any tuple an earlier test applied and leaves
// the policy as production holds it before the migration.
func (s *BusinessTestSuite) undoCheckoutSettingsViewMigration(ctx context.Context) {
	conn, err := pgx.Connect(ctx, s.SuiteDeps.AdminDSN)
	s.Require().NoError(err)
	defer func() { _ = conn.Close(ctx) }()

	ids := checkoutSettingsViewRowIDs
	_, err = conn.Exec(ctx, `DELETE FROM service_account_authorization_permissions WHERE id = $1`, ids.permission)
	s.Require().NoError(err)
	_, err = conn.Exec(ctx, `DELETE FROM service_account_authorization_grants WHERE id = $1`, ids.grant)
	s.Require().NoError(err)
	_, err = conn.Exec(ctx, `DELETE FROM oauth_client_recipients WHERE id = $1`, ids.recipient)
	s.Require().NoError(err)
	_, err = conn.Exec(ctx, `UPDATE service_account_authorization_policies p
		SET generation = CASE WHEN p.applied_generation >= p.generation THEN p.generation + 1 ELSE p.generation END,
		    status = 'pending'
		FROM service_accounts sa
		WHERE p.service_account_id = sa.id AND sa.client_id = $1`, checkoutClientID)
	s.Require().NoError(err)
}

// reconcileCheckoutAccount applies the pending checkout policy. Grants in a
// namespace this suite never registers would stay pending, as in production
// until their manifests register; the service_setting grant must resolve.
func (s *BusinessTestSuite) reconcileCheckoutAccount(
	ctx context.Context,
	reconciler *events.AuthzServiceAccountSyncEvent,
) {
	sa, err := s.SuiteDeps.ServiceAccountRepo.GetByClientID(ctx, checkoutClientID)
	s.Require().NoError(err)
	state, err := s.SuiteDeps.AuthorizationPolicyRepo.GetByServiceAccountID(ctx, sa.ID)
	s.Require().NoError(err)
	payload := map[string]any{
		"id":         sa.ID,
		"generation": float64(state.Policy.Generation),
		"reason":     "startup_reconciliation",
	}
	if execErr := reconciler.Execute(ctx, &payload); execErr != nil {
		s.Contains(execErr.Error(), "invalid authorization policy grant",
			"only grants in unregistered namespaces may stay pending")
		s.NotContains(execErr.Error(), "service_setting", "the settings grant resolves")
	}
}
