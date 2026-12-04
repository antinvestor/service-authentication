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
	"time"

	"github.com/antinvestor/service-authentication/apps/tenancy/service/authz"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/events"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/models"
	"github.com/jackc/pgx/v5"
	"github.com/pitabwire/frame/v3/security"
)

const (
	billingSubscriptionMigration  = "20261204_01_billing_subscription_grants.sql"
	billingCatalogAnchorMigration = "20261204_02_matching_billing_catalog_anchor.sql"

	// The Stawi CV partition (and its tenant) matching's catalog sync runs
	// in, production and development.
	stawiCVTenant       = "d7gi6lkpf2t67dlsqre0"
	stawiCVPartition    = "d7gi6lkpf2t67dlsqreg"
	devStawiCVTenant    = "d7gi6lkpf2t67dlsqrh0"
	devStawiCVPartition = "d7gi6lkpf2t67dlsqrhg"
)

// billingSubscriptionGrants are the permissions 20261204_01 adds, per client:
// what service-billing calls on checkout and Trustage, and what Stawi CV
// matching calls on billing's Billing and Collection services. All of them
// on a partition_tree grant at the platform root.
var billingSubscriptionGrants = map[string]map[string][]string{
	"service-billing": {
		"service_checkout": {"checkout_session_create", "checkout_session_view"},
		"service_trustage": {"workflow_manage", "workflow_view"},
	},
	"opportunities-matching": {
		"service_billing": {
			"catalog_manage", "catalog_view", "component_manage", "payment_collect",
			"plan_manage", "subscription_manage", "subscription_view", "tier_manage",
		},
	},
}

// billingRootGrantsAfterAnchor are the root partition_tree permissions left
// after 20261204_02 moves matching's catalog writes to the Stawi CV
// partition.
var billingRootGrantsAfterAnchor = map[string]map[string][]string{
	"service-billing": billingSubscriptionGrants["service-billing"],
	"opportunities-matching": {
		"service_billing": {"catalog_view", "payment_collect", "subscription_manage", "subscription_view"},
	},
}

// billingCatalogWrites are the permissions 20261204_02 anchors partition_only
// on the Stawi CV partition (production and development).
var billingCatalogWrites = []string{"catalog_manage", "component_manage", "plan_manage", "tier_manage"}

// billingSubscriptionRefused are permissions in the same namespaces the code
// never calls; the new grants must not reach them.
var billingSubscriptionRefused = map[string]map[string][]string{
	"service-billing": {
		"service_checkout": {"checkout_link_create"},
		"service_trustage": {"event_ingest", "execution_resume", "instance_retry", "signal_send"},
	},
	"opportunities-matching": {
		"service_billing": {
			"billing_run_manage", "credit_manage", "discount_manage", "invoice_manage",
			"payment_record", "provider_subscription_sync", "usage_ingest",
		},
	},
}

// billingSubscriptionAudiences are the audiences each client needs for those
// calls (the checkout one was seeded already).
var billingSubscriptionAudiences = map[string][]string{
	"service-billing":        {"https://api.stawi.org/checkout", "https://api.stawi.org/trustage"},
	"opportunities-matching": {"https://api.stawi.org/billing"},
}

// billingSubscriptionRowIDs are the rows the two migrations insert.
var billingSubscriptionRowIDs = struct {
	recipients, grants, permissions []string
}{
	recipients: []string{"dc8or5jfukku0goj51c0", "dc8or5jfukku0goj51fg"},
	grants: []string{
		"dc8or5jfukku0goj51cg", "dc8or5jfukku0goj51e0", "dc8or5jfukku0goj51g0",
		"dc8pq23fukku1jhpisk0", "dc8pq23fukku1jhpiskg",
	},
	permissions: []string{
		"dc8or5jfukku0goj51d0", "dc8or5jfukku0goj51dg", "dc8or5jfukku0goj51eg", "dc8or5jfukku0goj51f0",
		"dc8or5jfukku0goj51gg", "dc8or5jfukku0goj51h0", "dc8or5jfukku0goj51hg", "dc8or5jfukku0goj51i0",
		"dc8or5jfukku0goj51ig", "dc8or5jfukku0goj51j0", "dc8or5jfukku0goj51jg", "dc8or5jfukku0goj51k0",
		"dc8pq23fukku1jhpisl0", "dc8pq23fukku1jhpislg", "dc8pq23fukku1jhpism0", "dc8pq23fukku1jhpismg",
		"dc8pq23fukku1jhpisn0", "dc8pq23fukku1jhpisng", "dc8pq23fukku1jhpiso0", "dc8pq23fukku1jhpisog",
	},
}

func billingSubscriptionClients() []string {
	return []string{"service-billing", "opportunities-matching"}
}

type grantKey struct {
	namespace, scope, target string
}

// TestBillingSubscriptionGrants starts from production before 20261204_01
// (both policies applied, none of the new rows present), runs it and
// tenancy's setup reconciliation, then 20261204_02 and the reconciliation
// again. It checks that each step moves the changed policies to a new pending
// generation; that the clients carry the audiences and are queued for Hydra
// re-sync; that after 20261204_01 every call the code makes passes on another
// tenant's partition; that after 20261204_02 matching's catalog writes pass
// only on the Stawi CV partition (refused at the root and on another
// tenant's partition, their root tuples withdrawn) while its other billing
// calls still pass everywhere; that the namespaces' other permissions stay
// refused; and that a re-run of 20261204_02 changes nothing.
func (s *BusinessTestSuite) TestBillingSubscriptionGrants() {
	ctx := security.SkipTenancyChecksOnClaims(s.SuiteCtx)
	deps := s.SuiteDeps
	auth := s.SuiteSvc.SecurityManager().GetAuthorizer(ctx)
	other := s.createTestPartition(s.createTestTenant("billing-subscription-tenant").GetID())
	other.ParentID = authz.RootPartitionID
	_, err := deps.PartitionRepo.Update(ctx, other, "parent_id")
	s.Require().NoError(err)
	otherPath := other.TenantID + "/" + other.GetID()

	s.registerPeerNamespaces(ctx)
	reconciler := events.NewAuthzServiceAccountSyncEventHandler(
		deps.ServiceAccountRepo, deps.PartitionRepo, deps.AuthorizationPolicyRepo,
		deps.ServiceNamespaceRepo, deps.AuthContractRepo, s.SuiteSvc.EventsManager(), auth,
	)

	// Production before the change.
	before := s.undoBillingSubscriptionMigration(ctx)

	// 20261204_01: everything at the platform root.
	s.runMigrations(ctx, []string{billingSubscriptionMigration})
	for _, clientID := range billingSubscriptionClients() {
		s.assertPendingGeneration(ctx, clientID, before[clientID]+1)
		s.assertBillingGrantRows(ctx, clientID, billingSubscriptionGrants[clientID], nil)

		audiences := s.clientAudiences(ctx, clientID)
		for _, audience := range billingSubscriptionAudiences[clientID] {
			s.Contains(audiences, audience, clientID)
		}
		s.Nil(s.clientSyncedAt(ctx, clientID), "%s is queued for Hydra re-sync", clientID)
	}
	s.reconcileBillingSubscriptionAccounts(ctx, reconciler)
	s.assertBillingSubscriptionGrants(ctx, auth, billingSubscriptionGrants, []string{rootPath, otherPath})

	// 20261204_02: matching's catalog writes move to the Stawi CV partition.
	applied := s.policyGenerations(ctx, billingSubscriptionClients())
	s.markClientsSynced(ctx, billingSubscriptionClients())
	s.runMigrations(ctx, []string{billingCatalogAnchorMigration})
	s.assertPendingGeneration(ctx, "opportunities-matching", applied["opportunities-matching"]+1)
	s.Equal(applied["service-billing"], s.policyGenerations(ctx, []string{"service-billing"})["service-billing"],
		"service-billing is untouched")
	for _, clientID := range billingSubscriptionClients() {
		s.NotNil(s.clientSyncedAt(ctx, clientID), "the anchor changes no audience of %s", clientID)
	}
	anchored := map[grantKey][]string{
		{"service_billing", models.AuthorizationScopePartitionOnly, stawiCVPartition}:    billingCatalogWrites,
		{"service_billing", models.AuthorizationScopePartitionOnly, devStawiCVPartition}: billingCatalogWrites,
	}
	s.assertBillingGrantRows(ctx, "opportunities-matching", billingRootGrantsAfterAnchor["opportunities-matching"], anchored)
	s.assertBillingGrantRows(ctx, "service-billing", billingRootGrantsAfterAnchor["service-billing"], nil)

	s.reconcileBillingSubscriptionAccounts(ctx, reconciler)
	s.assertBillingCatalogAnchored(ctx, auth, otherPath)

	// Re-running 20261204_02 and the reconciliation changes nothing.
	generations := s.policyGenerations(ctx, billingSubscriptionClients())
	s.runMigrations(ctx, []string{billingCatalogAnchorMigration})
	s.Equal(generations, s.policyGenerations(ctx, billingSubscriptionClients()), "a re-run bumps no policy")
	s.assertBillingGrantRows(ctx, "opportunities-matching", billingRootGrantsAfterAnchor["opportunities-matching"], anchored)
	s.reconcileBillingSubscriptionAccounts(ctx, reconciler)
	s.Equal(generations, s.policyGenerations(ctx, billingSubscriptionClients()))
	s.assertBillingCatalogAnchored(ctx, auth, otherPath)

	// Leave service-billing as production holds it after 20261204_09, which
	// the undo above removed: later tests check its checkout cancel.
	s.runMigrations(ctx, []string{billingCheckoutCancelMigration})
	s.reconcileBillingSubscriptionAccounts(ctx, reconciler)
}

// assertBillingCatalogAnchored checks the Keto state after 20261204_02.
func (s *BusinessTestSuite) assertBillingCatalogAnchored(ctx context.Context, auth security.Authorizer, otherPath string) {
	stawiCVPaths := []string{
		stawiCVTenant + "/" + stawiCVPartition,
		devStawiCVTenant + "/" + devStawiCVPartition,
	}
	everywhere := append([]string{rootPath, otherPath}, stawiCVPaths...)
	s.assertBillingSubscriptionGrants(ctx, auth, billingRootGrantsAfterAnchor, everywhere)

	sa, err := s.SuiteDeps.ServiceAccountRepo.GetByClientID(ctx, "opportunities-matching")
	s.Require().NoError(err)
	for _, permission := range billingCatalogWrites {
		for _, path := range stawiCVPaths {
			s.True(s.allowed(ctx, auth, "service_billing", path, permission, sa.ProfileID),
				"opportunities-matching passes service_billing/%s on the Stawi CV partition %s", permission, path)
		}
		for _, path := range []string{rootPath, otherPath} {
			s.False(s.allowed(ctx, auth, "service_billing", path, permission, sa.ProfileID),
				"opportunities-matching is refused service_billing/%s on %s", permission, path)
		}
	}
}

// assertPendingGeneration checks that the client's policy waits for
// reconciliation at the given generation.
func (s *BusinessTestSuite) assertPendingGeneration(ctx context.Context, clientID string, generation int64) {
	sa, err := s.SuiteDeps.ServiceAccountRepo.GetByClientID(ctx, clientID)
	s.Require().NoError(err, clientID)
	state, err := s.SuiteDeps.AuthorizationPolicyRepo.GetByServiceAccountID(ctx, sa.ID)
	s.Require().NoError(err)
	s.Equal(generation, state.Policy.Generation, "%s moves to a new generation", clientID)
	s.Equal(models.AuthorizationPolicyPending, state.Policy.Status, clientID)
}

// assertBillingGrantRows checks the client's grants in the namespaces the
// migrations touch: root partition_tree grants carry rootPermissions, and
// the anchored grants exactly what anchored lists.
func (s *BusinessTestSuite) assertBillingGrantRows(
	ctx context.Context,
	clientID string,
	rootPermissions map[string][]string,
	anchored map[grantKey][]string,
) {
	sa, err := s.SuiteDeps.ServiceAccountRepo.GetByClientID(ctx, clientID)
	s.Require().NoError(err, clientID)
	state, err := s.SuiteDeps.AuthorizationPolicyRepo.GetByServiceAccountID(ctx, sa.ID)
	s.Require().NoError(err)

	want := map[grantKey][]string{}
	for namespace, permissions := range rootPermissions {
		want[grantKey{namespace, models.AuthorizationScopePartitionTree, ""}] = permissions
	}
	for key, permissions := range anchored {
		want[key] = permissions
	}
	got := map[grantKey][]string{}
	for _, grant := range state.Grants {
		if _, touched := rootPermissions[grant.Namespace]; !touched {
			continue
		}
		got[grantKey{grant.Namespace, grant.Scope, grant.TargetPartitionID}] = grant.Permissions
	}
	s.Require().Len(got, len(want), "%s grants: %v", clientID, got)
	for key, permissions := range want {
		s.ElementsMatch(permissions, got[key], "%s %+v", clientID, key)
	}
}

// undoBillingSubscriptionMigration removes the rows 20261204_01 and
// 20261204_02 inserted with the suite and marks both policies applied, as
// production holds them before the migrations. It returns each policy's generation.
func (s *BusinessTestSuite) undoBillingSubscriptionMigration(ctx context.Context) map[string]int64 {
	conn, err := pgx.Connect(ctx, s.SuiteDeps.AdminDSN)
	s.Require().NoError(err)
	defer func() { _ = conn.Close(ctx) }()

	ids := billingSubscriptionRowIDs
	_, err = conn.Exec(ctx, `DELETE FROM service_account_authorization_permissions WHERE id = ANY($1)`, ids.permissions)
	s.Require().NoError(err)
	// 20261204_06 extends matching's anchored grants with invoice_manage and
	// invoice_view; production holds neither before these migrations.
	_, err = conn.Exec(ctx, `DELETE FROM service_account_authorization_permissions WHERE id = ANY($1)`,
		billingInvoicesRowIDs.matchingPermissions)
	s.Require().NoError(err)
	// 20261204_09 extends service-billing's service_checkout grant with
	// checkout_session_cancel; production holds it only after that migration.
	_, err = conn.Exec(ctx, `DELETE FROM service_account_authorization_permissions WHERE id = $1`,
		billingCheckoutCancelPermissionID)
	s.Require().NoError(err)
	_, err = conn.Exec(ctx, `DELETE FROM service_account_authorization_grants WHERE id = ANY($1)`, ids.grants)
	s.Require().NoError(err)
	_, err = conn.Exec(ctx, `DELETE FROM oauth_client_recipients WHERE id = ANY($1)`, ids.recipients)
	s.Require().NoError(err)
	_, err = conn.Exec(ctx, `UPDATE service_account_authorization_policies p
		SET applied_generation = p.generation, status = 'applied'
		FROM service_accounts sa
		WHERE p.service_account_id = sa.id AND sa.client_id = ANY($1)`, billingSubscriptionClients())
	s.Require().NoError(err)
	s.markClientsSynced(ctx, billingSubscriptionClients())

	return s.policyGenerations(ctx, billingSubscriptionClients())
}

// reconcileBillingSubscriptionAccounts applies both pending policies.
// opportunities-matching also holds grants in namespaces this suite never
// registers (service_file, service_tenancy); those stay pending, as in
// production until their manifests register, while the rest is applied.
func (s *BusinessTestSuite) reconcileBillingSubscriptionAccounts(
	ctx context.Context,
	reconciler *events.AuthzServiceAccountSyncEvent,
) {
	for _, clientID := range billingSubscriptionClients() {
		sa, err := s.SuiteDeps.ServiceAccountRepo.GetByClientID(ctx, clientID)
		s.Require().NoError(err)
		state, err := s.SuiteDeps.AuthorizationPolicyRepo.GetByServiceAccountID(ctx, sa.ID)
		s.Require().NoError(err)
		payload := map[string]any{"id": sa.ID, "generation": float64(state.Policy.Generation), "reason": "startup_reconciliation"}
		if execErr := reconciler.Execute(ctx, &payload); execErr != nil {
			s.Contains(execErr.Error(), "invalid authorization policy grant",
				"%s: only grants in unregistered namespaces may stay pending", clientID)
		}
	}
}

func (s *BusinessTestSuite) assertBillingSubscriptionGrants(
	ctx context.Context,
	auth security.Authorizer,
	granted map[string]map[string][]string,
	paths []string,
) {
	for _, clientID := range billingSubscriptionClients() {
		sa, err := s.SuiteDeps.ServiceAccountRepo.GetByClientID(ctx, clientID)
		s.Require().NoError(err)
		for _, path := range paths {
			for namespace, permissions := range granted[clientID] {
				for _, permission := range permissions {
					s.True(s.allowed(ctx, auth, namespace, path, permission, sa.ProfileID),
						"%s passes %s/%s on %s", clientID, namespace, permission, path)
				}
			}
			for namespace, permissions := range billingSubscriptionRefused[clientID] {
				for _, permission := range permissions {
					s.False(s.allowed(ctx, auth, namespace, path, permission, sa.ProfileID),
						"%s is refused %s/%s on %s", clientID, namespace, permission, path)
				}
			}
		}
	}
}

func (s *BusinessTestSuite) markClientsSynced(ctx context.Context, clientIDs []string) {
	conn, err := pgx.Connect(ctx, s.SuiteDeps.AdminDSN)
	s.Require().NoError(err)
	defer func() { _ = conn.Close(ctx) }()
	_, err = conn.Exec(ctx, `UPDATE clients SET synced_at = $2 WHERE client_id = ANY($1)`, clientIDs, time.Now().UTC())
	s.Require().NoError(err)
}

func (s *BusinessTestSuite) clientSyncedAt(ctx context.Context, clientID string) *time.Time {
	conn, err := pgx.Connect(ctx, s.SuiteDeps.AdminDSN)
	s.Require().NoError(err)
	defer func() { _ = conn.Close(ctx) }()
	var syncedAt *time.Time
	s.Require().NoError(conn.QueryRow(ctx, `SELECT synced_at FROM clients WHERE client_id = $1`, clientID).Scan(&syncedAt))
	return syncedAt
}
