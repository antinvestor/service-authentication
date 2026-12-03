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

const billingSubscriptionMigration = "20261204_01_billing_subscription_grants.sql"

// billingSubscriptionGrants are the permissions the migration adds, per
// client: what service-billing calls on checkout and Trustage, and what
// Stawi CV matching calls on billing's Billing and Collection services.
var billingSubscriptionGrants = map[string]map[string][]string{
	"service-billing": {
		"service_checkout": {"checkout_session_create", "checkout_session_view"},
		"service_trustage": {"workflow_manage", "workflow_view"},
	},
	"opportunities-matching": {
		"service_billing": {
			"catalog_manage", "catalog_view", "component_manage", "payment_collect",
			"plan_manage", "subscription_manage", "subscription_view",
		},
	},
}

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
			"payment_record", "provider_subscription_sync", "tier_manage", "usage_ingest",
		},
	},
}

// billingSubscriptionAudiences are the audiences each client needs for those
// calls (the checkout one was seeded already).
var billingSubscriptionAudiences = map[string][]string{
	"service-billing":        {"https://api.stawi.org/checkout", "https://api.stawi.org/trustage"},
	"opportunities-matching": {"https://api.stawi.org/billing"},
}

// billingSubscriptionRowIDs are the rows the migration inserts.
var billingSubscriptionRowIDs = struct {
	recipients, grants, permissions []string
}{
	recipients: []string{"dc8or5jfukku0goj51c0", "dc8or5jfukku0goj51fg"},
	grants:     []string{"dc8or5jfukku0goj51cg", "dc8or5jfukku0goj51e0", "dc8or5jfukku0goj51g0"},
	permissions: []string{
		"dc8or5jfukku0goj51d0", "dc8or5jfukku0goj51dg", "dc8or5jfukku0goj51eg", "dc8or5jfukku0goj51f0",
		"dc8or5jfukku0goj51gg", "dc8or5jfukku0goj51h0", "dc8or5jfukku0goj51hg", "dc8or5jfukku0goj51i0",
		"dc8or5jfukku0goj51ig", "dc8or5jfukku0goj51j0", "dc8or5jfukku0goj51jg",
	},
}

func billingSubscriptionClients() []string {
	return []string{"service-billing", "opportunities-matching"}
}

// TestBillingSubscriptionGrants starts from production before the migration
// (both policies applied, none of the new rows present), runs the migration
// and tenancy's setup reconciliation, and checks that each policy moved to a
// new pending generation, that the clients carry the audiences and are queued
// for Hydra re-sync, that every call the code makes passes on another
// tenant's partition while the namespaces' other permissions stay refused,
// and that a re-run changes nothing.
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

	// Production before the change.
	before := s.undoBillingSubscriptionMigration(ctx)

	s.runMigrations(ctx, []string{billingSubscriptionMigration})

	for _, clientID := range billingSubscriptionClients() {
		sa, getErr := deps.ServiceAccountRepo.GetByClientID(ctx, clientID)
		s.Require().NoError(getErr, clientID)
		state, stateErr := deps.AuthorizationPolicyRepo.GetByServiceAccountID(ctx, sa.ID)
		s.Require().NoError(stateErr)
		s.Equal(before[clientID]+1, state.Policy.Generation, "%s moves to a new generation", clientID)
		s.Equal(models.AuthorizationPolicyPending, state.Policy.Status, clientID)

		granted := map[string]repositoryGrant{}
		for _, grant := range state.Grants {
			granted[grant.Namespace] = repositoryGrant{scope: grant.Scope, target: grant.TargetPartitionID, permissions: grant.Permissions}
		}
		for namespace, permissions := range billingSubscriptionGrants[clientID] {
			grant, ok := granted[namespace]
			s.Require().True(ok, "%s has a %s grant", clientID, namespace)
			s.Equal(models.AuthorizationScopePartitionTree, grant.scope, "%s %s", clientID, namespace)
			s.Empty(grant.target, "%s %s anchors on the home partition", clientID, namespace)
			s.ElementsMatch(permissions, grant.permissions, "%s %s", clientID, namespace)
		}

		audiences := s.clientAudiences(ctx, clientID)
		for _, audience := range billingSubscriptionAudiences[clientID] {
			s.Contains(audiences, audience, clientID)
		}
		s.Nil(s.clientSyncedAt(ctx, clientID), "%s is queued for Hydra re-sync", clientID)
	}

	reconciler := events.NewAuthzServiceAccountSyncEventHandler(
		deps.ServiceAccountRepo, deps.PartitionRepo, deps.AuthorizationPolicyRepo,
		deps.ServiceNamespaceRepo, deps.AuthContractRepo, s.SuiteSvc.EventsManager(), auth,
	)
	s.reconcileBillingSubscriptionAccounts(ctx, reconciler)
	s.assertBillingSubscriptionGrants(ctx, auth, otherPath)

	generations := s.policyGenerations(ctx, billingSubscriptionClients())

	// Re-running the migration and the reconciliation changes nothing.
	s.markClientsSynced(ctx, billingSubscriptionClients())
	s.runMigrations(ctx, []string{billingSubscriptionMigration})
	s.Equal(generations, s.policyGenerations(ctx, billingSubscriptionClients()), "a re-run bumps no policy")
	for _, clientID := range billingSubscriptionClients() {
		s.NotNil(s.clientSyncedAt(ctx, clientID), "a re-run does not re-queue %s", clientID)
	}
	s.reconcileBillingSubscriptionAccounts(ctx, reconciler)
	s.Equal(generations, s.policyGenerations(ctx, billingSubscriptionClients()))
	s.assertBillingSubscriptionGrants(ctx, auth, otherPath)
}

type repositoryGrant struct {
	scope       string
	target      string
	permissions []string
}

// undoBillingSubscriptionMigration removes the rows the migration inserted
// with the suite and marks both policies applied, as production holds them
// before the migration. It returns each policy's generation.
func (s *BusinessTestSuite) undoBillingSubscriptionMigration(ctx context.Context) map[string]int64 {
	conn, err := pgx.Connect(ctx, s.SuiteDeps.AdminDSN)
	s.Require().NoError(err)
	defer func() { _ = conn.Close(ctx) }()

	ids := billingSubscriptionRowIDs
	_, err = conn.Exec(ctx, `DELETE FROM service_account_authorization_permissions WHERE id = ANY($1)`, ids.permissions)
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

func (s *BusinessTestSuite) assertBillingSubscriptionGrants(ctx context.Context, auth security.Authorizer, otherPath string) {
	for _, clientID := range billingSubscriptionClients() {
		sa, err := s.SuiteDeps.ServiceAccountRepo.GetByClientID(ctx, clientID)
		s.Require().NoError(err)
		for _, path := range []string{rootPath, otherPath} {
			for namespace, permissions := range billingSubscriptionGrants[clientID] {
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
