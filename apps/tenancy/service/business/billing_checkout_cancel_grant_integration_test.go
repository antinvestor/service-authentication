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

	"github.com/antinvestor/service-authentication/apps/tenancy/service/authz"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/events"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/models"
	"github.com/jackc/pgx/v5"
	"github.com/pitabwire/frame/v3/security"
)

const billingCheckoutCancelMigration = "20261204_09_billing_checkout_session_cancel.sql"

// billingCheckoutCancelPermissionID is the row 20261204_09 inserts.
const billingCheckoutCancelPermissionID = "dc95m2jfukkhtaunfp9g"

// billingCheckoutGrant is service-billing's service_checkout grant after
// 20261204_09: partition_tree at the platform root.
var billingCheckoutGrant = []string{
	"checkout_session_cancel", "checkout_session_create", "checkout_session_view",
}

// TestBillingCheckoutSessionCancelGrant starts from production before
// 20261204_09 (service-billing's policy applied with checkout_session_create
// and checkout_session_view on its root service_checkout grant), runs it and
// tenancy's setup reconciliation, and checks that the policy moves to exactly
// one new pending generation, that service-billing then passes
// checkout_session_cancel (CancelCheckoutSession) on the root and on a tenant
// partition while still being refused checkout_link_create, and that a re-run
// of the migration and the reconciliation changes nothing.
func (s *BusinessTestSuite) TestBillingCheckoutSessionCancelGrant() {
	ctx := security.SkipTenancyChecksOnClaims(s.SuiteCtx)
	deps := s.SuiteDeps
	auth := s.SuiteSvc.SecurityManager().GetAuthorizer(ctx)
	other := s.createTestPartition(s.createTestTenant("billing-checkout-cancel-tenant").GetID())
	other.ParentID = authz.RootPartitionID
	_, err := deps.PartitionRepo.Update(ctx, other, "parent_id")
	s.Require().NoError(err)
	otherPath := other.TenantID + "/" + other.GetID()

	s.registerPeerNamespaces(ctx)
	reconciler := events.NewAuthzServiceAccountSyncEventHandler(
		deps.ServiceAccountRepo, deps.PartitionRepo, deps.AuthorizationPolicyRepo,
		deps.ServiceNamespaceRepo, deps.AuthContractRepo, s.SuiteSvc.EventsManager(), auth,
	)
	clients := []string{"service-billing"}
	sa, err := deps.ServiceAccountRepo.GetByClientID(ctx, "service-billing")
	s.Require().NoError(err)
	profileID := sa.ProfileID
	s.Require().NoError(auth.WriteTuples(ctx, []security.RelationTuple{
		authz.BuildServiceAccessTuple(otherPath, profileID),
	}))

	// Production before the change, reconciled: the cancel is refused.
	s.undoBillingCheckoutCancelMigration(ctx)
	s.assertBillingCheckoutRows(ctx, []string{"checkout_session_create", "checkout_session_view"})
	s.reconcileAccounts(ctx, reconciler, clients)
	before := s.policyGenerations(ctx, clients)["service-billing"]
	for _, path := range []string{rootPath, otherPath} {
		s.False(s.allowed(ctx, auth, "service_checkout", path, "checkout_session_cancel", profileID),
			"before the migration service-billing is refused checkout_session_cancel on %s", path)
	}

	s.runMigrations(ctx, []string{billingCheckoutCancelMigration})
	s.assertPendingGeneration(ctx, "service-billing", before+1)
	s.assertBillingCheckoutRows(ctx, billingCheckoutGrant)

	s.reconcileAccounts(ctx, reconciler, clients)
	s.assertBillingCheckoutAccess(ctx, auth, profileID, otherPath)

	// A re-run inserts nothing and bumps no policy.
	generations := s.policyGenerations(ctx, clients)
	s.runMigrations(ctx, []string{billingCheckoutCancelMigration})
	s.Equal(generations, s.policyGenerations(ctx, clients), "a re-run bumps no policy")
	s.assertBillingCheckoutRows(ctx, billingCheckoutGrant)
	s.reconcileAccounts(ctx, reconciler, clients)
	s.Equal(generations, s.policyGenerations(ctx, clients))
	s.assertBillingCheckoutAccess(ctx, auth, profileID, otherPath)
}

func (s *BusinessTestSuite) assertBillingCheckoutAccess(
	ctx context.Context,
	auth security.Authorizer,
	profileID, otherPath string,
) {
	sa, err := s.SuiteDeps.ServiceAccountRepo.GetByClientID(ctx, "service-billing")
	s.Require().NoError(err)
	state, err := s.SuiteDeps.AuthorizationPolicyRepo.GetByServiceAccountID(ctx, sa.ID)
	s.Require().NoError(err)
	s.Equal(models.AuthorizationPolicyApplied, state.Policy.Status, state.Policy.LastError)
	s.Equal(state.Policy.Generation, state.Policy.AppliedGeneration)

	for _, path := range []string{rootPath, otherPath} {
		for _, permission := range billingCheckoutGrant {
			s.True(s.allowed(ctx, auth, "service_checkout", path, permission, profileID),
				"service-billing passes service_checkout/%s on %s", permission, path)
		}
		s.False(s.allowed(ctx, auth, "service_checkout", path, "checkout_link_create", profileID),
			"service-billing is refused service_checkout/checkout_link_create on %s", path)
	}
}

// assertBillingCheckoutRows checks service-billing holds exactly one
// service_checkout grant, partition_tree at the root, carrying permissions.
func (s *BusinessTestSuite) assertBillingCheckoutRows(ctx context.Context, permissions []string) {
	sa, err := s.SuiteDeps.ServiceAccountRepo.GetByClientID(ctx, "service-billing")
	s.Require().NoError(err)
	state, err := s.SuiteDeps.AuthorizationPolicyRepo.GetByServiceAccountID(ctx, sa.ID)
	s.Require().NoError(err)
	got := map[grantKey][]string{}
	for _, grant := range state.Grants {
		if grant.Namespace == "service_checkout" {
			got[grantKey{grant.Namespace, grant.Scope, grant.TargetPartitionID}] = grant.Permissions
		}
	}
	key := grantKey{"service_checkout", models.AuthorizationScopePartitionTree, ""}
	s.Require().Len(got, 1, "service_checkout grants: %v", got)
	s.ElementsMatch(permissions, got[key])
}

// undoBillingCheckoutCancelMigration removes the row 20261204_09 inserted with
// the suite and leaves service-billing's policy pending a new generation, so
// the next reconciliation withdraws any tuple an earlier test applied and
// leaves the policy as production holds it before the migration.
func (s *BusinessTestSuite) undoBillingCheckoutCancelMigration(ctx context.Context) {
	conn, err := pgx.Connect(ctx, s.SuiteDeps.AdminDSN)
	s.Require().NoError(err)
	defer func() { _ = conn.Close(ctx) }()

	_, err = conn.Exec(ctx, `DELETE FROM service_account_authorization_permissions WHERE id = $1`,
		billingCheckoutCancelPermissionID)
	s.Require().NoError(err)
	_, err = conn.Exec(ctx, `UPDATE service_account_authorization_policies p
		SET generation = CASE WHEN p.applied_generation >= p.generation THEN p.generation + 1 ELSE p.generation END,
		    status = 'pending'
		FROM service_accounts sa
		WHERE p.service_account_id = sa.id AND sa.client_id = 'service-billing'`)
	s.Require().NoError(err)
}
