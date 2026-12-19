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

const checkoutPaymentRefundMigration = "20261219_04_checkout_payment_refund.sql"

// checkoutPaymentRefundPermissionID is the row 20261219_04 inserts.
const checkoutPaymentRefundPermissionID = "dcj4hsrfukkgckdo4ci0"

// TestCheckoutPaymentRefundMigration starts from production before
// 20261219_04 (the checkout policy applied, payment_refund not held), runs it
// and tenancy's setup reconciliation, and checks that checkout's root
// service_payment grant gains exactly payment_refund, no audience or grant is
// added, the policy moves to one new pending generation, payment_refund then
// passes on the root and on another tenant's partition while
// payment_status_update stays refused, and a re-run changes nothing.
func (s *BusinessTestSuite) TestCheckoutPaymentRefundMigration() {
	ctx := security.SkipTenancyChecksOnClaims(s.SuiteCtx)
	deps := s.SuiteDeps
	auth := s.SuiteSvc.SecurityManager().GetAuthorizer(ctx)
	other := s.createTestPartition(s.createTestTenant("checkout-refund-tenant").GetID())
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
	paymentKey := grantKey{"service_payment", models.AuthorizationScopePartitionTree, ""}

	// Production before the change, reconciled: refunds are refused.
	s.undoCheckoutPaymentRefundMigration(ctx)
	s.reconcileCheckoutAccount(ctx, reconciler)
	audiencesBefore := s.clientAudiences(ctx, checkoutClientID)
	grantsBefore := s.checkoutGrants(ctx)
	s.Require().Contains(grantsBefore, paymentKey, "checkout's root service_payment grant exists")
	s.NotContains(grantsBefore[paymentKey], "payment_refund")
	s.assertCheckoutRefundAccess(ctx, auth, sa.ProfileID, paths, false)
	before := s.policyGenerations(ctx, []string{checkoutClientID})[checkoutClientID]
	s.markClientsSynced(ctx, []string{checkoutClientID})

	s.runMigrations(ctx, []string{checkoutPaymentRefundMigration})

	// Exactly payment_refund joins the existing grant; no audience, no grant.
	wantGrants := maps.Clone(grantsBefore)
	wantGrants[paymentKey] = append(slices.Clone(grantsBefore[paymentKey]), "payment_refund")
	slices.Sort(wantGrants[paymentKey])
	s.Equal(wantGrants, s.checkoutGrants(ctx))
	s.Equal(audiencesBefore, s.clientAudiences(ctx, checkoutClientID))
	s.NotNil(s.clientSyncedAt(ctx, checkoutClientID), "no Hydra re-sync: the audience is unchanged")
	s.assertPendingGeneration(ctx, checkoutClientID, before+1)

	s.reconcileCheckoutAccount(ctx, reconciler)
	s.assertCheckoutRefundAccess(ctx, auth, sa.ProfileID, paths, true)

	// A re-run inserts nothing and bumps no policy.
	generation := s.policyGenerations(ctx, []string{checkoutClientID})[checkoutClientID]
	s.runMigrations(ctx, []string{checkoutPaymentRefundMigration})
	s.Equal(generation, s.policyGenerations(ctx, []string{checkoutClientID})[checkoutClientID],
		"a re-run bumps no policy")
	s.Equal(wantGrants, s.checkoutGrants(ctx))
	s.reconcileCheckoutAccount(ctx, reconciler)
	s.assertCheckoutRefundAccess(ctx, auth, sa.ProfileID, paths, true)
}

// assertCheckoutRefundAccess checks payment_refund passes (granted) or is
// refused (!granted) on every path; payment_status_update stays refused.
func (s *BusinessTestSuite) assertCheckoutRefundAccess(
	ctx context.Context,
	auth security.Authorizer,
	profileID string,
	paths []string,
	granted bool,
) {
	for _, path := range paths {
		s.Equal(granted, s.allowed(ctx, auth, "service_payment", path, "payment_refund", profileID),
			"checkout service_payment/payment_refund on %s (granted: %t)", path, granted)
		s.False(s.allowed(ctx, auth, "service_payment", path, "payment_status_update", profileID),
			"checkout is refused service_payment/payment_status_update on %s", path)
	}
}

// undoCheckoutPaymentRefundMigration removes the row 20261219_04 inserted
// with the suite and leaves the checkout policy pending a new generation, so
// the next reconciliation withdraws any tuple an earlier test applied.
func (s *BusinessTestSuite) undoCheckoutPaymentRefundMigration(ctx context.Context) {
	conn, err := pgx.Connect(ctx, s.SuiteDeps.AdminDSN)
	s.Require().NoError(err)
	defer func() { _ = conn.Close(ctx) }()

	_, err = conn.Exec(ctx, `DELETE FROM service_account_authorization_permissions WHERE id = $1`,
		checkoutPaymentRefundPermissionID)
	s.Require().NoError(err)
	_, err = conn.Exec(ctx, `UPDATE service_account_authorization_policies p
		SET generation = CASE WHEN p.applied_generation >= p.generation THEN p.generation + 1 ELSE p.generation END,
		    status = 'pending'
		FROM service_accounts sa
		WHERE p.service_account_id = sa.id AND sa.client_id = $1`, checkoutClientID)
	s.Require().NoError(err)
}
