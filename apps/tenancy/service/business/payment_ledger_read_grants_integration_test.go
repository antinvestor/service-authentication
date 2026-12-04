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

const paymentLedgerReadMigration = "20261204_08_payment_ledger_read_grants.sql"

// paymentLedgerReadPermissionIDs are the rows 20261204_08 inserts.
var paymentLedgerReadPermissionIDs = []string{"dc91jpjfukklqucr77ag", "dc91jpjfukklqucr77b0"}

// paymentLedgerGrant is service-payment's service_ledger grant after
// 20261204_08: partition_tree at the platform root.
var paymentLedgerGrant = []string{
	"account_manage", "account_view", "report_view", "transaction_manage", "transaction_view",
}

// paymentLedgerRefused are the service_ledger permissions service-payment's
// code never calls; the grant must not reach them.
var paymentLedgerRefused = []string{"ledger_manage", "ledger_view", "book_manage", "book_view"}

// TestPaymentLedgerReadGrants starts from production before 20261204_08
// (service-payment's policy applied with account_manage, account_view and
// transaction_manage on its root service_ledger grant), runs it and
// tenancy's setup reconciliation, and checks that the policy moves to exactly
// one new pending generation, that service-payment then passes
// service_ledger transaction_view (SearchTransactions) and report_view
// (GetTrialBalance) on the root and on a tenant partition while still being
// refused ledger_manage and the other ledger permissions, and that a re-run
// of the migration and the reconciliation changes nothing.
func (s *BusinessTestSuite) TestPaymentLedgerReadGrants() {
	ctx := security.SkipTenancyChecksOnClaims(s.SuiteCtx)
	deps := s.SuiteDeps
	auth := s.SuiteSvc.SecurityManager().GetAuthorizer(ctx)
	other := s.createTestPartition(s.createTestTenant("payment-ledger-read-tenant").GetID())
	other.ParentID = authz.RootPartitionID
	_, err := deps.PartitionRepo.Update(ctx, other, "parent_id")
	s.Require().NoError(err)
	otherPath := other.TenantID + "/" + other.GetID()

	s.registerPeerNamespaces(ctx)
	reconciler := events.NewAuthzServiceAccountSyncEventHandler(
		deps.ServiceAccountRepo, deps.PartitionRepo, deps.AuthorizationPolicyRepo,
		deps.ServiceNamespaceRepo, deps.AuthContractRepo, s.SuiteSvc.EventsManager(), auth,
	)
	clients := []string{"service-payment"}
	sa, err := deps.ServiceAccountRepo.GetByClientID(ctx, "service-payment")
	s.Require().NoError(err)
	profileID := sa.ProfileID
	// The bootstrap's Plane-1 data access, which the payment tests seed too.
	s.Require().NoError(auth.WriteTuples(ctx, []security.RelationTuple{
		authz.BuildServiceAccessTuple(otherPath, profileID),
	}))

	// Production before the change, reconciled: the read calls are refused.
	s.undoPaymentLedgerReadMigration(ctx)
	s.assertPaymentLedgerRows(ctx, []string{"account_manage", "account_view", "transaction_manage"})
	s.reconcileAccounts(ctx, reconciler, clients)
	before := s.policyGenerations(ctx, clients)["service-payment"]
	for _, path := range []string{rootPath, otherPath} {
		s.False(s.allowed(ctx, auth, "service_ledger", path, "transaction_view", profileID),
			"before the migration service-payment is refused transaction_view on %s", path)
		s.False(s.allowed(ctx, auth, "service_ledger", path, "report_view", profileID),
			"before the migration service-payment is refused report_view on %s", path)
	}

	s.runMigrations(ctx, []string{paymentLedgerReadMigration})
	s.assertPendingGeneration(ctx, "service-payment", before+1)
	s.assertPaymentLedgerRows(ctx, paymentLedgerGrant)

	s.reconcileAccounts(ctx, reconciler, clients)
	s.assertPaymentLedgerAccess(ctx, auth, profileID, otherPath)

	// A re-run inserts nothing and bumps no policy.
	generations := s.policyGenerations(ctx, clients)
	s.runMigrations(ctx, []string{paymentLedgerReadMigration})
	s.Equal(generations, s.policyGenerations(ctx, clients), "a re-run bumps no policy")
	s.assertPaymentLedgerRows(ctx, paymentLedgerGrant)
	s.reconcileAccounts(ctx, reconciler, clients)
	s.Equal(generations, s.policyGenerations(ctx, clients))
	s.assertPaymentLedgerAccess(ctx, auth, profileID, otherPath)
}

func (s *BusinessTestSuite) assertPaymentLedgerAccess(
	ctx context.Context,
	auth security.Authorizer,
	profileID, otherPath string,
) {
	sa, err := s.SuiteDeps.ServiceAccountRepo.GetByClientID(ctx, "service-payment")
	s.Require().NoError(err)
	state, err := s.SuiteDeps.AuthorizationPolicyRepo.GetByServiceAccountID(ctx, sa.ID)
	s.Require().NoError(err)
	s.Equal(models.AuthorizationPolicyApplied, state.Policy.Status, state.Policy.LastError)
	s.Equal(state.Policy.Generation, state.Policy.AppliedGeneration)

	for _, path := range []string{rootPath, otherPath} {
		for _, permission := range paymentLedgerGrant {
			s.True(s.allowed(ctx, auth, "service_ledger", path, permission, profileID),
				"service-payment passes service_ledger/%s on %s", permission, path)
		}
		for _, permission := range paymentLedgerRefused {
			s.False(s.allowed(ctx, auth, "service_ledger", path, permission, profileID),
				"service-payment is refused service_ledger/%s on %s", permission, path)
		}
	}
}

// assertPaymentLedgerRows checks service-payment holds exactly one
// service_ledger grant, partition_tree at the root, carrying permissions.
func (s *BusinessTestSuite) assertPaymentLedgerRows(ctx context.Context, permissions []string) {
	sa, err := s.SuiteDeps.ServiceAccountRepo.GetByClientID(ctx, "service-payment")
	s.Require().NoError(err)
	state, err := s.SuiteDeps.AuthorizationPolicyRepo.GetByServiceAccountID(ctx, sa.ID)
	s.Require().NoError(err)
	got := map[grantKey][]string{}
	for _, grant := range state.Grants {
		if grant.Namespace == "service_ledger" {
			got[grantKey{grant.Namespace, grant.Scope, grant.TargetPartitionID}] = grant.Permissions
		}
	}
	key := grantKey{"service_ledger", models.AuthorizationScopePartitionTree, ""}
	s.Require().Len(got, 1, "service_ledger grants: %v", got)
	s.ElementsMatch(permissions, got[key])
}

// undoPaymentLedgerReadMigration removes the rows 20261204_08 inserted with
// the suite and leaves service-payment's policy pending a new generation, so
// the next reconciliation withdraws any tuple an earlier test applied and
// leaves the policy as production holds it before the migration.
func (s *BusinessTestSuite) undoPaymentLedgerReadMigration(ctx context.Context) {
	conn, err := pgx.Connect(ctx, s.SuiteDeps.AdminDSN)
	s.Require().NoError(err)
	defer func() { _ = conn.Close(ctx) }()

	_, err = conn.Exec(ctx, `DELETE FROM service_account_authorization_permissions WHERE id = ANY($1)`,
		paymentLedgerReadPermissionIDs)
	s.Require().NoError(err)
	_, err = conn.Exec(ctx, `UPDATE service_account_authorization_policies p
		SET generation = CASE WHEN p.applied_generation >= p.generation THEN p.generation + 1 ELSE p.generation END,
		    status = 'pending'
		FROM service_accounts sa
		WHERE p.service_account_id = sa.id AND sa.client_id = 'service-payment'`)
	s.Require().NoError(err)
}
