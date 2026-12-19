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
	"github.com/antinvestor/service-authentication/apps/tenancy/service/authz"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/events"
	"github.com/pitabwire/frame/v3/security"
)

const dodoPaymentStatusViewMigration = "20261219_05_service_payment_dodo_status_view.sql"

// dodoPaymentStatusViewPermissionID is the row 20261219_05 inserts.
const dodoPaymentStatusViewPermissionID = "dcjarsjfukkq83md2umg"

// TestDodoPaymentStatusViewMigration starts from production before
// 20261219_05 (the Dodo policy applied with payment_status_update alone in
// service_payment), runs it and tenancy's setup reconciliation, and checks
// that the account then reads payment status on the root and on another
// tenant's partition, that its existing permission stays and payment_refund
// stays refused, and that a re-run changes nothing.
func (s *BusinessTestSuite) TestDodoPaymentStatusViewMigration() {
	ctx := security.SkipTenancyChecksOnClaims(s.SuiteCtx)
	deps := s.SuiteDeps
	auth := s.SuiteSvc.SecurityManager().GetAuthorizer(ctx)
	other := s.createTestPartition(s.createTestTenant("dodo-status-view-tenant").GetID())
	other.ParentID = authz.RootPartitionID
	_, err := deps.PartitionRepo.Update(ctx, other, "parent_id")
	s.Require().NoError(err)
	paths := []string{rootPath, other.TenantID + "/" + other.GetID()}
	dodo := []string{dodoClientID}
	profileID := s.serviceAccountProfile(ctx, dodoClientID)

	s.registerPeerNamespaces(ctx)
	reconciler := events.NewAuthzServiceAccountSyncEventHandler(
		deps.ServiceAccountRepo, deps.PartitionRepo, deps.AuthorizationPolicyRepo,
		deps.ServiceNamespaceRepo, deps.AuthContractRepo, s.SuiteSvc.EventsManager(), auth,
	)
	assertAccess := func(granted bool) {
		for _, path := range paths {
			s.Equal(granted, s.allowed(ctx, auth, "service_payment", path, "payment_status_view", profileID),
				"payment_status_view on %s (granted: %t)", path, granted)
			s.True(s.allowed(ctx, auth, "service_payment", path, "payment_status_update", profileID),
				"keeps payment_status_update on %s", path)
			s.False(s.allowed(ctx, auth, "service_payment", path, "payment_refund", profileID),
				"is refused payment_refund on %s", path)
		}
	}

	// Production before the change, reconciled: status reads are refused.
	s.undoSettingsSecretRead(ctx, dodo, []string{dodoPaymentStatusViewPermissionID})
	s.reconcileAccounts(ctx, reconciler, dodo)
	s.assertBillingGrantRows(ctx, dodoClientID,
		map[string][]string{"service_payment": {"payment_status_update"}}, nil)
	assertAccess(false)
	audiences := s.clientAudiences(ctx, dodoClientID)
	s.Contains(audiences, "https://api.stawi.org/payment")
	before := s.policyGenerations(ctx, dodo)
	s.markClientsSynced(ctx, dodo)

	s.runMigrations(ctx, []string{dodoPaymentStatusViewMigration})
	s.assertPendingGeneration(ctx, dodoClientID, before[dodoClientID]+1)
	want := map[string][]string{"service_payment": {"payment_status_update", "payment_status_view"}}
	s.assertBillingGrantRows(ctx, dodoClientID, want, nil)
	s.Equal(audiences, s.clientAudiences(ctx, dodoClientID))
	s.NotNil(s.clientSyncedAt(ctx, dodoClientID), "no audience changes, so the client needs no re-sync")

	s.reconcileAccounts(ctx, reconciler, dodo)
	assertAccess(true)

	// A re-run inserts nothing and bumps no policy.
	generations := s.policyGenerations(ctx, dodo)
	s.runMigrations(ctx, []string{dodoPaymentStatusViewMigration})
	s.Equal(generations, s.policyGenerations(ctx, dodo), "a re-run bumps no policy")
	s.assertBillingGrantRows(ctx, dodoClientID, want, nil)
	assertAccess(true)
}
