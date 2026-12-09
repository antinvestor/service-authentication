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

const refundLayawayMigration = "20261210_01_refund_layaway_grants.sql"

// refundLayawayRowIDs are the rows 20261210_01 inserts.
var refundLayawayRowIDs = struct {
	recipients, grants, permissions []string
}{
	recipients: []string{"dccsrgjfukkhc4qe87h0"},
	grants:     []string{"dccsrgjfukkhc4qe87hg"},
	permissions: []string{
		"dccsrgjfukkhc4qe87i0", "dccsrgjfukkhc4qe87ig", "dccsrgjfukkhc4qe87j0",
		"dccsrgjfukkhc4qe87jg", "dccsrgjfukkhc4qe87k0",
	},
}

// refundLayawayGrants are the permissions 20261210_01 adds, per client, all
// on a partition_tree grant at the platform root.
var refundLayawayGrants = map[string]map[string][]string{
	"service-billing": {"service_payment": {"payment_refund"}},
	"service-commerce": {
		"service_billing": {"credit_note_issue", "invoice_manage", "invoice_view", "payment_record"},
	},
}

// refundLayawayRootGrants are the clients' root partition_tree grants, in
// the namespaces 20261210_01 touches, after it ran.
var refundLayawayRootGrants = map[string]map[string][]string{
	"service-billing":  {"service_payment": {"payment_refund", "payment_status_view", "prompt_initiate"}},
	"service-commerce": refundLayawayGrants["service-commerce"],
}

func refundLayawayClients() []string {
	return []string{"service-billing", "service-commerce"}
}

// TestRefundLayawayGrants starts from production before 20261210_01 (both
// policies applied, none of its rows present), runs it and tenancy's setup
// reconciliation, and checks that each policy moves to exactly one new
// pending generation, that service-commerce carries the billing audience and
// is queued for Hydra re-sync, that every call the code makes then passes on
// the root and on another tenant's partition while the namespaces' other
// permissions stay refused, and that a re-run of the migration and the
// reconciliation changes nothing.
func (s *BusinessTestSuite) TestRefundLayawayGrants() {
	ctx := security.SkipTenancyChecksOnClaims(s.SuiteCtx)
	deps := s.SuiteDeps
	auth := s.SuiteSvc.SecurityManager().GetAuthorizer(ctx)
	other := s.createTestPartition(s.createTestTenant("refund-layaway-tenant").GetID())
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

	// Production before the change, reconciled: every new call is refused.
	s.undoRefundLayawayMigration(ctx)
	s.reconcileRefundLayawayAccounts(ctx, reconciler)
	s.NotContains(s.clientAudiences(ctx, "service-commerce"), "https://api.stawi.org/billing")
	s.assertRefundLayawayAccess(ctx, auth, paths, false)
	before := s.policyGenerations(ctx, refundLayawayClients())
	s.markClientsSynced(ctx, refundLayawayClients())

	s.runMigrations(ctx, []string{refundLayawayMigration})
	for _, clientID := range refundLayawayClients() {
		s.assertPendingGeneration(ctx, clientID, before[clientID]+1)
		s.assertBillingGrantRows(ctx, clientID, refundLayawayRootGrants[clientID], nil)
	}
	s.Contains(s.clientAudiences(ctx, "service-commerce"), "https://api.stawi.org/billing")
	s.Nil(s.clientSyncedAt(ctx, "service-commerce"), "service-commerce is queued for Hydra re-sync")
	s.NotNil(s.clientSyncedAt(ctx, "service-billing"), "service-billing gains no audience")

	s.reconcileRefundLayawayAccounts(ctx, reconciler)
	s.assertRefundLayawayAccess(ctx, auth, paths, true)

	// A re-run inserts nothing, bumps no policy and queues no client.
	generations := s.policyGenerations(ctx, refundLayawayClients())
	s.markClientsSynced(ctx, refundLayawayClients())
	s.runMigrations(ctx, []string{refundLayawayMigration})
	s.Equal(generations, s.policyGenerations(ctx, refundLayawayClients()), "a re-run bumps no policy")
	s.NotNil(s.clientSyncedAt(ctx, "service-commerce"), "a re-run queues no Hydra re-sync")
	for _, clientID := range refundLayawayClients() {
		s.assertBillingGrantRows(ctx, clientID, refundLayawayRootGrants[clientID], nil)
	}
	s.reconcileRefundLayawayAccounts(ctx, reconciler)
	s.Equal(generations, s.policyGenerations(ctx, refundLayawayClients()))
	s.assertRefundLayawayAccess(ctx, auth, paths, true)
}

// assertRefundLayawayAccess checks the new permissions pass (granted) or are
// refused (!granted) on every path; every other permission registered in
// those namespaces, and not held before, is refused either way.
func (s *BusinessTestSuite) assertRefundLayawayAccess(
	ctx context.Context,
	auth security.Authorizer,
	paths []string,
	granted bool,
) {
	for _, clientID := range refundLayawayClients() {
		sa, err := s.SuiteDeps.ServiceAccountRepo.GetByClientID(ctx, clientID)
		s.Require().NoError(err)
		for _, path := range paths {
			for namespace, permissions := range refundLayawayGrants[clientID] {
				for _, permission := range permissions {
					s.Equal(granted, s.allowed(ctx, auth, namespace, path, permission, sa.ProfileID),
						"%s %s/%s on %s (granted: %t)", clientID, namespace, permission, path, granted)
				}
			}
			// Every other registered permission in those namespaces stays
			// refused, invoice_refund and layaway_policy_manage included.
			for namespace, held := range refundLayawayRootGrants[clientID] {
				for _, permission := range peerNamespacePermissions[namespace] {
					if slices.Contains(held, permission) {
						continue
					}
					s.False(s.allowed(ctx, auth, namespace, path, permission, sa.ProfileID),
						"%s is refused %s/%s on %s", clientID, namespace, permission, path)
				}
			}
		}
	}
}

// undoRefundLayawayMigration removes the rows 20261210_01 inserted with the
// suite and leaves both policies pending a new generation, so the next
// reconciliation withdraws any tuple an earlier test applied and leaves the
// policies as production holds them before the migration.
func (s *BusinessTestSuite) undoRefundLayawayMigration(ctx context.Context) {
	conn, err := pgx.Connect(ctx, s.SuiteDeps.AdminDSN)
	s.Require().NoError(err)
	defer func() { _ = conn.Close(ctx) }()

	ids := refundLayawayRowIDs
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
		WHERE p.service_account_id = sa.id AND sa.client_id = ANY($1)`, refundLayawayClients())
	s.Require().NoError(err)
}

// reconcileRefundLayawayAccounts applies both pending policies.
// service-commerce also holds grants in namespaces, and permissions, this
// suite never registers (service_commerce, service_device, payment_send and
// others); those stay pending, as in production until their manifests
// register, while the rest is applied.
func (s *BusinessTestSuite) reconcileRefundLayawayAccounts(
	ctx context.Context,
	reconciler *events.AuthzServiceAccountSyncEvent,
) {
	for _, clientID := range refundLayawayClients() {
		sa, err := s.SuiteDeps.ServiceAccountRepo.GetByClientID(ctx, clientID)
		s.Require().NoError(err)
		state, err := s.SuiteDeps.AuthorizationPolicyRepo.GetByServiceAccountID(ctx, sa.ID)
		s.Require().NoError(err)
		payload := map[string]any{
			"id":         sa.ID,
			"generation": float64(state.Policy.Generation),
			"reason":     "startup_reconciliation",
		}
		execErr := reconciler.Execute(ctx, &payload)
		if clientID == "service-billing" {
			// Every namespace billing holds a grant in is registered.
			s.Require().NoError(execErr, clientID)
			continue
		}
		if execErr != nil {
			s.Contains(execErr.Error(), "invalid authorization policy grant",
				"%s: only grants in unregistered namespaces may stay pending", clientID)
			s.NotContains(execErr.Error(), "service_billing",
				"%s: its billing grant resolves", clientID)
		}
	}
}
