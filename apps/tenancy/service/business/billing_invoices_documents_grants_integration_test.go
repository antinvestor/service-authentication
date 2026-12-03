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

const billingInvoicesDocumentsMigration = "20261204_06_billing_invoices_documents_grants.sql"

// billingInvoicesRowIDs are the rows 20261204_06 inserts.
var billingInvoicesRowIDs = struct {
	recipients, grants, permissions, matchingPermissions []string
}{
	recipients: []string{"dc8vobrfukktjf3deq30", "dc8vobrfukktjf3deq3g"},
	grants: []string{
		"dc8vobrfukktjf3deq40", "dc8vobrfukktjf3deq4g", "dc8vobrfukktjf3deq50",
		"dc8vobrfukktjf3deq5g", "dc8vobrfukktjf3deq60", "dc8vobrfukktjf3deq6g",
	},
	permissions: []string{
		"dc8vobrfukktjf3deq70", "dc8vobrfukktjf3deq7g", "dc8vobrfukktjf3deq80", "dc8vobrfukktjf3deq8g",
		"dc8vobrfukktjf3deq90", "dc8vobrfukktjf3deq9g", "dc8vobrfukktjf3deqa0", "dc8vobrfukktjf3deqag",
		"dc8vobrfukktjf3deqb0", "dc8vobrfukktjf3deqbg", "dc8vobrfukktjf3deqc0", "dc8vobrfukktjf3deqcg",
		"dc8vobrfukktjf3deqd0",
	},
	// matchingPermissions sit on the grants 20261204_02 inserted.
	matchingPermissions: []string{
		"dc8vobrfukktjf3deq90", "dc8vobrfukktjf3deq9g", "dc8vobrfukktjf3deqa0", "dc8vobrfukktjf3deqag",
	},
}

func billingInvoicesClients() []string {
	return []string{"service-ats", "opportunities-matching", "service-payment-checkout", "service-billing"}
}

// billingInvoicesCheck is one permission check a caller's code makes, and
// where it must pass and be refused.
type billingInvoicesCheck struct {
	clientID, namespace, permission string
	// stawiCVOnly: passes on the Stawi CV partitions only (prod and dev),
	// refused at the root and on another tenant's partition.
	stawiCVOnly bool
	// rootOnly: passes on the platform root partition only.
	rootOnly bool
}

// billingInvoicesChecks are the calls 20261204_06 grants. Every other check
// passes on the root and on any tenant's partition (partition_tree at the
// root).
var billingInvoicesChecks = []billingInvoicesCheck{
	{clientID: "service-ats", namespace: "service_billing", permission: "invoice_manage", stawiCVOnly: true},
	{clientID: "service-ats", namespace: "service_billing", permission: "payment_collect", stawiCVOnly: true},
	{clientID: "opportunities-matching", namespace: "service_billing", permission: "invoice_manage", stawiCVOnly: true},
	{clientID: "opportunities-matching", namespace: "service_billing", permission: "invoice_view", stawiCVOnly: true},
	{clientID: "service-payment-checkout", namespace: "service_profile", permission: "contact_manage"},
	{clientID: "service-payment-checkout", namespace: "service_tenancy", permission: "partition_view"},
	{clientID: "service-billing", namespace: "service_notification", permission: "notification_send"},
	{clientID: "service-billing", namespace: "service_tenancy", permission: "partition_view"},
	{clientID: "service-billing", namespace: "service_notification", permission: "template_manage", rootOnly: true},
}

// billingInvoicesRefused are permissions in the same namespaces the code
// never calls; nowhere may the new grants reach them.
var billingInvoicesRefused = map[string]map[string][]string{
	"service-ats": {
		"service_billing": {"invoice_view", "catalog_manage", "subscription_manage", "payment_record", "credit_manage"},
	},
	"opportunities-matching": {
		"service_billing": {"payment_record", "credit_manage", "billing_run_manage"},
	},
	"service-payment-checkout": {
		"service_tenancy": append([]string{"partition_manage", "tenant_manage"}, tenancyEscalations...),
	},
	"service-billing": {
		"service_tenancy":      append([]string{"partition_manage", "tenant_manage"}, tenancyEscalations...),
		"service_notification": {"notification_status_update"},
	},
}

// billingInvoicesAudiences are the audiences the calls need, per client.
var billingInvoicesAudiences = map[string][]string{
	"service-ats":              {"https://api.stawi.org/billing"},
	"opportunities-matching":   {"https://api.stawi.org/billing"},
	"service-payment-checkout": {"https://api.stawi.org/profile", "https://api.stawi.org/tenancy"},
	"service-billing":          {"https://api.stawi.org/notification", "https://api.stawi.org/tenancy"},
}

// TestBillingInvoicesDocumentsGrants starts from production before
// 20261204_06 (the four policies applied, none of its rows present), runs it
// and tenancy's setup reconciliation, and checks that each policy moves to
// exactly one new pending generation, that only the clients that gained an
// audience are queued for Hydra re-sync, that every call the code makes
// passes where it is made and is refused elsewhere, and that the namespaces'
// other permissions stay refused; then that a re-run of the migration and
// the reconciliation changes nothing.
func (s *BusinessTestSuite) TestBillingInvoicesDocumentsGrants() {
	ctx := security.SkipTenancyChecksOnClaims(s.SuiteCtx)
	deps := s.SuiteDeps
	auth := s.SuiteSvc.SecurityManager().GetAuthorizer(ctx)
	other := s.createTestPartition(s.createTestTenant("billing-invoices-tenant").GetID())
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
	before := s.undoBillingInvoicesMigration(ctx)
	for _, clientID := range []string{"service-ats", "service-billing"} {
		s.Require().NotContains(s.clientAudiences(ctx, clientID), billingInvoicesAudiences[clientID][0], clientID)
	}

	s.runMigrations(ctx, []string{billingInvoicesDocumentsMigration})
	for _, clientID := range billingInvoicesClients() {
		s.assertPendingGeneration(ctx, clientID, before[clientID]+1)
		audiences := s.clientAudiences(ctx, clientID)
		for _, audience := range billingInvoicesAudiences[clientID] {
			s.Contains(audiences, audience, clientID)
		}
	}
	s.Nil(s.clientSyncedAt(ctx, "service-ats"), "service-ats gained /billing and is queued for Hydra re-sync")
	s.Nil(s.clientSyncedAt(ctx, "service-billing"), "service-billing gained /notification and is queued for Hydra re-sync")
	s.NotNil(s.clientSyncedAt(ctx, "service-payment-checkout"), "checkout's audiences are unchanged")
	s.NotNil(s.clientSyncedAt(ctx, "opportunities-matching"), "matching's audiences are unchanged")
	s.assertBillingInvoicesRows(ctx)

	s.reconcileBillingInvoicesAccounts(ctx, reconciler)
	s.assertBillingInvoicesGrants(ctx, auth, otherPath)

	// A re-run inserts nothing, bumps no policy and queues no client.
	generations := s.policyGenerations(ctx, billingInvoicesClients())
	s.markClientsSynced(ctx, billingInvoicesClients())
	s.runMigrations(ctx, []string{billingInvoicesDocumentsMigration})
	s.Equal(generations, s.policyGenerations(ctx, billingInvoicesClients()), "a re-run bumps no policy")
	for _, clientID := range billingInvoicesClients() {
		s.NotNil(s.clientSyncedAt(ctx, clientID), "a re-run does not re-queue %s", clientID)
	}
	s.assertBillingInvoicesRows(ctx)
	s.reconcileBillingInvoicesAccounts(ctx, reconciler)
	s.Equal(generations, s.policyGenerations(ctx, billingInvoicesClients()))
	s.assertBillingInvoicesGrants(ctx, auth, otherPath)
}

// assertBillingInvoicesRows checks the grants 20261204_06 adds or extends
// carry exactly the permissions it set.
func (s *BusinessTestSuite) assertBillingInvoicesRows(ctx context.Context) {
	tree := func(namespace string) grantKey {
		return grantKey{namespace, models.AuthorizationScopePartitionTree, ""}
	}
	stawi := func(target string) grantKey {
		return grantKey{"service_billing", models.AuthorizationScopePartitionOnly, target}
	}
	want := map[string]map[grantKey][]string{
		"service-ats": {
			stawi(stawiCVPartition):    {"invoice_manage", "payment_collect"},
			stawi(devStawiCVPartition): {"invoice_manage", "payment_collect"},
		},
		"opportunities-matching": {
			stawi(stawiCVPartition):    append([]string{"invoice_manage", "invoice_view"}, billingCatalogWrites...),
			stawi(devStawiCVPartition): append([]string{"invoice_manage", "invoice_view"}, billingCatalogWrites...),
			tree("service_billing"):    {"catalog_view", "payment_collect", "subscription_manage", "subscription_view"},
		},
		"service-payment-checkout": {
			tree("service_profile"): {"contact_manage", "profile_update", "profile_view"},
			tree("service_tenancy"): {"partition_view"},
		},
		"service-billing": {
			tree("service_notification"):                                         {"notification_send"},
			{"service_notification", models.AuthorizationScopePartitionOnly, ""}: {"template_manage"},
			tree("service_tenancy"):                                              {"partition_view"},
		},
	}
	for clientID, grants := range want {
		sa, err := s.SuiteDeps.ServiceAccountRepo.GetByClientID(ctx, clientID)
		s.Require().NoError(err, clientID)
		state, err := s.SuiteDeps.AuthorizationPolicyRepo.GetByServiceAccountID(ctx, sa.ID)
		s.Require().NoError(err)
		touched := map[string]bool{}
		for key := range grants {
			touched[key.namespace] = true
		}
		got := map[grantKey][]string{}
		for _, grant := range state.Grants {
			if touched[grant.Namespace] {
				got[grantKey{grant.Namespace, grant.Scope, grant.TargetPartitionID}] = grant.Permissions
			}
		}
		s.Require().Len(got, len(grants), "%s grants: %v", clientID, got)
		for key, permissions := range grants {
			s.ElementsMatch(permissions, got[key], "%s %+v", clientID, key)
		}
	}
}

func (s *BusinessTestSuite) assertBillingInvoicesGrants(ctx context.Context, auth security.Authorizer, otherPath string) {
	stawiCVPaths := []string{
		stawiCVTenant + "/" + stawiCVPartition,
		devStawiCVTenant + "/" + devStawiCVPartition,
	}
	profiles := map[string]string{}
	for _, clientID := range billingInvoicesClients() {
		sa, err := s.SuiteDeps.ServiceAccountRepo.GetByClientID(ctx, clientID)
		s.Require().NoError(err)
		profiles[clientID] = sa.ProfileID
	}

	for _, check := range billingInvoicesChecks {
		var allowedOn, refusedOn []string
		switch {
		case check.stawiCVOnly:
			allowedOn, refusedOn = stawiCVPaths, []string{rootPath, otherPath}
		case check.rootOnly:
			allowedOn, refusedOn = []string{rootPath}, append([]string{otherPath}, stawiCVPaths...)
		default:
			allowedOn = []string{rootPath, otherPath}
		}
		for _, path := range allowedOn {
			s.True(s.allowed(ctx, auth, check.namespace, path, check.permission, profiles[check.clientID]),
				"%s passes %s/%s on %s", check.clientID, check.namespace, check.permission, path)
		}
		for _, path := range refusedOn {
			s.False(s.allowed(ctx, auth, check.namespace, path, check.permission, profiles[check.clientID]),
				"%s is refused %s/%s on %s", check.clientID, check.namespace, check.permission, path)
		}
	}

	// matching keeps CollectPayment / ConfirmPayment on its root grant.
	for _, path := range append([]string{rootPath, otherPath}, stawiCVPaths...) {
		s.True(s.allowed(ctx, auth, "service_billing", path, "payment_collect", profiles["opportunities-matching"]),
			"opportunities-matching keeps payment_collect on %s", path)
	}

	for clientID, namespaces := range billingInvoicesRefused {
		for namespace, permissions := range namespaces {
			for _, permission := range permissions {
				for _, path := range append([]string{rootPath, otherPath}, stawiCVPaths...) {
					s.False(s.allowed(ctx, auth, namespace, path, permission, profiles[clientID]),
						"%s is refused %s/%s on %s", clientID, namespace, permission, path)
				}
			}
		}
	}
}

// undoBillingInvoicesMigration removes the rows 20261204_06 inserted with the
// suite and marks the four policies applied, as production holds them
// before the migration. It returns each policy's generation.
func (s *BusinessTestSuite) undoBillingInvoicesMigration(ctx context.Context) map[string]int64 {
	conn, err := pgx.Connect(ctx, s.SuiteDeps.AdminDSN)
	s.Require().NoError(err)
	defer func() { _ = conn.Close(ctx) }()

	ids := billingInvoicesRowIDs
	_, err = conn.Exec(ctx, `DELETE FROM service_account_authorization_permissions WHERE id = ANY($1)`, ids.permissions)
	s.Require().NoError(err)
	_, err = conn.Exec(ctx, `DELETE FROM service_account_authorization_grants WHERE id = ANY($1)`, ids.grants)
	s.Require().NoError(err)
	_, err = conn.Exec(ctx, `DELETE FROM oauth_client_recipients WHERE id = ANY($1)`, ids.recipients)
	s.Require().NoError(err)
	_, err = conn.Exec(ctx, `UPDATE service_account_authorization_policies p
		SET applied_generation = p.generation, status = 'applied'
		FROM service_accounts sa
		WHERE p.service_account_id = sa.id AND sa.client_id = ANY($1)`, billingInvoicesClients())
	s.Require().NoError(err)
	s.markClientsSynced(ctx, billingInvoicesClients())

	return s.policyGenerations(ctx, billingInvoicesClients())
}

// reconcileBillingInvoicesAccounts applies the four pending policies. Grants
// in namespaces this suite never registers (service_ats, service_calendar,
// service_file, ...) stay pending, as in production until their manifests
// register, while the rest is applied.
func (s *BusinessTestSuite) reconcileBillingInvoicesAccounts(
	ctx context.Context,
	reconciler *events.AuthzServiceAccountSyncEvent,
) {
	for _, clientID := range billingInvoicesClients() {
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
