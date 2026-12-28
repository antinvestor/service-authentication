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
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/antinvestor/service-authentication/apps/tenancy/service/authz"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/events"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/models"
	"github.com/jackc/pgx/v5"
	"github.com/pitabwire/frame/v3/data"
	"github.com/pitabwire/frame/v3/security"
	"github.com/pitabwire/util"
)

// paymentAccountMigrations are the data migrations that retire the Stripe and
// Flutterwave accounts and narrow the remaining payment accounts, then the
// later ones that grant service-billing its checkout and Trustage calls and
// anchor opportunities-matching's billing catalog grants, and the one that
// grants checkout its contact and tenancy calls and service-billing its
// document delivery, the one that lets service-payment read the ledger it
// posts to, the one that lets service-billing cancel checkout sessions, and
// the one that lets service-billing refund payments, in the order the runner
// applies them, the one that lets fincra and paysafe resolve their secret
// settings, and the one that lets checkout read partition settings.
var paymentAccountMigrations = []string{
	"20261130_04_retire_payment_stripe_flutterwave.sql",
	"20261130_05_payment_service_accounts_least_privilege.sql",
	billingSubscriptionMigration,
	billingCatalogAnchorMigration,
	billingInvoicesDocumentsMigration,
	paymentLedgerReadMigration,
	billingCheckoutCancelMigration,
	refundLayawayMigration,
	settingsSecretReadMigration,
	checkoutSettingsViewMigration,
	checkoutPaymentRefundMigration,
}

var retiredPaymentClients = []string{"service-payment-stripe", "service-payment-flutterwave"}

// paymentAccountFlows lists, per payment client, the permission checks its
// code makes on peers. They must keep passing on any tenant's partition.
var paymentAccountFlows = map[string][]security.CheckRequest{
	"service-payment": {
		{Object: security.ObjectRef{Namespace: "service_ledger"}, Permission: "account_manage"},
		{Object: security.ObjectRef{Namespace: "service_ledger"}, Permission: "account_view"},
		{Object: security.ObjectRef{Namespace: "service_ledger"}, Permission: "transaction_manage"},
		{Object: security.ObjectRef{Namespace: "service_profile"}, Permission: "profile_view"},
		// 20261204_08_payment_ledger_read_grants.sql
		{Object: security.ObjectRef{Namespace: "service_ledger"}, Permission: "transaction_view"},
		{Object: security.ObjectRef{Namespace: "service_ledger"}, Permission: "report_view"},
	},
	"service-payment-checkout": {
		{Object: security.ObjectRef{Namespace: "service_payment"}, Permission: "prompt_initiate"},
		{Object: security.ObjectRef{Namespace: "service_payment"}, Permission: "payment_status_view"},
		{Object: security.ObjectRef{Namespace: "service_profile"}, Permission: "profile_view"},
		{Object: security.ObjectRef{Namespace: "service_profile"}, Permission: "profile_update"},
		// 20261204_06_billing_invoices_documents_grants.sql
		{Object: security.ObjectRef{Namespace: "service_profile"}, Permission: "contact_manage"},
		{Object: security.ObjectRef{Namespace: "service_tenancy"}, Permission: "partition_view"},
		// 20261219_03_checkout_settings_view.sql
		{Object: security.ObjectRef{Namespace: "service_setting"}, Permission: "setting_view"},
		// 20261219_04_checkout_payment_refund.sql
		{Object: security.ObjectRef{Namespace: "service_payment"}, Permission: "payment_refund"},
	},
	"service-billing": {
		{Object: security.ObjectRef{Namespace: "service_payment"}, Permission: "prompt_initiate"},
		{Object: security.ObjectRef{Namespace: "service_payment"}, Permission: "payment_status_view"},
		{Object: security.ObjectRef{Namespace: "service_profile"}, Permission: "profile_view"},
		// 20261204_01_billing_subscription_grants.sql
		{Object: security.ObjectRef{Namespace: "service_checkout"}, Permission: "checkout_session_create"},
		{Object: security.ObjectRef{Namespace: "service_checkout"}, Permission: "checkout_session_view"},
		{Object: security.ObjectRef{Namespace: "service_trustage"}, Permission: "workflow_manage"},
		{Object: security.ObjectRef{Namespace: "service_trustage"}, Permission: "workflow_view"},
		// 20261204_06_billing_invoices_documents_grants.sql
		{Object: security.ObjectRef{Namespace: "service_notification"}, Permission: "notification_send"},
		{Object: security.ObjectRef{Namespace: "service_tenancy"}, Permission: "partition_view"},
		// 20261204_09_billing_checkout_session_cancel.sql
		{Object: security.ObjectRef{Namespace: "service_checkout"}, Permission: "checkout_session_cancel"},
		// 20261210_01_refund_layaway_grants.sql
		{Object: security.ObjectRef{Namespace: "service_payment"}, Permission: "payment_refund"},
	},
	"service-ledger": nil,
	"service-payment-airtel": {
		{Object: security.ObjectRef{Namespace: "service_payment"}, Permission: "payment_status_update"},
		{Object: security.ObjectRef{Namespace: "service_payment"}, Permission: "payment_status_view"},
	},
	"service-payment-jenga": {
		{Object: security.ObjectRef{Namespace: "service_payment"}, Permission: "payment_status_update"},
		{Object: security.ObjectRef{Namespace: "service_payment"}, Permission: "payment_status_view"},
	},
	"service-payment-mpesa": {
		{Object: security.ObjectRef{Namespace: "service_payment"}, Permission: "payment_status_update"},
		{Object: security.ObjectRef{Namespace: "service_payment"}, Permission: "payment_status_view"},
	},
	"service-payment-mtn": {
		{Object: security.ObjectRef{Namespace: "service_payment"}, Permission: "payment_status_update"},
		{Object: security.ObjectRef{Namespace: "service_payment"}, Permission: "payment_status_view"},
	},
	"service-payment-polar": {
		{Object: security.ObjectRef{Namespace: "service_payment"}, Permission: "payment_status_update"},
		{Object: security.ObjectRef{Namespace: "service_payment"}, Permission: "payment_status_view"},
	},
	"service-payment-pawapay": {
		{Object: security.ObjectRef{Namespace: "service_payment"}, Permission: "payment_status_update"},
	},
	"service-payment-fincra": {
		{Object: security.ObjectRef{Namespace: "service_payment"}, Permission: "payment_status_update"},
		{Object: security.ObjectRef{Namespace: "service_profile"}, Permission: "profile_view"},
		{Object: security.ObjectRef{Namespace: "service_setting"}, Permission: "setting_view"},
		// 20261210_03_settings_secret_read_grants.sql
		{Object: security.ObjectRef{Namespace: "service_setting"}, Permission: "setting_secret_read"},
	},
	"service-payment-paysafe": {
		{Object: security.ObjectRef{Namespace: "service_payment"}, Permission: "payment_status_update"},
		{Object: security.ObjectRef{Namespace: "service_payment"}, Permission: "payment_status_view"},
		{Object: security.ObjectRef{Namespace: "service_setting"}, Permission: "setting_view"},
		// 20261210_03_settings_secret_read_grants.sql
		{Object: security.ObjectRef{Namespace: "service_setting"}, Permission: "setting_secret_read"},
	},
}

// peerNamespacePermissions is the peer permission catalog the service account
// least-privilege tests register. A payment account is refused every one of
// them its flows do not list.
var peerNamespacePermissions = map[string][]string{
	"service_payment": {"payment_refund", "payment_send", "payment_status_update", "payment_status_view", "prompt_initiate"},
	"service_ledger": {
		"account_manage", "account_view", "book_manage", "book_view", "ledger_manage", "ledger_view",
		"report_view", "transaction_manage", "transaction_view",
	},
	"service_notification": {"notification_send", "notification_status_update", "template_manage"},
	"service_profile":      {"contact_manage", "profile_create", "profile_update", "profile_view"},
	"service_setting":      {"setting_secret_manage", "setting_secret_read", "setting_view"},
	"service_checkout": {
		"checkout_link_create", "checkout_session_cancel", "checkout_session_create", "checkout_session_view",
	},
	"service_trustage": {
		"event_ingest", "execution_resume", "execution_retry", "execution_view", "instance_retry",
		"instance_view", "signal_send", "workflow_manage", "workflow_view",
	},
	"service_billing": {
		"billing_run_manage", "billing_run_view", "catalog_manage", "catalog_view",
		"component_manage", "credit_manage", "credit_note_issue", "credit_view",
		"discount_manage", "discount_view", "invoice_manage", "invoice_refund", "invoice_view",
		"layaway_policy_manage", "payment_collect", "payment_record", "plan_manage",
		"provider_subscription_sync", "subscription_manage", "subscription_view",
		"tier_manage", "usage_ingest", "usage_view",
	},
}

// paymentNotificationSenders are the payment clients that call the
// notification service: service-billing delivers its documents
// (20261204_06). Every other payment client sends nothing.
var paymentNotificationSenders = []string{"service-billing"}

// tenancyEscalations are the service_tenancy permissions that let a holder
// make anyone an admin of a partition. No payment account may hold them.
var tenancyEscalations = []string{"access_manage", "role_manage", "permission_grant"}

// TestPaymentServiceAccountsLeastPrivilege starts from the state production
// holds before the migrations (every payment bot with root partition_tree
// service_tenancy and service_notification tuples applied in Keto), runs
// tenancy's setup reconciliation, and checks that the retired accounts are
// gone with their tuples, that no payment account can escalate on another
// tenant's partition, and that every check the payment code makes still
// passes. Re-running the migrations and the reconciliation changes nothing.
func (s *BusinessTestSuite) TestPaymentServiceAccountsLeastPrivilege() {
	ctx := security.SkipTenancyChecksOnClaims(s.SuiteCtx)
	deps := s.SuiteDeps
	auth := s.SuiteSvc.SecurityManager().GetAuthorizer(ctx)
	// A tenant partition under the platform root, as production's are: the
	// payment bots' partition_tree grants reach it.
	other := s.createTestPartition(s.createTestTenant("payment-tenant").GetID())
	other.ParentID = authz.RootPartitionID
	_, err := deps.PartitionRepo.Update(ctx, other, "parent_id")
	s.Require().NoError(err)
	otherPath := other.TenantID + "/" + other.GetID()

	s.registerPeerNamespaces(ctx)

	// Profiles of every account involved, read before removal finalises.
	profiles := map[string]string{}
	for _, clientID := range append(append([]string{}, retiredPaymentClients...), paymentClients()...) {
		sa, err := deps.ServiceAccountRepo.GetByClientID(ctx, clientID)
		s.Require().NoError(err, clientID)
		profiles[clientID] = sa.ProfileID
	}

	// The retired accounts are on their way out: deleted state, no grants,
	// a pending generation.
	for _, clientID := range retiredPaymentClients {
		sa, err := deps.ServiceAccountRepo.GetByClientID(ctx, clientID)
		s.Require().NoError(err)
		s.Equal(int32(4), sa.State, clientID)
		state, err := deps.AuthorizationPolicyRepo.GetByServiceAccountID(ctx, sa.ID)
		s.Require().NoError(err)
		s.Empty(state.Grants, clientID)
	}

	// Production before the change: the broad tuples applied under an earlier
	// generation, in Keto and in the applied-tuple ledger.
	for clientID, profileID := range profiles {
		s.seedBroadAppliedTuples(ctx, clientID, profileID, []string{rootPath, otherPath})
	}
	for clientID, profileID := range profiles {
		for _, permission := range tenancyEscalations {
			s.True(s.allowed(ctx, auth, "service_tenancy", otherPath, permission, profileID),
				"%s holds %s before the reconciliation", clientID, permission)
		}
	}

	// The service bot bootstrap also wrote Plane-1 access for every account on
	// every partition, outside the applied-tuple ledger.
	bootstrapped := s.setupTenantAndPartition()
	bootstrappedPath := bootstrapped.TenantID + "/" + bootstrapped.GetID()
	for _, clientID := range retiredPaymentClients {
		s.Require().NoError(auth.WriteTuples(ctx, []security.RelationTuple{
			authz.BuildServiceAccessTuple(bootstrappedPath, profiles[clientID]),
		}))
	}

	reconciler := events.NewAuthzServiceAccountSyncEventHandler(
		deps.ServiceAccountRepo, deps.PartitionRepo, deps.AuthorizationPolicyRepo,
		deps.ServiceNamespaceRepo, deps.AuthContractRepo, s.SuiteSvc.EventsManager(), auth,
	)
	s.reconcilePaymentAccounts(ctx, reconciler)
	s.assertPaymentAccountsLocked(ctx, auth, profiles, rootPath, otherPath)
	for _, clientID := range retiredPaymentClients {
		s.False(s.allowedRelation(ctx, auth, "tenancy_access", bootstrappedPath, "service", profiles[clientID]),
			"%s keeps no bootstrap-written data access", clientID)
	}

	s.Zero(s.paymentNotificationAudiences(ctx), "no payment client but billing keeps the notification audience")

	generations := s.paymentPolicyGenerations(ctx)

	// Re-running the migrations and the reconciliation changes nothing, but
	// for one generation of service-billing, of checkout, of service-payment
	// and of fincra: replayed, 20261130_05 withdraws the grants the later
	// migrations then restore (billing's checkout, Trustage, notification and
	// tenancy grants, checkout_session_cancel and payment_refund, checkout's
	// contact_manage, tenancy, settings and payment_refund grants, service-payment's
	// transaction_view and report_view, fincra's setting_secret_read).
	s.runPaymentAccountMigrations(ctx)
	generations["service-billing"]++
	generations["service-payment-checkout"]++
	generations["service-payment"]++
	generations["service-payment-fincra"]++
	s.Equal(generations, s.paymentPolicyGenerations(ctx), "a re-run bumps no other policy")
	s.reconcilePaymentAccounts(ctx, reconciler)
	s.Equal(generations, s.paymentPolicyGenerations(ctx))
	s.Zero(s.paymentNotificationAudiences(ctx))
	s.assertPaymentAccountsLocked(ctx, auth, profiles, rootPath, otherPath)
}

func flowsInclude(checks []security.CheckRequest, namespace, permission string) bool {
	for _, check := range checks {
		if check.Object.Namespace == namespace && check.Permission == permission {
			return true
		}
	}
	return false
}

func paymentClients() []string {
	clients := make([]string, 0, len(paymentAccountFlows))
	for clientID := range paymentAccountFlows {
		clients = append(clients, clientID)
	}
	return clients
}

// registerPeerNamespaces registers the peer namespaces the service account
// least-privilege tests grant in, the way each service's setup Job does. One
// catalog for every test: the suite shares a database and registration
// refuses to drop a permission already registered.
func (s *BusinessTestSuite) registerPeerNamespaces(ctx context.Context) {
	now := time.Now().UTC()
	for namespace, permissions := range peerNamespacePermissions {
		_, err := s.SuiteDeps.ServiceNamespaceRepo.RegisterOwned(ctx, &models.ServiceNamespace{
			Namespace:    namespace,
			Permissions:  data.JSONMap{"values": permissions},
			RoleBindings: data.JSONMap{"owner": permissions},
			RegisteredAt: &now,
		}, "test-service-account")
		s.Require().NoError(err, namespace)
	}
}

// seedBroadAppliedTuples writes the tuples the seeded grants materialised in
// production and records them as applied, the way an earlier reconciliation
// left them.
func (s *BusinessTestSuite) seedBroadAppliedTuples(ctx context.Context, clientID, profileID string, paths []string) {
	var tuples []security.RelationTuple
	for _, path := range paths {
		tuples = append(tuples, authz.BuildServiceAccessTuple(path, profileID))
		tuples = append(tuples, authz.BuildServicePermissionTuples(path, profileID, "service_tenancy", tenancyEscalations)...)
		tuples = append(tuples, authz.BuildServicePermissionTuples(path, profileID, "service_notification", []string{"notification_send"})...)
		for _, check := range paymentAccountFlows[clientID] {
			tuples = append(tuples, authz.BuildServicePermissionTuples(path, profileID, check.Object.Namespace, []string{check.Permission})...)
		}
	}
	s.seedAppliedTuples(ctx, clientID, tuples)
}

// seedAppliedTuples writes tuples to Keto and records them in the account's
// applied-tuple ledger under an earlier generation, the way an earlier
// reconciliation left them.
func (s *BusinessTestSuite) seedAppliedTuples(ctx context.Context, clientID string, tuples []security.RelationTuple) {
	sa, err := s.SuiteDeps.ServiceAccountRepo.GetByClientID(ctx, clientID)
	s.Require().NoError(err)
	state, err := s.SuiteDeps.AuthorizationPolicyRepo.GetByServiceAccountID(ctx, sa.ID)
	s.Require().NoError(err)

	auth := s.SuiteSvc.SecurityManager().GetAuthorizer(ctx)
	s.Require().NoError(auth.WriteTuples(ctx, tuples))

	conn, err := pgx.Connect(ctx, s.SuiteDeps.AdminDSN)
	s.Require().NoError(err)
	defer func() { _ = conn.Close(ctx) }()
	for _, tuple := range tuples {
		_, err = conn.Exec(ctx, `INSERT INTO service_account_applied_tuples
			(id, created_at, modified_at, tenant_id, partition_id, policy_id, applied_generation,
			 namespace, object, relation, subject_namespace, subject_object, subject_relation)
			VALUES ($1, NOW(), NOW(), $2, $3, $4, 0, $5, $6, $7, $8, $9, $10)
			ON CONFLICT DO NOTHING`,
			util.IDString(), sa.TenantID, sa.PartitionID, state.Policy.ID,
			tuple.Object.Namespace, tuple.Object.ID, tuple.Relation,
			tuple.Subject.Namespace, tuple.Subject.ID, tuple.Subject.Relation)
		s.Require().NoError(err)
	}
	// The data migration that changed the account left a newer generation
	// pending. Another test may already have applied the policy in this
	// shared database; the earlier tuples seeded here are then still to be
	// reconciled.
	_, err = conn.Exec(ctx, `UPDATE service_account_authorization_policies
		SET generation = generation + 1, status = 'pending'
		WHERE id = $1 AND applied_generation >= generation`, state.Policy.ID)
	s.Require().NoError(err)
}

// reconcilePaymentAccounts runs the setup Job's reconciliation for every
// pending payment policy (the retired accounts included).
func (s *BusinessTestSuite) reconcilePaymentAccounts(ctx context.Context, reconciler *events.AuthzServiceAccountSyncEvent) {
	s.reconcileAccounts(ctx, reconciler, append(append([]string{}, retiredPaymentClients...), paymentClients()...))
}

// reconcileAccounts runs the setup Job's reconciliation for every pending
// policy of the given clients.
func (s *BusinessTestSuite) reconcileAccounts(
	ctx context.Context,
	reconciler *events.AuthzServiceAccountSyncEvent,
	clientIDs []string,
) {
	for _, clientID := range clientIDs {
		sa, err := s.SuiteDeps.ServiceAccountRepo.GetByClientID(ctx, clientID)
		if err != nil {
			continue // finalised on an earlier pass
		}
		state, err := s.SuiteDeps.AuthorizationPolicyRepo.GetByServiceAccountID(ctx, sa.ID)
		s.Require().NoError(err)
		if state.Policy.Status == models.AuthorizationPolicyApplied &&
			state.Policy.AppliedGeneration == state.Policy.Generation {
			continue
		}
		payload := map[string]any{"id": sa.ID, "generation": float64(state.Policy.Generation), "reason": "startup_reconciliation"}
		s.Require().NoError(reconciler.Execute(ctx, &payload), clientID)
	}
}

func (s *BusinessTestSuite) assertPaymentAccountsLocked(
	ctx context.Context,
	auth security.Authorizer,
	profiles map[string]string,
	rootPath, otherPath string,
) {
	deps := s.SuiteDeps
	for _, clientID := range retiredPaymentClients {
		_, err := deps.ServiceAccountRepo.GetByClientID(ctx, clientID)
		s.Error(err, "%s service account no longer exists", clientID)
		_, err = deps.ClientRepo.GetByClientID(ctx, clientID)
		s.Error(err, "%s OAuth client no longer exists", clientID)
		profileID := profiles[clientID]
		for _, path := range []string{rootPath, otherPath} {
			s.False(s.allowedRelation(ctx, auth, "tenancy_access", path, "service", profileID),
				"%s keeps no data access on %s", clientID, path)
			s.False(s.allowed(ctx, auth, "service_notification", path, "notification_send", profileID), clientID)
			for _, permission := range tenancyEscalations {
				s.False(s.allowed(ctx, auth, "service_tenancy", path, permission, profileID), "%s %s", clientID, permission)
			}
		}
	}

	for clientID, checks := range paymentAccountFlows {
		profileID := profiles[clientID]
		sa, err := deps.ServiceAccountRepo.GetByClientID(ctx, clientID)
		s.Require().NoError(err, clientID)
		state, err := deps.AuthorizationPolicyRepo.GetByServiceAccountID(ctx, sa.ID)
		s.Require().NoError(err)
		s.Equal(models.AuthorizationPolicyApplied, state.Policy.Status, "%s: %s", clientID, state.Policy.LastError)
		s.Equal(state.Policy.Generation, state.Policy.AppliedGeneration, clientID)

		for _, path := range []string{rootPath, otherPath} {
			for _, permission := range tenancyEscalations {
				s.False(s.allowed(ctx, auth, "service_tenancy", path, permission, profileID),
					"%s is refused %s on %s", clientID, permission, path)
			}
			if !slices.Contains(paymentNotificationSenders, clientID) {
				s.False(s.allowed(ctx, auth, "service_notification", path, "notification_send", profileID),
					"%s sends no notifications", clientID)
			}
		}
		for _, check := range checks {
			s.True(s.allowed(ctx, auth, check.Object.Namespace, otherPath, check.Permission, profileID),
				"%s still passes %s/%s on a tenant partition", clientID, check.Object.Namespace, check.Permission)
		}
		for namespace, permissions := range peerNamespacePermissions {
			for _, permission := range permissions {
				if flowsInclude(checks, namespace, permission) {
					continue
				}
				s.False(s.allowed(ctx, auth, namespace, otherPath, permission, profileID),
					"%s is refused %s/%s on a tenant partition", clientID, namespace, permission)
			}
		}
	}
}

func (s *BusinessTestSuite) allowed(ctx context.Context, auth security.Authorizer, namespace, path, permission, profileID string) bool {
	return s.allowedRelation(ctx, auth, namespace, path, permission, profileID)
}

func (s *BusinessTestSuite) allowedRelation(ctx context.Context, auth security.Authorizer, namespace, path, relation, profileID string) bool {
	result, err := auth.Check(ctx, security.CheckRequest{
		Object:     security.ObjectRef{Namespace: namespace, ID: path},
		Permission: relation,
		Subject:    security.SubjectRef{Namespace: security.NamespaceProfile, ID: profileID},
	})
	s.Require().NoError(err)
	return result.Allowed
}

func (s *BusinessTestSuite) paymentPolicyGenerations(ctx context.Context) map[string]int64 {
	return s.policyGenerations(ctx, paymentClients())
}

func (s *BusinessTestSuite) policyGenerations(ctx context.Context, clientIDs []string) map[string]int64 {
	out := map[string]int64{}
	for _, clientID := range clientIDs {
		sa, err := s.SuiteDeps.ServiceAccountRepo.GetByClientID(ctx, clientID)
		s.Require().NoError(err)
		state, err := s.SuiteDeps.AuthorizationPolicyRepo.GetByServiceAccountID(ctx, sa.ID)
		s.Require().NoError(err)
		out[clientID] = state.Policy.Generation
	}
	return out
}

func (s *BusinessTestSuite) runPaymentAccountMigrations(ctx context.Context) {
	s.runMigrations(ctx, paymentAccountMigrations)
}

// runMigrations re-runs migration files as the migration runner does.
func (s *BusinessTestSuite) runMigrations(ctx context.Context, names []string) {
	conn, err := pgx.Connect(ctx, s.SuiteDeps.AdminDSN)
	s.Require().NoError(err)
	defer func() { _ = conn.Close(ctx) }()
	for _, name := range names {
		sql, readErr := os.ReadFile(filepath.Join("..", "..", "migrations", "0001", name))
		s.Require().NoError(readErr)
		_, err = conn.Exec(ctx, string(sql))
		s.Require().NoError(err, name)
	}
}

// paymentNotificationAudiences counts notification recipients left on the
// payment clients that send no notification.
func (s *BusinessTestSuite) paymentNotificationAudiences(ctx context.Context) int {
	conn, err := pgx.Connect(ctx, s.SuiteDeps.AdminDSN)
	s.Require().NoError(err)
	defer func() { _ = conn.Close(ctx) }()
	var count int
	s.Require().NoError(conn.QueryRow(ctx, `SELECT count(*) FROM oauth_client_recipients r
		JOIN clients c ON c.id = r.client_ref
		WHERE c.client_id = ANY($1) AND NOT c.client_id = ANY($2)
		  AND r.resource_audience = 'https://api.stawi.org/notification'`,
		paymentClients(), paymentNotificationSenders).Scan(&count))
	return count
}

const retiredPaddleClient = "service-payment-paddle"

// TestRetirePaymentPaddleAccount starts from the state production holds
// before 20261203_03 (the service-payment-paddle account seeded, its
// partition_tree grants applied in Keto and recorded in the applied-tuple
// ledger), runs the migration and tenancy's setup reconciliation, and checks
// that the account, its OAuth client and its tuples are gone. Re-running
// changes nothing.
func (s *BusinessTestSuite) TestRetirePaymentPaddleAccount() {
	ctx := security.SkipTenancyChecksOnClaims(s.SuiteCtx)
	deps := s.SuiteDeps
	auth := s.SuiteSvc.SecurityManager().GetAuthorizer(ctx)
	other := s.createTestPartition(s.createTestTenant("paddle-retire-tenant").GetID())
	other.ParentID = authz.RootPartitionID
	_, err := deps.PartitionRepo.Update(ctx, other, "parent_id")
	s.Require().NoError(err)
	otherPath := other.TenantID + "/" + other.GetID()

	s.registerPeerNamespaces(ctx)

	// A database that never ran the seed: the migration changes nothing.
	s.runMigrations(ctx, []string{"20261203_03_retire_payment_paddle.sql"})
	_, err = deps.ServiceAccountRepo.GetByClientID(ctx, retiredPaddleClient)
	s.Require().Error(err, "greenfield has no such account")

	profileID := s.seedAppliedPaddleAccount(ctx)
	granted := []security.CheckRequest{
		{Object: security.ObjectRef{Namespace: "service_payment"}, Permission: "payment_status_update"},
		{Object: security.ObjectRef{Namespace: "service_payment"}, Permission: "payment_status_view"},
		{Object: security.ObjectRef{Namespace: "service_setting"}, Permission: "setting_view"},
	}
	var tuples []security.RelationTuple
	for _, path := range []string{rootPath, otherPath} {
		tuples = append(tuples, authz.BuildServiceAccessTuple(path, profileID))
		for _, check := range granted {
			tuples = append(tuples, authz.BuildServicePermissionTuples(path, profileID, check.Object.Namespace, []string{check.Permission})...)
		}
	}
	s.seedAppliedTuples(ctx, retiredPaddleClient, tuples)
	s.True(s.allowed(ctx, auth, "service_payment", otherPath, "payment_status_update", profileID), "seeded as in production")

	s.runMigrations(ctx, []string{"20261203_03_retire_payment_paddle.sql"})
	sa, err := deps.ServiceAccountRepo.GetByClientID(ctx, retiredPaddleClient)
	s.Require().NoError(err)
	s.Equal(int32(4), sa.State)
	state, err := deps.AuthorizationPolicyRepo.GetByServiceAccountID(ctx, sa.ID)
	s.Require().NoError(err)
	s.Empty(state.Grants)
	s.Equal(models.AuthorizationPolicyPending, state.Policy.Status)

	reconciler := events.NewAuthzServiceAccountSyncEventHandler(
		deps.ServiceAccountRepo, deps.PartitionRepo, deps.AuthorizationPolicyRepo,
		deps.ServiceNamespaceRepo, deps.AuthContractRepo, s.SuiteSvc.EventsManager(), auth,
	)
	assertGone := func() {
		_, goneErr := deps.ServiceAccountRepo.GetByClientID(ctx, retiredPaddleClient)
		s.Error(goneErr, "service account no longer exists")
		_, goneErr = deps.ClientRepo.GetByClientID(ctx, retiredPaddleClient)
		s.Error(goneErr, "OAuth client no longer exists")
		for _, path := range []string{rootPath, otherPath} {
			s.False(s.allowedRelation(ctx, auth, "tenancy_access", path, "service", profileID), "no data access on %s", path)
			for _, check := range granted {
				s.False(s.allowed(ctx, auth, check.Object.Namespace, path, check.Permission, profileID),
					"%s/%s withdrawn on %s", check.Object.Namespace, check.Permission, path)
			}
		}
	}
	s.reconcileAccounts(ctx, reconciler, []string{retiredPaddleClient})
	assertGone()

	s.runMigrations(ctx, []string{"20261203_03_retire_payment_paddle.sql"})
	s.reconcileAccounts(ctx, reconciler, []string{retiredPaddleClient})
	assertGone()
}

// seedAppliedPaddleAccount writes the rows the deleted 20261203_02 seed
// created, with its policy applied the way production's reconciliation left
// it, and returns the account's profile id.
func (s *BusinessTestSuite) seedAppliedPaddleAccount(ctx context.Context) string {
	conn, err := pgx.Connect(ctx, s.SuiteDeps.AdminDSN)
	s.Require().NoError(err)
	defer func() { _ = conn.Close(ctx) }()

	clientRef, saID, profileID, policyID := util.IDString(), util.IDString(), util.IDString(), util.IDString()
	statements := []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO clients (id, tenant_id, partition_id, name, client_id, client_secret, type, grant_types, scopes,
			token_endpoint_auth_method, service_account_id, properties, version)
			VALUES ($1, $2, $3, 'sa-service_payment_paddle', $4, '', 'internal', '{"types": ["client_credentials"]}',
			'system_int openid', 'private_key_jwt', $5, '{}', 1)`,
			[]any{clientRef, authz.RootTenantID, authz.RootPartitionID, retiredPaddleClient, saID}},
		{`INSERT INTO service_accounts (id, tenant_id, partition_id, name, profile_id, client_id, client_ref, type, properties, version)
			VALUES ($1, $2, $3, 'service_payment_paddle', $4, $5, $6, 'internal', '{}', 1)`,
			[]any{saID, authz.RootTenantID, authz.RootPartitionID, profileID, retiredPaddleClient, clientRef}},
		{`INSERT INTO oauth_client_recipients (id, tenant_id, partition_id, client_ref, resource_audience, version)
			VALUES ($1, $3, $4, $5, 'https://api.stawi.org/payment', 1), ($2, $3, $4, $5, 'https://api.stawi.org/settings', 1)`,
			[]any{util.IDString(), util.IDString(), authz.RootTenantID, authz.RootPartitionID, clientRef}},
		{`INSERT INTO service_account_authorization_policies (id, tenant_id, partition_id, service_account_id, schema_version,
			generation, applied_generation, status, retry_count, version)
			VALUES ($1, $2, $3, $4, 1, 1, 1, 'applied', 0, 1)`,
			[]any{policyID, authz.RootTenantID, authz.RootPartitionID, saID}},
	}
	for namespace, permissions := range map[string][]string{
		"service_payment": {"payment_status_update", "payment_status_view"},
		"service_setting": {"setting_view"},
	} {
		grantID := util.IDString()
		statements = append(statements, struct {
			sql  string
			args []any
		}{`INSERT INTO service_account_authorization_grants (id, tenant_id, partition_id, policy_id, namespace, scope, version)
			VALUES ($1, $2, $3, $4, $5, 'partition_tree', 1)`,
			[]any{grantID, authz.RootTenantID, authz.RootPartitionID, policyID, namespace}})
		for _, permission := range permissions {
			statements = append(statements, struct {
				sql  string
				args []any
			}{`INSERT INTO service_account_authorization_permissions (id, tenant_id, partition_id, grant_id, permission, version)
				VALUES ($1, $2, $3, $4, $5, 1)`,
				[]any{util.IDString(), authz.RootTenantID, authz.RootPartitionID, grantID, permission}})
		}
	}
	for _, stmt := range statements {
		_, err = conn.Exec(ctx, stmt.sql, stmt.args...)
		s.Require().NoError(err, stmt.sql)
	}
	return profileID
}
