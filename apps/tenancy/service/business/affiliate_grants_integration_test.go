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
	"time"

	"github.com/antinvestor/service-authentication/apps/tenancy/service/authz"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/events"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/models"
	"github.com/jackc/pgx/v5"
	"github.com/pitabwire/frame/v3/data"
	"github.com/pitabwire/frame/v3/security"
)

const (
	affiliateGrantsMigration  = "20261225_01_service_affiliate_grants.sql"
	redirectTrustageMigration = "20261225_02_service_redirect_trustage.sql"

	affiliateClientID = "service-affiliate"
	affiliateSAID     = "01kaffiliatesa000000000001"
	affiliatePolicyID = "dcn90c3fukkm4f5ct150"
)

// affiliateGrants are the permissions 20261225_01 grants service-affiliate on
// partition_tree grants at the platform root, per namespace.
var affiliateGrants = map[string][]string{
	"service_ledger":       {"transaction_manage"},
	"service_notification": {"template_manage"},
	"service_payment":      {"payment_send", "payment_status_view"},
	"service_profile":      {"profile_view"},
	"service_trustage":     {"workflow_manage", "workflow_view"},
}

// redirectTrustageGrants are the permissions 20261225_02 grants service-redirect.
var redirectTrustageGrants = map[string][]string{
	"service_trustage": {"workflow_manage", "workflow_view"},
}

// affiliateMigrationRowIDs are the rows 20261225_01 and 20261225_02 insert
// into accounts that already exist in the seed.
var affiliateMigrationRowIDs = struct {
	trustageGrants, trustagePermissions []string
	redirectGrants, redirectPermissions []string
}{
	trustageGrants:      []string{"dcn90c3fukkm4f5ct180"},
	trustagePermissions: []string{"dcn90c3fukkm4f5ct1c0"},
	redirectGrants:      []string{"dcn90c3fukkm4f5ct1cg"},
	redirectPermissions: []string{"dcn90c3fukkm4f5ct1d0", "dcn90c3fukkm4f5ct1dg"},
}

// TestAffiliateGrantsMigration starts from the state production holds before
// 20261225_01/02 (no service-affiliate account or policy; service-redirect
// without service_trustage grants), runs both migrations, and checks that:
//   - service-affiliate's client, service account and pending policy are
//     created, with exactly the ledger/payment/profile/notification/trustage
//     grants and nothing else;
//   - trustage gains job_run on service_affiliate only;
//   - service-redirect gains workflow_manage and workflow_view on service_trustage;
//   - after reconciliation affiliate may call those peer permissions,
//     trustage may only call job_run on service_affiliate, and redirect may
//     manage Trustage workflows, on the root and on a tenant partition under it,
//     not on an unrelated tenant;
//   - a re-run changes no row and bumps no generation.
func (s *BusinessTestSuite) TestAffiliateGrantsMigration() {
	ctx := security.SkipTenancyChecksOnClaims(s.SuiteCtx)
	deps := s.SuiteDeps
	auth := s.SuiteSvc.SecurityManager().GetAuthorizer(ctx)

	under := s.createTestPartition(s.createTestTenant("affiliate-grants-tenant").GetID())
	under.ParentID = authz.RootPartitionID
	_, err := deps.PartitionRepo.Update(ctx, under, "parent_id")
	s.Require().NoError(err)
	underPath := under.TenantID + "/" + under.GetID()
	outside := s.createTestPartition(s.createTestTenant("affiliate-grants-outside").GetID())
	outsidePath := outside.TenantID + "/" + outside.GetID()
	paths := []string{rootPath, underPath}

	s.registerAffiliateNamespaces(ctx)
	reconciler := events.NewAuthzServiceAccountSyncEventHandler(
		deps.ServiceAccountRepo, deps.PartitionRepo, deps.AuthorizationPolicyRepo,
		deps.ServiceNamespaceRepo, deps.AuthContractRepo, s.SuiteSvc.EventsManager(), auth,
	)

	// Production before the change: the affiliate client and service account
	// exist (domains/identity/bootstrap/affiliate-client.yaml) without a policy.
	s.undoAffiliateGrantsMigration(ctx)
	before := s.policyGenerations(ctx, []string{"trustage", "service-redirect"})
	_, err = deps.ServiceAccountRepo.GetByClientID(ctx, affiliateClientID)
	s.Require().Error(err, "service-affiliate has no service account before the migration")

	s.runMigrations(ctx, []string{affiliateGrantsMigration, redirectTrustageMigration})

	sa, err := deps.ServiceAccountRepo.GetByClientID(ctx, affiliateClientID)
	s.Require().NoError(err)
	s.Equal(affiliateSAID, sa.ID)
	state, err := deps.AuthorizationPolicyRepo.GetByServiceAccountID(ctx, sa.ID)
	s.Require().NoError(err)
	s.Equal(affiliatePolicyID, state.Policy.ID)
	s.Equal(models.AuthorizationPolicyPending, state.Policy.Status)
	s.Equal(int64(1), state.Policy.Generation)
	s.Equal(int64(0), state.Policy.AppliedGeneration)
	got := map[string][]string{}
	for _, grant := range state.Grants {
		s.Equal(models.AuthorizationScopePartitionTree, grant.Scope)
		s.Empty(grant.TargetPartitionID)
		got[grant.Namespace] = grant.Permissions
	}
	s.Require().Len(got, len(affiliateGrants), "affiliate grants: %v", got)
	for namespace, permissions := range affiliateGrants {
		s.ElementsMatch(permissions, got[namespace], namespace)
	}

	s.assertPendingGeneration(ctx, "trustage", before["trustage"]+1)
	s.assertPendingGeneration(ctx, "service-redirect", before["service-redirect"]+1)
	s.assertGrantPermissions(ctx, "trustage", map[string][]string{"service_affiliate": {"job_run"}})
	s.assertGrantPermissions(ctx, "service-redirect", redirectTrustageGrants)

	s.reconcileAccounts(ctx, reconciler, []string{affiliateClientID})
	s.reconcileLenient(ctx, reconciler, []string{"trustage", "service-redirect"})

	affiliateProfile := sa.ProfileID
	for namespace, permissions := range affiliateGrants {
		for _, permission := range permissions {
			for _, path := range paths {
				s.True(s.allowed(ctx, auth, namespace, path, permission, affiliateProfile),
					"service-affiliate %s/%s on %s", namespace, permission, path)
			}
			s.False(s.allowed(ctx, auth, namespace, outsidePath, permission, affiliateProfile),
				"service-affiliate is refused %s/%s on %s", namespace, permission, outsidePath)
		}
	}
	trustageProfile := s.serviceAccountProfile(ctx, "trustage")
	for _, path := range paths {
		s.True(s.allowed(ctx, auth, "service_affiliate", path, "job_run", trustageProfile),
			"trustage job_run on service_affiliate on %s", path)
		s.False(s.allowed(ctx, auth, "service_affiliate", path, "program_manage", trustageProfile),
			"trustage is refused program_manage on service_affiliate on %s", path)
	}
	s.False(s.allowed(ctx, auth, "service_affiliate", outsidePath, "job_run", trustageProfile),
		"trustage is refused job_run on service_affiliate on %s", outsidePath)
	redirectProfile := s.serviceAccountProfile(ctx, "service-redirect")
	for _, permission := range redirectTrustageGrants["service_trustage"] {
		for _, path := range paths {
			s.True(s.allowed(ctx, auth, "service_trustage", path, permission, redirectProfile),
				"service-redirect %s on service_trustage on %s", permission, path)
		}
		s.False(s.allowed(ctx, auth, "service_trustage", outsidePath, permission, redirectProfile),
			"service-redirect is refused %s on service_trustage on %s", permission, outsidePath)
	}

	// A re-run inserts nothing and bumps no policy.
	generations := s.policyGenerations(ctx, []string{affiliateClientID, "trustage", "service-redirect"})
	s.runMigrations(ctx, []string{affiliateGrantsMigration, redirectTrustageMigration})
	s.Equal(generations, s.policyGenerations(ctx, []string{affiliateClientID, "trustage", "service-redirect"}),
		"a re-run bumps no policy")
}

// registerAffiliateNamespaces registers the peer namespaces plus
// service_affiliate the way affiliate's setup Job (Frame permission
// registration of AffiliateService) does.
func (s *BusinessTestSuite) registerAffiliateNamespaces(ctx context.Context) {
	s.registerPeerNamespaces(ctx)
	now := time.Now().UTC()

	permissions := []string{
		"attribution_view", "affiliate_enroll", "affiliate_view", "chain_verify", "commission_view",
		"conversion_record", "code_resolve", "dispute_open", "dispute_resolve", "job_run",
		"link_manage", "payout_method_manage", "payout_view", "profile_attach", "program_manage",
		"review_decide", "tier_manage", "touch_record",
	}
	_, err := s.SuiteDeps.ServiceNamespaceRepo.RegisterOwned(ctx, &models.ServiceNamespace{
		Namespace:   "service_affiliate",
		Permissions: data.JSONMap{"values": permissions},
		RoleBindings: data.JSONMap{
			"owner":   permissions,
			"admin":   permissions,
			"member":  permissions,
			"service": permissions,
		},
		RegisteredAt: &now,
	}, "test-service-account")
	s.Require().NoError(err)
}

// assertGrantPermissions checks the account's grants in the given namespaces.
func (s *BusinessTestSuite) assertGrantPermissions(ctx context.Context, clientID string, want map[string][]string) {
	sa, err := s.SuiteDeps.ServiceAccountRepo.GetByClientID(ctx, clientID)
	s.Require().NoError(err, clientID)
	state, err := s.SuiteDeps.AuthorizationPolicyRepo.GetByServiceAccountID(ctx, sa.ID)
	s.Require().NoError(err)
	got := map[string][]string{}
	for _, grant := range state.Grants {
		if _, touched := want[grant.Namespace]; !touched {
			continue
		}
		s.Equal(models.AuthorizationScopePartitionTree, grant.Scope, "%s %s", clientID, grant.Namespace)
		s.Empty(grant.TargetPartitionID, "%s %s", clientID, grant.Namespace)
		got[grant.Namespace] = grant.Permissions
	}
	s.Require().Len(got, len(want), "%s grants: %v", clientID, got)
	for namespace, permissions := range want {
		s.ElementsMatch(permissions, got[namespace], "%s %s", clientID, namespace)
	}
}

// reconcileLenient reconciles accounts whose policies also hold grants in
// namespaces this suite never registers: the valid grants are applied and the
// reconciler reports the missing namespaces as an error.
func (s *BusinessTestSuite) reconcileLenient(
	ctx context.Context,
	reconciler *events.AuthzServiceAccountSyncEvent,
	clientIDs []string,
) {
	for _, clientID := range clientIDs {
		sa, err := s.SuiteDeps.ServiceAccountRepo.GetByClientID(ctx, clientID)
		s.Require().NoError(err)
		state, err := s.SuiteDeps.AuthorizationPolicyRepo.GetByServiceAccountID(ctx, sa.ID)
		s.Require().NoError(err)
		payload := map[string]any{
			"id": sa.ID, "generation": float64(state.Policy.Generation), "reason": "startup_reconciliation",
		}
		_ = reconciler.Execute(ctx, &payload)
	}
}

// undoAffiliateGrantsMigration removes everything 20261225_01/02 insert and
// leaves the pre-existing policies applied, as production holds them before
// the migrations.
func (s *BusinessTestSuite) undoAffiliateGrantsMigration(ctx context.Context) {
	conn, err := pgx.Connect(ctx, s.SuiteDeps.AdminDSN)
	s.Require().NoError(err)
	defer func() { _ = conn.Close(ctx) }()

	ids := affiliateMigrationRowIDs
	_, err = conn.Exec(ctx, `DELETE FROM service_account_applied_tuples WHERE policy_id = $1`, affiliatePolicyID)
	s.Require().NoError(err)
	_, err = conn.Exec(ctx, `DELETE FROM service_account_authorization_permissions WHERE grant_id IN (
		SELECT id FROM service_account_authorization_grants WHERE policy_id = $1) OR id = ANY($2)`,
		affiliatePolicyID, slices.Concat(ids.trustagePermissions, ids.redirectPermissions))
	s.Require().NoError(err)
	_, err = conn.Exec(ctx, `DELETE FROM service_account_authorization_grants WHERE policy_id = $1 OR id = ANY($2)`,
		affiliatePolicyID, slices.Concat(ids.trustageGrants, ids.redirectGrants))
	s.Require().NoError(err)
	_, err = conn.Exec(ctx, `DELETE FROM service_account_authorization_policies WHERE id = $1`, affiliatePolicyID)
	s.Require().NoError(err)
	_, err = conn.Exec(ctx, `DELETE FROM service_accounts WHERE id = $1`, affiliateSAID)
	s.Require().NoError(err)
	_, err = conn.Exec(ctx, `DELETE FROM oauth_client_recipients WHERE client_ref = '01kaffiliateclient00000001'`)
	s.Require().NoError(err)
	_, err = conn.Exec(ctx, `DELETE FROM clients WHERE id = '01kaffiliateclient00000001'`)
	s.Require().NoError(err)
	_, err = conn.Exec(ctx, `DELETE FROM service_account_profile_bindings WHERE id = '01kaffiliateprofile0000001'`)
	s.Require().NoError(err)
	_, err = conn.Exec(ctx, `UPDATE service_account_authorization_policies p
		SET applied_generation = p.generation, status = 'applied',
		    retry_count = 0, last_error_code = '', last_error = '', next_attempt_at = NULL
		FROM service_accounts sa
		WHERE p.service_account_id = sa.id AND sa.client_id IN ('trustage', 'service-redirect')`)
	s.Require().NoError(err)
}
