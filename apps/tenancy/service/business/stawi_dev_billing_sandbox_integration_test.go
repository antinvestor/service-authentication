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
	"github.com/antinvestor/service-authentication/apps/tenancy/service/models"
	"github.com/pitabwire/frame/v3/security"
)

const (
	stawiDevBillingSandboxMigration = "20261204_07_stawi_dev_billing_sandbox.sql"
	stawiDevBillingSandboxClient    = "stawi-dev-billing-sandbox"

	// The stawi.dev production partition (and its tenant), the only one the
	// sandbox payment rails are offered to; dev.stawi.dev holds no grant.
	stawiDevTenant       = "9bsv0s0hijjg02z5lr4g"
	stawiDevPartition    = "d7j42dspf2tfev9jfh40"
	devStawiDevTenant    = "9bsv0s0hijjghdbz96dg"
	devStawiDevPartition = "9bsv0s0hijjb83qksr20"
)

// stawiDevBillingSandboxGrants are the permissions the sandbox tester holds,
// partition_only on the stawi.dev production partition.
var stawiDevBillingSandboxGrants = map[string][]string{
	"service_billing": {
		"catalog_manage", "catalog_view", "component_manage", "invoice_manage", "invoice_view",
		"payment_collect", "plan_manage", "subscription_manage", "subscription_view", "tier_manage",
	},
	"service_checkout": {"checkout_session_create", "checkout_session_view"},
}

// TestStawiDevBillingSandboxAccount checks the seeded sandbox billing tester:
// a root-homed internal private_key_jwt account with the billing and checkout
// audiences only, whose grants are partition_only on the stawi.dev production
// partition. After tenancy's setup reconciliation every granted permission
// passes there and nowhere else (root, dev.stawi.dev, Stawi CV, another
// tenant), and every
// other permission of those namespaces is refused everywhere. A re-run of the
// migration inserts nothing and leaves the access unchanged.
func (s *BusinessTestSuite) TestStawiDevBillingSandboxAccount() {
	ctx := security.SkipTenancyChecksOnClaims(s.SuiteCtx)
	deps := s.SuiteDeps
	auth := s.SuiteSvc.SecurityManager().GetAuthorizer(ctx)
	other := s.createTestPartition(s.createTestTenant("billing-sandbox-tenant").GetID())
	other.ParentID = authz.RootPartitionID
	_, err := deps.PartitionRepo.Update(ctx, other, "parent_id")
	s.Require().NoError(err)
	otherPath := other.TenantID + "/" + other.GetID()

	s.registerPeerNamespaces(ctx)
	reconciler := events.NewAuthzServiceAccountSyncEventHandler(
		deps.ServiceAccountRepo, deps.PartitionRepo, deps.AuthorizationPolicyRepo,
		deps.ServiceNamespaceRepo, deps.AuthContractRepo, s.SuiteSvc.EventsManager(), auth,
	)

	sa, err := deps.ServiceAccountRepo.GetByClientID(ctx, stawiDevBillingSandboxClient)
	s.Require().NoError(err)
	s.Equal("stawi_dev_billing_sandbox", sa.Name)
	s.Equal("internal", sa.Type)
	s.Equal(authz.RootTenantID, sa.TenantID)
	s.Equal(authz.RootPartitionID, sa.PartitionID)
	s.Equal("dc90q2bfukkn3np2h1s0", sa.ProfileID)

	client, err := deps.ClientRepo.GetByClientID(ctx, stawiDevBillingSandboxClient)
	s.Require().NoError(err)
	s.Equal("private_key_jwt", client.TokenEndpointAuthMethod)
	s.Equal(sa.ID, client.ServiceAccountID)
	s.Empty(client.ClientSecret)
	s.Equal([]string{"https://api.stawi.org/billing", "https://api.stawi.org/checkout"},
		s.clientAudiences(ctx, stawiDevBillingSandboxClient))

	s.assertStawiDevBillingSandboxRows(ctx, sa.ID)
	s.reconcileAccounts(ctx, reconciler, []string{stawiDevBillingSandboxClient})
	s.assertStawiDevBillingSandboxAccess(ctx, auth, sa.ID, sa.ProfileID, otherPath)

	// A re-run inserts nothing; the applied policy is re-materialised once and
	// reconciles to the same access.
	s.runMigrations(ctx, []string{stawiDevBillingSandboxMigration})
	s.assertStawiDevBillingSandboxRows(ctx, sa.ID)
	s.Equal([]string{"https://api.stawi.org/billing", "https://api.stawi.org/checkout"},
		s.clientAudiences(ctx, stawiDevBillingSandboxClient))
	s.reconcileAccounts(ctx, reconciler, []string{stawiDevBillingSandboxClient})
	s.assertStawiDevBillingSandboxAccess(ctx, auth, sa.ID, sa.ProfileID, otherPath)
}

// assertStawiDevBillingSandboxRows checks the policy holds exactly the two
// anchored grants and their permissions.
func (s *BusinessTestSuite) assertStawiDevBillingSandboxRows(ctx context.Context, serviceAccountID string) {
	state, err := s.SuiteDeps.AuthorizationPolicyRepo.GetByServiceAccountID(ctx, serviceAccountID)
	s.Require().NoError(err)
	want := map[grantKey][]string{}
	for _, target := range []string{stawiDevPartition} {
		for namespace, permissions := range stawiDevBillingSandboxGrants {
			want[grantKey{namespace, models.AuthorizationScopePartitionOnly, target}] = permissions
		}
	}
	got := map[grantKey][]string{}
	for _, grant := range state.Grants {
		got[grantKey{grant.Namespace, grant.Scope, grant.TargetPartitionID}] = grant.Permissions
	}
	s.Require().Len(got, len(want), "grants: %v", got)
	for key, permissions := range want {
		s.ElementsMatch(permissions, got[key], "%+v", key)
	}
}

func (s *BusinessTestSuite) assertStawiDevBillingSandboxAccess(
	ctx context.Context,
	auth security.Authorizer,
	serviceAccountID, profileID, otherPath string,
) {
	state, err := s.SuiteDeps.AuthorizationPolicyRepo.GetByServiceAccountID(ctx, serviceAccountID)
	s.Require().NoError(err)
	s.Equal(models.AuthorizationPolicyApplied, state.Policy.Status, state.Policy.LastError)
	s.Equal(state.Policy.Generation, state.Policy.AppliedGeneration)

	allowedOn := []string{
		stawiDevTenant + "/" + stawiDevPartition,
	}
	refusedOn := []string{
		devStawiDevTenant + "/" + devStawiDevPartition,
		rootPath,
		otherPath,
		stawiCVTenant + "/" + stawiCVPartition,
		devStawiCVTenant + "/" + devStawiCVPartition,
	}
	for namespace, permissions := range peerNamespacePermissions {
		granted := stawiDevBillingSandboxGrants[namespace]
		for _, permission := range permissions {
			if slices.Contains(granted, permission) {
				for _, path := range allowedOn {
					s.True(s.allowed(ctx, auth, namespace, path, permission, profileID),
						"sandbox tester passes %s/%s on %s", namespace, permission, path)
				}
				for _, path := range refusedOn {
					s.False(s.allowed(ctx, auth, namespace, path, permission, profileID),
						"sandbox tester is refused %s/%s on %s", namespace, permission, path)
				}
				continue
			}
			for _, path := range append(append([]string{}, allowedOn...), refusedOn...) {
				s.False(s.allowed(ctx, auth, namespace, path, permission, profileID),
					"sandbox tester is refused ungranted %s/%s on %s", namespace, permission, path)
			}
		}
	}
	for _, path := range append(append([]string{}, allowedOn...), refusedOn...) {
		for _, permission := range tenancyEscalations {
			s.False(s.allowed(ctx, auth, "service_tenancy", path, permission, profileID),
				"sandbox tester is refused service_tenancy/%s on %s", permission, path)
		}
	}
}
