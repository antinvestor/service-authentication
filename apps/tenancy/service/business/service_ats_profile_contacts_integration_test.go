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

const (
	atsProfileContactsMigration = "20261210_02_service_ats_profile_contacts.sql"
	atsClientID                 = "service-ats"
)

// atsProfileContactsRowIDs are the rows 20261210_02 inserts.
var atsProfileContactsRowIDs = struct {
	grants, permissions []string
}{
	grants:      []string{"dcd4g9rfukkpsio67u50"},
	permissions: []string{"dcd4g9rfukkpsio67u5g", "dcd4g9rfukkpsio67u60"},
}

// atsProfilePermissions are the service_profile permissions 20261210_02
// grants service-ats on its home partition (the root): CreateContact and
// GetById.
var atsProfilePermissions = []string{"contact_manage", "profile_view"}

// TestServiceATSProfileContactsGrants starts from production before
// 20261210_02 (service-ats's policy applied, none of its rows present), runs
// it and tenancy's setup reconciliation, and checks that the policy moves to
// exactly one new pending generation, that service-ats then holds
// contact_manage and profile_view on the root and nowhere else (not on
// another tenant's partition, no profile_update), that its client is not
// queued for a Hydra re-sync (it already has the profile audience), and that
// a re-run of the migration and the reconciliation changes nothing.
func (s *BusinessTestSuite) TestServiceATSProfileContactsGrants() {
	ctx := security.SkipTenancyChecksOnClaims(s.SuiteCtx)
	deps := s.SuiteDeps
	auth := s.SuiteSvc.SecurityManager().GetAuthorizer(ctx)
	other := s.createTestPartition(s.createTestTenant("ats-profile-tenant").GetID())
	other.ParentID = authz.RootPartitionID
	_, err := deps.PartitionRepo.Update(ctx, other, "parent_id")
	s.Require().NoError(err)
	otherPath := other.TenantID + "/" + other.GetID()

	s.registerPeerNamespaces(ctx)
	reconciler := events.NewAuthzServiceAccountSyncEventHandler(
		deps.ServiceAccountRepo, deps.PartitionRepo, deps.AuthorizationPolicyRepo,
		deps.ServiceNamespaceRepo, deps.AuthContractRepo, s.SuiteSvc.EventsManager(), auth,
	)
	sa, err := deps.ServiceAccountRepo.GetByClientID(ctx, atsClientID)
	s.Require().NoError(err)
	clients := []string{atsClientID}

	// Production before the change, reconciled: every call is refused.
	s.undoATSProfileContactsMigration(ctx)
	s.reconcileATSAccount(ctx, reconciler)
	s.Contains(s.clientAudiences(ctx, atsClientID), "https://api.stawi.org/profile",
		"service-ats already has the profile audience")
	s.assertATSProfileAccess(ctx, auth, sa.ProfileID, otherPath, false)
	before := s.policyGenerations(ctx, clients)
	s.markClientsSynced(ctx, clients)

	s.runMigrations(ctx, []string{atsProfileContactsMigration})
	s.assertPendingGeneration(ctx, atsClientID, before[atsClientID]+1)
	s.assertATSProfileGrantRows(ctx)
	s.NotNil(s.clientSyncedAt(ctx, atsClientID), "service-ats gains no audience: no Hydra re-sync")

	s.reconcileATSAccount(ctx, reconciler)
	s.assertATSProfileAccess(ctx, auth, sa.ProfileID, otherPath, true)

	// A re-run inserts nothing and bumps no policy.
	generations := s.policyGenerations(ctx, clients)
	s.runMigrations(ctx, []string{atsProfileContactsMigration})
	s.Equal(generations, s.policyGenerations(ctx, clients), "a re-run bumps no policy")
	s.assertATSProfileGrantRows(ctx)
	s.reconcileATSAccount(ctx, reconciler)
	s.Equal(generations, s.policyGenerations(ctx, clients))
	s.assertATSProfileAccess(ctx, auth, sa.ProfileID, otherPath, true)
}

// assertATSProfileAccess checks contact_manage and profile_view pass on the
// root (granted) or are refused there (!granted). Another tenant's partition
// and profile_update are refused either way.
func (s *BusinessTestSuite) assertATSProfileAccess(
	ctx context.Context,
	auth security.Authorizer,
	profileID, otherPath string,
	granted bool,
) {
	for _, permission := range atsProfilePermissions {
		s.Equal(granted, s.allowed(ctx, auth, "service_profile", rootPath, permission, profileID),
			"service-ats service_profile/%s on the root (granted: %t)", permission, granted)
		s.False(s.allowed(ctx, auth, "service_profile", otherPath, permission, profileID),
			"service-ats is refused service_profile/%s on another tenant's partition", permission)
	}
	for _, path := range []string{rootPath, otherPath} {
		s.False(s.allowed(ctx, auth, "service_profile", path, "profile_update", profileID),
			"service-ats is refused service_profile/profile_update on %s", path)
	}
	// The root grant does not widen the Stawi CV partition grants
	// (profile_view only).
	for _, path := range []string{
		"d7gi6lkpf2t67dlsqre0/d7gi6lkpf2t67dlsqreg", "d7gi6lkpf2t67dlsqrh0/d7gi6lkpf2t67dlsqrhg",
	} {
		s.False(s.allowed(ctx, auth, "service_profile", path, "contact_manage", profileID),
			"service-ats is refused service_profile/contact_manage on %s", path)
	}
}

// assertATSProfileGrantRows checks service-ats's service_profile grants: the
// new home-anchored one carries exactly the two permissions, and the
// Stawi CV partition grants of 20261129_04 are untouched.
func (s *BusinessTestSuite) assertATSProfileGrantRows(ctx context.Context) {
	sa, err := s.SuiteDeps.ServiceAccountRepo.GetByClientID(ctx, atsClientID)
	s.Require().NoError(err)
	state, err := s.SuiteDeps.AuthorizationPolicyRepo.GetByServiceAccountID(ctx, sa.ID)
	s.Require().NoError(err)

	want := map[grantKey][]string{
		{"service_profile", models.AuthorizationScopePartitionOnly, ""}:                     atsProfilePermissions,
		{"service_profile", models.AuthorizationScopePartitionOnly, "d7gi6lkpf2t67dlsqreg"}: {"profile_view"},
		{"service_profile", models.AuthorizationScopePartitionOnly, "d7gi6lkpf2t67dlsqrhg"}: {"profile_view"},
	}
	got := map[grantKey][]string{}
	for _, grant := range state.Grants {
		if grant.Namespace != "service_profile" {
			continue
		}
		got[grantKey{grant.Namespace, grant.Scope, grant.TargetPartitionID}] = grant.Permissions
	}
	s.Require().Len(got, len(want), "service-ats service_profile grants: %v", got)
	for key, permissions := range want {
		s.ElementsMatch(permissions, got[key], "%+v", key)
	}
}

// undoATSProfileContactsMigration removes the rows 20261210_02 inserted with
// the suite and leaves the policy pending a new generation, so the next
// reconciliation withdraws any tuple an earlier run applied and leaves the
// policy as production holds it before the migration.
func (s *BusinessTestSuite) undoATSProfileContactsMigration(ctx context.Context) {
	conn, err := pgx.Connect(ctx, s.SuiteDeps.AdminDSN)
	s.Require().NoError(err)
	defer func() { _ = conn.Close(ctx) }()

	ids := atsProfileContactsRowIDs
	_, err = conn.Exec(ctx, `DELETE FROM service_account_authorization_permissions WHERE id = ANY($1)`, ids.permissions)
	s.Require().NoError(err)
	_, err = conn.Exec(ctx, `DELETE FROM service_account_authorization_grants WHERE id = ANY($1)`, ids.grants)
	s.Require().NoError(err)
	_, err = conn.Exec(ctx, `UPDATE service_account_authorization_policies p
		SET generation = CASE WHEN p.applied_generation >= p.generation THEN p.generation + 1 ELSE p.generation END,
		    status = 'pending'
		FROM service_accounts sa
		WHERE p.service_account_id = sa.id AND sa.client_id = $1`, atsClientID)
	s.Require().NoError(err)
}

// reconcileATSAccount applies service-ats's pending policy. It also holds
// grants in namespaces, and permissions, this suite never registers
// (service_ats, service_calendar, notification template_view and others);
// those stay pending, as in production until their manifests register,
// while its service_profile grant must resolve.
func (s *BusinessTestSuite) reconcileATSAccount(ctx context.Context, reconciler *events.AuthzServiceAccountSyncEvent) {
	sa, err := s.SuiteDeps.ServiceAccountRepo.GetByClientID(ctx, atsClientID)
	s.Require().NoError(err)
	state, err := s.SuiteDeps.AuthorizationPolicyRepo.GetByServiceAccountID(ctx, sa.ID)
	s.Require().NoError(err)
	payload := map[string]any{
		"id":         sa.ID,
		"generation": float64(state.Policy.Generation),
		"reason":     "startup_reconciliation",
	}
	if execErr := reconciler.Execute(ctx, &payload); execErr != nil {
		s.Contains(execErr.Error(), "invalid authorization policy grant",
			"only grants in unregistered namespaces may stay pending")
		s.NotContains(execErr.Error(), "service_profile", "its service_profile grants resolve")
	}
}
