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

	"github.com/jackc/pgx/v5"
	"github.com/pitabwire/frame/v3/security"
)

const signInContactReclaimMigration = "20261219_01_sign_in_contact_reclaim.sql"

// TestSignInContactReclaimGrant starts from production before 20261219_01,
// runs it and checks the sign-in account gains service_profile
// contact_reclaim on its root grant, its policy moves to one new pending
// generation, and a re-run changes nothing. No other account gains it.
func (s *BusinessTestSuite) TestSignInContactReclaimGrant() {
	ctx := security.SkipTenancyChecksOnClaims(s.SuiteCtx)
	clients := []string{"service-authentication"}
	s.undoSignInContactReclaimMigration(ctx)
	s.NotContains(s.signInProfilePermissions(ctx), "contact_reclaim")
	before := s.policyGenerations(ctx, clients)

	s.runMigrations(ctx, []string{signInContactReclaimMigration})
	s.Contains(s.signInProfilePermissions(ctx), "contact_reclaim")
	s.assertPendingGeneration(ctx, "service-authentication", before["service-authentication"]+1)
	s.Equal([]string{"service-authentication"}, s.permissionHolders(ctx, "contact_reclaim"),
		"only the sign-in service holds contact_reclaim")

	generations := s.policyGenerations(ctx, clients)
	permissions := s.signInProfilePermissions(ctx)
	s.runMigrations(ctx, []string{signInContactReclaimMigration})
	s.Equal(generations, s.policyGenerations(ctx, clients), "a re-run bumps no policy")
	s.Equal(permissions, s.signInProfilePermissions(ctx), "a re-run inserts nothing")
}

// signInProfilePermissions lists the sign-in account's live service_profile
// permissions on its root partition_tree grant.
func (s *BusinessTestSuite) signInProfilePermissions(ctx context.Context) []string {
	conn, err := pgx.Connect(ctx, s.SuiteDeps.AdminDSN)
	s.Require().NoError(err)
	defer func() { _ = conn.Close(ctx) }()
	rows, err := conn.Query(ctx, `SELECT perm.permission
		FROM service_account_authorization_permissions perm
		JOIN service_account_authorization_grants g ON g.id = perm.grant_id
		JOIN service_account_authorization_policies p ON p.id = g.policy_id
		JOIN service_accounts sa ON sa.id = p.service_account_id
		WHERE sa.client_id = 'service-authentication' AND g.namespace = 'service_profile'
		  AND g.scope = 'partition_tree' AND g.target_partition_id = ''
		  AND perm.deleted_at IS NULL AND g.deleted_at IS NULL
		ORDER BY perm.permission`)
	s.Require().NoError(err)
	permissions, err := pgx.CollectRows(rows, pgx.RowTo[string])
	s.Require().NoError(err)
	return permissions
}

// permissionHolders lists the clients of every account holding permission.
func (s *BusinessTestSuite) permissionHolders(ctx context.Context, permission string) []string {
	conn, err := pgx.Connect(ctx, s.SuiteDeps.AdminDSN)
	s.Require().NoError(err)
	defer func() { _ = conn.Close(ctx) }()
	rows, err := conn.Query(ctx, `SELECT DISTINCT sa.client_id
		FROM service_account_authorization_permissions perm
		JOIN service_account_authorization_grants g ON g.id = perm.grant_id
		JOIN service_account_authorization_policies p ON p.id = g.policy_id
		JOIN service_accounts sa ON sa.id = p.service_account_id
		WHERE perm.permission = $1 AND perm.deleted_at IS NULL
		ORDER BY sa.client_id`, permission)
	s.Require().NoError(err)
	holders, err := pgx.CollectRows(rows, pgx.RowTo[string])
	s.Require().NoError(err)
	return holders
}

// undoSignInContactReclaimMigration puts the database back as production
// was before 20261219_01.
func (s *BusinessTestSuite) undoSignInContactReclaimMigration(ctx context.Context) {
	conn, err := pgx.Connect(ctx, s.SuiteDeps.AdminDSN)
	s.Require().NoError(err)
	defer func() { _ = conn.Close(ctx) }()
	for _, stmt := range []string{
		`DELETE FROM service_account_authorization_permissions WHERE id = 'dcirpnrfukknocc146d0'`,
		`UPDATE service_account_authorization_policies p SET applied_generation = p.generation, status = 'applied'
		 FROM service_accounts sa WHERE p.service_account_id = sa.id AND sa.client_id = 'service-authentication'`,
	} {
		_, err = conn.Exec(ctx, stmt)
		s.Require().NoError(err)
	}
}
