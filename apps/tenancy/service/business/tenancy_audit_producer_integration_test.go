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

const tenancyAuditMigration = "20261210_04_tenancy_audit_producer.sql"

// TestTenancyAuditProducerGrant starts from production before 20261210_04,
// runs it and checks the tenancy account gains the audit audience and
// service_audit audit_create (and nothing more), its policy moves to one new
// pending generation, its client is re-synced, and a re-run changes nothing.
func (s *BusinessTestSuite) TestTenancyAuditProducerGrant() {
	ctx := security.SkipTenancyChecksOnClaims(s.SuiteCtx)
	clients := []string{"service-tenancy"}
	s.undoTenancyAuditMigration(ctx)
	s.NotContains(s.clientAudiences(ctx, "service-tenancy"), "https://api.stawi.org/audit")
	s.Empty(s.tenancyAuditPermissions(ctx))
	before := s.policyGenerations(ctx, clients)
	s.markClientsSynced(ctx, clients)

	s.runMigrations(ctx, []string{tenancyAuditMigration})
	s.Contains(s.clientAudiences(ctx, "service-tenancy"), "https://api.stawi.org/audit")
	s.Equal([]string{"audit_create"}, s.tenancyAuditPermissions(ctx))
	s.assertPendingGeneration(ctx, "service-tenancy", before["service-tenancy"]+1)
	s.Nil(s.clientSyncedAt(ctx, "service-tenancy"), "the client is re-synced for the new audience")

	generations := s.policyGenerations(ctx, clients)
	s.runMigrations(ctx, []string{tenancyAuditMigration})
	s.Equal(generations, s.policyGenerations(ctx, clients), "a re-run bumps no policy")
	s.Equal([]string{"audit_create"}, s.tenancyAuditPermissions(ctx), "a re-run inserts nothing")
}

// TestTenancyAuditProducerGrant_ReusesAnExistingGrant: when the tenancy
// policy already has a root partition_tree service_audit grant under another
// id, the migration still runs and attaches audit_create to that grant.
func (s *BusinessTestSuite) TestTenancyAuditProducerGrant_ReusesAnExistingGrant() {
	ctx := security.SkipTenancyChecksOnClaims(s.SuiteCtx)
	s.undoTenancyAuditMigration(ctx)
	conn, err := pgx.Connect(ctx, s.SuiteDeps.AdminDSN)
	s.Require().NoError(err)
	defer func() { _ = conn.Close(ctx) }()
	existing := "dcd7existingauditgrnt"
	_, err = conn.Exec(ctx, `INSERT INTO service_account_authorization_grants
		(id, tenant_id, partition_id, policy_id, namespace, scope, version, created_at, modified_at)
		SELECT $1, 'c2f4j7au6s7f91uqnojg', 'c2f4j7au6s7f91uqnokg', p.id, 'service_audit', 'partition_tree', 1, now(), now()
		FROM service_account_authorization_policies p
		JOIN service_accounts sa ON sa.id = p.service_account_id
		WHERE sa.client_id = 'service-tenancy'`, existing)
	s.Require().NoError(err)
	defer func() {
		_, _ = conn.Exec(ctx, `DELETE FROM service_account_authorization_permissions WHERE grant_id = $1`, existing)
		_, _ = conn.Exec(ctx, `DELETE FROM service_account_authorization_grants WHERE id = $1`, existing)
		s.runMigrations(ctx, []string{tenancyAuditMigration})
	}()

	s.runMigrations(ctx, []string{tenancyAuditMigration})

	s.Equal([]string{"audit_create"}, s.tenancyAuditPermissions(ctx))
	var grantID string
	s.Require().NoError(conn.QueryRow(ctx,
		`SELECT grant_id FROM service_account_authorization_permissions WHERE id = 'dcd71hrfukktr9eceeag'`).Scan(&grantID))
	s.Equal(existing, grantID, "audit_create joins the existing grant")
}

// tenancyAuditPermissions lists the tenancy account's live service_audit
// permissions.
func (s *BusinessTestSuite) tenancyAuditPermissions(ctx context.Context) []string {
	conn, err := pgx.Connect(ctx, s.SuiteDeps.AdminDSN)
	s.Require().NoError(err)
	defer func() { _ = conn.Close(ctx) }()
	rows, err := conn.Query(ctx, `SELECT perm.permission
		FROM service_account_authorization_permissions perm
		JOIN service_account_authorization_grants g ON g.id = perm.grant_id
		JOIN service_account_authorization_policies p ON p.id = g.policy_id
		JOIN service_accounts sa ON sa.id = p.service_account_id
		WHERE sa.client_id = 'service-tenancy' AND g.namespace = 'service_audit'
		  AND g.scope = 'partition_tree' AND g.target_partition_id = ''
		  AND perm.deleted_at IS NULL AND g.deleted_at IS NULL
		ORDER BY perm.permission`)
	s.Require().NoError(err)
	permissions, err := pgx.CollectRows(rows, pgx.RowTo[string])
	s.Require().NoError(err)
	return permissions
}

// undoTenancyAuditMigration removes the rows 20261210_04 inserted with the
// suite and marks the tenancy policy applied, as production holds it before.
func (s *BusinessTestSuite) undoTenancyAuditMigration(ctx context.Context) {
	conn, err := pgx.Connect(ctx, s.SuiteDeps.AdminDSN)
	s.Require().NoError(err)
	defer func() { _ = conn.Close(ctx) }()
	for _, stmt := range []string{
		`DELETE FROM service_account_authorization_permissions WHERE id = 'dcd71hrfukktr9eceeag'`,
		`DELETE FROM service_account_authorization_grants WHERE id = 'dcd71hrfukktr9eceea0'`,
		`DELETE FROM oauth_client_recipients WHERE id = 'dcd71hrfukktr9ecee9g'`,
		`UPDATE service_account_authorization_policies p SET applied_generation = p.generation, status = 'applied'
		 FROM service_accounts sa WHERE p.service_account_id = sa.id AND sa.client_id = 'service-tenancy'`,
	} {
		_, err = conn.Exec(ctx, stmt)
		s.Require().NoError(err)
	}
}
