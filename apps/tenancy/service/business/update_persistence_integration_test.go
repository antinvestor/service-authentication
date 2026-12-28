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
	"fmt"
	"os"

	tenancyv1 "buf.build/gen/go/antinvestor/tenancy/protocolbuffers/go/tenancy/v1"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/repository"
	"github.com/jackc/pgx/v5"
	"github.com/pitabwire/util"
	"google.golang.org/protobuf/types/known/structpb"
)

// Seeded "Stawi Opportunities" tenant and partition
// (migrations/0001/20260704_01_greenfield_seed.sql).
const (
	seededOpportunitiesTenantID    = "d7gi6lkpf2t67dlsqre0"
	seededOpportunitiesPartitionID = "d7gi6lkpf2t67dlsqreg"
	// Tenant rows are scoped to the platform root that owns them.
	seededRootTenantID    = "c2f4j7au6s7f91uqnojg"
	seededRootPartitionID = "c2f4j7au6s7f91uqnokg"
)

// baseModelTables lists every BaseModel table tenancy migrates. Each must hold
// a non-NULL version: BaseRepository.Update filters "version = ?" and NULL
// never matches, so such a row can never be updated.
var baseModelTables = []string{
	"tenants", "partitions", "partition_roles", "accesses", "access_roles",
	"pages", "clients", "service_accounts", "service_namespaces",
	"oauth_client_recipients",
	"service_account_authorization_policies",
	"service_account_authorization_grants",
	"service_account_authorization_permissions",
	"service_account_applied_tuples",
	"service_account_profile_bindings",
	"service_admin_manifests",
}

func (s *BusinessTestSuite) adminConn() *pgx.Conn {
	conn, err := pgx.Connect(s.SuiteCtx, s.SuiteDeps.AdminDSN)
	s.Require().NoError(err)
	s.T().Cleanup(func() { _ = conn.Close(context.Background()) })
	return conn
}

func (s *BusinessTestSuite) TestMigrations_LeaveNoBaseModelRowWithNullVersion() {
	conn := s.adminConn()

	for _, table := range baseModelTables {
		var nullRows int64
		err := conn.QueryRow(s.SuiteCtx,
			fmt.Sprintf("SELECT count(*) FROM public.%s WHERE version IS NULL", table),
		).Scan(&nullRows)
		s.Require().NoError(err, "table %s", table)
		s.Equal(int64(0), nullRows, "table %s has rows with NULL version; Frame updates can never match them", table)
	}
}

func (s *BusinessTestSuite) TestUpdatePartition_SeededPartitionPersistsSupportEmail() {
	deps := s.SuiteDeps
	actorID := util.IDString()
	ctx := s.WithAuthClaims(s.SuiteCtx, seededOpportunitiesTenantID, seededOpportunitiesPartitionID, actorID)

	before, err := deps.PartitionRepo.GetByID(ctx, seededOpportunitiesPartitionID)
	s.Require().NoError(err)
	originalContacts := before.Properties["support_contacts"]
	s.T().Cleanup(func() {
		restore, _ := structpb.NewStruct(map[string]any{"support_contacts": originalContacts})
		_, _ = deps.PartitionBusiness.UpdatePartition(ctx, &tenancyv1.UpdatePartitionRequest{
			Id: seededOpportunitiesPartitionID, Properties: restore,
		})
	})

	props, err := structpb.NewStruct(map[string]any{
		"support_contacts": map[string]any{"email": "hello@stawi.org"},
	})
	s.Require().NoError(err)

	updated, err := deps.PartitionBusiness.UpdatePartition(ctx, &tenancyv1.UpdatePartitionRequest{
		Id:         seededOpportunitiesPartitionID,
		Properties: props,
	})
	s.Require().NoError(err)
	s.Equal("hello@stawi.org", updated.GetProperties().AsMap()["support_contacts"].(map[string]any)["email"])

	stored, err := deps.PartitionRepo.GetByID(ctx, seededOpportunitiesPartitionID)
	s.Require().NoError(err)
	contacts, ok := stored.Properties["support_contacts"].(map[string]any)
	s.Require().True(ok, "support_contacts must be persisted as an object, got %T", stored.Properties["support_contacts"])
	s.Equal("hello@stawi.org", contacts["email"], "the update must be persisted, not only echoed back")
	s.Equal("Stawi Opportunities", stored.Name, "untouched columns keep their seeded value")
	s.Greater(stored.Version, before.Version, "a successful update advances the stored version")
	s.Equal(actorID, stored.ModifiedBy, "modified_by records the acting profile")
}

func (s *BusinessTestSuite) TestUpdateTenant_SeededTenantPersistsDescription() {
	deps := s.SuiteDeps
	ctx := s.WithAuthClaims(s.SuiteCtx, seededRootTenantID, seededRootPartitionID, util.IDString())

	before, err := deps.TenantRepo.GetByID(ctx, seededOpportunitiesTenantID)
	s.Require().NoError(err)
	s.T().Cleanup(func() {
		_, _ = deps.TenantBusiness.UpdateTenant(ctx, &tenancyv1.UpdateTenantRequest{
			Id: seededOpportunitiesTenantID, Description: before.Description,
		})
	})

	_, err = deps.TenantBusiness.UpdateTenant(ctx, &tenancyv1.UpdateTenantRequest{
		Id:          seededOpportunitiesTenantID,
		Description: "Updated seeded tenant",
	})
	s.Require().NoError(err)

	stored, err := deps.TenantRepo.GetByID(ctx, seededOpportunitiesTenantID)
	s.Require().NoError(err)
	s.Equal("Updated seeded tenant", stored.Description)
}

func (s *BusinessTestSuite) TestUpdateVersioned_StaleVersionReturnsConflict() {
	deps := s.SuiteDeps
	tenant := s.createTestTenant("Stale")
	partition := s.createTestPartition(tenant.GetID())
	ctx := s.WithAuthClaims(s.SuiteCtx, tenant.GetID(), partition.GetID(), util.IDString())

	first, err := deps.PartitionRepo.GetByID(ctx, partition.GetID())
	s.Require().NoError(err)
	stale, err := deps.PartitionRepo.GetByID(ctx, partition.GetID())
	s.Require().NoError(err)

	first.Name = "first writer"
	s.Require().NoError(repository.UpdateVersioned(ctx, deps.PartitionRepo, first, "name"))

	stale.Name = "stale writer"
	err = repository.UpdateVersioned(ctx, deps.PartitionRepo, stale, "name")
	s.Require().ErrorIs(err, repository.ErrUpdateConflict)

	stored, err := deps.PartitionRepo.GetByID(ctx, partition.GetID())
	s.Require().NoError(err)
	s.Equal("first writer", stored.Name, "the stale write must not overwrite the newer one")
	s.Equal(first.Version, stored.Version)
}

func (s *BusinessTestSuite) TestUpdateCallSites_ZeroRowsReturnConflict() {
	deps := s.SuiteDeps
	conn := s.adminConn()

	tenant := s.createTestTenant("ZeroRows")
	partition := s.createTestPartition(tenant.GetID())
	ctx := s.WithAuthClaims(s.SuiteCtx, tenant.GetID(), partition.GetID(), util.IDString())

	role, err := deps.PartitionBusiness.CreatePartitionRole(ctx, &tenancyv1.CreatePartitionRoleRequest{
		PartitionId: partition.GetID(),
		Name:        "zero-rows-role",
	})
	s.Require().NoError(err)

	// A NULL version is what seeds used to write; no update can match it.
	for _, stmt := range []struct{ table, id string }{
		{"tenants", tenant.GetID()},
		{"partitions", partition.GetID()},
		{"partition_roles", role.GetId()},
	} {
		_, err = conn.Exec(s.SuiteCtx,
			fmt.Sprintf("UPDATE public.%s SET version = NULL WHERE id = $1", stmt.table), stmt.id)
		s.Require().NoError(err)
	}

	cases := []struct {
		name string
		run  func() error
	}{
		{"UpdatePartition", func() error {
			_, e := deps.PartitionBusiness.UpdatePartition(ctx, &tenancyv1.UpdatePartitionRequest{
				Id: partition.GetID(), Name: "never persisted",
			})
			return e
		}},
		{"UpdateTenant", func() error {
			tenantCtx := s.WithAuthClaims(s.SuiteCtx, tenant.TenantID, tenant.PartitionID, util.IDString())
			_, e := deps.TenantBusiness.UpdateTenant(tenantCtx, &tenancyv1.UpdateTenantRequest{
				Id: tenant.GetID(), Name: "never persisted",
			})
			return e
		}},
		{"UpdatePartitionRole", func() error {
			_, e := deps.PartitionBusiness.UpdatePartitionRole(ctx, &tenancyv1.UpdatePartitionRoleRequest{
				Id: role.GetId(), Name: "never-persisted",
			})
			return e
		}},
	}
	for _, tc := range cases {
		s.Run(tc.name, func() {
			s.Require().ErrorIs(tc.run(), repository.ErrUpdateConflict,
				"an update that matched no row must not report success")
		})
	}
}

func (s *BusinessTestSuite) TestMigrations_FormstoreMayOnlyUploadToFiles() {
	conn := s.adminConn()

	var audiences int64
	err := conn.QueryRow(s.SuiteCtx, `
		SELECT count(*) FROM oauth_client_recipients r
		JOIN clients c ON c.id = r.client_ref
		WHERE c.client_id = 'operations-formstore' AND r.resource_audience = 'https://api.stawi.org/files'`,
	).Scan(&audiences)
	s.Require().NoError(err)
	s.Equal(int64(1), audiences, "formstore needs the files audience to call UploadContent")

	rows, err := conn.Query(s.SuiteCtx, `
		SELECT p.permission FROM service_account_authorization_permissions p
		JOIN service_account_authorization_grants g ON g.id = p.grant_id
		JOIN service_account_authorization_policies pol ON pol.id = g.policy_id
		JOIN service_accounts sa ON sa.id = pol.service_account_id
		WHERE sa.client_id = 'operations-formstore' AND g.namespace = 'service_file'`)
	s.Require().NoError(err)
	permissions, err := pgx.CollectRows(rows, pgx.RowTo[string])
	s.Require().NoError(err)
	s.Equal([]string{"content_upload"}, permissions, "formstore only uploads; it must not view, manage or delete files")
}

// TestFormstoreFilesMigration_ReusesExistingGrantAndRequeuesPolicy replays
// 20261128_02 against a state where the service_file grant already exists
// under another id: the replay must not abort on the (policy, namespace,
// scope) unique, must attach content_upload to the existing grant, and must
// requeue the policy and the Hydra client sync.
func (s *BusinessTestSuite) TestFormstoreFilesMigration_ReusesExistingGrantAndRequeuesPolicy() {
	ctx := s.SuiteCtx
	sqlFile, err := os.ReadFile("../../migrations/0001/20261128_02_formstore_files_upload.sql")
	s.Require().NoError(err)

	conn := s.adminConn()
	tx, err := conn.Begin(ctx)
	s.Require().NoError(err)
	// Rolled back: the replay is checked inside one transaction so the
	// reconciler cannot move the policy on before the assertions run.
	defer func() { _ = tx.Rollback(context.Background()) }()

	var policyID string
	var generation int64
	s.Require().NoError(tx.QueryRow(ctx, `
		SELECT pol.id, pol.generation FROM service_account_authorization_policies pol
		JOIN service_accounts sa ON sa.id = pol.service_account_id
		WHERE sa.client_id = 'operations-formstore'`).Scan(&policyID, &generation))

	existingGrantID := util.IDString()
	for _, stmt := range []string{
		`DELETE FROM service_account_authorization_permissions WHERE grant_id IN (
			SELECT id FROM service_account_authorization_grants WHERE policy_id = $1 AND namespace = 'service_file')`,
		`DELETE FROM service_account_authorization_grants WHERE policy_id = $1 AND namespace = 'service_file'`,
		`UPDATE service_account_authorization_policies
			SET status = 'failed', retry_count = 3, last_error_code = 'keto_unavailable', last_error = 'boom'
			WHERE id = $1`,
	} {
		_, err = tx.Exec(ctx, stmt, policyID)
		s.Require().NoError(err)
	}
	_, err = tx.Exec(ctx, `INSERT INTO service_account_authorization_grants
		(id, created_at, modified_at, version, tenant_id, partition_id, policy_id, namespace, scope)
		SELECT $1, NOW(), NOW(), 1, tenant_id, partition_id, id, 'service_file', 'partition_tree'
		FROM service_account_authorization_policies WHERE id = $2`, existingGrantID, policyID)
	s.Require().NoError(err)
	_, err = tx.Exec(ctx, `UPDATE clients SET synced_at = NOW() WHERE client_id = 'operations-formstore'`)
	s.Require().NoError(err)

	_, err = tx.Exec(ctx, string(sqlFile))
	s.Require().NoError(err, "the migration must not abort when the grant already exists under another id")

	var status, lastErrorCode string
	var newGeneration, retryCount int64
	s.Require().NoError(tx.QueryRow(ctx, `SELECT generation, status, retry_count, COALESCE(last_error_code, '')
		FROM service_account_authorization_policies WHERE id = $1`, policyID).
		Scan(&newGeneration, &status, &retryCount, &lastErrorCode))
	s.Equal(generation+1, newGeneration, "the policy generation is bumped so the reconciler re-applies it")
	s.Equal("pending", status)
	s.Equal(int64(0), retryCount)
	s.Empty(lastErrorCode)

	var syncedAtCleared bool
	s.Require().NoError(tx.QueryRow(ctx,
		`SELECT synced_at IS NULL FROM clients WHERE client_id = 'operations-formstore'`).Scan(&syncedAtCleared))
	s.True(syncedAtCleared, "the Hydra client is re-synced to pick up the files audience")

	rows, err := tx.Query(ctx, `SELECT g.id, p.permission FROM service_account_authorization_grants g
		JOIN service_account_authorization_permissions p ON p.grant_id = g.id
		WHERE g.policy_id = $1 AND g.namespace = 'service_file'`, policyID)
	s.Require().NoError(err)
	type grantPermission struct {
		GrantID    string
		Permission string
	}
	got, err := pgx.CollectRows(rows, pgx.RowToStructByPos[grantPermission])
	s.Require().NoError(err)
	s.Equal([]grantPermission{{GrantID: existingGrantID, Permission: "content_upload"}}, got)
}

// service_ats sends candidate mail in the opportunities partition: it needs
// service_notification notification_send (and template_view for its boot
// probe), nothing more, plus the matching audience for consented talent.
func (s *BusinessTestSuite) TestMigrations_ServiceATSMaySendNotifications() {
	conn := s.adminConn()

	var audiences int64
	s.Require().NoError(conn.QueryRow(s.SuiteCtx, `
		SELECT count(*) FROM oauth_client_recipients r
		JOIN clients c ON c.id = r.client_ref
		WHERE c.client_id = 'service-ats'
		  AND r.resource_audience IN ('https://api.stawi.org/notification', 'https://api.stawi.org/matching')`,
	).Scan(&audiences))
	s.Equal(int64(2), audiences, "the ATS needs the notification and matching audiences")

	rows, err := conn.Query(s.SuiteCtx, `
		SELECT DISTINCT p.permission FROM service_account_authorization_permissions p
		JOIN service_account_authorization_grants g ON g.id = p.grant_id
		JOIN service_account_authorization_policies pol ON pol.id = g.policy_id
		JOIN service_accounts sa ON sa.id = pol.service_account_id
		WHERE sa.client_id = 'service-ats' AND g.namespace = 'service_notification'
		  AND p.deleted_at IS NULL
		ORDER BY p.permission`)
	s.Require().NoError(err)
	permissions, err := pgx.CollectRows(rows, pgx.RowTo[string])
	s.Require().NoError(err)
	s.Equal([]string{"notification_send", "template_view"}, permissions,
		"the ATS sends mail and reads templates; it must not manage templates or read others' notifications")
}

// Replaying 20261129_03 and then 20261129_04 converges on the same
// notification grants (no duplicate rows, no abort on the natural uniques)
// and requeues the policy each time. 20261129_03 alone would restore its
// platform-root grant, which 20261129_04 removes again.
func (s *BusinessTestSuite) TestServiceATSNotificationMigration_ReplayIsIdempotent() {
	ctx := s.SuiteCtx
	var sqlFiles []string
	for _, name := range []string{"20261129_03_service_ats_notification.sql", "20261129_04_service_ats_workspace_partitions.sql"} {
		sqlFile, err := os.ReadFile("../../migrations/0001/" + name)
		s.Require().NoError(err)
		sqlFiles = append(sqlFiles, string(sqlFile))
	}

	conn := s.adminConn()
	tx, err := conn.Begin(ctx)
	s.Require().NoError(err)
	defer func() { _ = tx.Rollback(context.Background()) }()

	var policyID string
	var generation int64
	s.Require().NoError(tx.QueryRow(ctx, `
		SELECT pol.id, pol.generation FROM service_account_authorization_policies pol
		JOIN service_accounts sa ON sa.id = pol.service_account_id
		WHERE sa.client_id = 'service-ats'`).Scan(&policyID, &generation))

	for _, sqlFile := range sqlFiles {
		_, err = tx.Exec(ctx, sqlFile)
		s.Require().NoError(err, "a replay must not abort")
	}

	var rootGrants, grants, permissions int64
	s.Require().NoError(tx.QueryRow(ctx, `SELECT count(*) FROM service_account_authorization_grants
		WHERE policy_id = $1 AND namespace = 'service_notification' AND target_partition_id = ''`,
		policyID).Scan(&rootGrants))
	s.Zero(rootGrants, "no notification grant stays on the platform root")
	s.Require().NoError(tx.QueryRow(ctx, `SELECT count(*) FROM service_account_authorization_grants
		WHERE policy_id = $1 AND namespace = 'service_notification'`, policyID).Scan(&grants))
	s.Require().NoError(tx.QueryRow(ctx, `SELECT count(*) FROM service_account_authorization_permissions p
		JOIN service_account_authorization_grants g ON g.id = p.grant_id
		WHERE g.policy_id = $1 AND g.namespace = 'service_notification'`, policyID).Scan(&permissions))
	// Container descendants and the user partition, prod and dev.
	s.Equal(int64(4), grants)
	s.Equal(int64(8), permissions)

	var newGeneration int64
	var status string
	s.Require().NoError(tx.QueryRow(ctx, `SELECT generation, status FROM service_account_authorization_policies
		WHERE id = $1`, policyID).Scan(&newGeneration, &status))
	s.Equal(generation+2, newGeneration, "the reconciler re-applies the policy")
	s.Equal("pending", status)
}

// service_ats's grants after its latest migrations: everything it does in the
// Stawi CV tenants is anchored on the Stawi CV Hire container's descendants
// (never the container itself) or the Stawi CV user partition, and nothing
// grants access, roles or permissions. Its root grants are service_profile
// partition_only on its home partition (contacts, the caller's own profile and
// company profiles, 20261210_02 + 20261227_03) and service_file partition_tree
// content_upload (company logos, 20261227_04).
func (s *BusinessTestSuite) TestMigrations_ServiceATSGrantsAreAnchoredInStawiCV() {
	conn := s.adminConn()
	type grantRow struct {
		Namespace   string
		Scope       string
		Target      string
		Permissions string
	}
	const grantsQuery = `
		SELECT g.namespace, g.scope, g.target_partition_id, string_agg(p.permission, ',' ORDER BY p.permission)
		FROM service_account_authorization_grants g
		JOIN service_account_authorization_permissions p ON p.grant_id = g.id AND p.deleted_at IS NULL
		JOIN service_account_authorization_policies pol ON pol.id = g.policy_id
		JOIN service_accounts sa ON sa.id = pol.service_account_id
		WHERE sa.client_id = 'service-ats' AND g.deleted_at IS NULL AND g.namespace <> 'service_ats'
		GROUP BY g.namespace, g.scope, g.target_partition_id
		ORDER BY g.namespace, g.scope, g.target_partition_id`
	const (
		hire       = "dc6fbhjfukkp5dr673hg"
		stawiCV    = "d7gi6lkpf2t67dlsqreg"
		devHire    = "dc6g9mbfukksmegu491g"
		devStawiCV = "d7gi6lkpf2t67dlsqrhg"
		calendar   = "calendar_availability_manage,calendar_booking_manage," +
			"calendar_booking_view,calendar_resource_manage,calendar_resource_view,calendar_slot_view"
	)
	// Sorted by namespace, scope, target (…reg before …rhg, dc6f… before dc6g…).
	want := []grantRow{
		// 20261204_06: invoices for paid posts in the Stawi CV partition.
		{"service_billing", "partition_only", stawiCV, "invoice_manage,payment_collect"},
		{"service_billing", "partition_only", devStawiCV, "invoice_manage,payment_collect"},
		{"service_calendar", "partition_descendants", hire, calendar},
		{"service_calendar", "partition_descendants", devHire, calendar},
		{"service_file", "partition_tree", "", "content_upload"},
		{"service_notification", "partition_descendants", hire, "notification_send,template_view"},
		{"service_notification", "partition_descendants", devHire, "notification_send,template_view"},
		{"service_notification", "partition_only", stawiCV, "notification_send,template_view"},
		{"service_notification", "partition_only", devStawiCV, "notification_send,template_view"},
		{"service_profile", "partition_only", "", "contact_manage,profile_create,profile_update,profile_view"},
		{"service_profile", "partition_only", stawiCV, "profile_view"},
		{"service_profile", "partition_only", devStawiCV, "profile_view"},
		{"service_tenancy", "partition_descendants", hire, "partition_manage"},
		{"service_tenancy", "partition_descendants", devHire, "partition_manage"},
	}
	rows, err := conn.Query(s.SuiteCtx, grantsQuery)
	s.Require().NoError(err)
	got, err := pgx.CollectRows(rows, pgx.RowToStructByPos[grantRow])
	s.Require().NoError(err)
	s.Equal(want, got)

	for container, wantTenant := range map[string]string{
		hire:    "d7gi6lkpf2t67dlsqre0",
		devHire: "d7gi6lkpf2t67dlsqrh0",
	} {
		var tenantID, parentID string
		var allowAutoAccess bool
		s.Require().NoError(conn.QueryRow(s.SuiteCtx,
			`SELECT tenant_id, parent_id, allow_auto_access FROM partitions WHERE id = $1`, container,
		).Scan(&tenantID, &parentID, &allowAutoAccess))
		s.Equal(wantTenant, tenantID, container)
		s.Empty(parentID, "the container inherits no membership")
		s.False(allowAutoAccess, container)

		var members int64
		s.Require().NoError(conn.QueryRow(s.SuiteCtx,
			`SELECT count(*) FROM accesses WHERE partition_id = $1`, container).Scan(&members))
		s.Zero(members, "the container has no members")
	}

	sqlFile, err := os.ReadFile("../../migrations/0001/20261129_04_service_ats_workspace_partitions.sql")
	s.Require().NoError(err)
	tx, err := conn.Begin(s.SuiteCtx)
	s.Require().NoError(err)
	defer func() { _ = tx.Rollback(context.Background()) }()
	_, err = tx.Exec(s.SuiteCtx, string(sqlFile))
	s.Require().NoError(err, "a replay must not abort")
	rows, err = tx.Query(s.SuiteCtx, grantsQuery)
	s.Require().NoError(err)
	got, err = pgx.CollectRows(rows, pgx.RowToStructByPos[grantRow])
	s.Require().NoError(err)
	s.Equal(want, got, "the replay adds nothing")
}
