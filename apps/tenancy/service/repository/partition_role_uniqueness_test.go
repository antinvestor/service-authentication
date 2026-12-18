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

package repository_test

import (
	"context"
	"slices"
	"sync"
	"testing"

	"github.com/antinvestor/service-authentication/apps/tenancy/service/models"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/repository"
	"github.com/jackc/pgx/v5"
	"github.com/pitabwire/frame/v3/data"
	"github.com/pitabwire/frame/v3/frametests/definition"
	"github.com/pitabwire/util"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
)

// A partition role name is unique among a partition's live roles; creating
// one that exists returns the existing row, also under concurrent creates.
func (s *PartitionRoleRepositoryTestSuite) TestCreateOrGet_ReturnsTheLiveRole() {
	s.WithTestDependancies(s.T(), func(t *testing.T, dep *definition.DependencyOption) {
		ctx, _, deps := s.CreateService(t, dep)
		repo := deps.PartitionRoleRepo
		partitionID := util.IDString()
		newRole := func() *models.PartitionRole {
			return &models.PartitionRole{Name: "moderator", BaseModel: data.BaseModel{PartitionID: partitionID}}
		}

		const writers = 8
		ids := make([]string, writers)
		errs := make([]error, writers)
		var wg sync.WaitGroup
		for i := range writers {
			wg.Add(1)
			go func() {
				defer wg.Done()
				role, err := repo.CreateOrGet(ctx, newRole())
				errs[i] = err
				if err == nil {
					ids[i] = role.GetID()
				}
			}()
		}
		wg.Wait()
		for i := range writers {
			s.Require().NoError(errs[i])
			s.Equal(ids[0], ids[i], "every writer gets the same role")
		}

		roles, err := repo.GetByPartitionAndNames(ctx, partitionID, []string{"moderator"})
		s.Require().NoError(err)
		s.Len(roles, 1)

		s.Require().Error(repo.Create(ctx, newRole()), "a plain duplicate insert is refused by the index")

		// A deleted role frees the name.
		s.Require().NoError(repo.Delete(ctx, ids[0]))
		again, err := repo.CreateOrGet(ctx, newRole())
		s.Require().NoError(err)
		s.NotEqual(ids[0], again.GetID())
	})
}

// DedupePartitionRoles merges live duplicates onto one role per name,
// repointing access roles, and is idempotent.
func (s *PartitionRoleRepositoryTestSuite) TestDedupePartitionRoles() {
	s.WithTestDependancies(s.T(), func(t *testing.T, dep *definition.DependencyOption) {
		ctx, _, deps := s.CreateService(t, dep)
		conn, err := pgx.Connect(ctx, deps.AdminDSN)
		s.Require().NoError(err)
		defer func() { _ = conn.Close(ctx) }()

		// Production before the index: duplicates exist.
		_, err = conn.Exec(ctx, `DROP INDEX `+repository.PartitionRoleNameIndex)
		s.Require().NoError(err)
		partitionID := util.IDString()
		roleIDs := []string{util.IDString(), util.IDString(), util.IDString()}
		accessRoleIDs := []string{util.IDString(), util.IDString(), util.IDString()}
		accessID := util.IDString()
		for i, roleID := range roleIDs {
			_, err = conn.Exec(ctx, `INSERT INTO partition_roles (id, tenant_id, partition_id, name, version, created_at, modified_at)
				VALUES ($1, 't', $2, 'admin', 1, now(), now())`, roleID, partitionID)
			s.Require().NoError(err)
			_, err = conn.Exec(ctx, `INSERT INTO access_roles (id, tenant_id, partition_id, access_id, partition_role_id, version, created_at, modified_at)
				VALUES ($1, 't', $2, $3, $4, 1, now(), now())`, accessRoleIDs[i], partitionID, accessID, roleID)
			s.Require().NoError(err)
		}
		other := util.IDString()
		_, err = conn.Exec(ctx, `INSERT INTO partition_roles (id, tenant_id, partition_id, name, version, created_at, modified_at)
			VALUES ($1, 't', $2, 'member', 1, now(), now())`, other, partitionID)
		s.Require().NoError(err)

		db, err := gorm.Open(postgres.Open(deps.AdminDSN), &gorm.Config{})
		s.Require().NoError(err)
		merged, err := repository.DedupePartitionRoles(context.Background(), db)
		s.Require().NoError(err)
		s.Equal(2, merged)

		var live []string
		s.Require().NoError(db.Table("partition_roles").Where("partition_id = ? AND deleted_at IS NULL", partitionID).
			Order("id").Pluck("id", &live).Error)
		s.ElementsMatch([]string{roleIDs[0], other}, live, "the oldest admin survives, member untouched")

		var pointed []string
		s.Require().NoError(db.Table("access_roles").Where("access_id = ? AND deleted_at IS NULL", accessID).
			Pluck("partition_role_id", &pointed).Error)
		s.Equal([]string{roleIDs[0]}, pointed, "access roles repointed to the survivor, duplicates retired")

		merged, err = repository.DedupePartitionRoles(context.Background(), db)
		s.Require().NoError(err)
		s.Zero(merged, "a re-run changes nothing")

		// The unique index can now be created.
		s.Require().NoError(db.Migrator().CreateIndex(&models.PartitionRole{}, repository.PartitionRoleNameIndex))
	})
}

// DedupeAccessRoles retires all but the oldest live row of each
// (access, partition role) pair, is idempotent, and lets the unique index be
// built; AddRole then returns the live row instead of inserting another.
func (s *PartitionRoleRepositoryTestSuite) TestDedupeAccessRoles() {
	s.WithTestDependancies(s.T(), func(t *testing.T, dep *definition.DependencyOption) {
		ctx, _, deps := s.CreateService(t, dep)
		conn, err := pgx.Connect(ctx, deps.AdminDSN)
		s.Require().NoError(err)
		defer func() { _ = conn.Close(ctx) }()

		_, err = conn.Exec(ctx, `DROP INDEX `+repository.AccessRoleIndex)
		s.Require().NoError(err)
		accessID, roleID, otherRoleID := util.IDString(), util.IDString(), util.IDString()
		rowIDs := []string{util.IDString(), util.IDString(), util.IDString()}
		for _, rowID := range rowIDs {
			_, err = conn.Exec(ctx, `INSERT INTO access_roles (id, tenant_id, partition_id, access_id, partition_role_id, version, created_at, modified_at)
				VALUES ($1, 't', 'p', $2, $3, 1, now(), now())`, rowID, accessID, roleID)
			s.Require().NoError(err)
		}
		other := util.IDString()
		_, err = conn.Exec(ctx, `INSERT INTO access_roles (id, tenant_id, partition_id, access_id, partition_role_id, version, created_at, modified_at)
			VALUES ($1, 't', 'p', $2, $3, 1, now(), now())`, other, accessID, otherRoleID)
		s.Require().NoError(err)

		db, err := gorm.Open(postgres.Open(deps.AdminDSN), &gorm.Config{})
		s.Require().NoError(err)
		retired, err := repository.DedupeAccessRoles(context.Background(), db)
		s.Require().NoError(err)
		s.Equal(2, retired)

		var live []string
		s.Require().NoError(db.Table("access_roles").Where("access_id = ? AND deleted_at IS NULL", accessID).
			Pluck("id", &live).Error)
		s.ElementsMatch([]string{rowIDs[0], other}, live, "the oldest row of the pair survives, other roles untouched")

		retired, err = repository.DedupeAccessRoles(context.Background(), db)
		s.Require().NoError(err)
		s.Zero(retired, "a re-run changes nothing")

		s.Require().NoError(db.Migrator().CreateIndex(&models.AccessRole{}, repository.AccessRoleIndex))
		_, err = conn.Exec(ctx, `INSERT INTO access_roles (id, tenant_id, partition_id, access_id, partition_role_id, version, created_at, modified_at)
			VALUES ($1, 't', 'p', $2, $3, 1, now(), now())`, util.IDString(), accessID, roleID)
		s.Require().Error(err, "the index refuses a second live row of the pair")
	})
}

// The partition-role merge repoints the access roles of an access that held
// only losers, keeps one row per access across several accesses, and bumps
// roles_version for every access it touched (so a concurrent role write by a
// still-running old pod serialises behind it).
func (s *PartitionRoleRepositoryTestSuite) TestDedupePartitionRoles_LoserOnlyAndManyAccesses() {
	s.WithTestDependancies(s.T(), func(t *testing.T, dep *definition.DependencyOption) {
		ctx, _, deps := s.CreateService(t, dep)
		conn, err := pgx.Connect(ctx, deps.AdminDSN)
		s.Require().NoError(err)
		defer func() { _ = conn.Close(ctx) }()

		_, err = conn.Exec(ctx, `DROP INDEX `+repository.PartitionRoleNameIndex)
		s.Require().NoError(err)
		partitionID := util.IDString()
		survivor, loserA, loserB := util.IDString(), util.IDString(), util.IDString()
		for _, roleID := range []string{survivor, loserA, loserB} {
			_, err = conn.Exec(ctx, `INSERT INTO partition_roles (id, tenant_id, partition_id, name, version, created_at, modified_at)
				VALUES ($1, 't', $2, 'admin', 1, now(), now())`, roleID, partitionID)
			s.Require().NoError(err)
		}
		// onlyLosers holds loserA and loserB; holdsSurvivor holds survivor and
		// loserA; untouched holds none of them.
		onlyLosers, holdsSurvivor, untouched := util.IDString(), util.IDString(), util.IDString()
		for _, accessID := range []string{onlyLosers, holdsSurvivor, untouched} {
			_, err = conn.Exec(ctx, `INSERT INTO accesses (id, tenant_id, partition_id, profile_id, version, roles_version, created_at, modified_at)
				VALUES ($1, 't', $2, $3, 1, 0, now(), now())`, accessID, partitionID, util.IDString())
			s.Require().NoError(err)
		}
		addRow := func(accessID, roleID string) string {
			id := util.IDString()
			_, insertErr := conn.Exec(ctx, `INSERT INTO access_roles (id, tenant_id, partition_id, access_id, partition_role_id, version, created_at, modified_at)
				VALUES ($1, 't', $2, $3, $4, 1, now(), now())`, id, partitionID, accessID, roleID)
			s.Require().NoError(insertErr)
			return id
		}
		loserOnlyFirst := addRow(onlyLosers, loserA)
		addRow(onlyLosers, loserB)
		survivorRow := addRow(holdsSurvivor, survivor)
		addRow(holdsSurvivor, loserA)

		db, err := gorm.Open(postgres.Open(deps.AdminDSN), &gorm.Config{})
		s.Require().NoError(err)
		merged, err := repository.DedupePartitionRoles(context.Background(), db)
		s.Require().NoError(err)
		s.Equal(2, merged)

		liveRows := func(accessID string) map[string]string {
			var rows []struct {
				ID              string
				PartitionRoleID string
			}
			s.Require().NoError(db.Table("access_roles").Select("id, partition_role_id").
				Where("access_id = ? AND deleted_at IS NULL", accessID).Scan(&rows).Error)
			out := map[string]string{}
			for _, row := range rows {
				out[row.ID] = row.PartitionRoleID
			}
			return out
		}
		s.Equal(map[string]string{loserOnlyFirst: survivor}, liveRows(onlyLosers),
			"an access that held only losers keeps its oldest row, repointed to the survivor")
		s.Equal(map[string]string{survivorRow: survivor}, liveRows(holdsSurvivor),
			"an access already holding the survivor keeps that row")

		rolesVersion := func(accessID string) int64 {
			var version int64
			s.Require().NoError(db.Table("accesses").Select("roles_version").Where("id = ?", accessID).Scan(&version).Error)
			return version
		}
		s.Equal(int64(1), rolesVersion(onlyLosers))
		s.Equal(int64(1), rolesVersion(holdsSurvivor))
		s.Equal(int64(0), rolesVersion(untouched), "an access the merge did not touch is not bumped")

		s.Require().NoError(db.Migrator().CreateIndex(&models.AccessRole{}, repository.AccessRoleIndex))
		merged, err = repository.DedupePartitionRoles(context.Background(), db)
		s.Require().NoError(err)
		s.Zero(merged, "a re-run changes nothing")
		s.Equal(int64(1), rolesVersion(onlyLosers), "and bumps nothing")
	})
}

// DedupeAccessRoles across several accesses retires only the extra rows and
// bumps roles_version for exactly the accesses it changed.
func (s *PartitionRoleRepositoryTestSuite) TestDedupeAccessRoles_ManyAccesses() {
	s.WithTestDependancies(s.T(), func(t *testing.T, dep *definition.DependencyOption) {
		ctx, _, deps := s.CreateService(t, dep)
		conn, err := pgx.Connect(ctx, deps.AdminDSN)
		s.Require().NoError(err)
		defer func() { _ = conn.Close(ctx) }()

		_, err = conn.Exec(ctx, `DROP INDEX `+repository.AccessRoleIndex)
		s.Require().NoError(err)
		roleID := util.IDString()
		duplicated := []string{util.IDString(), util.IDString()}
		clean := util.IDString()
		for _, accessID := range append(slices.Clone(duplicated), clean) {
			_, err = conn.Exec(ctx, `INSERT INTO accesses (id, tenant_id, partition_id, profile_id, version, roles_version, created_at, modified_at)
				VALUES ($1, 't', 'p', $2, 1, 0, now(), now())`, accessID, util.IDString())
			s.Require().NoError(err)
		}
		insert := func(accessID string) {
			_, insertErr := conn.Exec(ctx, `INSERT INTO access_roles (id, tenant_id, partition_id, access_id, partition_role_id, version, created_at, modified_at)
				VALUES ($1, 't', 'p', $2, $3, 1, now(), now())`, util.IDString(), accessID, roleID)
			s.Require().NoError(insertErr)
		}
		for _, accessID := range duplicated {
			insert(accessID)
			insert(accessID)
			insert(accessID)
		}
		insert(clean)

		db, err := gorm.Open(postgres.Open(deps.AdminDSN), &gorm.Config{})
		s.Require().NoError(err)
		retired, err := repository.DedupeAccessRoles(context.Background(), db)
		s.Require().NoError(err)
		s.Equal(4, retired)

		for _, accessID := range append(slices.Clone(duplicated), clean) {
			var live int64
			s.Require().NoError(db.Table("access_roles").Where("access_id = ? AND deleted_at IS NULL", accessID).Count(&live).Error)
			s.Equal(int64(1), live, accessID)
			var version int64
			s.Require().NoError(db.Table("accesses").Select("roles_version").Where("id = ?", accessID).Scan(&version).Error)
			want := int64(1)
			if accessID == clean {
				want = 0
			}
			s.Equal(want, version, "roles_version of %s", accessID)
		}
	})
}

// A holder that appears after RetireGrants read the role's holders restarts
// the transaction with the full holder set, so every holder's roles_version
// is bumped in id order, the late one included.
func (s *PartitionRoleRepositoryTestSuite) TestRetireGrants_LateHolderRestartsInIDOrder() {
	s.WithTestDependancies(s.T(), func(t *testing.T, dep *definition.DependencyOption) {
		ctx, _, deps := s.CreateService(t, dep)
		conn, err := pgx.Connect(ctx, deps.AdminDSN)
		s.Require().NoError(err)
		defer func() { _ = conn.Close(ctx) }()

		partitionID := util.IDString()
		role := &models.PartitionRole{Name: "reviewer", BaseModel: data.BaseModel{TenantID: "t", PartitionID: partitionID}}
		s.Require().NoError(deps.PartitionRoleRepo.Create(ctx, role))
		// late is created first, so its id sorts before early's.
		late, early := util.IDString(), util.IDString()
		for _, accessID := range []string{late, early} {
			_, err = conn.Exec(ctx, `INSERT INTO accesses (id, tenant_id, partition_id, profile_id, version, roles_version, created_at, modified_at)
				VALUES ($1, 't', $2, $3, 1, 0, now(), now())`, accessID, partitionID, util.IDString())
			s.Require().NoError(err)
		}
		grant := func(accessID string) {
			_, grantErr := conn.Exec(ctx, `INSERT INTO access_roles (id, tenant_id, partition_id, access_id, partition_role_id, version, created_at, modified_at)
				VALUES ($1, 't', $2, $3, $4, 1, now(), now())`, util.IDString(), partitionID, accessID, role.GetID())
			s.Require().NoError(grantErr)
		}
		grant(early)

		logRolesBumps(ctx, s, conn)

		hooked := false
		repository.SetHoldersReadHook(deps.PartitionRoleRepo, func() {
			if !hooked {
				hooked = true
				grant(late) // committed by another writer after the holders were read
			}
		})
		holders, err := deps.PartitionRoleRepo.RetireGrants(ctx, role.GetID(), true)
		s.Require().NoError(err)
		s.True(hooked)

		ids := make([]string, 0, len(holders))
		for _, holder := range holders {
			ids = append(ids, holder.GetID())
		}
		s.Equal([]string{late, early}, ids, "both holders, the late one included")
		var order []string
		s.Require().NoError(conn.QueryRow(ctx,
			`SELECT COALESCE(array_agg(access_id ORDER BY seq), '{}') FROM bump_log WHERE access_id = ANY($1)`,
			[]string{late, early}).Scan(&order))
		s.Equal([]string{late, early}, order, "the committed bumps ran in id order, once each")
		var live int64
		s.Require().NoError(conn.QueryRow(ctx,
			`SELECT count(*) FROM access_roles WHERE partition_role_id = $1 AND deleted_at IS NULL`, role.GetID()).Scan(&live))
		s.Zero(live, "every grant is retired")
	})
}

// logRolesBumps records the order accesses' roles_version is bumped in.
func logRolesBumps(ctx context.Context, s *PartitionRoleRepositoryTestSuite, conn *pgx.Conn) {
	for _, stmt := range []string{
		`CREATE TABLE bump_log (seq bigserial PRIMARY KEY, access_id text NOT NULL)`,
		`CREATE FUNCTION log_roles_bump() RETURNS trigger LANGUAGE plpgsql AS $$
		 BEGIN INSERT INTO bump_log (access_id) VALUES (NEW.id); RETURN NEW; END $$`,
		`CREATE TRIGGER roles_bump AFTER UPDATE OF roles_version ON accesses
		 FOR EACH ROW EXECUTE FUNCTION log_roles_bump()`,
		`GRANT ALL ON bump_log, bump_log_seq_seq TO PUBLIC`,
	} {
		_, err := conn.Exec(ctx, stmt)
		s.Require().NoError(err)
	}
}

// A holder of a duplicate role that appears after the merge read the holders
// restarts the merge with the full set: roles_version is bumped in id order,
// the late holder included, and its grant is moved to the surviving role.
func (s *PartitionRoleRepositoryTestSuite) TestDedupePartitionRoles_LateHolderRestartsInIDOrder() {
	s.WithTestDependancies(s.T(), func(t *testing.T, dep *definition.DependencyOption) {
		ctx, _, deps := s.CreateService(t, dep)
		conn, err := pgx.Connect(ctx, deps.AdminDSN)
		s.Require().NoError(err)
		defer func() { _ = conn.Close(ctx) }()
		_, err = conn.Exec(ctx, `DROP INDEX `+repository.PartitionRoleNameIndex)
		s.Require().NoError(err)

		partitionID := util.IDString()
		survivor, loser := util.IDString(), util.IDString()
		for _, roleID := range []string{survivor, loser} {
			_, err = conn.Exec(ctx, `INSERT INTO partition_roles (id, tenant_id, partition_id, name, version, created_at, modified_at)
				VALUES ($1, 't', $2, 'admin', 1, now(), now())`, roleID, partitionID)
			s.Require().NoError(err)
		}
		// late is created first, so its id sorts before early's.
		late, early := util.IDString(), util.IDString()
		for _, accessID := range []string{late, early} {
			_, err = conn.Exec(ctx, `INSERT INTO accesses (id, tenant_id, partition_id, profile_id, version, roles_version, created_at, modified_at)
				VALUES ($1, 't', $2, $3, 1, 0, now(), now())`, accessID, partitionID, util.IDString())
			s.Require().NoError(err)
		}
		grant := func(accessID string) {
			_, grantErr := conn.Exec(ctx, `INSERT INTO access_roles (id, tenant_id, partition_id, access_id, partition_role_id, version, created_at, modified_at)
				VALUES ($1, 't', $2, $3, $4, 1, now(), now())`, util.IDString(), partitionID, accessID, loser)
			s.Require().NoError(grantErr)
		}
		grant(early)
		logRolesBumps(ctx, s, conn)

		db, err := gorm.Open(postgres.Open(deps.AdminDSN), &gorm.Config{})
		s.Require().NoError(err)
		// Another writer commits the late grant right after the merge's first
		// read of the holders.
		hooked := false
		s.Require().NoError(db.Callback().Row().After("gorm:row").Register("test:late_holder", func(tx *gorm.DB) {
			if !hooked && tx.Statement.Table == "access_roles" {
				hooked = true
				grant(late)
			}
		}))

		merged, err := repository.DedupePartitionRoles(ctx, db)
		s.Require().NoError(err)
		s.Require().True(hooked)
		s.Equal(1, merged)

		var order, holders []string
		s.Require().NoError(conn.QueryRow(ctx,
			`SELECT COALESCE(array_agg(access_id ORDER BY seq), '{}') FROM bump_log`).Scan(&order))
		s.Equal([]string{late, early}, order, "the committed bumps ran in id order, once each")
		s.Require().NoError(conn.QueryRow(ctx, `SELECT array_agg(access_id ORDER BY access_id) FROM access_roles
			WHERE partition_role_id = $1 AND deleted_at IS NULL`, survivor).Scan(&holders))
		s.Equal([]string{late, early}, holders, "both grants moved to the surviving role")
	})
}
