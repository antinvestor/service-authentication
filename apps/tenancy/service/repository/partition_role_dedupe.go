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

package repository

import (
	"context"
	"fmt"
	"slices"
	"time"

	"github.com/antinvestor/service-authentication/apps/tenancy/service/models"
	"github.com/pitabwire/util"
	"gorm.io/gorm"
)

// AccessRoleIndex is the unique index on an access's live (access, role) rows.
const AccessRoleIndex = "uq_access_roles_access_role"

// PartitionRoleNameIndex is the unique index on a partition's live role names.
const PartitionRoleNameIndex = "uq_partition_roles_partition_name"

// DedupePartitionRoles merges live partition roles that share a partition and
// name, so the unique index can be built. Per group the default role, then the
// oldest, survives; access roles pointing at the others are repointed to it
// (an access then holding the survivor twice keeps its oldest row), and the
// others are soft-deleted. It returns how many roles it retired. Idempotent:
// with no duplicates it changes nothing. Runs on the setup path, before
// AutoMigrate creates the index; a database without the table is skipped.
func DedupePartitionRoles(ctx context.Context, db *gorm.DB) (int, error) {
	db = db.WithContext(ctx)
	if !db.Migrator().HasTable(&models.PartitionRole{}) {
		return 0, nil
	}
	var groups []struct {
		PartitionID string
		Name        string
	}
	err := db.Table("partition_roles").Select("partition_id, name").
		Where("deleted_at IS NULL").Group("partition_id, name").Having("COUNT(*) > 1").
		Scan(&groups).Error
	if err != nil {
		return 0, fmt.Errorf("find duplicate partition roles: %w", err)
	}

	bumpAccesses := db.Migrator().HasColumn(&models.Access{}, "RolesVersion")
	retired := 0
	for _, group := range groups {
		var ids []string
		err = db.Table("partition_roles").
			Where("partition_id = ? AND name = ? AND deleted_at IS NULL", group.PartitionID, group.Name).
			Order("is_default DESC, id").Pluck("id", &ids).Error
		if err != nil {
			return retired, fmt.Errorf("load duplicate partition roles: %w", err)
		}
		if len(ids) < 2 {
			continue
		}
		survivor, losers := ids[0], ids[1:]
		err = db.Transaction(func(tx *gorm.DB) error {
			return mergePartitionRoles(tx, survivor, losers, bumpAccesses)
		})
		if err != nil {
			return retired, fmt.Errorf("merge partition roles onto %s: %w", survivor, err)
		}
		retired += len(losers)
		util.Log(ctx).WithFields(map[string]any{
			"partition_id": group.PartitionID,
			"role":         group.Name,
			"survivor":     survivor,
			"retired":      losers,
		}).Warn("merged duplicate partition roles")
	}
	return retired, nil
}

// maxMergeLockPasses bounds how often the merge re-reads for accesses that
// gained a loser row after it locked the others (a write by a pod still
// serving during the setup Job).
const maxMergeLockPasses = 3

func mergePartitionRoles(tx *gorm.DB, survivor string, losers []string, bumpAccesses bool) error {
	now := time.Now().UTC()
	ids := append([]string{survivor}, losers...)

	// Lock every access holding a loser before touching its rows: bump its
	// roles_version, one access at a time in id order, as the runtime role
	// writes do (access row first). Then read the rows the lock now
	// guards; an access that gained a loser row meanwhile is locked and the
	// rows read again.
	locked := map[string]bool{}
	var rows []mergeRow
	for pass := 0; ; pass++ {
		var err error
		rows, err = loadMergeRows(tx, ids)
		if err != nil {
			return err
		}
		var unlocked []string
		for _, row := range rows {
			if row.PartitionRoleID != survivor && !locked[row.AccessID] && !slices.Contains(unlocked, row.AccessID) {
				unlocked = append(unlocked, row.AccessID)
			}
		}
		if len(unlocked) == 0 || !bumpAccesses {
			break
		}
		if pass == maxMergeLockPasses {
			return fmt.Errorf("access roles of %s kept changing during the merge", survivor)
		}
		slices.Sort(unlocked)
		for _, accessID := range unlocked {
			if err = bumpRolesVersion(tx, []string{accessID}); err != nil {
				return err
			}
			locked[accessID] = true
		}
	}

	// Each access keeps one live row for the survivor: its existing survivor
	// row, else its oldest row for a loser, repointed. Every other row is
	// retired first, so the repoint never collides with the access_roles
	// unique index.
	keeper := map[string]string{}
	for _, row := range rows {
		if row.PartitionRoleID == survivor {
			if _, ok := keeper[row.AccessID]; !ok {
				keeper[row.AccessID] = row.ID
			}
		}
	}
	var retire, repoint []string
	for _, row := range rows {
		if kept, ok := keeper[row.AccessID]; ok {
			if row.ID != kept {
				retire = append(retire, row.ID)
			}
			continue
		}
		keeper[row.AccessID] = row.ID
		repoint = append(repoint, row.ID)
	}
	if err := retireRows(tx, "access_roles", retire); err != nil {
		return err
	}
	if len(repoint) > 0 {
		if err := tx.Table("access_roles").Where("id IN ?", repoint).
			UpdateColumns(map[string]any{"partition_role_id": survivor, "modified_at": now}).Error; err != nil {
			return err
		}
	}
	return tx.Table("partition_roles").Where("id IN ?", losers).
		UpdateColumns(map[string]any{"deleted_at": now, "modified_at": now}).Error
}

type mergeRow struct {
	ID              string
	AccessID        string
	PartitionRoleID string
}

func loadMergeRows(tx *gorm.DB, roleIDs []string) ([]mergeRow, error) {
	var rows []mergeRow
	err := tx.Table("access_roles").Select("id, access_id, partition_role_id").
		Where("partition_role_id IN ? AND deleted_at IS NULL", roleIDs).
		Order("access_id, id").Scan(&rows).Error
	return rows, err
}

// DedupeAccessRoles retires all but the oldest live access_roles row of each
// (access_id, partition_role_id) pair, so the unique index can be built. It
// returns how many rows it retired. Idempotent; runs on the setup path after
// DedupePartitionRoles (which repoints rows) and before AutoMigrate; a
// database without the table is skipped.
func DedupeAccessRoles(ctx context.Context, db *gorm.DB) (int, error) {
	db = db.WithContext(ctx)
	if !db.Migrator().HasTable(&models.AccessRole{}) {
		return 0, nil
	}
	var groups []struct {
		AccessID        string
		PartitionRoleID string
	}
	err := db.Table("access_roles").Select("access_id, partition_role_id").
		Where("deleted_at IS NULL").Group("access_id, partition_role_id").Having("COUNT(*) > 1").
		Scan(&groups).Error
	if err != nil {
		return 0, fmt.Errorf("find duplicate access roles: %w", err)
	}
	// roles_version arrives with the same release's AutoMigrate on an older
	// database; until then no running code reads it, so there is nothing to bump.
	bumpAccesses := db.Migrator().HasColumn(&models.Access{}, "RolesVersion")
	retired := 0
	for _, group := range groups {
		var ids []string
		err = db.Transaction(func(tx *gorm.DB) error {
			// Lock the access first (runtime order), then read the rows the
			// lock guards, then write.
			if bumpAccesses {
				if bumpErr := bumpRolesVersion(tx, []string{group.AccessID}); bumpErr != nil {
					return bumpErr
				}
			}
			if loadErr := tx.Table("access_roles").
				Where("access_id = ? AND partition_role_id = ? AND deleted_at IS NULL", group.AccessID, group.PartitionRoleID).
				Order("id").Pluck("id", &ids).Error; loadErr != nil {
				return loadErr
			}
			if len(ids) < 2 {
				return nil
			}
			return retireRows(tx, "access_roles", ids[1:])
		})
		if err != nil {
			return retired, fmt.Errorf("retire duplicate access roles: %w", err)
		}
		if len(ids) < 2 {
			continue
		}
		retired += len(ids) - 1
		util.Log(ctx).WithFields(map[string]any{
			"access_id":         group.AccessID,
			"partition_role_id": group.PartitionRoleID,
			"survivor":          ids[0],
			"retired":           ids[1:],
		}).Warn("retired duplicate access roles")
	}
	return retired, nil
}
