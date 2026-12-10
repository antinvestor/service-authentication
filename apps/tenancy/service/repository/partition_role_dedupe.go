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

func mergePartitionRoles(tx *gorm.DB, survivor string, losers []string, bumpAccesses bool) error {
	now := time.Now().UTC()
	// Each access keeps one live row for the survivor: its existing survivor
	// row, else its oldest row for a loser, repointed. Every other row is
	// retired first, so the repoint never collides with the access_roles
	// unique index.
	var rows []struct {
		ID              string
		AccessID        string
		PartitionRoleID string
	}
	ids := append([]string{survivor}, losers...)
	if err := tx.Table("access_roles").Select("id, access_id, partition_role_id").
		Where("partition_role_id IN ? AND deleted_at IS NULL", ids).
		Order("access_id, id").Scan(&rows).Error; err != nil {
		return err
	}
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
	if len(retire) > 0 {
		if err := tx.Table("access_roles").Where("id IN ?", retire).
			UpdateColumns(map[string]any{"deleted_at": now, "modified_at": now}).Error; err != nil {
			return err
		}
	}
	if len(repoint) > 0 {
		if err := tx.Table("access_roles").Where("id IN ?", repoint).
			UpdateColumns(map[string]any{"partition_role_id": survivor, "modified_at": now}).Error; err != nil {
			return err
		}
	}
	if bumpAccesses {
		// Every access that held a loser had its rows changed.
		var touched []string
		for _, row := range rows {
			if row.PartitionRoleID != survivor && !slices.Contains(touched, row.AccessID) {
				touched = append(touched, row.AccessID)
			}
		}
		if err := bumpRolesVersion(tx, touched); err != nil {
			return err
		}
	}
	return tx.Table("partition_roles").Where("id IN ?", losers).
		UpdateColumns(map[string]any{"deleted_at": now, "modified_at": now}).Error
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
		err = db.Table("access_roles").
			Where("access_id = ? AND partition_role_id = ? AND deleted_at IS NULL", group.AccessID, group.PartitionRoleID).
			Order("id").Pluck("id", &ids).Error
		if err != nil {
			return retired, fmt.Errorf("load duplicate access roles: %w", err)
		}
		if len(ids) < 2 {
			continue
		}
		err = db.Transaction(func(tx *gorm.DB) error {
			if bumpAccesses {
				if bumpErr := bumpRolesVersion(tx, []string{group.AccessID}); bumpErr != nil {
					return bumpErr
				}
			}
			return retireRows(tx, "access_roles", ids[1:])
		})
		if err != nil {
			return retired, fmt.Errorf("retire duplicate access roles: %w", err)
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
