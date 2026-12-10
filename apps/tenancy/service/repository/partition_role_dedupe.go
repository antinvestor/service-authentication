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
	"time"

	"github.com/antinvestor/service-authentication/apps/tenancy/service/models"
	"github.com/pitabwire/util"
	"gorm.io/gorm"
)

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
			return mergePartitionRoles(tx, survivor, losers)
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

func mergePartitionRoles(tx *gorm.DB, survivor string, losers []string) error {
	now := time.Now().UTC()
	if err := tx.Table("access_roles").
		Where("partition_role_id IN ? AND deleted_at IS NULL", losers).
		UpdateColumns(map[string]any{"partition_role_id": survivor, "modified_at": now}).Error; err != nil {
		return err
	}
	// An access that held two of the duplicates now holds the survivor twice.
	var rows []struct {
		ID       string
		AccessID string
	}
	if err := tx.Table("access_roles").Select("id, access_id").
		Where("partition_role_id = ? AND deleted_at IS NULL", survivor).
		Order("access_id, id").Scan(&rows).Error; err != nil {
		return err
	}
	var extra []string
	for i := 1; i < len(rows); i++ {
		if rows[i].AccessID == rows[i-1].AccessID {
			extra = append(extra, rows[i].ID)
		}
	}
	if len(extra) > 0 {
		if err := tx.Table("access_roles").Where("id IN ?", extra).
			UpdateColumns(map[string]any{"deleted_at": now, "modified_at": now}).Error; err != nil {
			return err
		}
	}
	return tx.Table("partition_roles").Where("id IN ?", losers).
		UpdateColumns(map[string]any{"deleted_at": now, "modified_at": now}).Error
}
