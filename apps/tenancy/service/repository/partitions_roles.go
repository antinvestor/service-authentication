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
	"strings"

	"github.com/antinvestor/service-authentication/apps/tenancy/service/models"
	"github.com/pitabwire/frame/v3/datastore"
	"github.com/pitabwire/frame/v3/datastore/pool"
	"github.com/pitabwire/frame/v3/workerpool"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

type partitionRoleRepository struct {
	datastore.BaseRepository[*models.PartitionRole]
}

func (pr *partitionRoleRepository) GetByPartitionID(ctx context.Context, partitionID string) ([]*models.PartitionRole, error) {
	partitionRoles := make([]*models.PartitionRole, 0)
	err := pr.Pool().DB(ctx, true).Find(&partitionRoles, "partition_id = ?", partitionID).Error
	return partitionRoles, err
}

func (pr *partitionRoleRepository) GetDefaultByPartitionID(ctx context.Context, partitionID string) ([]*models.PartitionRole, error) {
	partitionRoles := make([]*models.PartitionRole, 0)
	err := pr.Pool().DB(ctx, true).Find(&partitionRoles, "partition_id = ? AND is_default = ?", partitionID, true).Error
	return partitionRoles, err
}

func (pr *partitionRoleRepository) GetRolesByID(ctx context.Context, idList ...string) ([]*models.PartitionRole, error) {
	partitionRoles := make([]*models.PartitionRole, 0)
	err := pr.Pool().DB(ctx, true).Find(&partitionRoles, "id IN ?", idList).Error
	return partitionRoles, err
}

func (pr *partitionRoleRepository) GetByPartitionAndNames(ctx context.Context, partitionID string, names []string) ([]*models.PartitionRole, error) {
	partitionRoles := make([]*models.PartitionRole, 0)
	err := pr.Pool().DB(ctx, true).Find(&partitionRoles, "partition_id = ? AND name IN ?", partitionID, names).Error
	return partitionRoles, err
}

func (pr *partitionRoleRepository) ListByNormalisedNames(
	ctx context.Context, names []string, prefix string,
) ([]*models.PartitionRole, error) {
	partitionRoles := make([]*models.PartitionRole, 0)
	query := pr.Pool().DB(ctx, false).Where("LOWER(TRIM(name)) IN ?", names)
	if prefix != "" {
		query = query.Or("LOWER(TRIM(name)) LIKE ?", escapeLike(prefix)+"%")
	}
	err := query.Order("created_at, id").Find(&partitionRoles).Error
	return partitionRoles, err
}

// escapeLike escapes the LIKE wildcards in value.
func escapeLike(value string) string {
	return strings.NewReplacer(`\`, `\\`, "%", `\%`, "_", `\_`).Replace(value)
}

func (pr *partitionRoleRepository) CreateOrGet(
	ctx context.Context, role *models.PartitionRole,
) (*models.PartitionRole, error) {
	result := pr.Pool().DB(ctx, false).Clauses(clause.OnConflict{DoNothing: true}).Create(role)
	if result.Error != nil {
		return nil, result.Error
	}
	if result.RowsAffected == 1 {
		return role, nil
	}
	existing := &models.PartitionRole{}
	err := pr.Pool().DB(ctx, false).
		First(existing, "partition_id = ? AND name = ?", role.PartitionID, role.Name).Error
	if err != nil {
		return nil, err
	}
	return existing, nil
}

func (pr *partitionRoleRepository) RetireGrants(
	ctx context.Context, partitionRoleID string, retireRole bool,
) ([]*models.Access, error) {
	var holders []*models.Access
	err := pr.Pool().DB(ctx, false).Transaction(func(tx *gorm.DB) error {
		locked := map[string]bool{}
		var rows []mergeRow
		for pass := 0; ; pass++ {
			var err error
			rows, err = loadMergeRows(tx, []string{partitionRoleID})
			if err != nil {
				return err
			}
			var unlocked []string
			for _, row := range rows {
				if !locked[row.AccessID] && !slices.Contains(unlocked, row.AccessID) {
					unlocked = append(unlocked, row.AccessID)
				}
			}
			if len(unlocked) == 0 {
				break
			}
			if pass == maxMergeLockPasses {
				return fmt.Errorf("grants of partition role %s kept changing", partitionRoleID)
			}
			slices.Sort(unlocked)
			for _, accessID := range unlocked {
				if err = bumpRolesVersion(tx, []string{accessID}); err != nil {
					return err
				}
				locked[accessID] = true
			}
		}
		ids := make([]string, 0, len(rows))
		accessIDs := make([]string, 0, len(locked))
		for _, row := range rows {
			ids = append(ids, row.ID)
		}
		for accessID := range locked {
			accessIDs = append(accessIDs, accessID)
		}
		slices.Sort(accessIDs)
		if err := retireRows(tx, "access_roles", ids); err != nil {
			return err
		}
		if retireRole {
			if err := retireRows(tx, "partition_roles", []string{partitionRoleID}); err != nil {
				return err
			}
		}
		if len(accessIDs) == 0 {
			return nil
		}
		return tx.Where("id IN ?", accessIDs).Order("id").Find(&holders).Error
	})
	return holders, err
}

func NewPartitionRoleRepository(ctx context.Context, dbPool pool.Pool, workMan workerpool.Manager) PartitionRoleRepository {
	return &partitionRoleRepository{
		BaseRepository: datastore.NewBaseRepository[*models.PartitionRole](
			ctx, dbPool, workMan, func() *models.PartitionRole { return &models.PartitionRole{} },
		),
	}
}
