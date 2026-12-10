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
	"errors"
	"fmt"
	"slices"
	"time"

	commonv1 "buf.build/gen/go/antinvestor/common/protocolbuffers/go/common/v1"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/models"
	"github.com/pitabwire/frame/v3/data"
	"github.com/pitabwire/frame/v3/datastore"
	"github.com/pitabwire/frame/v3/datastore/pool"
	"github.com/pitabwire/frame/v3/workerpool"
	"gorm.io/gorm"
)

type accessRoleRepository struct {
	datastore.BaseRepository[*models.AccessRole]
}

func (ar *accessRoleRepository) GetByAccessID(ctx context.Context, accessID string) ([]*models.AccessRole, error) {
	accessRoles := make([]*models.AccessRole, 0)
	err := ar.Pool().DB(ctx, true).
		Find(&accessRoles, " access_id = ?", accessID).Error

	return accessRoles, err
}

func (ar *accessRoleRepository) RoleNamesByAccessIDs(
	ctx context.Context,
	accessIDs []string,
) (map[string][]string, error) {
	result := make(map[string][]string, len(accessIDs))
	if len(accessIDs) == 0 {
		return result, nil
	}
	var rows []struct {
		AccessID string
		Name     string
	}
	err := ar.Pool().DB(ctx, true).
		Table("access_roles").
		Select("access_roles.access_id, partition_roles.name").
		Joins("JOIN partition_roles ON partition_roles.id = access_roles.partition_role_id AND partition_roles.deleted_at IS NULL").
		Where("access_roles.access_id IN ? AND access_roles.deleted_at IS NULL", accessIDs).
		Order("partition_roles.name").
		Scan(&rows).Error
	if err != nil {
		return nil, err
	}
	for _, row := range rows {
		result[row.AccessID] = append(result[row.AccessID], row.Name)
	}
	return result, nil
}

func (ar *accessRoleRepository) ListByPartitionRoleIncludingDeleted(
	ctx context.Context, partitionRoleID string,
) ([]*models.AccessRole, error) {
	accessRoles := make([]*models.AccessRole, 0)
	err := ar.Pool().DB(ctx, false).Unscoped().
		Where("partition_role_id = ?", partitionRoleID).Order("created_at, id").Find(&accessRoles).Error
	return accessRoles, err
}

func (ar *accessRoleRepository) SoftDeleteByPartitionRole(ctx context.Context, partitionRoleID string) (int64, error) {
	now := time.Now().UTC()
	result := ar.Pool().DB(ctx, false).Table("access_roles").
		Where("partition_role_id = ? AND deleted_at IS NULL", partitionRoleID).
		UpdateColumns(map[string]any{"deleted_at": now, "modified_at": now})
	return result.RowsAffected, result.Error
}

func (ar *accessRoleRepository) CountAccessesWithRole(
	ctx context.Context,
	partitionID, roleName, excludeAccessID string,
) (int64, error) {
	return countAccessesWithRole(ar.Pool().DB(ctx, true), partitionID, roleName, excludeAccessID)
}

// ownerRoleName is authz.RoleOwner (the repository does not import authz).
const ownerRoleName = "owner"

// ErrLastOwner reports that a change would leave a partition without an owner.
var ErrLastOwner = errors.New("a partition must keep at least one owner")

func countAccessesWithRole(db *gorm.DB, partitionID, roleName, excludeAccessID string) (int64, error) {
	var count int64
	err := db.
		Table("accesses").
		Joins("JOIN access_roles ON access_roles.access_id = accesses.id AND access_roles.deleted_at IS NULL").
		Joins("JOIN partition_roles ON partition_roles.id = access_roles.partition_role_id AND partition_roles.deleted_at IS NULL").
		Where("accesses.partition_id = ? AND accesses.deleted_at IS NULL AND accesses.id <> ?", partitionID, excludeAccessID).
		Where("partition_roles.partition_id = ? AND partition_roles.name = ?", partitionID, roleName).
		Where("accesses.state NOT IN ?", []int32{int32(commonv1.STATE_INACTIVE), int32(commonv1.STATE_DELETED)}).
		Distinct("accesses.id").
		Count(&count).Error
	return count, err
}

func (ar *accessRoleRepository) RetireOwnerRoles(
	ctx context.Context,
	partitionID, accessID string,
	accessRoleIDs []string,
) error {
	return ar.Pool().DB(ctx, false).Transaction(func(tx *gorm.DB) error {
		// Every owner removal in the partition writes this row first, so a
		// concurrent one waits here until the other commits; the count below
		// then runs on the primary in a statement that sees that commit.
		bump := tx.Table("partitions").
			Where("id = ? AND deleted_at IS NULL", partitionID).
			UpdateColumn("owners_version", gorm.Expr("owners_version + 1"))
		if bump.Error != nil {
			return bump.Error
		}
		if bump.RowsAffected != 1 {
			return fmt.Errorf("partition %s: %w", partitionID, gorm.ErrRecordNotFound)
		}
		others, err := countAccessesWithRole(tx, partitionID, ownerRoleName, accessID)
		if err != nil {
			return err
		}
		if others == 0 {
			return ErrLastOwner
		}
		now := time.Now().UTC()
		return tx.Table("access_roles").
			Where("id IN ? AND deleted_at IS NULL", accessRoleIDs).
			UpdateColumns(map[string]any{"deleted_at": now, "modified_at": now}).Error
	})
}

func (ar *accessRoleRepository) ReplaceRoles(
	ctx context.Context,
	access *models.Access,
	desired map[string]string,
	guard func(held []string) error,
) ([]string, error) {
	var held []string
	err := ar.Pool().DB(ctx, false).Transaction(func(tx *gorm.DB) error {
		bump := tx.Table("accesses").
			Where("id = ? AND deleted_at IS NULL", access.GetID()).
			UpdateColumn("roles_version", gorm.Expr("roles_version + 1"))
		if bump.Error != nil {
			return bump.Error
		}
		if bump.RowsAffected != 1 {
			return fmt.Errorf("access %s: %w", access.GetID(), gorm.ErrRecordNotFound)
		}

		var rows []struct {
			ID   string
			Name string
		}
		if err := tx.Table("access_roles").
			Select("access_roles.id, partition_roles.name").
			Joins("JOIN partition_roles ON partition_roles.id = access_roles.partition_role_id AND partition_roles.deleted_at IS NULL").
			Where("access_roles.access_id = ? AND access_roles.deleted_at IS NULL", access.GetID()).
			Order("access_roles.id").
			Scan(&rows).Error; err != nil {
			return err
		}
		held = held[:0]
		var drop []string
		kept := map[string]bool{}
		for _, row := range rows {
			if !slices.Contains(held, row.Name) {
				held = append(held, row.Name)
			}
			_, wanted := desired[row.Name]
			if !wanted || kept[row.Name] {
				drop = append(drop, row.ID) // not wanted, or a duplicate row
				continue
			}
			kept[row.Name] = true
		}
		if err := guard(held); err != nil {
			return err
		}

		_, keepOwner := desired[ownerRoleName]
		if slices.Contains(held, ownerRoleName) && !keepOwner {
			if err := tx.Table("partitions").
				Where("id = ? AND deleted_at IS NULL", access.PartitionID).
				UpdateColumn("owners_version", gorm.Expr("owners_version + 1")).Error; err != nil {
				return err
			}
			others, err := countAccessesWithRole(tx, access.PartitionID, ownerRoleName, access.GetID())
			if err != nil {
				return err
			}
			if others == 0 {
				return ErrLastOwner
			}
		}

		now := time.Now().UTC()
		if len(drop) > 0 {
			if err := tx.Table("access_roles").Where("id IN ?", drop).
				UpdateColumns(map[string]any{"deleted_at": now, "modified_at": now}).Error; err != nil {
				return err
			}
		}
		names := make([]string, 0, len(desired))
		for name := range desired {
			names = append(names, name)
		}
		slices.Sort(names)
		for _, name := range names {
			if kept[name] {
				continue
			}
			row := &models.AccessRole{
				AccessID:        access.GetID(),
				PartitionRoleID: desired[name],
				BaseModel:       data.BaseModel{TenantID: access.TenantID, PartitionID: access.PartitionID},
			}
			if err := tx.Create(row).Error; err != nil {
				return fmt.Errorf("add role %s: %w", name, err)
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return held, nil
}

func (ar *accessRoleRepository) CountActiveWithRole(
	ctx context.Context, partitionID, roleName string,
) (int64, error) {
	var count int64
	err := ar.Pool().DB(ctx, true).
		Model(&models.AccessRole{}).
		Joins("JOIN accesses ON accesses.id = access_roles.access_id AND accesses.deleted_at IS NULL").
		Joins("JOIN partition_roles ON partition_roles.id = access_roles.partition_role_id AND partition_roles.deleted_at IS NULL").
		Where("accesses.partition_id = ? AND partition_roles.name = ?", partitionID, roleName).
		Where("accesses.state NOT IN ?", []int32{int32(commonv1.STATE_INACTIVE), int32(commonv1.STATE_DELETED)}).
		Distinct("accesses.id").
		Count(&count).Error
	return count, err
}

func NewAccessRoleRepository(ctx context.Context, dbPool pool.Pool, workMan workerpool.Manager) AccessRoleRepository {
	return &accessRoleRepository{
		BaseRepository: datastore.NewBaseRepository[*models.AccessRole](
			ctx, dbPool, workMan, func() *models.AccessRole { return &models.AccessRole{} },
		),
	}
}
