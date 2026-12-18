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
	"gorm.io/gorm/clause"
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

func (ar *accessRoleRepository) LiveRoleNames(ctx context.Context, accessID string) ([]string, error) {
	var names []string
	err := ar.Pool().DB(ctx, false).Table("access_roles").
		Joins("JOIN partition_roles ON partition_roles.id = access_roles.partition_role_id AND partition_roles.deleted_at IS NULL").
		Where("access_roles.access_id = ? AND access_roles.deleted_at IS NULL", accessID).
		Distinct("partition_roles.name").Order("partition_roles.name").
		Pluck("partition_roles.name", &names).Error
	return names, err
}

func (ar *accessRoleRepository) RoleNamesIncludingRemoved(ctx context.Context, accessID string) ([]string, error) {
	var names []string
	err := ar.Pool().DB(ctx, false).Table("access_roles").
		Joins("JOIN partition_roles ON partition_roles.id = access_roles.partition_role_id").
		Where("access_roles.access_id = ?", accessID).
		Distinct("partition_roles.name").Order("partition_roles.name").
		Pluck("partition_roles.name", &names).Error
	return names, err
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

// RoleGuard inspects the role names an access holds, inside the write that
// changes them, and may refuse the change. role is the role being added or
// removed ("" when the whole access goes).
type RoleGuard func(held []string, role string) error

// heldRole is one live access_roles row with its role name.
type heldRole struct {
	ID              string
	PartitionRoleID string
	Name            string
}

// bumpRolesVersion bumps roles_version of the given accesses, so a role
// write that started before (by a pod still serving the old code during a
// setup Job, say) and one after are ordered around this change.
func bumpRolesVersion(tx *gorm.DB, accessIDs []string) error {
	if len(accessIDs) == 0 {
		return nil
	}
	return tx.Table("accesses").Where("id IN ?", accessIDs).
		UpdateColumn("roles_version", gorm.Expr("roles_version + 1")).Error
}

// lockAccessRoles starts a role write on access: it bumps roles_version, so
// concurrent role writes on the access run one after another (the access row
// is written first, before any partition row), and loads the live rows as the
// previous writer left them.
func lockAccessRoles(tx *gorm.DB, accessID string) ([]heldRole, error) {
	bump := tx.Table("accesses").
		Where("id = ? AND deleted_at IS NULL", accessID).
		UpdateColumn("roles_version", gorm.Expr("roles_version + 1"))
	if bump.Error != nil {
		return nil, bump.Error
	}
	if bump.RowsAffected != 1 {
		return nil, fmt.Errorf("access %s: %w", accessID, gorm.ErrRecordNotFound)
	}
	// LEFT JOIN: a row whose partition role was deleted is still the
	// access's (name ""), so removals retire it and replacements drop it.
	var rows []heldRole
	err := tx.Table("access_roles").
		Select("access_roles.id, access_roles.partition_role_id, COALESCE(partition_roles.name, '') AS name").
		Joins("LEFT JOIN partition_roles ON partition_roles.id = access_roles.partition_role_id AND partition_roles.deleted_at IS NULL").
		Where("access_roles.access_id = ? AND access_roles.deleted_at IS NULL", accessID).
		Order("access_roles.id").
		Scan(&rows).Error
	return rows, err
}

func roleNames(rows []heldRole) []string {
	names := make([]string, 0, len(rows))
	for _, row := range rows {
		if row.Name != "" && !slices.Contains(names, row.Name) {
			names = append(names, row.Name)
		}
	}
	return names
}

// guardOwnerLoss runs when access loses owner: it writes the partition's
// owners_version, which serialises owner removals in the partition, then
// counts the other owners on the primary. With none it returns ErrLastOwner.
func guardOwnerLoss(tx *gorm.DB, partitionID, accessID string) error {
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
	return nil
}

func retireRows(tx *gorm.DB, table string, ids []string) error {
	if len(ids) == 0 {
		return nil
	}
	now := time.Now().UTC()
	return tx.Table(table).Where("id IN ? AND deleted_at IS NULL", ids).
		UpdateColumns(map[string]any{"deleted_at": now, "modified_at": now}).Error
}

// insertRole adds the access-role row unless a live one exists (the unique
// index decides) and returns the live row.
func insertRole(tx *gorm.DB, access *models.Access, partitionRoleID string) (*models.AccessRole, bool, error) {
	row := &models.AccessRole{
		AccessID:        access.GetID(),
		PartitionRoleID: partitionRoleID,
		BaseModel:       data.BaseModel{TenantID: access.TenantID, PartitionID: access.PartitionID},
	}
	result := tx.Clauses(clause.OnConflict{DoNothing: true}).Create(row)
	if result.Error != nil {
		return nil, false, result.Error
	}
	if result.RowsAffected == 1 {
		return row, true, nil
	}
	existing := &models.AccessRole{}
	if err := tx.First(existing, "access_id = ? AND partition_role_id = ?", access.GetID(), partitionRoleID).Error; err != nil {
		return nil, false, err
	}
	return existing, false, nil
}

func (ar *accessRoleRepository) AddRole(
	ctx context.Context, access *models.Access, partitionRoleID, roleName string, guard RoleGuard,
) (*models.AccessRole, bool, error) {
	var row *models.AccessRole
	created := false
	err := ar.Pool().DB(ctx, false).Transaction(func(tx *gorm.DB) error {
		rows, err := lockAccessRoles(tx, access.GetID())
		if err != nil {
			return err
		}
		if guard != nil {
			if err = guard(roleNames(rows), roleName); err != nil {
				return err
			}
		}
		// Already held: the rows read after the bump are current, so this
		// holds without relying on the unique index.
		if idx := slices.IndexFunc(rows, func(r heldRole) bool { return r.PartitionRoleID == partitionRoleID }); idx >= 0 {
			row = &models.AccessRole{}
			return tx.First(row, "id = ?", rows[idx].ID).Error
		}
		row, created, err = insertRole(tx, access, partitionRoleID)
		return err
	})
	return row, created, err
}

func (ar *accessRoleRepository) RemoveRole(
	ctx context.Context, access *models.Access, accessRoleID string, guard RoleGuard,
) (string, []string, error) {
	var removed string
	var kept []string
	err := ar.Pool().DB(ctx, false).Transaction(func(tx *gorm.DB) error {
		rows, err := lockAccessRoles(tx, access.GetID())
		if err != nil {
			return err
		}
		idx := slices.IndexFunc(rows, func(row heldRole) bool { return row.ID == accessRoleID })
		if idx < 0 {
			return fmt.Errorf("access role %s: %w", accessRoleID, gorm.ErrRecordNotFound)
		}
		removed = rows[idx].Name
		rest := slices.Delete(slices.Clone(rows), idx, idx+1)
		kept = roleNames(rest)
		if guard != nil {
			if err = guard(roleNames(rows), removed); err != nil {
				return err
			}
		}
		if removed == ownerRoleName && !slices.Contains(kept, ownerRoleName) {
			if err = guardOwnerLoss(tx, access.PartitionID, access.GetID()); err != nil {
				return err
			}
		}
		return retireRows(tx, "access_roles", []string{accessRoleID})
	})
	return removed, kept, err
}

func (ar *accessRoleRepository) RemoveAccess(
	ctx context.Context, access *models.Access, guard RoleGuard,
) ([]string, error) {
	var held []string
	err := ar.Pool().DB(ctx, false).Transaction(func(tx *gorm.DB) error {
		rows, err := lockAccessRoles(tx, access.GetID())
		if err != nil {
			return err
		}
		held = roleNames(rows)
		if guard != nil {
			if err = guard(held, ""); err != nil {
				return err
			}
		}
		if slices.Contains(held, ownerRoleName) {
			if err = guardOwnerLoss(tx, access.PartitionID, access.GetID()); err != nil {
				return err
			}
		}
		ids := make([]string, 0, len(rows))
		for _, row := range rows {
			ids = append(ids, row.ID)
		}
		if err = retireRows(tx, "access_roles", ids); err != nil {
			return err
		}
		return retireRows(tx, "accesses", []string{access.GetID()})
	})
	return held, err
}

func (ar *accessRoleRepository) ReplaceRoles(
	ctx context.Context,
	access *models.Access,
	desired map[string]string,
	guard func(held []string) error,
) error {
	return ar.Pool().DB(ctx, false).Transaction(func(tx *gorm.DB) error {
		rows, err := lockAccessRoles(tx, access.GetID())
		if err != nil {
			return err
		}
		held := roleNames(rows)
		var drop []string
		kept := map[string]bool{}
		for _, row := range rows {
			_, wanted := desired[row.Name]
			if !wanted || kept[row.Name] {
				drop = append(drop, row.ID) // not wanted, or a duplicate row
				continue
			}
			kept[row.Name] = true
		}
		if err = guard(held); err != nil {
			return err
		}
		_, keepOwner := desired[ownerRoleName]
		if slices.Contains(held, ownerRoleName) && !keepOwner {
			if err = guardOwnerLoss(tx, access.PartitionID, access.GetID()); err != nil {
				return err
			}
		}
		if err = retireRows(tx, "access_roles", drop); err != nil {
			return err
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
			if _, _, err = insertRole(tx, access, desired[name]); err != nil {
				return fmt.Errorf("add role %s: %w", name, err)
			}
		}
		return nil
	})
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
