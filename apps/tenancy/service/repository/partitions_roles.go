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
	// onHoldersRead, when set (tests only), runs right after RetireGrants
	// first reads a role's holders, before it locks them.
	onHoldersRead func()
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

// errHoldersChanged rolls back a RetireGrants attempt that found a holder it
// had not locked; the next attempt locks the full set in id order.
var errHoldersChanged = errors.New("partition role holders changed")

func (pr *partitionRoleRepository) RetireGrants(
	ctx context.Context, partitionRoleID string, retireRole bool,
) ([]*models.Access, error) {
	for attempt := 0; attempt <= maxMergeLockPasses; attempt++ {
		holders, err := pr.retireGrantsOnce(ctx, partitionRoleID, retireRole, attempt == 0)
		if !errors.Is(err, errHoldersChanged) {
			return holders, err
		}
	}
	return nil, fmt.Errorf("grants of partition role %s kept changing", partitionRoleID)
}

// retireGrantsOnce reads the role's holders, bumps their roles_version one at
// a time in id order (the order every role write locks accesses in), and
// reads the grants again under those locks. A holder that appeared in
// between was not locked: appending it would bump it out of order, so the
// attempt rolls back (errHoldersChanged) and the caller starts again with the
// full set.
func (pr *partitionRoleRepository) retireGrantsOnce(
	ctx context.Context, partitionRoleID string, retireRole, first bool,
) ([]*models.Access, error) {
	var holders []*models.Access
	err := pr.Pool().DB(ctx, false).Transaction(func(tx *gorm.DB) error {
		rows, err := loadMergeRows(tx, []string{partitionRoleID})
		if err != nil {
			return err
		}
		if first && pr.onHoldersRead != nil {
			pr.onHoldersRead()
		}
		accessIDs := holderIDs(rows)
		for _, accessID := range accessIDs {
			if err = bumpRolesVersion(tx, []string{accessID}); err != nil {
				return err
			}
		}
		rows, err = loadMergeRows(tx, []string{partitionRoleID})
		if err != nil {
			return err
		}
		for _, accessID := range holderIDs(rows) {
			if !slices.Contains(accessIDs, accessID) {
				return errHoldersChanged
			}
		}

		ids := make([]string, 0, len(rows))
		for _, row := range rows {
			ids = append(ids, row.ID)
		}
		if err = retireRows(tx, "access_roles", ids); err != nil {
			return err
		}
		if retireRole {
			if err = retireRows(tx, "partition_roles", []string{partitionRoleID}); err != nil {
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

// holderIDs lists, sorted and once each, the accesses of the rows.
func holderIDs(rows []mergeRow) []string {
	ids := make([]string, 0, len(rows))
	for _, row := range rows {
		if !slices.Contains(ids, row.AccessID) {
			ids = append(ids, row.AccessID)
		}
	}
	slices.Sort(ids)
	return ids
}

func NewPartitionRoleRepository(ctx context.Context, dbPool pool.Pool, workMan workerpool.Manager) PartitionRoleRepository {
	return &partitionRoleRepository{
		BaseRepository: datastore.NewBaseRepository[*models.PartitionRole](
			ctx, dbPool, workMan, func() *models.PartitionRole { return &models.PartitionRole{} },
		),
	}
}
