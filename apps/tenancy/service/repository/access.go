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

	"github.com/antinvestor/service-authentication/apps/tenancy/service/models"
	"github.com/pitabwire/frame/v3/datastore"
	"github.com/pitabwire/frame/v3/datastore/pool"
	"github.com/pitabwire/frame/v3/workerpool"
	"gorm.io/gorm"
)

type accessRepository struct {
	datastore.BaseRepository[*models.Access]
}

func (ar *accessRepository) GetByPartitionAndProfile(
	ctx context.Context,
	partitionID string,
	profileID string,
) (*models.Access, error) {
	access := &models.Access{}
	err := ar.Pool().DB(ctx, true).First(access, " partition_id = ? AND profile_id = ?", partitionID, profileID).Error
	if err != nil {
		return nil, err
	}

	return access, nil
}

func (ar *accessRepository) GetLiveFromPrimary(
	ctx context.Context, partitionID, profileID string,
) (*models.Access, error) {
	access := &models.Access{}
	if err := ar.Pool().DB(ctx, false).
		First(access, "partition_id = ? AND profile_id = ?", partitionID, profileID).Error; err != nil {
		return nil, err
	}
	return access, nil
}

func (ar *accessRepository) GetIncludingRemoved(ctx context.Context, accessID string) (*models.Access, error) {
	access := &models.Access{}
	if err := ar.Pool().DB(ctx, false).Unscoped().First(access, "id = ?", accessID).Error; err != nil {
		return nil, err
	}
	return access, nil
}

func (ar *accessRepository) ListRemovedWithoutLive(
	ctx context.Context, afterID string, limit int,
) ([]*models.Access, error) {
	db := ar.Pool().DB(ctx, false)
	latestRemoved := db.Unscoped().Model(&models.Access{}).Select("MAX(id)").
		Where("deleted_at IS NOT NULL").Group("partition_id, profile_id")
	liveAccess := db.Table("accesses AS live").Select("1").
		Where("live.partition_id = accesses.partition_id AND live.profile_id = accesses.profile_id AND live.deleted_at IS NULL")
	var accesses []*models.Access
	err := db.Unscoped().
		Where("accesses.deleted_at IS NOT NULL AND accesses.id > ?", afterID).
		Where("accesses.id IN (?)", latestRemoved).
		Where("NOT EXISTS (?)", liveAccess).
		Order("accesses.id").Limit(limit).Find(&accesses).Error
	return accesses, err
}

func (ar *accessRepository) ListByPartition(ctx context.Context, partitionID string) ([]*models.Access, error) {
	var accesses []*models.Access
	err := ar.Pool().DB(ctx, true).Where("partition_id = ?", partitionID).Find(&accesses).Error
	return accesses, err
}

func (ar *accessRepository) ListByProfileID(ctx context.Context, profileID string) ([]*models.Access, error) {
	var accesses []*models.Access
	err := ar.Pool().DB(ctx, true).Where("profile_id = ?", profileID).Find(&accesses).Error
	return accesses, err
}

func (ar *accessRepository) CountByPartitionID(ctx context.Context, partitionID string) (int64, error) {
	var count int64
	err := ar.Pool().DB(ctx, true).Model(&models.Access{}).Where("partition_id = ?", partitionID).Count(&count).Error
	return count, err
}

func (ar *accessRepository) RolesVersion(ctx context.Context, accessID string) (int64, error) {
	var rows []int64
	err := ar.Pool().DB(ctx, false).Table("accesses").
		Where("id = ? AND deleted_at IS NULL", accessID).Pluck("roles_version", &rows).Error
	if err != nil {
		return 0, err
	}
	if len(rows) == 0 {
		return 0, fmt.Errorf("access %s: %w", accessID, gorm.ErrRecordNotFound)
	}
	return rows[0], nil
}

func NewAccessRepository(ctx context.Context, dbPool pool.Pool, workMan workerpool.Manager) AccessRepository {
	return &accessRepository{
		BaseRepository: datastore.NewBaseRepository[*models.Access](
			ctx, dbPool, workMan, func() *models.Access { return &models.Access{} },
		),
	}
}
