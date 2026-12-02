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
	"time"

	"github.com/antinvestor/service-authentication/apps/tenancy/service/models"
	"github.com/pitabwire/frame/v3/datastore"
	"github.com/pitabwire/frame/v3/datastore/pool"
	"github.com/pitabwire/frame/v3/workerpool"
)

type clientRepository struct {
	datastore.BaseRepository[*models.Client]
}

func (r *clientRepository) GetByClientID(ctx context.Context, clientID string) (*models.Client, error) {
	client := &models.Client{}
	err := r.Pool().DB(ctx, true).First(client, "client_id = ?", clientID).Error
	return client, err
}

func (r *clientRepository) GetByIDIncludingDeleted(ctx context.Context, id string) (*models.Client, error) {
	client := &models.Client{}
	err := r.Pool().DB(ctx, true).Unscoped().First(client, "id = ?", id).Error
	return client, err
}

// A soft-deleted client is removed from Hydra once synced_at is at or after
// deleted_at: client sync stamps it after Hydra confirms the deletion.
const pendingHydraRemoval = "deleted_at IS NOT NULL AND (synced_at IS NULL OR synced_at < deleted_at)"

func (r *clientRepository) ListPendingHydraRemoval(ctx context.Context, limit int) ([]*models.Client, error) {
	var clients []*models.Client
	err := r.Pool().DB(ctx, true).Unscoped().Where(pendingHydraRemoval).
		Order("deleted_at").Limit(limit).Find(&clients).Error
	return clients, err
}

func (r *clientRepository) MarkHydraRemoved(ctx context.Context, id string) error {
	// Table, not Model(&Client{}): BaseModel hooks would add an id predicate.
	return r.Pool().DB(ctx, false).Table("clients").
		Where("id = ? AND deleted_at IS NOT NULL", id).
		Update("synced_at", time.Now().UTC()).Error
}

func (r *clientRepository) ListByPartition(ctx context.Context, partitionID string) ([]*models.Client, error) {
	var clients []*models.Client
	err := r.Pool().DB(ctx, true).Where("partition_id = ?", partitionID).Find(&clients).Error
	return clients, err
}

func (r *clientRepository) ListByServiceAccountID(
	ctx context.Context,
	serviceAccountID string,
) ([]*models.Client, error) {
	var clients []*models.Client
	err := r.Pool().DB(ctx, true).
		Where("service_account_id = ?", serviceAccountID).
		Order("id").
		Find(&clients).Error
	return clients, err
}

func (r *clientRepository) CountByPartitionID(ctx context.Context, partitionID string) (int64, error) {
	var count int64
	err := r.Pool().DB(ctx, true).Model(&models.Client{}).Where("partition_id = ?", partitionID).Count(&count).Error
	return count, err
}

func NewClientRepository(ctx context.Context, dbPool pool.Pool, workMan workerpool.Manager) ClientRepository {
	return &clientRepository{
		BaseRepository: datastore.NewBaseRepository[*models.Client](
			ctx, dbPool, workMan, func() *models.Client { return &models.Client{} },
		),
	}
}
