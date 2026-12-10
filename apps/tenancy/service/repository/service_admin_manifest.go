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

	"github.com/antinvestor/service-authentication/apps/tenancy/service/models"
	"github.com/pitabwire/frame/v3/datastore"
	"github.com/pitabwire/frame/v3/datastore/pool"
	"github.com/pitabwire/frame/v3/security"
	"github.com/pitabwire/frame/v3/workerpool"
	"gorm.io/gorm/clause"
)

// ServiceAdminManifestRepository stores the admin manifests services publish.
// Manifests are platform-wide, so every query skips tenancy scoping.
type ServiceAdminManifestRepository interface {
	datastore.BaseRepository[*models.ServiceAdminManifest]
	GetByService(ctx context.Context, service string) (*models.ServiceAdminManifest, error)
	ListAll(ctx context.Context) ([]*models.ServiceAdminManifest, error)
	// Upsert stores manifest for its service. An existing row with the same
	// content hash is left alone (changed=false).
	Upsert(ctx context.Context, manifest *models.ServiceAdminManifest) (created, changed bool, err error)
}

type serviceAdminManifestRepository struct {
	datastore.BaseRepository[*models.ServiceAdminManifest]
}

func NewServiceAdminManifestRepository(
	ctx context.Context, dbPool pool.Pool, workMan workerpool.Manager,
) ServiceAdminManifestRepository {
	return &serviceAdminManifestRepository{
		BaseRepository: datastore.NewBaseRepository[*models.ServiceAdminManifest](
			ctx, dbPool, workMan, func() *models.ServiceAdminManifest { return &models.ServiceAdminManifest{} },
		),
	}
}

func (r *serviceAdminManifestRepository) GetByService(
	ctx context.Context, service string,
) (*models.ServiceAdminManifest, error) {
	ctx = security.SkipTenancyChecksOnClaims(ctx)
	manifest := &models.ServiceAdminManifest{}
	if err := r.Pool().DB(ctx, false).First(manifest, "service = ?", service).Error; err != nil {
		return nil, err
	}
	return manifest, nil
}

func (r *serviceAdminManifestRepository) ListAll(ctx context.Context) ([]*models.ServiceAdminManifest, error) {
	ctx = security.SkipTenancyChecksOnClaims(ctx)
	var manifests []*models.ServiceAdminManifest
	if err := r.Pool().DB(ctx, true).Order("service").Find(&manifests).Error; err != nil {
		return nil, err
	}
	return manifests, nil
}

func (r *serviceAdminManifestRepository) Upsert(
	ctx context.Context, manifest *models.ServiceAdminManifest,
) (bool, bool, error) {
	if manifest == nil || manifest.Service == "" || manifest.ContentHash == "" {
		return false, false, errors.New("upsert admin manifest: service and content hash are required")
	}
	ctx = security.SkipTenancyChecksOnClaims(ctx)
	db := r.Pool().DB(ctx, false)

	create := db.Clauses(clause.OnConflict{
		Columns:   []clause.Column{{Name: "service"}},
		DoNothing: true,
	}).Create(manifest)
	if create.Error != nil {
		return false, false, fmt.Errorf("create admin manifest: %w", create.Error)
	}
	if create.RowsAffected == 1 {
		return true, true, nil
	}

	stored, err := r.GetByService(ctx, manifest.Service)
	if err != nil {
		return false, false, fmt.Errorf("load admin manifest: %w", err)
	}
	if stored.ContentHash == manifest.ContentHash {
		return false, false, nil
	}
	stored.Manifest = manifest.Manifest
	stored.Procedures = manifest.Procedures
	stored.SchemaVersion = manifest.SchemaVersion
	stored.ContentHash = manifest.ContentHash
	if err = UpdateVersioned(ctx, r, stored, "manifest", "procedures", "schema_version", "content_hash"); err != nil {
		return false, false, fmt.Errorf("update admin manifest: %w", err)
	}
	return false, true, nil
}
