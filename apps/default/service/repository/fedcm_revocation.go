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
	"time"

	"github.com/pitabwire/frame/v3/data"
	"github.com/pitabwire/frame/v3/datastore/pool"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	"github.com/antinvestor/service-authentication/apps/default/service/models"
)

// FedCMRevocationRepository keeps when each profile's FedCM sessions were
// last revoked.
type FedCMRevocationRepository struct {
	pool pool.Pool
}

// NewFedCMRevocationRepository wraps the database pool.
func NewFedCMRevocationRepository(dbPool pool.Pool) *FedCMRevocationRepository {
	return &FedCMRevocationRepository{pool: dbPool}
}

// RevokeSessionsBefore records that profileID's sessions added before at
// are signed out. It is one statement: an existing later mark is kept, so
// concurrent or replayed marks never move it earlier.
func (r *FedCMRevocationRepository) RevokeSessionsBefore(ctx context.Context, profileID string, at time.Time) error {
	if profileID == "" || at.IsZero() {
		return errors.New("profileID and time must be set")
	}
	row := &models.FedCMSessionRevocation{ProfileID: profileID, RevokedBefore: at.UTC()}
	return r.pool.DB(ctx, false).Clauses(clause.OnConflict{
		Columns: []clause.Column{{Name: "profile_id"}},
		DoUpdates: clause.Assignments(map[string]any{
			"revoked_before": gorm.Expr(
				"GREATEST(fedcm_session_revocations.revoked_before, excluded.revoked_before)"),
		}),
	}).Create(row).Error
}

// SessionsRevokedBefore returns the time before which profileID's sessions
// are signed out, if one was recorded.
func (r *FedCMRevocationRepository) SessionsRevokedBefore(ctx context.Context, profileID string) (time.Time, bool, error) {
	var row models.FedCMSessionRevocation
	err := r.pool.DB(ctx, false).Where("profile_id = ?", profileID).Take(&row).Error
	if data.ErrorIsNoRows(err) {
		return time.Time{}, false, nil
	}
	if err != nil {
		return time.Time{}, false, err
	}
	return row.RevokedBefore, true, nil
}
