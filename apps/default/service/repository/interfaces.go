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

	"github.com/antinvestor/service-authentication/apps/default/service/models"
	"github.com/pitabwire/frame/v3/datastore"
)

// LoginRepository handles database operations for Login entities
type LoginRepository interface {
	datastore.BaseRepository[*models.Login]
	// GetByProfileID retrieves a login by profile id
	GetByProfileID(ctx context.Context, profileID string) (*models.Login, error)
}

// LoginEventRepository handles database operations for LoginEvent entities
type LoginEventRepository interface {
	datastore.BaseRepository[*models.LoginEvent]
	// GetByLoginChallenge retrieves a login event by the Hydra login challenge ID
	GetByLoginChallenge(ctx context.Context, loginChallengeID string) (*models.LoginEvent, error)
	// GetMostRecentByProfileID retrieves the most recent login event for a profile
	GetMostRecentByProfileID(ctx context.Context, profileID string) (*models.LoginEvent, error)
	// GetByOauth2SessionID retrieves the login event linked to a Hydra OAuth2 session
	GetByOauth2SessionID(ctx context.Context, oauth2SessionID string) (*models.LoginEvent, error)
	// ClaimWorkspaceSelection marks the login event consumed by a workspace
	// selection. It reports false when the event was already consumed.
	ClaimWorkspaceSelection(ctx context.Context, id string, at time.Time) (bool, error)
	// ClaimFedCMCompletion marks the login event consumed by a FedCM
	// completion with the id_token referenced by tokenRef, persisting the
	// event first if it only lived in the cache. It reports false when the
	// event was already consumed or the token already completed an event.
	ClaimFedCMCompletion(ctx context.Context, loginEvent *models.LoginEvent, tokenRef string, at time.Time) (bool, error)
}

// ExternalIdentityRepository handles database operations for provider-scoped
// external identities such as Google and Apple subject identifiers.
type ExternalIdentityRepository interface {
	datastore.BaseRepository[*models.ExternalIdentity]
	GetByProviderSubject(ctx context.Context, provider, providerSubject string) (*models.ExternalIdentity, error)
}

// SessionRepository handles database operations for Session entities
type SessionRepository interface {
	datastore.BaseRepository[*models.Session]
	// GetByProfileID retrieves sessions for a profile
	GetByProfileID(ctx context.Context, profileID string) ([]*models.Session, error)
	// DeleteExpired removes expired sessions
	DeleteExpired(ctx context.Context) error
}
