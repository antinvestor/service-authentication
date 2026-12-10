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

package repository_test

import (
	"testing"
	"time"

	"github.com/antinvestor/service-authentication/apps/default/service/models"
	"github.com/antinvestor/service-authentication/apps/default/tests"
	"github.com/pitabwire/frame/v3/data"
	"github.com/pitabwire/frame/v3/frametests/definition"
	"github.com/pitabwire/util"
	"github.com/stretchr/testify/suite"
)

type LoginEventRepositoryTestSuite struct {
	tests.BaseTestSuite
}

func (s *LoginEventRepositoryTestSuite) TestSaveAndGetByID() {
	s.WithTestDependancies(s.T(), func(t *testing.T, dep *definition.DependencyOption) {
		ctx, _, deps := s.CreateService(t, dep)
		repo := deps.LoginEventRepo

		event := &models.LoginEvent{
			BaseModel:        data.BaseModel{ID: util.IDString()},
			ClientID:         "client-1",
			LoginChallengeID: "challenge-1",
			ProfileID:        "profile-1",
			ContactID:        "contact-1",
			IP:               "127.0.0.1",
			Status:           1,
		}

		err := repo.Create(ctx, event)
		s.Require().NoError(err)

		found, err := repo.GetByID(ctx, event.ID)
		s.Require().NoError(err)
		s.Require().NotNil(found)
		s.Equal("client-1", found.ClientID)
		s.Equal("challenge-1", found.LoginChallengeID)
		s.Equal("profile-1", found.ProfileID)
	})
}

func (s *LoginEventRepositoryTestSuite) TestGetByID_NotFound() {
	s.WithTestDependancies(s.T(), func(t *testing.T, dep *definition.DependencyOption) {
		ctx, _, deps := s.CreateService(t, dep)
		repo := deps.LoginEventRepo

		found, err := repo.GetByID(ctx, "nonexistent")
		s.NoError(err)
		s.Nil(found)
	})
}

func (s *LoginEventRepositoryTestSuite) TestGetByLoginChallenge() {
	s.WithTestDependancies(s.T(), func(t *testing.T, dep *definition.DependencyOption) {
		ctx, _, deps := s.CreateService(t, dep)
		repo := deps.LoginEventRepo

		challengeID := "challenge-" + util.IDString()
		event := &models.LoginEvent{
			BaseModel:        data.BaseModel{ID: util.IDString()},
			LoginChallengeID: challengeID,
			ClientID:         "client-2",
		}

		err := repo.Create(ctx, event)
		s.Require().NoError(err)

		found, err := repo.GetByLoginChallenge(ctx, challengeID)
		s.Require().NoError(err)
		s.Require().NotNil(found)
		s.Equal(event.ID, found.ID)
	})
}

func (s *LoginEventRepositoryTestSuite) TestGetByLoginChallenge_NotFound() {
	s.WithTestDependancies(s.T(), func(t *testing.T, dep *definition.DependencyOption) {
		ctx, _, deps := s.CreateService(t, dep)
		repo := deps.LoginEventRepo

		found, err := repo.GetByLoginChallenge(ctx, "nonexistent")
		s.NoError(err)
		s.Nil(found)
	})
}

func (s *LoginEventRepositoryTestSuite) TestDelete() {
	s.WithTestDependancies(s.T(), func(t *testing.T, dep *definition.DependencyOption) {
		ctx, _, deps := s.CreateService(t, dep)
		repo := deps.LoginEventRepo

		event := &models.LoginEvent{
			BaseModel: data.BaseModel{ID: util.IDString()},
			ClientID:  "client-del",
		}

		err := repo.Create(ctx, event)
		s.Require().NoError(err)

		err = repo.Delete(ctx, event.ID)
		s.Require().NoError(err)

		// Soft delete - GetByID from base should still not find it
		found, err := repo.GetByID(ctx, event.ID)
		s.NoError(err)
		s.Nil(found)
	})
}

func (s *LoginEventRepositoryTestSuite) TestGetMostRecentByProfileID() {
	s.WithTestDependancies(s.T(), func(t *testing.T, dep *definition.DependencyOption) {
		ctx, _, deps := s.CreateService(t, dep)
		repo := deps.LoginEventRepo

		profileID := "profile-" + util.IDString()

		event1 := &models.LoginEvent{
			BaseModel: data.BaseModel{ID: util.IDString()},
			ProfileID: profileID,
			ClientID:  "client-old",
		}
		err := repo.Create(ctx, event1)
		s.Require().NoError(err)

		event2 := &models.LoginEvent{
			BaseModel: data.BaseModel{ID: util.IDString()},
			ProfileID: profileID,
			ClientID:  "client-new",
		}
		err = repo.Create(ctx, event2)
		s.Require().NoError(err)

		found, err := repo.GetMostRecentByProfileID(ctx, profileID)
		s.Require().NoError(err)
		s.Require().NotNil(found)
		s.Equal(profileID, found.ProfileID)
	})
}

func (s *LoginEventRepositoryTestSuite) TestGetMostRecentByProfileID_NotFound() {
	s.WithTestDependancies(s.T(), func(t *testing.T, dep *definition.DependencyOption) {
		ctx, _, deps := s.CreateService(t, dep)
		repo := deps.LoginEventRepo

		found, err := repo.GetMostRecentByProfileID(ctx, "nonexistent")
		s.NoError(err)
		s.Nil(found)
	})
}

func (s *LoginEventRepositoryTestSuite) TestGetByOauth2SessionID() {
	s.WithTestDependancies(s.T(), func(t *testing.T, dep *definition.DependencyOption) {
		ctx, _, deps := s.CreateService(t, dep)
		repo := deps.LoginEventRepo

		sessionID := "oauth2-session-" + util.IDString()
		event := &models.LoginEvent{
			BaseModel:       data.BaseModel{ID: util.IDString()},
			Oauth2SessionID: sessionID,
			ClientID:        "client-oauth2",
		}

		err := repo.Create(ctx, event)
		s.Require().NoError(err)

		found, err := repo.GetByOauth2SessionID(ctx, sessionID)
		s.Require().NoError(err)
		s.Require().NotNil(found)
		s.Equal(event.ID, found.ID)
	})
}

func (s *LoginEventRepositoryTestSuite) TestGetByOauth2SessionID_NotFound() {
	s.WithTestDependancies(s.T(), func(t *testing.T, dep *definition.DependencyOption) {
		ctx, _, deps := s.CreateService(t, dep)
		repo := deps.LoginEventRepo

		found, err := repo.GetByOauth2SessionID(ctx, "nonexistent")
		s.NoError(err)
		s.Nil(found)
	})
}

func (s *LoginEventRepositoryTestSuite) TestUpdateFields() {
	s.WithTestDependancies(s.T(), func(t *testing.T, dep *definition.DependencyOption) {
		ctx, _, deps := s.CreateService(t, dep)
		repo := deps.LoginEventRepo

		event := &models.LoginEvent{
			BaseModel: data.BaseModel{ID: util.IDString()},
			ClientID:  "client-upd",
			ProfileID: "original-profile",
		}

		err := repo.Create(ctx, event)
		s.Require().NoError(err)

		event.ProfileID = "updated-profile"
		event.VerificationID = "verification-1"
		_, err = repo.Update(ctx, event, "profile_id", "verification_id")
		s.Require().NoError(err)

		found, err := repo.GetByID(ctx, event.ID)
		s.Require().NoError(err)
		s.Require().NotNil(found)
		s.Equal("updated-profile", found.ProfileID)
		s.Equal("verification-1", found.VerificationID)
	})
}

func (s *LoginEventRepositoryTestSuite) TestClaimWorkspaceSelection_OnlyFirstClaimWins() {
	s.WithTestDependancies(s.T(), func(t *testing.T, dep *definition.DependencyOption) {
		ctx, _, deps := s.CreateService(t, dep)
		repo := deps.LoginEventRepo

		event := &models.LoginEvent{
			BaseModel: data.BaseModel{ID: util.IDString()},
			ClientID:  "client-claim",
			ProfileID: "profile-claim",
		}
		s.Require().NoError(repo.Create(ctx, event))

		first, err := repo.ClaimWorkspaceSelection(ctx, event.ID, time.Now())
		s.Require().NoError(err)
		s.True(first, "the first claim consumes the event")

		second, err := repo.ClaimWorkspaceSelection(ctx, event.ID, time.Now())
		s.Require().NoError(err)
		s.False(second, "a consumed event cannot be claimed again")

		missing, err := repo.ClaimWorkspaceSelection(ctx, util.IDString(), time.Now())
		s.Require().NoError(err)
		s.False(missing, "an unknown event cannot be claimed")

		found, err := repo.GetByID(ctx, event.ID)
		s.Require().NoError(err)
		s.Require().NotNil(found.WorkspaceSelectedAt)
		s.Equal(event.Version, found.Version, "claiming must not disturb optimistic versioning")
	})
}

func (s *LoginEventRepositoryTestSuite) TestClaimFedCMCompletion_OnlyFirstClaimWins() {
	s.WithTestDependancies(s.T(), func(t *testing.T, dep *definition.DependencyOption) {
		ctx, _, deps := s.CreateService(t, dep)
		repo := deps.LoginEventRepo

		// The /s/login page only caches its login event; the first claim
		// persists it.
		cachedOnly := &models.LoginEvent{
			BaseModel: data.BaseModel{ID: util.IDString()},
			ClientID:  "client-fedcm",
			SessionID: "session-fedcm",
		}
		first, err := repo.ClaimFedCMCompletion(ctx, cachedOnly, util.IDString(), time.Now())
		s.Require().NoError(err)
		s.True(first, "the first claim persists and consumes a cache-only event")

		second, err := repo.ClaimFedCMCompletion(ctx, &models.LoginEvent{
			BaseModel: data.BaseModel{ID: cachedOnly.ID},
			ClientID:  "client-fedcm",
		}, util.IDString(), time.Now())
		s.Require().NoError(err)
		s.False(second, "a consumed event cannot be claimed again")

		stored, err := repo.GetByID(ctx, cachedOnly.ID)
		s.Require().NoError(err)
		s.Require().NotNil(stored)
		s.Require().NotNil(stored.FedCMCompletedAt)
		s.Equal("session-fedcm", stored.SessionID)

		persisted := &models.LoginEvent{
			BaseModel: data.BaseModel{ID: util.IDString()},
			ClientID:  "client-fedcm",
		}
		s.Require().NoError(repo.Create(ctx, persisted))
		won, err := repo.ClaimFedCMCompletion(ctx, persisted, util.IDString(), time.Now())
		s.Require().NoError(err)
		s.True(won, "an unclaimed persisted event can be claimed")
		again, err := repo.ClaimFedCMCompletion(ctx, persisted, util.IDString(), time.Now())
		s.Require().NoError(err)
		s.False(again)
	})
}

func (s *LoginEventRepositoryTestSuite) TestClaimFedCMCompletion_ATokenCompletesOneEvent() {
	s.WithTestDependancies(s.T(), func(t *testing.T, dep *definition.DependencyOption) {
		ctx, _, deps := s.CreateService(t, dep)
		repo := deps.LoginEventRepo
		tokenRef := "token-" + util.IDString()

		first := &models.LoginEvent{BaseModel: data.BaseModel{ID: util.IDString()}, ClientID: "client-token"}
		won, err := repo.ClaimFedCMCompletion(ctx, first, tokenRef, time.Now())
		s.Require().NoError(err)
		s.True(won)

		cachedOnly := &models.LoginEvent{BaseModel: data.BaseModel{ID: util.IDString()}, ClientID: "client-token"}
		won, err = repo.ClaimFedCMCompletion(ctx, cachedOnly, tokenRef, time.Now())
		s.Require().NoError(err)
		s.False(won, "a used token cannot complete a cache-only event")
		missing, err := repo.GetByID(ctx, cachedOnly.ID)
		s.Require().NoError(err)
		s.Nil(missing, "the refused claim persists nothing")

		persisted := &models.LoginEvent{BaseModel: data.BaseModel{ID: util.IDString()}, ClientID: "client-token"}
		s.Require().NoError(repo.Create(ctx, persisted))
		won, err = repo.ClaimFedCMCompletion(ctx, persisted, tokenRef, time.Now())
		s.Require().NoError(err)
		s.False(won, "a used token cannot complete a persisted event")
		stored, err := repo.GetByID(ctx, persisted.ID)
		s.Require().NoError(err)
		s.Nil(stored.FedCMCompletedAt, "the refused event stays unclaimed")
	})
}

func TestLoginEventRepository(t *testing.T) {
	suite.Run(t, new(LoginEventRepositoryTestSuite))
}
