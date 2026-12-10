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

package handlers_test

import (
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/antinvestor/service-authentication/apps/default/service/models"
	"github.com/antinvestor/service-authentication/apps/default/tests"
	"github.com/pitabwire/frame/v3/data"
	"github.com/pitabwire/frame/v3/frametests/definition"
	"github.com/pitabwire/util"
	"github.com/stretchr/testify/require"
	"github.com/stretchr/testify/suite"
)

// LoginEventBindingTestSuite drives the real login form for checks that tie a
// login event to the browser and flow that created it.
type LoginEventBindingTestSuite struct {
	tests.BaseTestSuite
}

func TestLoginEventBindingTestSuite(t *testing.T) {
	suite.Run(t, new(LoginEventBindingTestSuite))
}

// TestVerificationResend_OnlyTheOwningBrowser covers POST
// /s/verify/contact/{loginEventId}/resend. A login event id is the session_id
// claim of every access token, so the id alone must not let anyone send codes
// to the person's contact or replace their pending code.
func (s *LoginEventBindingTestSuite) TestVerificationResend_OnlyTheOwningBrowser() {
	s.WithTestDependancies(s.T(), func(t *testing.T, dep *definition.DependencyOption) {
		flow := newLoginFormFlow(t, &s.BaseTestSuite, dep, nil)
		_, eventID := flow.loginPage(t, "")
		requireVerificationRedirect(t, flow.submit(t, eventID, contactFor("resend-binding"), "", nil), eventID)

		before, err := flow.server.LoginEventRepo().GetByID(t.Context(), eventID)
		require.NoError(t, err)
		require.NotNil(t, before)

		unknownStatus, unknownBody := postResend(t, flow.client.Client, flow.baseURL, util.IDString())
		require.Equal(t, http.StatusNotFound, unknownStatus, unknownBody)

		otherBrowser := &http.Client{Transport: tests.NewLoginStorageTransport(), Timeout: 10 * time.Second}
		status, body := postResend(t, otherBrowser, flow.baseURL, eventID)
		require.Equal(t, unknownStatus, status, "another browser gets the not-found answer")
		require.JSONEq(t, unknownBody, body, "another browser cannot tell the event exists")

		after, err := flow.server.LoginEventRepo().GetByID(t.Context(), eventID)
		require.NoError(t, err)
		require.Equal(t, before.VerificationID, after.VerificationID, "a refused resend leaves the pending code in place")

		status, body = postResend(t, flow.client.Client, flow.baseURL, eventID)
		require.Equal(t, http.StatusOK, status, body)
		require.Contains(t, body, `"success":true`)
	})
}

// TestContactSubmit_AfterFedCMClaimShowsStartAgain covers a login page whose
// event a FedCM completion already claimed (and so persisted) before Hydra's
// accept failed. Submitting the contact form on that page must show a
// start-again page instead of failing on the existing row, and send no code.
func (s *LoginEventBindingTestSuite) TestContactSubmit_AfterFedCMClaimShowsStartAgain() {
	s.WithTestDependancies(s.T(), func(t *testing.T, dep *definition.DependencyOption) {
		flow := newLoginFormFlow(t, &s.BaseTestSuite, dep, nil)
		_, eventID := flow.loginPage(t, "")

		claimed, err := flow.server.LoginEventRepo().ClaimFedCMCompletion(t.Context(), &models.LoginEvent{
			BaseModel: data.BaseModel{ID: eventID},
		}, util.IDString(), time.Now())
		require.NoError(t, err)
		require.True(t, claimed)

		location := flow.submit(t, eventID, contactFor("after-fedcm"), "", nil)
		u, err := url.Parse(location)
		require.NoError(t, err)
		require.Equal(t, "/error", u.Path, "expected the start-again page, got %q", location)
		require.Contains(t, u.Query().Get("error_description"), "start signing in again")

		stored, err := flow.server.LoginEventRepo().GetByID(t.Context(), eventID)
		require.NoError(t, err)
		require.NotNil(t, stored)
		require.Empty(t, stored.VerificationID, "no code is sent for a used sign-in page")
	})
}
