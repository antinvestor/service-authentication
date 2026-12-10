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
	"fmt"
	"math/rand/v2"
	"net/url"
	"testing"

	profilev1 "buf.build/gen/go/antinvestor/profile/protocolbuffers/go/profile/v1"
	"github.com/antinvestor/service-authentication/apps/default/tests"
	"github.com/pitabwire/frame/v3"
	"github.com/pitabwire/frame/v3/frametests/definition"
	"github.com/pitabwire/util"
	"github.com/stretchr/testify/require"
	"github.com/stretchr/testify/suite"
)

const phoneComingSoonNotice = "Phone sign-in is coming soon — please use your email for now."

// LoginPhoneAvailabilityTestSuite drives the real login form with phone
// sign-in switched on and off by AUTH_PHONE_LOGIN_ENABLED.
type LoginPhoneAvailabilityTestSuite struct {
	tests.BaseTestSuite
}

func TestLoginPhoneAvailabilityTestSuite(t *testing.T) {
	suite.Run(t, new(LoginPhoneAvailabilityTestSuite))
}

func randomPhone() string {
	return fmt.Sprintf("+2547%08d", rand.IntN(100_000_000)) //nolint:gosec // test data
}

func (s *LoginPhoneAvailabilityTestSuite) TestNoPhoneChannelRefusesPhoneBeforeAnyCode() {
	s.WithTestDependancies(s.T(), func(t *testing.T, dep *definition.DependencyOption) {
		flow := newLoginFormFlow(t, &s.BaseTestSuite, dep, map[string]string{
			"AUTH_PHONE_LOGIN_ENABLED": "false",
		})

		html, eventID := flow.loginPage(t, "")
		require.Contains(t, html, phoneComingSoonNotice)
		require.Contains(t, html, `type="email"`)
		require.NotContains(t, html, "Email or Phone")

		phone := randomPhone()
		location := flow.submit(t, eventID, phone, "", nil)
		u, err := url.Parse(location)
		require.NoError(t, err)
		require.Equal(t, "/s/login", u.Path, location)
		require.NotEmpty(t, u.Query().Get("login_challenge"))
		require.Equal(t, "phone_unavailable", u.Query().Get("error"))

		// Refused before the contact was created, so no code went anywhere.
		_, lookupErr := flow.server.ProfileCli().GetByContact(util.SetTenancy(flow.ctx, nil), &profilev1.GetByContactRequest{Contact: phone})
		require.Error(t, lookupErr)
		require.True(t, frame.ErrorIsNotFound(lookupErr), "phone contact must not exist: %v", lookupErr)

		// The page it lands on explains why, once.
		refused, _ := flow.loginPage(t, "&error=phone_unavailable")
		require.Contains(t, refused, phoneComingSoonNotice)
		require.NotContains(t, refused, "alert-error")

		// Email still signs in.
		_, eventID = flow.loginPage(t, "")
		requireVerificationRedirect(t, flow.submit(t, eventID, contactFor("phone-off"), "", nil), eventID)
	})
}

func (s *LoginPhoneAvailabilityTestSuite) TestPhoneChannelAvailableAcceptsPhone() {
	s.WithTestDependancies(s.T(), func(t *testing.T, dep *definition.DependencyOption) {
		flow := newLoginFormFlow(t, &s.BaseTestSuite, dep, map[string]string{
			"AUTH_PHONE_LOGIN_ENABLED": "true",
		})

		html, eventID := flow.loginPage(t, "")
		require.Contains(t, html, "Email or Phone")
		require.NotContains(t, html, phoneComingSoonNotice)

		requireVerificationRedirect(t, flow.submit(t, eventID, randomPhone(), "", nil), eventID)
	})
}
