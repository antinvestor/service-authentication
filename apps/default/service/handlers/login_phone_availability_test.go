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
	"context"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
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

		html, _ := flow.loginPage(t, "")
		require.Contains(t, html, phoneComingSoonNotice)
		require.Contains(t, html, `type="email"`)
		require.NotContains(t, html, "Email or Phone")

		phone := randomPhone()
		// The profile service reads all of these as the phone number.
		for _, input := range []string{phone, phone + " x1", "tel:" + phone, phone + "@-.co"} {
			_, eventID := flow.loginPage(t, "")
			location := flow.submit(t, eventID, input, "", nil)
			u, err := url.Parse(location)
			require.NoError(t, err)
			require.Equal(t, "/s/login", u.Path, location)
			require.NotEmpty(t, u.Query().Get("login_challenge"))
			require.Equal(t, "phone_unavailable", u.Query().Get("error"), input)
		}

		// Refused before the contact was created, so no code went anywhere.
		_, lookupErr := flow.server.ProfileCli().GetByContact(util.SetTenancy(flow.ctx, nil), &profilev1.GetByContactRequest{Contact: phone})
		require.Error(t, lookupErr)
		require.True(t, frame.ErrorIsNotFound(lookupErr), "phone contact must not exist: %v", lookupErr)

		// The FedCM cold-start form refuses it too.
		fedcmHTML := postFedCMLogin(t, flow, phone+"@-.co")
		require.Contains(t, fedcmHTML, phoneComingSoonNotice)
		require.Contains(t, fedcmHTML, `id="fedcmLoginForm"`, "the form is shown again, not the code page")
		fedcmHTML = postFedCMLogin(t, flow, phone)
		require.Contains(t, fedcmHTML, phoneComingSoonNotice)
		require.Contains(t, fedcmHTML, `id="fedcmLoginForm"`, "the form is shown again, not the code page")

		// The page it lands on explains why, once.
		refused, _ := flow.loginPage(t, "&error=phone_unavailable")
		require.Contains(t, refused, phoneComingSoonNotice)
		require.NotContains(t, refused, "alert-error")

		// Email still signs in.
		_, eventID := flow.loginPage(t, "")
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

		// Phone sign-in switched off while this code is pending: a resend
		// no longer sends a code to the phone.
		t.Setenv("AUTH_PHONE_LOGIN_ENABLED", "false")
		ctx, offServer, _ := s.CreateService(t, dep)
		off := httptest.NewServer(offServer.SetupRouterV1(ctx))
		t.Cleanup(off.Close)

		status, body := postResend(t, flow.client.Client, off.URL, eventID)
		require.Equal(t, http.StatusConflict, status, body)
		require.Contains(t, body, "Phone sign-in is coming soon")
	})
}

func (s *LoginPhoneAvailabilityTestSuite) TestEmailResendUnaffectedWhenPhoneOff() {
	s.WithTestDependancies(s.T(), func(t *testing.T, dep *definition.DependencyOption) {
		flow := newLoginFormFlow(t, &s.BaseTestSuite, dep, map[string]string{
			"AUTH_PHONE_LOGIN_ENABLED": "false",
		})
		_, eventID := flow.loginPage(t, "")
		requireVerificationRedirect(t, flow.submit(t, eventID, contactFor("resend"), "", nil), eventID)

		status, body := postResend(t, flow.client.Client, flow.baseURL, eventID)
		require.Equal(t, http.StatusOK, status, body)
		require.Contains(t, body, `"success":true`)
	})
}

// People sharing one address all sign in, while codes to one person stop at
// the contact limit on the login form and on resend.
func (s *LoginPhoneAvailabilityTestSuite) TestCodesLimitedPerContactNotPerSharedAddress() {
	s.WithTestDependancies(s.T(), func(t *testing.T, dep *definition.DependencyOption) {
		flow := newLoginFormFlow(t, &s.BaseTestSuite, dep, nil)
		for i := range 8 {
			_, eventID := flow.loginPage(t, "")
			requireVerificationRedirect(t, flow.submit(t, eventID, contactFor(fmt.Sprintf("shared-%d", i)), "", nil), eventID)
		}

		contact := contactFor("one")
		var eventID string
		for range 6 {
			_, eventID = flow.loginPage(t, "")
			requireVerificationRedirect(t, flow.submit(t, eventID, contact, "", nil), eventID)
		}
		status, body := postResend(t, flow.client.Client, flow.baseURL, eventID)
		require.Equal(t, http.StatusTooManyRequests, status, body)

		_, eventID = flow.loginPage(t, "")
		require.Contains(t, flow.submit(t, eventID, strings.ToUpper(contact), "", nil), "error=rate_limited",
			"another spelling of the contact is the same contact")
	})
}

func postResend(t *testing.T, cli *http.Client, baseURL, eventID string) (int, string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), HandlerOperationTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+"/s/verify/contact/"+eventID+"/resend", nil)
	require.NoError(t, err)
	resp, err := cli.Do(req)
	require.NoError(t, err)
	defer util.CloseAndLogOnError(ctx, resp.Body)
	raw, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	return resp.StatusCode, string(raw)
}

// postFedCMLogin posts the FedCM cold-start form and returns the page it
// renders (a refusal re-renders the form; success redirects).
func postFedCMLogin(t *testing.T, flow *turnstileFlow, contact string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), HandlerOperationTimeout)
	defer cancel()
	form := url.Values{"contact": {contact}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, flow.baseURL+"/s/fedcm/login", strings.NewReader(form.Encode()))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := flow.client.Client.Do(req)
	require.NoError(t, err)
	defer util.CloseAndLogOnError(ctx, resp.Body)
	raw, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(raw))
	return string(raw)
}
