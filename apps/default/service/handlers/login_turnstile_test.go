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
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/antinvestor/service-authentication/apps/default/service/handlers"
	"github.com/antinvestor/service-authentication/apps/default/service/turnstile"
	"github.com/antinvestor/service-authentication/apps/default/tests"
	"github.com/pitabwire/frame/v3/frametests/definition"
	"github.com/pitabwire/util"
	"github.com/stretchr/testify/require"
	"github.com/stretchr/testify/suite"
)

// Cloudflare's documented Turnstile test keys.
const (
	itTurnstileSiteKey    = "1x00000000000000000000AA"
	itTurnstileSecretPass = "1x0000000000000000000000000000000AA"
	itTurnstileSecretFail = "2x0000000000000000000000000000000AA"
	itTurnstileDummyToken = "XXXX.DUMMY.TOKEN.XXXX"
	itTurnstileBypassKey  = "itbypasskey-0123456789abcdef-0123456789"
)

var loginEventIDPattern = regexp.MustCompile(`/s/login/([a-zA-Z0-9_-]+)/post`)

// LoginTurnstileTestSuite drives the real login form (Hydra challenge,
// profile service, login events) with Turnstile on and off.
type LoginTurnstileTestSuite struct {
	tests.BaseTestSuite
}

func TestLoginTurnstileTestSuite(t *testing.T) {
	suite.Run(t, new(LoginTurnstileTestSuite))
}

// siteverifyTestStub answers like Cloudflare's siteverify for its test secrets
// and counts calls.
func siteverifyTestStub(t *testing.T, calls *atomic.Int32) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		_ = r.ParseForm()
		ok := r.PostForm.Get("secret") == itTurnstileSecretPass && r.PostForm.Get("response") != ""
		// The service's expected hostname is FEDCM_PUBLIC_ORIGIN's host
		// (default accounts.stawi.org).
		resp := map[string]any{"success": ok, "error-codes": []string{}, "hostname": "accounts.stawi.org", "action": "login"}
		if !ok {
			resp["error-codes"] = []string{"invalid-input-response"}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

type turnstileFlow struct {
	client  *tests.OAuth2TestClient
	baseURL string
	login   string // path + query of the login page (with login_challenge)
	ctx     context.Context
	server  *handlers.AuthServer
}

// newTurnstileFlow starts a service with the given Turnstile env, serves it
// on its own listener and opens a Hydra login challenge against it.
func (suite *LoginTurnstileTestSuite) newTurnstileFlow(t *testing.T, dep *definition.DependencyOption, env map[string]string) *turnstileFlow {
	return newLoginFormFlow(t, &suite.BaseTestSuite, dep, env)
}

// newLoginFormFlow starts a service with env set, serves it on its own
// listener and opens a Hydra login challenge against it.
func newLoginFormFlow(t *testing.T, suite *tests.BaseTestSuite, dep *definition.DependencyOption, env map[string]string) *turnstileFlow {
	for k, v := range env {
		t.Setenv(k, v)
	}
	ctx, authServer, _ := suite.CreateService(t, dep)
	srv := httptest.NewServer(authServer.SetupRouterV1(ctx))
	t.Cleanup(srv.Close)

	oc := tests.NewOAuth2TestClient(authServer)
	oc.SetTestingT(t)
	oc.SetAuthServiceURL(suite.ServerUrl())
	opCtx, cancel := context.WithTimeout(ctx, HandlerOperationTimeout)
	defer cancel()
	oauthClient, err := oc.CreateOAuth2Client(opCtx, "turnstile-"+util.RandomAlphaNumericString(6))
	require.NoError(t, err)

	oc.SetAuthServiceURL(srv.URL)
	loginRedirect, err := oc.InitiateLoginFlow(opCtx, oauthClient)
	require.NoError(t, err)
	u, err := url.Parse(loginRedirect)
	require.NoError(t, err)
	require.Equal(t, "/s/login", u.Path)

	return &turnstileFlow{client: oc, baseURL: srv.URL, login: u.RequestURI(), ctx: ctx, server: authServer}
}

// loginPage loads the login page and returns its HTML and login event id.
func (f *turnstileFlow) loginPage(t *testing.T, extraQuery string) (string, string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), HandlerOperationTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, f.baseURL+f.login+extraQuery, nil)
	require.NoError(t, err)
	resp, err := f.client.Client.Do(req)
	require.NoError(t, err)
	defer util.CloseAndLogOnError(ctx, resp.Body)
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(body))
	m := loginEventIDPattern.FindStringSubmatch(string(body))
	require.Len(t, m, 2, "login form action not found")
	return string(body), m[1]
}

// submit posts the contact form and returns the redirect location.
func (f *turnstileFlow) submit(t *testing.T, loginEventID, contact, token string, headers map[string]string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), HandlerOperationTimeout)
	defer cancel()
	form := url.Values{"contactDetail": {contact}}
	if token != "" {
		form.Set(turnstile.ResponseField, token)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		f.baseURL+"/s/login/"+loginEventID+"/post", strings.NewReader(form.Encode()))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := f.client.Client.Do(req)
	require.NoError(t, err)
	defer util.CloseAndLogOnError(ctx, resp.Body)
	require.Equal(t, http.StatusSeeOther, resp.StatusCode)
	return resp.Header.Get("Location")
}

func requireVerificationRedirect(t *testing.T, location, loginEventID string) {
	t.Helper()
	require.True(t, strings.HasPrefix(location, "/s/verify/contact/"+loginEventID+"?"), "expected the verification page, got %q", location)
}

// requireTurnstileRefused asserts a redirect back to the login form with the
// turnstile_failed error code.
func requireTurnstileRefused(t *testing.T, location string) {
	t.Helper()
	u, err := url.Parse(location)
	require.NoError(t, err)
	require.Equal(t, "/s/login", u.Path, location)
	require.NotEmpty(t, u.Query().Get("login_challenge"))
	require.Equal(t, "turnstile_failed", u.Query().Get("error"))
}

func contactFor(name string) string {
	return "turnstile-" + strings.ToLower(util.RandomAlphaNumericString(8)) + "-" + name + "@example.com"
}

func (suite *LoginTurnstileTestSuite) TestDisabledBehavesAsBefore() {
	suite.WithTestDependancies(suite.T(), func(t *testing.T, dep *definition.DependencyOption) {
		var calls atomic.Int32
		flow := suite.newTurnstileFlow(t, dep, map[string]string{
			"TURNSTILE_SITE_KEY": "", "TURNSTILE_SECRET_KEY": "",
			"TURNSTILE_SITEVERIFY_URL": siteverifyTestStub(t, &calls),
		})

		html, eventID := flow.loginPage(t, "")
		require.NotContains(t, html, "cf-turnstile")
		require.NotContains(t, html, "challenges.cloudflare.com")

		requireVerificationRedirect(t, flow.submit(t, eventID, contactFor("disabled"), "", nil), eventID)
		require.Zero(t, calls.Load())
	})
}

func (suite *LoginTurnstileTestSuite) TestEnabledValidMissingAndErrorDisplay() {
	suite.WithTestDependancies(suite.T(), func(t *testing.T, dep *definition.DependencyOption) {
		var calls atomic.Int32
		flow := suite.newTurnstileFlow(t, dep, map[string]string{
			"TURNSTILE_SITE_KEY": itTurnstileSiteKey, "TURNSTILE_SECRET_KEY": itTurnstileSecretPass,
			"TURNSTILE_SITEVERIFY_URL": siteverifyTestStub(t, &calls),
		})

		html, eventID := flow.loginPage(t, "")
		require.Contains(t, html, `data-sitekey="`+itTurnstileSiteKey+`"`)
		require.Contains(t, html, `src="https://challenges.cloudflare.com/turnstile/v0/api.js"`)

		// Missing token: refused before any profile or siteverify work.
		location := flow.submit(t, eventID, contactFor("missing"), "", nil)
		requireTurnstileRefused(t, location)
		require.Zero(t, calls.Load())

		// The error is shown on the form the user lands on.
		errURL, err := url.Parse(location)
		require.NoError(t, err)
		html, _ = flow.loginPage(t, "&error="+errURL.Query().Get("error"))
		require.Contains(t, html, "security check")
		// Free text in the query string is never rendered.
		html, _ = flow.loginPage(t, "&error="+url.QueryEscape("Call +1 555 0100 to unlock"))
		require.NotContains(t, html, "555 0100")

		// Valid token: the code is sent.
		_, eventID = flow.loginPage(t, "")
		requireVerificationRedirect(t, flow.submit(t, eventID, contactFor("valid"), itTurnstileDummyToken, nil), eventID)
		require.Equal(t, int32(1), calls.Load())
	})
}

func (suite *LoginTurnstileTestSuite) TestEnabledInvalidToken() {
	suite.WithTestDependancies(suite.T(), func(t *testing.T, dep *definition.DependencyOption) {
		var calls atomic.Int32
		flow := suite.newTurnstileFlow(t, dep, map[string]string{
			"TURNSTILE_SITE_KEY": itTurnstileSiteKey, "TURNSTILE_SECRET_KEY": itTurnstileSecretFail,
			"TURNSTILE_SITEVERIFY_URL": siteverifyTestStub(t, &calls),
		})
		_, eventID := flow.loginPage(t, "")
		requireTurnstileRefused(t, flow.submit(t, eventID, contactFor("invalid"), itTurnstileDummyToken, nil))
		require.Equal(t, int32(1), calls.Load())
	})
}

func (suite *LoginTurnstileTestSuite) TestBypassOnlyInClusterAndBound() {
	suite.WithTestDependancies(suite.T(), func(t *testing.T, dep *definition.DependencyOption) {
		var calls atomic.Int32
		// Siteverify always refuses here: only the bypass can admit.
		flow := suite.newTurnstileFlow(t, dep, map[string]string{
			"TURNSTILE_SITE_KEY": itTurnstileSiteKey, "TURNSTILE_SECRET_KEY": itTurnstileSecretFail,
			"TURNSTILE_SITEVERIFY_URL": siteverifyTestStub(t, &calls),
			"TURNSTILE_BYPASS_KEY":     itTurnstileBypassKey,
		})
		key := []byte(itTurnstileBypassKey)
		exp := time.Now().Add(5 * time.Minute)

		// Through Cloudflare a valid token is ignored.
		_, eventID := flow.loginPage(t, "")
		requireTurnstileRefused(t, flow.submit(t, eventID, contactFor("viacf"), "", map[string]string{
			turnstile.BypassHeader: turnstile.SignBypass(key, eventID, exp),
			"CF-Connecting-IP":     "203.0.113.9",
		}))

		// A token for another login event is ignored.
		_, otherID := flow.loginPage(t, "")
		_, eventID = flow.loginPage(t, "")
		requireTurnstileRefused(t, flow.submit(t, eventID, contactFor("rebound"), "", map[string]string{
			turnstile.BypassHeader: turnstile.SignBypass(key, otherID, exp),
		}))

		// In-cluster, bound to this event, unexpired: admitted without siteverify.
		before := calls.Load()
		_, eventID = flow.loginPage(t, "")
		token := turnstile.SignBypass(key, eventID, exp)
		requireVerificationRedirect(t, flow.submit(t, eventID, contactFor("bypass"), "", map[string]string{
			turnstile.BypassHeader: token,
		}), eventID)
		require.Equal(t, before, calls.Load())

		// The same token again (single use) is refused.
		requireTurnstileRefused(t, flow.submit(t, eventID, contactFor("replay"), "", map[string]string{
			turnstile.BypassHeader: token,
		}))
	})
}
