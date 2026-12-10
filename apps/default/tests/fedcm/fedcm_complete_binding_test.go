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

package fedcm_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"sync"
	"testing"
	"time"

	"github.com/antinvestor/service-authentication/apps/default/service/handlers"
	"github.com/antinvestor/service-authentication/apps/default/tests"
	"github.com/pitabwire/util"
	"github.com/stretchr/testify/require"
)

// loginStorageTransport keeps the login-storage session cookie the way a
// browser does. The cookie is Secure, which net/http's cookie jar never sends
// to the plain-http test server.
type loginStorageTransport struct {
	base    http.RoundTripper
	mu      sync.Mutex
	session *http.Cookie
}

func (lt *loginStorageTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	lt.mu.Lock()
	session := lt.session
	lt.mu.Unlock()
	if session != nil {
		req = req.Clone(req.Context())
		req.AddCookie(&http.Cookie{Name: session.Name, Value: session.Value})
	}
	resp, err := lt.base.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	for _, c := range resp.Cookies() {
		if c.Name == handlers.SessionKeySessionStorageName {
			lt.mu.Lock()
			lt.session = c
			lt.mu.Unlock()
		}
	}
	return resp, nil
}

// newBrowser returns a client with its own cookies and login-storage session.
func newBrowser(t *testing.T) *http.Client {
	t.Helper()
	return &http.Client{
		Jar:       newCookieJar(t),
		Transport: &loginStorageTransport{base: http.DefaultTransport},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
		Timeout: 30 * time.Second,
	}
}

var loginEventIDPattern = regexp.MustCompile(`/s/login/([a-zA-Z0-9_-]+)/post`)

// openLoginPage starts a Hydra authorization for client and loads the
// resulting /s/login page in browser, returning the login event it created.
func (s *FedCMFlowSuite) openLoginPage(
	ctx context.Context,
	t *testing.T,
	oauthCli *tests.OAuth2TestClient,
	client *tests.OAuth2Client,
	browser *http.Client,
) string {
	t.Helper()
	oauthCli.ClearSession()
	loginURL, err := oauthCli.InitiateLoginFlow(ctx, client)
	require.NoError(t, err)
	parsed, err := url.Parse(loginURL)
	require.NoError(t, err)
	require.NotEmpty(t, parsed.Query().Get("login_challenge"))

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.baseURL()+parsed.RequestURI(), nil)
	require.NoError(t, err)
	resp, err := browser.Do(req)
	require.NoError(t, err)
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode, "login page must render")

	match := loginEventIDPattern.FindStringSubmatch(string(body))
	require.Len(t, match, 2, "login page must carry its login event id")
	return match[1]
}

// completeFedCM posts the id_token to /s/login/{loginEventId}/fedcm-complete
// and returns the status and redirect_url.
func (s *FedCMFlowSuite) completeFedCM(
	ctx context.Context,
	t *testing.T,
	browser *http.Client,
	loginEventID string,
	idToken string,
) (int, string) {
	t.Helper()
	payload, err := json.Marshal(map[string]string{"id_token": idToken})
	require.NoError(t, err)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		s.baseURL()+"/s/login/"+loginEventID+"/fedcm-complete", bytes.NewReader(payload))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", s.baseURL())

	resp, err := browser.Do(req)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	var out struct {
		RedirectURL string `json:"redirect_url"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out.RedirectURL
}

// TestFedCMComplete_BindsClientBrowserAndSingleUse covers the login page's
// FedCM probe completion. An id_token from /fedcm/id-assertion may only sign
// in the login it was issued for: the same OAuth client, the browser that
// opened the login page, and only once.
func (s *FedCMFlowSuite) TestFedCMComplete_BindsClientBrowserAndSingleUse() {
	t := s.T()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	authServer := s.Handler()
	require.NotNil(t, authServer)
	authServer.ResetLoginRateLimit(ctx, "127.0.0.1")
	authServer.ResetLoginRateLimit(ctx, "::1")

	oauthCli := tests.NewOAuth2TestClient(authServer)
	oauthCli.SetAuthServiceURL(s.baseURL())
	oauthCli.SetTestingT(t)
	callbackURI := s.baseURL() + "/_internal/fedcm-callback"
	standardURI := s.baseURL() + "/oauth2/callback"
	clientA, err := oauthCli.CreateFedCMOAuth2Client(ctx, "fedcm_complete_a", standardURI, callbackURI)
	require.NoError(t, err)
	clientB, err := oauthCli.CreateFedCMOAuth2Client(ctx, "fedcm_complete_b", standardURI, callbackURI)
	require.NoError(t, err)

	// The victim signs in to the IdP once, so id-assertion can mint tokens.
	victim := newBrowser(t)
	contact := "fedcm-complete-" + util.RandomAlphaNumericString(8) + "@example.com"
	coldStartEventID := s.performFedCMColdStartLogin(t, ctx, victim, contact)
	code, err := oauthCli.GetVerificationCodeByLoginEventID(ctx, authServer, coldStartEventID)
	require.NoError(t, err)
	s.performFedCMVerify(t, ctx, victim, coldStartEventID, code)
	accountID := s.doFedCMAccounts(t, ctx, victim).Accounts[0].ID

	t.Run("an id_token issued to another client is refused", func(t *testing.T) {
		eventA := s.openLoginPage(ctx, t, oauthCli, clientA, victim)
		tokenForB := s.doFedCMIdAssertion(t, ctx, victim, clientB.ClientID, accountID, "nonce-cross-client")

		status, redirect := s.completeFedCM(ctx, t, victim, eventA, tokenForB)
		require.Equal(t, http.StatusUnauthorized, status)
		require.Empty(t, redirect)
	})

	t.Run("another browser's login event is refused", func(t *testing.T) {
		attacker := newBrowser(t)
		_ = s.openLoginPage(ctx, t, oauthCli, clientA, attacker) // the attacker has a login session of their own
		victimEvent := s.openLoginPage(ctx, t, oauthCli, clientA, victim)
		victimToken := s.doFedCMIdAssertion(t, ctx, victim, clientA.ClientID, accountID, "nonce-cross-browser")

		status, redirect := s.completeFedCM(ctx, t, attacker, victimEvent, victimToken)
		require.Equal(t, http.StatusUnauthorized, status)
		require.Empty(t, redirect)

		// The refusal must not burn the token for the victim's own browser.
		status, redirect = s.completeFedCM(ctx, t, victim, victimEvent, victimToken)
		require.Equal(t, http.StatusOK, status)
		require.Contains(t, redirect, "login_verifier=")
	})

	t.Run("the legitimate completion works once and a replay is refused", func(t *testing.T) {
		event := s.openLoginPage(ctx, t, oauthCli, clientA, victim)
		token := s.doFedCMIdAssertion(t, ctx, victim, clientA.ClientID, accountID, "nonce-legit")

		status, redirect := s.completeFedCM(ctx, t, victim, event, token)
		require.Equal(t, http.StatusOK, status)
		require.Contains(t, redirect, "login_verifier=")

		// Replaying the same token into a fresh login of the same browser and
		// client must not sign in again.
		nextEvent := s.openLoginPage(ctx, t, oauthCli, clientA, victim)
		status, redirect = s.completeFedCM(ctx, t, victim, nextEvent, token)
		require.Equal(t, http.StatusUnauthorized, status)
		require.Empty(t, redirect)
	})
}
