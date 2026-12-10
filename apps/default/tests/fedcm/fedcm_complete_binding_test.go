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

// newBrowser returns a client with its own cookies and login-storage session.
func newBrowser(t *testing.T) *http.Client {
	t.Helper()
	return &http.Client{
		Jar:       newCookieJar(t),
		Transport: tests.NewLoginStorageTransport(),
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
		Timeout: 30 * time.Second,
	}
}

var loginEventIDPattern = regexp.MustCompile(`/s/login/([a-zA-Z0-9_-]+)/post`)

// openLoginPage starts a fresh Hydra authorization for client and loads the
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
	return s.loadLoginPage(ctx, t, browser, loginURL)
}

// openLoginPageWith runs the whole authorization in one browser, keeping its
// Hydra cookies, the way a single real browser does.
func (s *FedCMFlowSuite) openLoginPageWith(
	ctx context.Context,
	t *testing.T,
	browser *tests.OAuth2TestClient,
	client *tests.OAuth2Client,
) string {
	t.Helper()
	loginURL, err := browser.InitiateLoginFlow(ctx, client)
	require.NoError(t, err)
	return s.loadLoginPage(ctx, t, browser.Client, loginURL)
}

func (s *FedCMFlowSuite) loadLoginPage(ctx context.Context, t *testing.T, browser *http.Client, loginURL string) string {
	t.Helper()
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
	status, redirect, err := s.postCompletion(ctx, browser, loginEventID, idToken)
	require.NoError(t, err)
	return status, redirect
}

func (s *FedCMFlowSuite) postCompletion(
	ctx context.Context,
	browser *http.Client,
	loginEventID string,
	idToken string,
) (int, string, error) {
	payload, err := json.Marshal(map[string]string{"id_token": idToken})
	if err != nil {
		return 0, "", err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		s.baseURL()+"/s/login/"+loginEventID+"/fedcm-complete", bytes.NewReader(payload))
	if err != nil {
		return 0, "", err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", s.baseURL())

	resp, err := browser.Do(req)
	if err != nil {
		return 0, "", err
	}
	defer func() { _ = resp.Body.Close() }()
	var out struct {
		RedirectURL string `json:"redirect_url"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out.RedirectURL, nil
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
	victim, accountID := s.signedInVictim(ctx, t, authServer, oauthCli)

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

// idAssertionFrom is doFedCMIdAssertion with the Origin header of the relying
// party page that called navigator.credentials.get.
func (s *FedCMFlowSuite) idAssertionFrom(
	ctx context.Context,
	t *testing.T,
	browser *http.Client,
	origin string,
	clientID string,
	accountID string,
) string {
	t.Helper()
	payload, err := json.Marshal(map[string]any{
		"client_id":  clientID,
		"nonce":      "nonce-" + util.RandomAlphaNumericString(8),
		"account_id": accountID,
	})
	require.NoError(t, err)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.baseURL()+"/fedcm/id-assertion", bytes.NewReader(payload))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Sec-Fetch-Dest", "webidentity")
	req.Header.Set("Origin", origin)
	resp, err := browser.Do(req)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	require.Equal(t, http.StatusOK, resp.StatusCode)
	var out struct {
		Token string `json:"token"`
	}
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&out))
	require.NotEmpty(t, out.Token)
	return out.Token
}

// signedInVictim signs a fresh browser in to the IdP and returns it with its
// FedCM account id.
func (s *FedCMFlowSuite) signedInVictim(
	ctx context.Context,
	t *testing.T,
	authServer *handlers.AuthServer,
	oauthCli *tests.OAuth2TestClient,
) (*http.Client, string) {
	t.Helper()
	victim := newBrowser(t)
	return victim, s.signIn(ctx, t, authServer, oauthCli, victim)
}

// signIn signs browser in to the IdP and returns its FedCM account id.
func (s *FedCMFlowSuite) signIn(
	ctx context.Context,
	t *testing.T,
	authServer *handlers.AuthServer,
	oauthCli *tests.OAuth2TestClient,
	browser *http.Client,
) string {
	t.Helper()
	contact := "fedcm-user-" + util.RandomAlphaNumericString(8) + "@example.com"
	eventID := s.performFedCMColdStartLogin(t, ctx, browser, contact)
	code, err := oauthCli.GetVerificationCodeByLoginEventID(ctx, authServer, eventID)
	require.NoError(t, err)
	s.performFedCMVerify(t, ctx, browser, eventID, code)
	return s.doFedCMAccounts(t, ctx, browser).Accounts[0].ID
}

// followToHydra follows a Hydra redirect in browser so Hydra can set its own
// session cookies, as a browser does after a login is accepted.
func followToHydra(ctx context.Context, t *testing.T, browser *http.Client, hydraPublicURL, redirect string) {
	t.Helper()
	target, err := url.Parse(redirect)
	require.NoError(t, err)
	public, err := url.Parse(hydraPublicURL)
	require.NoError(t, err)
	target.Scheme, target.Host = public.Scheme, public.Host
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target.String(), nil)
	require.NoError(t, err)
	resp, err := browser.Do(req)
	require.NoError(t, err)
	_ = resp.Body.Close()
}

// TestFedCMComplete_RefusesRelyingPartyTokensAndNeverRemembersThem covers the
// remembered-session escalation: the owner of client X can obtain a user's
// id_token for X on its own site. Completing a login with it in the owner's
// browser must neither succeed nor leave a Hydra session behind that
// auto-signs that browser in to another client Y.
func (s *FedCMFlowSuite) TestFedCMComplete_RefusesRelyingPartyTokensAndNeverRemembersThem() {
	t := s.T()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	authServer := s.Handler()
	authServer.ResetLoginRateLimit(ctx, "127.0.0.1")
	authServer.ResetLoginRateLimit(ctx, "::1")

	setupCli := tests.NewOAuth2TestClient(authServer)
	setupCli.SetAuthServiceURL(s.baseURL())
	setupCli.SetTestingT(t)
	const rpOrigin = "http://rp-x.example.test"
	callbackURI := s.baseURL() + "/_internal/fedcm-callback"
	clientX, err := setupCli.CreateFedCMOAuth2Client(ctx, "fedcm_rp_x", rpOrigin+"/callback", callbackURI)
	require.NoError(t, err)
	clientY, err := setupCli.CreateFedCMOAuth2Client(ctx, "fedcm_rp_y", s.baseURL()+"/oauth2/callback", callbackURI)
	require.NoError(t, err)

	victimBrowser, accountID := s.signedInVictim(ctx, t, authServer, setupCli)
	// The victim visits X's site; X's page receives the victim's id_token.
	victimToken := s.idAssertionFrom(ctx, t, victimBrowser, rpOrigin, clientX.ClientID, accountID)

	// X's owner drives its own browser through a login for X.
	owner := tests.NewOAuth2TestClient(authServer)
	owner.SetAuthServiceURL(s.baseURL())
	ownerEvent := s.openLoginPageWith(ctx, t, owner, clientX)

	status, redirect := s.completeFedCM(ctx, t, owner.Client, ownerEvent, victimToken)
	require.Equal(t, http.StatusUnauthorized, status, "a token minted for a relying party page must not complete an IdP login")
	if redirect != "" {
		followToHydra(ctx, t, owner.Client, owner.HydraPublicURL, redirect)
	}

	// The owner's browser now authorizes Y: Hydra must not skip the login.
	loginURL, err := owner.InitiateLoginFlow(ctx, clientY)
	require.NoError(t, err)
	parsed, err := url.Parse(loginURL)
	require.NoError(t, err)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.baseURL()+parsed.RequestURI(), nil)
	require.NoError(t, err)
	resp, err := owner.Client.Do(req)
	require.NoError(t, err)
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode, "Y must show the login page, not skip it")
	require.True(t, loginEventIDPattern.Match(body), "Y must render the login form")
}

// TestFedCMComplete_ConcurrentPostsCompleteOnce fires the same completion in
// parallel: exactly one may sign in.
func (s *FedCMFlowSuite) TestFedCMComplete_ConcurrentPostsCompleteOnce() {
	t := s.T()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	authServer := s.Handler()
	authServer.ResetLoginRateLimit(ctx, "127.0.0.1")
	authServer.ResetLoginRateLimit(ctx, "::1")

	oauthCli := tests.NewOAuth2TestClient(authServer)
	oauthCli.SetAuthServiceURL(s.baseURL())
	oauthCli.SetTestingT(t)
	client, err := oauthCli.CreateFedCMOAuth2Client(ctx, "fedcm_concurrent",
		s.baseURL()+"/oauth2/callback", s.baseURL()+"/_internal/fedcm-callback")
	require.NoError(t, err)

	victim, accountID := s.signedInVictim(ctx, t, authServer, oauthCli)

	unknownStatus, _ := s.completeFedCM(ctx, t, victim, util.IDString(),
		s.idAssertionFrom(ctx, t, victim, s.baseURL(), client.ClientID, accountID))
	require.Equal(t, http.StatusUnauthorized, unknownStatus, "an unknown login event gets the same refusal")

	event := s.openLoginPage(ctx, t, oauthCli, client, victim)
	token := s.idAssertionFrom(ctx, t, victim, s.baseURL(), client.ClientID, accountID)

	const attempts = 8
	type outcome struct {
		status int
		err    error
	}
	outcomes := make(chan outcome, attempts)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for range attempts {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			status, _, err := s.postCompletion(ctx, victim, event, token)
			outcomes <- outcome{status: status, err: err}
		}()
	}
	close(start)
	wg.Wait()
	close(outcomes)

	succeeded := 0
	for o := range outcomes {
		require.NoError(t, o.err)
		status := o.status
		if status == http.StatusOK {
			succeeded++
			continue
		}
		require.Equal(t, http.StatusUnauthorized, status)
	}
	require.Equal(t, 1, succeeded, "exactly one concurrent completion may sign in")
}

// TestFedCMComplete_LegitimateCompletionIsNotRemembered signs a user in to
// client X through the login page's FedCM probe, then authorizes client Y in
// the same browser. Hydra must not remember the FedCM login, so Y shows the
// login page instead of skipping it.
func (s *FedCMFlowSuite) TestFedCMComplete_LegitimateCompletionIsNotRemembered() {
	t := s.T()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	authServer := s.Handler()
	authServer.ResetLoginRateLimit(ctx, "127.0.0.1")
	authServer.ResetLoginRateLimit(ctx, "::1")

	setupCli := tests.NewOAuth2TestClient(authServer)
	setupCli.SetAuthServiceURL(s.baseURL())
	setupCli.SetTestingT(t)
	callbackURI := s.baseURL() + "/_internal/fedcm-callback"
	standardURI := s.baseURL() + "/oauth2/callback"
	clientX, err := setupCli.CreateFedCMOAuth2Client(ctx, "fedcm_remember_x", standardURI, callbackURI)
	require.NoError(t, err)
	clientY, err := setupCli.CreateFedCMOAuth2Client(ctx, "fedcm_remember_y", standardURI, callbackURI)
	require.NoError(t, err)

	// One browser does everything: IdP sign-in, the login for X, then Y.
	user := tests.NewOAuth2TestClient(authServer)
	user.SetAuthServiceURL(s.baseURL())
	accountID := s.signIn(ctx, t, authServer, setupCli, user.Client)

	eventX := s.openLoginPageWith(ctx, t, user, clientX)
	token := s.idAssertionFrom(ctx, t, user.Client, s.baseURL(), clientX.ClientID, accountID)
	status, redirect := s.completeFedCM(ctx, t, user.Client, eventX, token)
	require.Equal(t, http.StatusOK, status)
	require.Contains(t, redirect, "login_verifier=")
	followToHydra(ctx, t, user.Client, user.HydraPublicURL, redirect)

	loginURL, err := user.InitiateLoginFlow(ctx, clientY)
	require.NoError(t, err)
	parsed, err := url.Parse(loginURL)
	require.NoError(t, err)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.baseURL()+parsed.RequestURI(), nil)
	require.NoError(t, err)
	resp, err := user.Client.Do(req)
	require.NoError(t, err)
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode, "Y must show the login page, not skip it")
	require.True(t, loginEventIDPattern.Match(body), "Y must render the login form")
}

// openReauthLoginPage is openLoginPage for an authorization that asks the
// person to authenticate again (prompt=login).
func (s *FedCMFlowSuite) openReauthLoginPage(
	ctx context.Context,
	t *testing.T,
	oauthCli *tests.OAuth2TestClient,
	client *tests.OAuth2Client,
	browser *http.Client,
) string {
	t.Helper()
	oauthCli.ClearSession()
	loginURL, err := oauthCli.InitiateLoginFlowWithParams(ctx, client, url.Values{"prompt": {"login"}})
	require.NoError(t, err)
	return s.loadLoginPage(ctx, t, browser, loginURL)
}

// TestFedCMComplete_ReauthRefusalOnlyReachesTheBoundBrowser covers the order
// of refusals around a re-authentication request: an unbound caller always
// gets the uniform 401, so it cannot learn that reauthentication was asked
// for; the bound browser gets 403 login_required and nothing is spent.
func (s *FedCMFlowSuite) TestFedCMComplete_ReauthRefusalOnlyReachesTheBoundBrowser() {
	t := s.T()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	authServer := s.Handler()
	authServer.ResetLoginRateLimit(ctx, "127.0.0.1")
	authServer.ResetLoginRateLimit(ctx, "::1")

	oauthCli := tests.NewOAuth2TestClient(authServer)
	oauthCli.SetAuthServiceURL(s.baseURL())
	oauthCli.SetTestingT(t)
	client, err := oauthCli.CreateFedCMOAuth2Client(ctx, "fedcm_reauth",
		s.baseURL()+"/oauth2/callback", s.baseURL()+"/_internal/fedcm-callback")
	require.NoError(t, err)

	victim, accountID := s.signedInVictim(ctx, t, authServer, oauthCli)
	attacker := newBrowser(t)
	_ = s.openLoginPage(ctx, t, oauthCli, client, attacker)

	t.Run("an unbound caller gets 401 whether or not reauthentication was requested", func(t *testing.T) {
		plainEvent := s.openLoginPage(ctx, t, oauthCli, client, victim)
		reauthEvent := s.openReauthLoginPage(ctx, t, oauthCli, client, victim)
		for name, event := range map[string]string{"plain": plainEvent, "reauth": reauthEvent} {
			token := s.idAssertionFrom(ctx, t, victim, s.baseURL(), client.ClientID, accountID)
			status, redirect := s.completeFedCM(ctx, t, attacker, event, token)
			require.Equal(t, http.StatusUnauthorized, status, "%s event from an unbound browser", name)
			require.Empty(t, redirect)
		}
	})

	t.Run("the bound browser gets 403 on a reauth request and nothing is spent", func(t *testing.T) {
		reauthEvent := s.openReauthLoginPage(ctx, t, oauthCli, client, victim)
		token := s.idAssertionFrom(ctx, t, victim, s.baseURL(), client.ClientID, accountID)

		status, redirect := s.completeFedCM(ctx, t, victim, reauthEvent, token)
		require.Equal(t, http.StatusForbidden, status)
		require.Empty(t, redirect)

		stored, err := authServer.LoginEventRepo().GetByID(ctx, reauthEvent)
		require.NoError(t, err)
		if stored != nil {
			require.Nil(t, stored.FedCMCompletedAt, "a refused reauth request must not spend the claim")
		}

		// The token was not spent either: it still completes an ordinary login.
		plainEvent := s.openLoginPage(ctx, t, oauthCli, client, victim)
		status, redirect = s.completeFedCM(ctx, t, victim, plainEvent, token)
		require.Equal(t, http.StatusOK, status)
		require.Contains(t, redirect, "login_verifier=")
	})
}

// TestFedCMComplete_OneTokenCompletesOneLogin posts the same id_token to two
// login events of the same browser and client at once: only one may sign in.
func (s *FedCMFlowSuite) TestFedCMComplete_OneTokenCompletesOneLogin() {
	t := s.T()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	authServer := s.Handler()
	authServer.ResetLoginRateLimit(ctx, "127.0.0.1")
	authServer.ResetLoginRateLimit(ctx, "::1")

	oauthCli := tests.NewOAuth2TestClient(authServer)
	oauthCli.SetAuthServiceURL(s.baseURL())
	oauthCli.SetTestingT(t)
	client, err := oauthCli.CreateFedCMOAuth2Client(ctx, "fedcm_one_token",
		s.baseURL()+"/oauth2/callback", s.baseURL()+"/_internal/fedcm-callback")
	require.NoError(t, err)

	victim, accountID := s.signedInVictim(ctx, t, authServer, oauthCli)
	first := s.openLoginPage(ctx, t, oauthCli, client, victim)
	second := s.openLoginPage(ctx, t, oauthCli, client, victim)
	token := s.idAssertionFrom(ctx, t, victim, s.baseURL(), client.ClientID, accountID)

	type outcome struct {
		status int
		err    error
	}
	outcomes := make(chan outcome, 2)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for _, event := range []string{first, second} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			status, _, postErr := s.postCompletion(ctx, victim, event, token)
			outcomes <- outcome{status: status, err: postErr}
		}()
	}
	close(start)
	wg.Wait()
	close(outcomes)

	succeeded := 0
	for o := range outcomes {
		require.NoError(t, o.err)
		if o.status == http.StatusOK {
			succeeded++
			continue
		}
		require.Equal(t, http.StatusUnauthorized, o.status)
	}
	require.Equal(t, 1, succeeded, "one id_token completes one login")
}
