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
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	profilev1 "buf.build/gen/go/antinvestor/profile/protocolbuffers/go/profile/v1"
	tenancyv1 "buf.build/gen/go/antinvestor/tenancy/protocolbuffers/go/tenancy/v1"
	tenancyv2 "buf.build/gen/go/antinvestor/tenancy/protocolbuffers/go/tenancy/v2"
	"github.com/antinvestor/service-authentication/apps/default/service/handlers"
	"github.com/antinvestor/service-authentication/apps/default/service/handlers/providers"
	"github.com/antinvestor/service-authentication/apps/default/service/models"
	"github.com/antinvestor/service-authentication/apps/default/tests"
	"github.com/antinvestor/service-authentication/pkg/partitionpolicy"
	handlers2 "github.com/gorilla/handlers"
	"github.com/pitabwire/frame/v3/data"
	"github.com/pitabwire/frame/v3/frametests/definition"
	"github.com/pitabwire/util"
	"github.com/rs/xid"
	"github.com/stretchr/testify/require"
)

// workspaceSelectionFixture is a user who signed in at a partition they cannot
// access directly but who has access to one of its child workspaces: the
// situation in which login redirects to the workspace selector.
type workspaceSelectionFixture struct {
	authServer *handlers.AuthServer
	serverURL  string
	oauth      *tests.OAuth2TestClient
	client     *tests.OAuth2Client
	clientID   string
	profileID  string
	childID    string
}

func newWorkspaceSelectionFixture(
	ctx context.Context,
	t *testing.T,
	authServer *handlers.AuthServer,
	serverURL string,
) *workspaceSelectionFixture {
	t.Helper()

	parent, err := tests.NewPartitionForOAuthClient(ctx, authServer.PartitionCli(), "Binding Parent", "Parent partition", data.JSONMap{
		partitionpolicy.PropertyAllowAutoAccess: false,
	})
	require.NoError(t, err)

	redirectURI := serverURL + "/oauth2/callback"
	clientResp, err := authServer.AuthContractCli().CreateOAuthClient(ctx, &tenancyv2.CreateOAuthClientRequest{
		PartitionId: parent.GetId(),
		Name:        "Binding Parent",
		Type:        "public",
		Configuration: &tenancyv2.OAuthClientConfiguration{
			GrantTypes:              []string{"authorization_code", "refresh_token"},
			ResponseTypes:           []string{"code"},
			RedirectUris:            []string{redirectURI},
			Scopes:                  "openid offline_access profile",
			ResourceRecipients:      []string{"https://api.example.test/authentication"},
			TokenEndpointAuthMethod: "none",
		},
	})
	require.NoError(t, err)
	clientID := clientResp.GetData().GetClientId()
	require.NotEmpty(t, clientID)

	childResp, err := authServer.PartitionCli().CreatePartition(ctx, &tenancyv1.CreatePartitionRequest{
		TenantId:    parent.GetTenantId(),
		ParentId:    parent.GetId(),
		Name:        "Binding Child",
		Description: "Child partition",
	})
	require.NoError(t, err)

	profileResp, err := authServer.ProfileCli().Create(ctx, &profilev1.CreateRequest{
		Type:    profilev1.ProfileType_PERSON,
		Contact: util.RandomAlphaNumericString(10) + "@workspace-binding.example.com",
	})
	require.NoError(t, err)

	accessReq := &tenancyv1.CreateAccessRequest{}
	accessReq.SetPartitionId(childResp.GetData().GetId())
	accessReq.SetProfileId(profileResp.GetData().GetId())
	_, err = authServer.PartitionCli().CreateAccess(ctx, accessReq)
	require.NoError(t, err)

	oauth := tests.NewOAuth2TestClient(authServer)
	oauth.SetAuthServiceURL(serverURL)

	return &workspaceSelectionFixture{
		authServer: authServer,
		serverURL:  serverURL,
		oauth:      oauth,
		client: &tests.OAuth2Client{
			ClientID:     clientID,
			RedirectURIs: []string{redirectURI},
			Scope:        "openid offline_access profile",
			Audience:     []string{"https://api.example.test/authentication"},
		},
		clientID:  clientID,
		profileID: profileResp.GetData().GetId(),
		childID:   childResp.GetData().GetId(),
	}
}

// startLogin opens a real Hydra authorization request and returns its login
// challenge, as the browser would receive on /s/login.
func (f *workspaceSelectionFixture) startLogin(ctx context.Context, t *testing.T) string {
	t.Helper()
	var challenge string
	require.Eventually(t, func() bool {
		loginURL, err := f.oauth.InitiateLoginFlow(ctx, f.client)
		if err != nil {
			return false
		}
		parsed, err := url.Parse(loginURL)
		if err != nil {
			return false
		}
		challenge = parsed.Query().Get("login_challenge")
		return challenge != ""
	}, 20*time.Second, 250*time.Millisecond, "hydra never issued a login challenge")
	return challenge
}

// loginEvent persists the login event the login flow records for browser
// session sessionID, created at createdAt.
func (f *workspaceSelectionFixture) loginEvent(
	ctx context.Context,
	t *testing.T,
	sessionID string,
	challenge string,
	createdAt time.Time,
) *models.LoginEvent {
	t.Helper()
	event := &models.LoginEvent{
		ClientID:         f.clientID,
		ProfileID:        f.profileID,
		LoginChallengeID: challenge,
		SessionID:        sessionID,
		Properties: data.JSONMap{
			"login_source": string(models.LoginSourceDirect),
		},
	}
	event.ID = xid.NewWithTime(createdAt).String()
	require.NoError(t, f.authServer.LoginEventRepo().Create(ctx, event))
	return event
}

// sessionCookie is the signed login-storage cookie a browser holding
// sessionID presents.
func (f *workspaceSelectionFixture) sessionCookie(t *testing.T, sessionID string) *http.Cookie {
	t.Helper()
	return loginSessionCookie(t, f.authServer, sessionID)
}

// loginSessionCookie is the signed login-storage cookie a browser holding
// sessionID presents to authServer.
func loginSessionCookie(t *testing.T, authServer *handlers.AuthServer, sessionID string) *http.Cookie {
	t.Helper()
	blockKey, err := hex.DecodeString(authServer.Config().SecureCookieBlockKey)
	require.NoError(t, err)
	codec, err := providers.NewStateCodec(blockKey)
	require.NoError(t, err)
	encoded, err := codec.Encode(handlers.SessionKeyDeviceSessionIDKey, sessionID)
	require.NoError(t, err)
	return &http.Cookie{Name: handlers.SessionKeySessionStorageName, Value: encoded}
}

func (f *workspaceSelectionFixture) do(
	ctx context.Context,
	t *testing.T,
	method string,
	form url.Values,
	cookie *http.Cookie,
) *http.Response {
	t.Helper()
	var body io.Reader
	target := f.serverURL + "/s/access/workspace"
	if method == http.MethodGet {
		target += "?" + form.Encode()
	} else {
		body = strings.NewReader(form.Encode())
	}
	req, err := http.NewRequestWithContext(ctx, method, target, body)
	require.NoError(t, err)
	if method != http.MethodGet {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	if cookie != nil {
		req.AddCookie(cookie)
	}
	client := &http.Client{
		Timeout: HandlerOperationTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := client.Do(req)
	require.NoError(t, err)
	t.Cleanup(func() { _ = resp.Body.Close() })
	return resp
}

func (f *workspaceSelectionFixture) requireUnconsumed(ctx context.Context, t *testing.T, eventID string) {
	t.Helper()
	stored, err := f.authServer.LoginEventRepo().GetByID(ctx, eventID)
	require.NoError(t, err)
	require.NotNil(t, stored)
	require.Nil(t, stored.WorkspaceSelectedAt, "a refused selection must not consume the login event")
	_, selected := stored.Properties["selected_partition_id"]
	require.False(t, selected, "a refused selection must not persist a workspace choice")
}

// TestWorkspaceSelectorSubmit_BindsLoginChallengeAndBrowser covers the
// unauthenticated POST /s/access/workspace. Knowing a login event id (it is the
// session_id claim of every access token) must not let anyone accept a Hydra
// login challenge as that user.
func (suite *HandlersTestSuite) TestWorkspaceSelectorSubmit_BindsLoginChallengeAndBrowser() {
	suite.WithTestDependancies(suite.T(), func(t *testing.T, dep *definition.DependencyOption) {
		testCtx, testCancel := context.WithTimeout(context.Background(), 2*HandlerTestTimeout)
		defer testCancel()

		ctx, authServer, _ := suite.CreateService(t, dep)
		server := httptest.NewServer(handlers2.RecoveryHandler(
			handlers2.PrintRecoveryStack(true))(authServer.SetupRouterV1(ctx)))
		defer server.Close()

		f := newWorkspaceSelectionFixture(testCtx, t, authServer, server.URL)

		t.Run("legitimate selection resumes login once and refuses a replay", func(t *testing.T) {
			sessionID := util.IDString()
			challenge := f.startLogin(testCtx, t)
			event := f.loginEvent(testCtx, t, sessionID, challenge, time.Now())
			form := url.Values{
				"login_event_id":  {event.GetID()},
				"login_challenge": {challenge},
				"partition_id":    {f.childID},
			}

			resp := f.do(testCtx, t, http.MethodPost, form, f.sessionCookie(t, sessionID))
			require.Equal(t, http.StatusSeeOther, resp.StatusCode)
			location := resp.Header.Get("Location")
			require.Contains(t, location, "login_verifier=", "selection must resume the Hydra login")

			stored, err := authServer.LoginEventRepo().GetByID(testCtx, event.GetID())
			require.NoError(t, err)
			require.NotNil(t, stored.WorkspaceSelectedAt, "accepted selection consumes the login event")
			require.Equal(t, f.childID, stored.Properties["selected_partition_id"])

			replay := f.do(testCtx, t, http.MethodPost, form, f.sessionCookie(t, sessionID))
			require.Equal(t, http.StatusForbidden, replay.StatusCode)
		})

		t.Run("a different login challenge is refused", func(t *testing.T) {
			sessionID := util.IDString()
			victimChallenge := f.startLogin(testCtx, t)
			attackerChallenge := f.startLogin(testCtx, t)
			event := f.loginEvent(testCtx, t, sessionID, victimChallenge, time.Now())

			resp := f.do(testCtx, t, http.MethodPost, url.Values{
				"login_event_id":  {event.GetID()},
				"login_challenge": {attackerChallenge},
				"partition_id":    {f.childID},
			}, f.sessionCookie(t, sessionID))

			require.Equal(t, http.StatusForbidden, resp.StatusCode)
			f.requireUnconsumed(testCtx, t, event.GetID())
		})

		refusals := []struct {
			name      string
			eventSID  string
			cookieSID string
			noCookie  bool
			createdAt time.Time
		}{
			{name: "another browser session", eventSID: util.IDString(), cookieSID: util.IDString(), createdAt: time.Now()},
			{name: "no browser session cookie", eventSID: util.IDString(), noCookie: true, createdAt: time.Now()},
			{name: "event without a browser binding", eventSID: "", cookieSID: util.IDString(), createdAt: time.Now()},
			{name: "expired login event", eventSID: "expired-sid", cookieSID: "expired-sid", createdAt: time.Now().Add(-2 * time.Hour)},
		}
		for _, tc := range refusals {
			t.Run(tc.name+" is refused", func(t *testing.T) {
				challenge := "challenge-" + util.IDString()
				event := f.loginEvent(testCtx, t, tc.eventSID, challenge, tc.createdAt)
				var cookie *http.Cookie
				if !tc.noCookie {
					cookie = f.sessionCookie(t, tc.cookieSID)
				}
				form := url.Values{
					"login_event_id":  {event.GetID()},
					"login_challenge": {challenge},
					"partition_id":    {f.childID},
				}

				resp := f.do(testCtx, t, http.MethodPost, form, cookie)
				require.Equal(t, http.StatusForbidden, resp.StatusCode)
				f.requireUnconsumed(testCtx, t, event.GetID())

				page := f.do(testCtx, t, http.MethodGet, url.Values{
					"login_event_id":  {event.GetID()},
					"login_challenge": {challenge},
				}, cookie)
				require.Equal(t, http.StatusForbidden, page.StatusCode,
					"the selector page must not list another session's workspaces")
			})
		}
	})
}

// TestWorkspaceSelectorSubmit_ResumeFreshness: a resume keeps the original
// code login's freshness (auth_time on the token) only when the credential
// answered this login request and the selection comes within 300 s of it;
// otherwise the resumed login's token carries no auth_time.
func (suite *HandlersTestSuite) TestWorkspaceSelectorSubmit_ResumeFreshness() {
	suite.WithTestDependancies(suite.T(), func(t *testing.T, dep *definition.DependencyOption) {
		testCtx, testCancel := context.WithTimeout(context.Background(), 2*HandlerTestTimeout)
		defer testCancel()

		ctx, authServer, _ := suite.CreateService(t, dep)
		server := httptest.NewServer(handlers2.RecoveryHandler(
			handlers2.PrintRecoveryStack(true))(authServer.SetupRouterV1(ctx)))
		defer server.Close()

		f := newWorkspaceSelectionFixture(testCtx, t, authServer, server.URL)

		cases := []struct {
			name          string
			requestedAgo  time.Duration
			credentialAgo time.Duration
			wantFresh     bool
		}{
			{"credential answered this request moments ago", 20 * time.Second, 10 * time.Second, true},
			{"credential 200 s before the selection", 210 * time.Second, 200 * time.Second, true},
			{"credential more than 300 s before the selection", 320 * time.Second, 310 * time.Second, false},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				sessionID := util.IDString()
				challenge := f.startLogin(testCtx, t)
				event := f.loginEvent(testCtx, t, sessionID, challenge, time.Now())
				event.Properties["requested_at"] = time.Now().Add(-tc.requestedAgo).Unix()
				event.Properties["credential_at"] = time.Now().Add(-tc.credentialAgo).Unix()
				_, err := authServer.LoginEventRepo().Update(testCtx, event, "properties")
				require.NoError(t, err)

				resp := f.do(testCtx, t, http.MethodPost, url.Values{
					"login_event_id":  {event.GetID()},
					"login_challenge": {challenge},
					"partition_id":    {f.childID},
				}, f.sessionCookie(t, sessionID))
				require.Equal(t, http.StatusSeeOther, resp.StatusCode)

				// Follow the resumed login through Hydra and consent to a token.
				hydraReq, err := http.NewRequestWithContext(testCtx, http.MethodGet,
					normalizeHydraRedirectURL(resp.Header.Get("Location"), f.oauth.HydraPublicURL), nil)
				require.NoError(t, err)
				hydraResp, err := f.oauth.Client.Do(hydraReq)
				require.NoError(t, err)
				_ = hydraResp.Body.Close()
				next, err := url.Parse(hydraResp.Header.Get("Location"))
				require.NoError(t, err)
				code := next.Query().Get("code")
				if consentChallenge := next.Query().Get("consent_challenge"); consentChallenge != "" {
					consent, consentErr := f.oauth.PerformConsent(testCtx, consentChallenge)
					require.NoError(t, consentErr)
					code = consent.AuthorizationCode
				}
				require.NotEmpty(t, code, "the resumed login completes: %s", next.String())
				token, err := f.oauth.ExchangeCodeForToken(testCtx, f.client, code)
				require.NoError(t, err)

				authTime, fresh := extAuthTime(t, token.AccessToken)
				require.Equal(t, tc.wantFresh, fresh)
				if fresh {
					// auth_time is the credential time, not the resume: with
					// credential at T and resume at T+200 s, a max_age=300
					// check already fails at T+301 s.
					credentialAt := event.Properties["credential_at"].(int64)
					require.Equal(t, credentialAt, int64(authTime))
					require.Less(t, int64(authTime)+300, credentialAt+301)
				}
			})
		}
	})
}
