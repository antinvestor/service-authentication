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
	"bytes"
	"context"
	"encoding/json"
	"html"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	profilev1 "buf.build/gen/go/antinvestor/profile/protocolbuffers/go/profile/v1"
	tenancyv1 "buf.build/gen/go/antinvestor/tenancy/protocolbuffers/go/tenancy/v1"
	tenancyv2 "buf.build/gen/go/antinvestor/tenancy/protocolbuffers/go/tenancy/v2"
	"github.com/antinvestor/service-authentication/apps/default/service/models"
	"github.com/antinvestor/service-authentication/apps/default/tests"
	"github.com/antinvestor/service-authentication/pkg/partitionpolicy"
	handlers2 "github.com/gorilla/handlers"
	"github.com/pitabwire/frame/v3/data"
	"github.com/pitabwire/frame/v3/frametests/definition"
	"github.com/pitabwire/util"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/stretchr/testify/suite"
)

// Test timeout constants
const (
	HandlerTestTimeout      = 60 * time.Second // Overall test timeout
	HandlerOperationTimeout = 15 * time.Second // Individual operation timeout
)

type HandlersTestSuite struct {
	tests.BaseTestSuite
}

func (suite *HandlersTestSuite) TestErrorEndpoint() {
	testCases := []struct {
		name           string
		endpoint       string
		expectedStatus int
		expectedType   string
	}{
		{
			name:           "ShowErrorPage",
			endpoint:       "/error",
			expectedStatus: http.StatusInternalServerError,
			expectedType:   "text/html",
		},
	}

	suite.WithTestDependancies(suite.T(), func(t *testing.T, dep *definition.DependencyOption) {
		testCtx, testCancel := context.WithTimeout(context.Background(), HandlerTestTimeout)
		defer testCancel()

		ctx, authServer, _ := suite.CreateService(t, dep)

		handler := handlers2.RecoveryHandler(
			handlers2.PrintRecoveryStack(true))(
			authServer.SetupRouterV1(ctx))
		server := httptest.NewServer(handler)
		defer server.Close()

		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				opCtx, opCancel := context.WithTimeout(testCtx, HandlerOperationTimeout)
				defer opCancel()

				client := &http.Client{Timeout: HandlerOperationTimeout}

				req, err := http.NewRequestWithContext(opCtx, "GET", server.URL+tc.endpoint, nil)
				require.NoError(t, err)

				resp, err := client.Do(req)
				require.NoError(t, err)
				defer util.CloseAndLogOnError(ctx, resp.Body)

				assert.Equal(t, tc.expectedStatus, resp.StatusCode)
				assert.Contains(t, resp.Header.Get("Content-Type"), tc.expectedType)

				body := make([]byte, 1024)
				n, _ := resp.Body.Read(body)
				bodyStr := string(body[:n])
				assert.Contains(t, bodyStr, "<title>Error | Stawi</title>")
			})
		}
	})
}

func (suite *HandlersTestSuite) TestAccessInstructionsEndpoint() {
	suite.WithTestDependancies(suite.T(), func(t *testing.T, dep *definition.DependencyOption) {
		testCtx, testCancel := context.WithTimeout(context.Background(), HandlerTestTimeout)
		defer testCancel()

		ctx, authServer, _ := suite.CreateService(t, dep)

		handler := handlers2.RecoveryHandler(
			handlers2.PrintRecoveryStack(true))(
			authServer.SetupRouterV1(ctx))
		server := httptest.NewServer(handler)
		defer server.Close()

		opCtx, opCancel := context.WithTimeout(testCtx, HandlerOperationTimeout)
		defer opCancel()

		client := &http.Client{Timeout: HandlerOperationTimeout}
		req, err := http.NewRequestWithContext(
			opCtx,
			"GET",
			server.URL+"/s/access/help?partition_name=Stawi&support_contacts=%7B%22email%22%3A%22info%40stawi.im%22%2C%22msisdn%22%3A%22%2B256757546244%22%7D",
			nil,
		)
		require.NoError(t, err)

		resp, err := client.Do(req)
		require.NoError(t, err)
		defer util.CloseAndLogOnError(ctx, resp.Body)

		assert.Equal(t, http.StatusOK, resp.StatusCode)
		assert.Contains(t, resp.Header.Get("Content-Type"), "text/html")

		body, err := io.ReadAll(resp.Body)
		require.NoError(t, err)
		bodyStr := html.UnescapeString(string(body))
		assert.Contains(t, bodyStr, "Access Required")
		assert.Contains(t, bodyStr, "info@stawi.im")
		assert.Contains(t, bodyStr, "+256757546244")
		assert.Contains(t, bodyStr, "href=\"tel:+256757546244\"")
	})
}

func (suite *HandlersTestSuite) TestWorkspaceSelectorEndpoint() {
	suite.WithTestDependancies(suite.T(), func(t *testing.T, dep *definition.DependencyOption) {
		testCtx, testCancel := context.WithTimeout(context.Background(), HandlerTestTimeout)
		defer testCancel()

		ctx, authServer, _ := suite.CreateService(t, dep)

		handler := handlers2.RecoveryHandler(
			handlers2.PrintRecoveryStack(true))(
			authServer.SetupRouterV1(ctx))
		server := httptest.NewServer(handler)
		defer server.Close()

		opCtx, opCancel := context.WithTimeout(testCtx, HandlerOperationTimeout)
		defer opCancel()

		parentPartition, err := tests.NewPartitionForOAuthClient(opCtx, authServer.PartitionCli(), "Workspace Parent", "Parent partition", data.JSONMap{
			partitionpolicy.PropertyAllowAutoAccess: false,
		})
		require.NoError(t, err)
		oauthClientResponse, err := authServer.AuthContractCli().CreateOAuthClient(opCtx, &tenancyv2.CreateOAuthClientRequest{
			PartitionId: parentPartition.GetId(),
			Name:        "Workspace Parent",
			Type:        "public",
			Configuration: &tenancyv2.OAuthClientConfiguration{
				GrantTypes:              []string{"authorization_code", "refresh_token"},
				ResponseTypes:           []string{"code"},
				RedirectUris:            []string{server.URL + "/oauth2/callback"},
				Scopes:                  "openid offline_access profile",
				ResourceRecipients:      []string{"https://api.example.test/authentication"},
				TokenEndpointAuthMethod: "none",
			},
		})
		require.NoError(t, err)
		require.NotNil(t, oauthClientResponse.GetData())

		childResp, err := authServer.PartitionCli().CreatePartition(opCtx, &tenancyv1.CreatePartitionRequest{
			TenantId:    parentPartition.GetTenantId(),
			ParentId:    parentPartition.GetId(),
			Name:        "Workspace Child",
			Description: "Child partition",
		})
		require.NoError(t, err)
		childPartition := childResp.GetData()
		require.NotNil(t, childPartition)

		profileResp, err := authServer.ProfileCli().Create(opCtx, &profilev1.CreateRequest{
			Type:    profilev1.ProfileType_PERSON,
			Contact: "workspace-selector@example.com",
		})
		require.NoError(t, err)
		profile := profileResp.GetData()
		require.NotNil(t, profile)

		createAccessReq := &tenancyv1.CreateAccessRequest{}
		createAccessReq.SetPartitionId(childPartition.GetId())
		createAccessReq.SetProfileId(profile.GetId())

		_, err = authServer.PartitionCli().CreateAccess(opCtx, createAccessReq)
		require.NoError(t, err)

		loginEvent := &models.LoginEvent{
			ClientID:         oauthClientResponse.GetData().GetClientId(),
			ProfileID:        profile.GetId(),
			LoginChallengeID: "workspace-challenge",
			SessionID:        "workspace-browser-session",
		}
		loginEvent.ID = util.IDString()
		err = authServer.LoginEventRepo().Create(opCtx, loginEvent)
		require.NoError(t, err)

		client := &http.Client{Timeout: HandlerOperationTimeout}
		req, err := http.NewRequestWithContext(
			opCtx,
			"GET",
			server.URL+"/s/access/workspace?login_event_id="+loginEvent.GetID()+"&login_challenge="+loginEvent.LoginChallengeID,
			nil,
		)
		require.NoError(t, err)
		req.AddCookie(loginSessionCookie(t, authServer, loginEvent.SessionID))

		resp, err := client.Do(req)
		require.NoError(t, err)
		defer util.CloseAndLogOnError(ctx, resp.Body)

		assert.Equal(t, http.StatusOK, resp.StatusCode)
		assert.Contains(t, resp.Header.Get("Content-Type"), "text/html")

		body, err := io.ReadAll(resp.Body)
		require.NoError(t, err)
		bodyStr := html.UnescapeString(string(body))
		assert.Contains(t, bodyStr, "Select Your Workspace")
		assert.Contains(t, bodyStr, "Workspace Child")
		assert.Contains(t, bodyStr, "name=\"partition_id\"")
		assert.Contains(t, bodyStr, "value=\""+childPartition.GetId()+"\"")
	})
}

func (suite *HandlersTestSuite) TestTokenEnrichmentEndpoint() {
	suite.WithTestDependancies(suite.T(), func(t *testing.T, dep *definition.DependencyOption) {
		testCtx, testCancel := context.WithTimeout(context.Background(), HandlerTestTimeout)
		defer testCancel()

		ctx, authServer, _ := suite.CreateService(t, dep)

		handler := handlers2.RecoveryHandler(
			handlers2.PrintRecoveryStack(true))(
			authServer.SetupRouterV1(ctx))
		server := httptest.NewServer(handler)
		defer server.Close()

		opCtx, opCancel := context.WithTimeout(testCtx, HandlerOperationTimeout)
		defer opCancel()

		client := &http.Client{Timeout: HandlerOperationTimeout}

		webhookReq := map[string]any{
			"token": "test-token",
		}
		jsonData, err := json.Marshal(webhookReq)
		require.NoError(t, err)

		req, err := http.NewRequestWithContext(opCtx, "POST", server.URL+"/webhook/token", bytes.NewBuffer(jsonData))
		require.NoError(t, err)
		req.Header.Set("Content-Type", "application/json")

		resp, err := client.Do(req)
		require.NoError(t, err)
		defer util.CloseAndLogOnError(ctx, resp.Body)

		assert.True(t, resp.StatusCode >= 200 && resp.StatusCode < 500, "Should return valid HTTP status")
	})
}

func (suite *HandlersTestSuite) TestTokenEnrichmentWithSystemInternal() {
	suite.WithTestDependancies(suite.T(), func(t *testing.T, dep *definition.DependencyOption) {
		testCtx, testCancel := context.WithTimeout(context.Background(), HandlerTestTimeout)
		defer testCancel()

		ctx, authServer, _ := suite.CreateService(t, dep)

		handler := handlers2.RecoveryHandler(
			handlers2.PrintRecoveryStack(true))(
			authServer.SetupRouterV1(ctx))
		server := httptest.NewServer(handler)
		defer server.Close()

		opCtx, opCancel := context.WithTimeout(testCtx, HandlerOperationTimeout)
		defer opCancel()

		client := &http.Client{Timeout: HandlerOperationTimeout}

		webhookReq := map[string]any{
			"granted_scopes": []string{"openid", "offline", "internal"},
			"client_id":      "dev_authentication_tests",
			"grant_type":     "client_credentials",
			"session": map[string]any{
				"access_token": map[string]any{
					"tenant_id":    "c2f4j7au6s7f91uqnojg",
					"partition_id": "c2f4j7au6s7f91uqnokg",
					"roles":        []string{"internal"},
					"profile_id":   "dev_authentication_tests",
				},
			},
		}
		jsonData, err := json.Marshal(webhookReq)
		require.NoError(t, err)

		req, err := http.NewRequestWithContext(opCtx, "POST", server.URL+"/webhook/enrich/access-token", bytes.NewBuffer(jsonData))
		require.NoError(t, err)
		req.Header.Set("Content-Type", "application/json")

		resp, err := client.Do(req)
		require.NoError(t, err)
		defer util.CloseAndLogOnError(ctx, resp.Body)

		assert.Equal(t, http.StatusOK, resp.StatusCode, "system_internal token enrichment should succeed")

		var response map[string]any
		err = json.NewDecoder(resp.Body).Decode(&response)
		require.NoError(t, err)

		session, ok := response["session"].(map[string]any)
		require.True(t, ok, "response should have session key")

		accessToken, ok := session["access_token"].(map[string]any)
		require.True(t, ok, "session should have access_token")

		roles, ok := accessToken["roles"].([]any)
		require.True(t, ok, "access_token should have roles")
		assert.Contains(t, roles, "internal")

		assert.Equal(t, "dev_authentication_tests", accessToken["profile_id"])
		assert.Equal(t, "c2f4j7au6s7f91uqnojg", accessToken["tenant_id"])
		assert.Equal(t, "c2f4j7au6s7f91uqnokg", accessToken["partition_id"])
	})
}

func (suite *HandlersTestSuite) TestTokenEnrichmentClientCredentialsCreatesLoginEvent() {
	suite.WithTestDependancies(suite.T(), func(t *testing.T, dep *definition.DependencyOption) {
		testCtx, testCancel := context.WithTimeout(context.Background(), HandlerTestTimeout)
		defer testCancel()

		ctx, authServer, _ := suite.CreateService(t, dep)

		handler := handlers2.RecoveryHandler(
			handlers2.PrintRecoveryStack(true))(
			authServer.SetupRouterV1(ctx))
		server := httptest.NewServer(handler)
		defer server.Close()

		opCtx, opCancel := context.WithTimeout(testCtx, HandlerOperationTimeout)
		defer opCancel()

		client := &http.Client{Timeout: HandlerOperationTimeout}

		webhookReq := map[string]any{
			"client_id":      "dev_authentication_tests",
			"grant_type":     "client_credentials",
			"granted_scopes": []string{"openid", "internal"},
			"session":        map[string]any{},
		}
		jsonData, err := json.Marshal(webhookReq)
		require.NoError(t, err)

		req, err := http.NewRequestWithContext(opCtx, "POST", server.URL+"/webhook/enrich/access-token", bytes.NewBuffer(jsonData))
		require.NoError(t, err)
		req.Header.Set("Content-Type", "application/json")

		resp, err := client.Do(req)
		require.NoError(t, err)
		defer util.CloseAndLogOnError(ctx, resp.Body)

		require.Equal(t, http.StatusOK, resp.StatusCode)

		var response map[string]any
		err = json.NewDecoder(resp.Body).Decode(&response)
		require.NoError(t, err)

		session, ok := response["session"].(map[string]any)
		require.True(t, ok)
		accessToken, ok := session["access_token"].(map[string]any)
		require.True(t, ok)

		// SA tokens use a stable synthetic session id (sa_sess_<client_id>), not a DB login_events row.
		// Audit is async via events when eventsMan is configured; tests typically do not wire that.
		const clientID = "dev_authentication_tests"
		expectedSessionID := "sa_sess_" + clientID
		loginEventID, _ := accessToken["login_event_id"].(string)
		sessionID, _ := accessToken["session_id"].(string)
		require.Equal(t, expectedSessionID, loginEventID)
		require.Equal(t, expectedSessionID, sessionID)
		require.Equal(t, clientID, accessToken["profile_id"])
		require.Equal(t, "c2f4j7au6s7f91uqnojg", accessToken["tenant_id"])
		require.Equal(t, "c2f4j7au6s7f91uqnokg", accessToken["partition_id"])
		// service_name comes from the Hydra client metadata written by tenancy
		// client sync; audit binds the producer's entries to it.
		require.Equal(t, "authentication_tests", accessToken["service_name"])
		// Service accounts never log in interactively: no auth_time.
		require.NotContains(t, accessToken, "auth_time")

		// Synthetic ids are not persisted as login_events rows.
		loginEvent, err := authServer.LoginEventRepo().GetByID(opCtx, loginEventID)
		if err == nil {
			require.Nil(t, loginEvent)
		}
	})
}

// TestTokenEnrichmentUserAuthTime checks that human access tokens carry
// auth_time (unix seconds) taken from Hydra's login session authenticated_at,
// which Hydra v26 sends as session.id_token.id_token_claims.auth_time. A
// refresh keeps the original login time; a value carried in the session
// extras is never trusted on its own.
func (suite *HandlersTestSuite) TestTokenEnrichmentUserAuthTime() {
	loginAt := time.Date(2026, 12, 10, 9, 30, 15, 123456789, time.UTC)
	userExtras := func(extra map[string]any) map[string]any {
		claims := map[string]any{
			"tenant_id":    "c2f4j7au6s7f91uqnojg",
			"partition_id": "c2f4j7au6s7f91uqnokg",
			"access_id":    "access-fresh-login",
			"session_id":   "login-event-fresh-login",
			"profile_id":   "profile-fresh-login",
			"roles":        []string{"user"},
		}
		for k, v := range extra {
			claims[k] = v
		}
		return claims
	}

	testCases := []struct {
		name         string
		grantType    string
		extra        map[string]any
		idTokenClaim any
		acr          string
		wantAuthTime any // nil means the claim must be absent
	}{
		{
			name:         "credential login (2_factor) carries the login time",
			grantType:    "authorization_code",
			extra:        userExtras(nil),
			idTokenClaim: loginAt.Format(time.RFC3339Nano),
			acr:          "2_factor",
			wantAuthTime: float64(loginAt.Unix()),
		},
		{
			name:         "remember-me login is not a fresh login",
			grantType:    "authorization_code",
			extra:        userExtras(nil),
			idTokenClaim: loginAt.Format(time.RFC3339Nano),
			acr:          "remembered",
		},
		{
			name:         "skipped login (session refresh) is not a fresh login",
			grantType:    "authorization_code",
			extra:        userExtras(nil),
			idTokenClaim: loginAt.Format(time.RFC3339Nano),
			acr:          "session_refresh",
		},
		{
			name:         "own-IdP FedCM login is not a fresh login",
			grantType:    "authorization_code",
			extra:        userExtras(nil),
			idTokenClaim: loginAt.Format(time.RFC3339Nano),
			acr:          "fedcm",
		},
		{
			name:         "workspace resume without credentials is not a fresh login",
			grantType:    "refresh_token",
			extra:        userExtras(map[string]any{"auth_time": float64(loginAt.Unix())}),
			idTokenClaim: loginAt.Format(time.RFC3339Nano),
			acr:          "workspace_select",
		},
		{
			name:         "authorization code token carries the login time",
			grantType:    "authorization_code",
			extra:        userExtras(nil),
			idTokenClaim: loginAt.Format(time.RFC3339Nano),
			acr:          "2_factor",
			wantAuthTime: float64(loginAt.Unix()),
		},
		{
			name:         "refresh keeps the original login time over a carried value",
			grantType:    "refresh_token",
			extra:        userExtras(map[string]any{"auth_time": float64(loginAt.Add(time.Hour).Unix())}),
			idTokenClaim: loginAt.Format(time.RFC3339Nano),
			acr:          "2_factor",
			wantAuthTime: float64(loginAt.Unix()),
		},
		{
			name:         "zero login time drops a carried value",
			grantType:    "refresh_token",
			extra:        userExtras(map[string]any{"auth_time": float64(loginAt.Unix())}),
			idTokenClaim: "0001-01-01T00:00:00Z",
			acr:          "2_factor",
		},
		{
			name:      "missing login time leaves the claim absent",
			grantType: "authorization_code",
			extra:     userExtras(nil),
			acr:       "2_factor",
		},
		{
			name:         "a verified-fresh provider login carries the login time",
			grantType:    "authorization_code",
			extra:        userExtras(nil),
			idTokenClaim: loginAt.Format(time.RFC3339Nano),
			acr:          "provider_verified",
			wantAuthTime: float64(loginAt.Unix()),
		},
		{
			name:         "a resumed login's auth_time is the credential time, not Hydra's accept time",
			grantType:    "authorization_code",
			extra:        userExtras(map[string]any{"credential_at": float64(loginAt.Add(-200 * time.Second).Unix())}),
			idTokenClaim: loginAt.Format(time.RFC3339Nano),
			acr:          "2_factor",
			wantAuthTime: float64(loginAt.Add(-200 * time.Second).Unix()),
		},
		{
			name:         "a refresh keeps the credential time",
			grantType:    "refresh_token",
			extra:        userExtras(map[string]any{"credential_at": float64(loginAt.Add(-200 * time.Second).Unix())}),
			idTokenClaim: loginAt.Format(time.RFC3339Nano),
			acr:          "provider_verified",
			wantAuthTime: float64(loginAt.Add(-200 * time.Second).Unix()),
		},
		{
			name:         "a credential time after Hydra's login time does not raise auth_time",
			grantType:    "authorization_code",
			extra:        userExtras(map[string]any{"credential_at": float64(loginAt.Add(time.Minute).Unix())}),
			idTokenClaim: loginAt.Format(time.RFC3339Nano),
			acr:          "2_factor",
			wantAuthTime: float64(loginAt.Unix()),
		},
		{
			name:         "credential time 0 falls back to Hydra's login time",
			grantType:    "authorization_code",
			extra:        userExtras(map[string]any{"credential_at": float64(0)}),
			idTokenClaim: loginAt.Format(time.RFC3339Nano),
			acr:          "2_factor",
			wantAuthTime: float64(loginAt.Unix()),
		},
		{
			name:         "a credential time never makes a non-fresh acr fresh",
			grantType:    "authorization_code",
			extra:        userExtras(map[string]any{"credential_at": float64(loginAt.Unix())}),
			idTokenClaim: loginAt.Format(time.RFC3339Nano),
			acr:          "workspace_select",
		},
		{
			name:         "a missing acr is not a fresh login",
			grantType:    "authorization_code",
			extra:        userExtras(nil),
			idTokenClaim: loginAt.Format(time.RFC3339Nano),
		},
	}
	// Only credential acrs count (allowlist): every other acr, including
	// arbitrary auth sources forwarded on a workspace resume, gets none.
	for _, acr := range []string{
		"provider_unverified", "native", "google", "facebook", "apple", "microsoft",
		"direct", "2_FACTOR", "something-new",
	} {
		testCases = append(testCases, struct {
			name         string
			grantType    string
			extra        map[string]any
			idTokenClaim any
			acr          string
			wantAuthTime any
		}{
			name:         "acr " + acr + " is not a fresh login",
			grantType:    "authorization_code",
			extra:        userExtras(map[string]any{"auth_time": float64(loginAt.Unix())}),
			idTokenClaim: loginAt.Format(time.RFC3339Nano),
			acr:          acr,
		})
	}

	suite.WithTestDependancies(suite.T(), func(t *testing.T, dep *definition.DependencyOption) {
		ctx, authServer, _ := suite.CreateService(t, dep)
		server := httptest.NewServer(handlers2.RecoveryHandler(
			handlers2.PrintRecoveryStack(true))(authServer.SetupRouterV1(ctx)))
		defer server.Close()
		client := &http.Client{Timeout: HandlerOperationTimeout}

		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				opCtx, opCancel := context.WithTimeout(ctx, HandlerOperationTimeout)
				defer opCancel()

				idTokenClaims := map[string]any{"sub": "profile-fresh-login"}
				if tc.idTokenClaim != nil {
					idTokenClaims["auth_time"] = tc.idTokenClaim
				}
				if tc.acr != "" {
					idTokenClaims["acr"] = tc.acr
				}
				// Shape of Hydra v26's TokenHookRequest (oauth2.Session JSON).
				webhookReq := map[string]any{
					"session": map[string]any{
						"id_token":  map[string]any{"id_token_claims": idTokenClaims, "subject": "profile-fresh-login"},
						"extra":     tc.extra,
						"client_id": "fresh-login-spa",
					},
					"request": map[string]any{
						"client_id":      "fresh-login-spa",
						"granted_scopes": []string{"openid", "offline_access"},
						"grant_types":    []string{tc.grantType},
					},
				}
				body, err := json.Marshal(webhookReq)
				require.NoError(t, err)
				req, err := http.NewRequestWithContext(opCtx, http.MethodPost,
					server.URL+"/webhook/enrich/access-token", bytes.NewReader(body))
				require.NoError(t, err)
				req.Header.Set("Content-Type", "application/json")

				resp, err := client.Do(req)
				require.NoError(t, err)
				defer util.CloseAndLogOnError(ctx, resp.Body)
				require.Equal(t, http.StatusOK, resp.StatusCode)

				var response map[string]any
				require.NoError(t, json.NewDecoder(resp.Body).Decode(&response))
				session, ok := response["session"].(map[string]any)
				require.True(t, ok, "response should have session")
				accessToken, ok := session["access_token"].(map[string]any)
				require.True(t, ok, "session should have access_token")
				require.Equal(t, "profile-fresh-login", accessToken["profile_id"])

				got, present := accessToken["auth_time"]
				if tc.wantAuthTime == nil {
					require.False(t, present, "auth_time must be absent, got %v", got)
					return
				}
				require.Equal(t, tc.wantAuthTime, got)
			})
		}
	})
}

// TestTokenEnrichmentSlowPathAuthTime: when the session claims are
// incomplete the hook rebuilds them from the login event; the rebuilt claims
// keep the credential time, so a resumed login's auth_time is still the
// credential's, not Hydra's later acceptance.
func (suite *HandlersTestSuite) TestTokenEnrichmentSlowPathAuthTime() {
	acceptedAt := time.Now().Truncate(time.Second)
	credentialAt := acceptedAt.Add(-200 * time.Second)

	suite.WithTestDependancies(suite.T(), func(t *testing.T, dep *definition.DependencyOption) {
		ctx, authServer, _ := suite.CreateService(t, dep)
		server := httptest.NewServer(handlers2.RecoveryHandler(
			handlers2.PrintRecoveryStack(true))(authServer.SetupRouterV1(ctx)))
		defer server.Close()
		client := &http.Client{Timeout: HandlerOperationTimeout}

		cases := []struct {
			name       string
			eventProps data.JSONMap
			extra      map[string]any
		}{
			{
				name:       "credential time from the login event",
				eventProps: data.JSONMap{"credential_at": credentialAt.Unix(), "login_source": "direct"},
			},
			{
				name:       "credential time from the consent claims",
				eventProps: data.JSONMap{"login_source": "direct"},
				extra:      map[string]any{"credential_at": float64(credentialAt.Unix())},
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				event := &models.LoginEvent{
					ProfileID:  "profile-" + util.IDString(),
					ContactID:  "contact-" + util.IDString(),
					AccessID:   "access-" + util.IDString(),
					Properties: tc.eventProps,
				}
				event.TenantID = "c2f4j7au6s7f91uqnojg"
				event.PartitionID = "c2f4j7au6s7f91uqnokg"
				event.ID = util.IDString()
				require.NoError(t, authServer.LoginEventRepo().Create(ctx, event))

				// Incomplete extras (no access_id) force the slow path.
				extra := map[string]any{"session_id": event.GetID(), "profile_id": event.ProfileID}
				for k, v := range tc.extra {
					extra[k] = v
				}
				body, err := json.Marshal(map[string]any{
					"session": map[string]any{
						"id_token": map[string]any{"id_token_claims": map[string]any{
							"sub": event.ProfileID, "acr": "2_factor", "auth_time": acceptedAt.Format(time.RFC3339),
						}},
						"extra": extra,
					},
					"request": map[string]any{"client_id": "slow-path-spa", "grant_types": []string{"authorization_code"}},
				})
				require.NoError(t, err)
				req, err := http.NewRequestWithContext(ctx, http.MethodPost,
					server.URL+"/webhook/enrich/access-token", bytes.NewReader(body))
				require.NoError(t, err)
				req.Header.Set("Content-Type", "application/json")
				resp, err := client.Do(req)
				require.NoError(t, err)
				defer util.CloseAndLogOnError(ctx, resp.Body)
				require.Equal(t, http.StatusOK, resp.StatusCode)

				var response map[string]any
				require.NoError(t, json.NewDecoder(resp.Body).Decode(&response))
				accessToken := response["session"].(map[string]any)["access_token"].(map[string]any)
				require.Equal(t, event.AccessID, accessToken["access_id"], "the slow path rebuilt the claims")
				require.Equal(t, float64(credentialAt.Unix()), accessToken["auth_time"])
			})
		}
	})
}

func (suite *HandlersTestSuite) TestTokenEnrichmentClientCredentialsNoScopes() {
	suite.WithTestDependancies(suite.T(), func(t *testing.T, dep *definition.DependencyOption) {
		testCtx, testCancel := context.WithTimeout(context.Background(), HandlerTestTimeout)
		defer testCancel()

		ctx, authServer, _ := suite.CreateService(t, dep)

		handler := handlers2.RecoveryHandler(
			handlers2.PrintRecoveryStack(true))(
			authServer.SetupRouterV1(ctx))
		server := httptest.NewServer(handler)
		defer server.Close()

		opCtx, opCancel := context.WithTimeout(testCtx, HandlerOperationTimeout)
		defer opCancel()

		client := &http.Client{Timeout: HandlerOperationTimeout}

		webhookReq := map[string]any{
			"client_id":  "dev_authentication_tests",
			"grant_type": "client_credentials",
			"session": map[string]any{
				"access_token": map[string]any{
					"tenant_id":    "c2f4j7au6s7f91uqnojg",
					"partition_id": "c2f4j7au6s7f91uqnokg",
					"roles":        []string{"internal"},
					"profile_id":   "dev_authentication_tests",
				},
			},
		}
		jsonData, err := json.Marshal(webhookReq)
		require.NoError(t, err)

		req, err := http.NewRequestWithContext(opCtx, "POST", server.URL+"/webhook/enrich/access-token", bytes.NewBuffer(jsonData))
		require.NoError(t, err)
		req.Header.Set("Content-Type", "application/json")

		resp, err := client.Do(req)
		require.NoError(t, err)
		defer util.CloseAndLogOnError(ctx, resp.Body)

		assert.Equal(t, http.StatusOK, resp.StatusCode, "client_credentials with session claims should succeed")

		var response map[string]any
		err = json.NewDecoder(resp.Body).Decode(&response)
		require.NoError(t, err)

		session, ok := response["session"].(map[string]any)
		require.True(t, ok)

		accessToken, ok := session["access_token"].(map[string]any)
		require.True(t, ok)

		assert.Equal(t, "c2f4j7au6s7f91uqnojg", accessToken["tenant_id"])
		assert.Equal(t, "c2f4j7au6s7f91uqnokg", accessToken["partition_id"])
	})
}

func (suite *HandlersTestSuite) TestTokenEnrichmentMissingClaims() {
	suite.WithTestDependancies(suite.T(), func(t *testing.T, dep *definition.DependencyOption) {
		testCtx, testCancel := context.WithTimeout(context.Background(), HandlerTestTimeout)
		defer testCancel()

		ctx, authServer, _ := suite.CreateService(t, dep)

		handler := handlers2.RecoveryHandler(
			handlers2.PrintRecoveryStack(true))(
			authServer.SetupRouterV1(ctx))
		server := httptest.NewServer(handler)
		defer server.Close()

		opCtx, opCancel := context.WithTimeout(testCtx, HandlerOperationTimeout)
		defer opCancel()

		client := &http.Client{Timeout: HandlerOperationTimeout}

		webhookReq := map[string]any{
			"client_id":      "test-regular-client",
			"grant_type":     "authorization_code",
			"granted_scopes": []string{"openid"},
			"session":        map[string]any{},
		}
		jsonData, err := json.Marshal(webhookReq)
		require.NoError(t, err)

		req, err := http.NewRequestWithContext(opCtx, "POST", server.URL+"/webhook/enrich/access-token", bytes.NewBuffer(jsonData))
		require.NoError(t, err)
		req.Header.Set("Content-Type", "application/json")

		resp, err := client.Do(req)
		require.NoError(t, err)
		defer util.CloseAndLogOnError(ctx, resp.Body)

		assert.Equal(t, http.StatusForbidden, resp.StatusCode, "missing claims should return 403")
	})
}

// A user-path session holding a service-account role (external) is not
// passed through as a non-user token: the role is dropped and, with no
// login event to rebuild the claims from, the token is refused.
func (suite *HandlersTestSuite) TestTokenEnrichment_UserPathExternalRoleIsNotPassedThrough() {
	suite.WithTestDependancies(suite.T(), func(t *testing.T, dep *definition.DependencyOption) {
		testCtx, testCancel := context.WithTimeout(context.Background(), HandlerTestTimeout)
		defer testCancel()

		ctx, authServer, _ := suite.CreateService(t, dep)

		handler := handlers2.RecoveryHandler(
			handlers2.PrintRecoveryStack(true))(
			authServer.SetupRouterV1(ctx))
		server := httptest.NewServer(handler)
		defer server.Close()

		opCtx, opCancel := context.WithTimeout(testCtx, HandlerOperationTimeout)
		defer opCancel()

		client := &http.Client{Timeout: HandlerOperationTimeout}

		webhookReq := map[string]any{
			"client_id":      "test-api-client",
			"grant_type":     "refresh_token",
			"granted_scopes": []string{"openid", "offline"},
			"session": map[string]any{
				"access_token": map[string]any{
					"tenant_id":    "tenant-2",
					"partition_id": "part-2",
					"access_id":    "access-2",
					"roles":        []string{"external"},
					"session_id":   "evt-test-123",
				},
			},
		}
		jsonData, err := json.Marshal(webhookReq)
		require.NoError(t, err)

		req, err := http.NewRequestWithContext(opCtx, "POST", server.URL+"/webhook/enrich/refresh-token", bytes.NewBuffer(jsonData))
		require.NoError(t, err)
		req.Header.Set("Content-Type", "application/json")

		resp, err := client.Do(req)
		require.NoError(t, err)
		defer util.CloseAndLogOnError(ctx, resp.Body)

		assert.Equal(t, http.StatusForbidden, resp.StatusCode, "a user session with external is not a non-user token")
	})
}

func (suite *HandlersTestSuite) TestNotFoundEndpoint() {
	testCases := []struct {
		name           string
		endpoint       string
		expectedStatus int
		expectedType   string
	}{
		{
			name:           "ShowNotFoundPage",
			endpoint:       "/not-found",
			expectedStatus: http.StatusNotFound,
			expectedType:   "text/html",
		},
	}

	suite.WithTestDependancies(suite.T(), func(t *testing.T, dep *definition.DependencyOption) {
		testCtx, testCancel := context.WithTimeout(context.Background(), HandlerTestTimeout)
		defer testCancel()

		ctx, authServer, _ := suite.CreateService(t, dep)

		handler := handlers2.RecoveryHandler(
			handlers2.PrintRecoveryStack(true))(
			authServer.SetupRouterV1(ctx))
		server := httptest.NewServer(handler)
		defer server.Close()

		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				opCtx, opCancel := context.WithTimeout(testCtx, HandlerOperationTimeout)
				defer opCancel()

				client := &http.Client{Timeout: HandlerOperationTimeout}

				req, err := http.NewRequestWithContext(opCtx, "GET", server.URL+tc.endpoint, nil)
				require.NoError(t, err)

				resp, err := client.Do(req)
				require.NoError(t, err)
				defer util.CloseAndLogOnError(ctx, resp.Body)

				assert.Equal(t, tc.expectedStatus, resp.StatusCode)
				assert.Contains(t, resp.Header.Get("Content-Type"), tc.expectedType)

				body := make([]byte, 1024)
				n, _ := resp.Body.Read(body)
				bodyStr := string(body[:n])
				assert.Contains(t, bodyStr, "Page Not Found")
			})
		}
	})
}

func (suite *HandlersTestSuite) TestLogoutSuccessfulEndpoint() {
	suite.WithTestDependancies(suite.T(), func(t *testing.T, dep *definition.DependencyOption) {
		testCtx, testCancel := context.WithTimeout(context.Background(), HandlerTestTimeout)
		defer testCancel()

		ctx, authServer, _ := suite.CreateService(t, dep)

		handler := handlers2.RecoveryHandler(
			handlers2.PrintRecoveryStack(true))(
			authServer.SetupRouterV1(ctx))
		server := httptest.NewServer(handler)
		defer server.Close()

		opCtx, opCancel := context.WithTimeout(testCtx, HandlerOperationTimeout)
		defer opCancel()

		client := &http.Client{Timeout: HandlerOperationTimeout}
		req, err := http.NewRequestWithContext(opCtx, http.MethodGet, server.URL+"/logout-successful", nil)
		require.NoError(t, err)

		resp, err := client.Do(req)
		require.NoError(t, err)
		defer util.CloseAndLogOnError(ctx, resp.Body)

		assert.Equal(t, http.StatusOK, resp.StatusCode)
		assert.Contains(t, resp.Header.Get("Content-Type"), "text/html")
		assert.Equal(t, "no-store", resp.Header.Get("Cache-Control"))

		body := make([]byte, 4096)
		n, _ := resp.Body.Read(body)
		assert.Contains(t, string(body[:n]), "Signed Out")
	})
}

func (suite *HandlersTestSuite) TestProviderEndpoints() {
	testCases := []struct {
		name           string
		endpoint       string
		method         string
		expectedStatus int
	}{
		{
			name:           "ProviderLoginGoogle",
			endpoint:       "/s/social/login/test-login-event-id?provider=google",
			method:         "POST",
			expectedStatus: http.StatusInternalServerError,
		},
		{
			name:           "ProviderCallbackGoogle",
			endpoint:       "/s/social/callback",
			method:         "POST",
			expectedStatus: http.StatusInternalServerError,
		},
	}

	suite.WithTestDependancies(suite.T(), func(t *testing.T, dep *definition.DependencyOption) {
		testCtx, testCancel := context.WithTimeout(context.Background(), HandlerTestTimeout)
		defer testCancel()

		ctx, authServer, _ := suite.CreateService(t, dep)

		handler := handlers2.RecoveryHandler(
			handlers2.PrintRecoveryStack(true))(
			authServer.SetupRouterV1(ctx))
		server := httptest.NewServer(handler)
		defer server.Close()

		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {
				opCtx, opCancel := context.WithTimeout(testCtx, HandlerOperationTimeout)
				defer opCancel()

				client := &http.Client{Timeout: HandlerOperationTimeout}

				req, err := http.NewRequestWithContext(opCtx, tc.method, server.URL+tc.endpoint, nil)
				require.NoError(t, err)

				resp, err := client.Do(req)
				require.NoError(t, err)
				defer util.CloseAndLogOnError(ctx, resp.Body)

				assert.Equal(t, tc.expectedStatus, resp.StatusCode)
			})
		}
	})
}

func TestHandlers(t *testing.T) {
	suite.Run(t, new(HandlersTestSuite))
}

// A tenant service account bound to a person's profile would mint tokens whose
// subject is that person. The token hook refuses it even if tenancy's
// creation-time check was bypassed, and leaves legitimate bot accounts intact.
func (suite *HandlersTestSuite) TestTokenEnrichmentServiceAccountProfileBinding() {
	suite.WithTestDependancies(suite.T(), func(t *testing.T, dep *definition.DependencyOption) {
		testCtx, testCancel := context.WithTimeout(context.Background(), HandlerTestTimeout)
		defer testCancel()

		ctx, authServer, _ := suite.CreateService(t, dep)
		server := httptest.NewServer(handlers2.RecoveryHandler(
			handlers2.PrintRecoveryStack(true))(authServer.SetupRouterV1(ctx)))
		defer server.Close()

		opCtx, opCancel := context.WithTimeout(testCtx, HandlerOperationTimeout)
		defer opCancel()

		createProfile := func(profileType profilev1.ProfileType) string {
			resp, err := authServer.ProfileCli().Create(opCtx, &profilev1.CreateRequest{
				Type:    profileType,
				Contact: util.RandomAlphaNumericString(10) + "@sa-binding.example.com",
			})
			require.NoError(t, err)
			require.Equal(t, profileType, resp.GetData().GetType())
			return resp.GetData().GetId()
		}
		personProfile := createProfile(profilev1.ProfileType_PERSON)
		botProfile := createProfile(profilev1.ProfileType_BOT)

		tenantID, partitionID := util.IDString(), util.IDString()
		registerTypedClient := func(profileID, accountType string) (string, string) {
			clientID, serviceAccountID := "sa-binding-"+util.RandomAlphaNumericString(8), util.IDString()
			require.NoError(t, tests.CreateHydraServiceClient(opCtx, authServer.Config().GetOauth2ServiceAdminURI(),
				clientID, accountType, map[string]any{
					"tenant_id":          tenantID,
					"partition_id":       partitionID,
					"profile_id":         profileID,
					"type":               accountType,
					"service_account_id": serviceAccountID,
					"service_name":       "tenant-bot",
				}))
			return clientID, serviceAccountID
		}
		registerClient := func(profileID string) (string, string) {
			return registerTypedClient(profileID, "external")
		}
		scopes := map[string][]string{}

		mint := func(clientID string) (int, map[string]any) {
			granted := scopes[clientID]
			if granted == nil {
				granted = []string{"openid", "external"}
			}
			body, err := json.Marshal(map[string]any{
				"client_id":      clientID,
				"grant_type":     "client_credentials",
				"granted_scopes": granted,
				"session":        map[string]any{},
			})
			require.NoError(t, err)
			req, err := http.NewRequestWithContext(opCtx, http.MethodPost,
				server.URL+"/webhook/enrich/access-token", bytes.NewBuffer(body))
			require.NoError(t, err)
			req.Header.Set("Content-Type", "application/json")
			resp, err := (&http.Client{Timeout: HandlerOperationTimeout}).Do(req)
			require.NoError(t, err)
			defer util.CloseAndLogOnError(ctx, resp.Body)
			if resp.StatusCode != http.StatusOK {
				return resp.StatusCode, nil
			}
			var decoded map[string]any
			require.NoError(t, json.NewDecoder(resp.Body).Decode(&decoded))
			session, _ := decoded["session"].(map[string]any)
			accessToken, _ := session["access_token"].(map[string]any)
			return resp.StatusCode, accessToken
		}

		personClient, _ := registerClient(personProfile)
		status, claims := mint(personClient)
		require.Equal(t, http.StatusForbidden, status, "a person-bound service account must not mint a token")
		require.Nil(t, claims)

		ghostClient, _ := registerClient(util.IDString())
		status, _ = mint(ghostClient)
		require.Equal(t, http.StatusForbidden, status, "a service account bound to no profile must not mint a token")

		botClient, botServiceAccountID := registerClient(botProfile)
		status, claims = mint(botClient)
		require.Equal(t, http.StatusOK, status)
		require.Equal(t, botProfile, claims["profile_id"])
		require.Equal(t, botServiceAccountID, claims["service_account_id"])
		require.Equal(t, tenantID, claims["tenant_id"])
		require.Equal(t, partitionID, claims["partition_id"])
		require.Equal(t, []any{"external"}, claims["roles"])

		// An internal account outside the root tenant would carry the
		// internal role, which honours tenant-switching headers.
		internalClient, _ := registerTypedClient(botProfile, "internal")
		scopes[internalClient] = []string{"openid", "internal"}
		status, claims = mint(internalClient)
		require.Equal(t, http.StatusForbidden, status, "a tenant-held internal account must not mint a token")
		require.Nil(t, claims)
	})
}
