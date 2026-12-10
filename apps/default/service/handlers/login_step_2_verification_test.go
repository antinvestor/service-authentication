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
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	profilev1 "buf.build/gen/go/antinvestor/profile/protocolbuffers/go/profile/v1"
	"github.com/antinvestor/service-authentication/apps/default/service/handlers"
	"github.com/antinvestor/service-authentication/apps/default/service/repository"
	"github.com/antinvestor/service-authentication/apps/default/tests"
	"github.com/antinvestor/service-authentication/pkg/partitionpolicy"
	"github.com/pitabwire/frame/v3/data"
	"github.com/pitabwire/frame/v3/frametests/definition"
	"github.com/pitabwire/util"
	"github.com/stretchr/testify/require"
	"github.com/stretchr/testify/suite"
	"google.golang.org/protobuf/types/known/structpb"
)

type LoginVerificationTestSuite struct {
	tests.BaseTestSuite
}

// VerificationTestContext holds common test setup for verification tests
type VerificationTestContext struct {
	AuthServer   *handlers.AuthServer
	Context      context.Context
	Cancel       context.CancelFunc
	OAuth2Client *tests.OAuth2TestClient
	LoginRepo    repository.LoginRepository
}

// SetupVerificationTest creates a common test setup for verification tests
func (suite *LoginVerificationTestSuite) SetupVerificationTest(t *testing.T, dep *definition.DependencyOption) *VerificationTestContext {
	ctx, cancel := context.WithTimeout(context.Background(), HandlerTestTimeout)

	baseCtx, authServer, deps := suite.CreateService(t, dep)
	_ = baseCtx

	oauth2Client := tests.NewOAuth2TestClient(authServer)
	oauth2Client.AuthServiceURL = suite.ServerUrl()

	return &VerificationTestContext{
		AuthServer:   authServer,
		Context:      ctx,
		Cancel:       cancel,
		OAuth2Client: oauth2Client,
		LoginRepo:    deps.LoginRepo,
	}
}

// TeardownVerificationTest cleans up test resources
func (suite *LoginVerificationTestSuite) TeardownVerificationTest(testCtx *VerificationTestContext) {
	defer func() {
		if r := recover(); r != nil {
			fmt.Printf("Recovered from panic during teardown: %v\n", r)
		}
	}()

	cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cleanupCancel()

	if testCtx.OAuth2Client != nil {
		testCtx.OAuth2Client.Cleanup(cleanupCtx)
	}

	if testCtx.Cancel != nil {
		testCtx.Cancel()
	}
}

// CreateTestProfile creates a test profile for verification testing
func (suite *LoginVerificationTestSuite) CreateTestProfile(ctx context.Context, authServer *handlers.AuthServer, email, name string) (*profilev1.ProfileObject, error) {
	profileCli := authServer.ProfileCli()

	props, _ := structpb.NewStruct(map[string]any{handlers.KeyProfileName: name})

	resp, err := profileCli.Create(ctx, &profilev1.CreateRequest{
		Type:       profilev1.ProfileType_PERSON,
		Contact:    email,
		Properties: props,
	})
	if err != nil {
		return nil, err
	}
	return resp.GetData(), nil
}

// CreateVerificationRecord creates a verification record and returns the verification code
func (suite *LoginVerificationTestSuite) CreateVerificationRecord(ctx context.Context, authServer *handlers.AuthServer, contactID string) (*profilev1.CreateContactVerificationResponse, error) {
	profileCli := authServer.ProfileCli()
	resp, err := profileCli.CreateContactVerification(ctx, &profilev1.CreateContactVerificationRequest{
		ContactId:        contactID,
		DurationToExpire: "15m",
	})
	if err != nil {
		return nil, err
	}
	return resp, nil
}

func (suite *LoginVerificationTestSuite) CreateOAuth2ClientWithPartitionProperties(
	ctx context.Context,
	testCtx *VerificationTestContext,
	testName string,
	properties data.JSONMap,
) (*tests.OAuth2Client, error) {
	oauthClient := tests.NewOAuth2TestClient(testCtx.AuthServer)
	oauthClient.SetAuthServiceURL(suite.ServerUrl())
	return oauthClient.CreateOAuth2ClientWithProperties(ctx, testName, properties)
}

// TestCodeVerificationFlow tests the complete verification flow with real database verification codes
func (suite *LoginVerificationTestSuite) TestCodeVerificationFlow() {
	testCases := []struct {
		name          string
		contact       string
		userName      string
		badLoginCodes []string
		expectSuccess bool
	}{
		{
			name:          "ValidEmailVerification",
			contact:       "verify@example.com",
			userName:      "Verify User",
			badLoginCodes: []string{},
			expectSuccess: true,
		},
		{
			name:          "ValidPhoneVerification",
			contact:       "+12345678900",
			userName:      "Phone User",
			badLoginCodes: []string{},
			expectSuccess: true,
		},
		{
			name:          "One wrong attempt then correct",
			contact:       "onewrong@example.com",
			userName:      "One Wrong User",
			badLoginCodes: []string{"111111"},
			expectSuccess: true,
		},
		{
			name:          "Three wrong attempts then correct",
			contact:       "threewrong@example.com",
			userName:      "Three Wrong User",
			badLoginCodes: []string{"111111", "222222", "333333"},
			expectSuccess: false,
		},
		{
			name:          "Five wrong attempts then the correct one",
			contact:       "fivewrong@example.com",
			userName:      "Five Wrong User",
			badLoginCodes: []string{"111111", "222222", "333333", "444444", "555555"},
			expectSuccess: false,
		},
	}

	suite.WithTestDependancies(suite.T(), func(t *testing.T, dep *definition.DependencyOption) {

		for _, tc := range testCases {
			t.Run(tc.name, func(t *testing.T) {

				testCtx := suite.SetupVerificationTest(t, dep)
				defer suite.TeardownVerificationTest(testCtx)

				opCtx, opCancel := context.WithTimeout(testCtx.Context, HandlerOperationTimeout)
				defer opCancel()

				testCtx.OAuth2Client.SetTestingT(t)
				oauth2Client, err := testCtx.OAuth2Client.CreateOAuth2Client(opCtx, tc.name)
				require.NoError(t, err)

				loginRedirect, err := testCtx.OAuth2Client.InitiateLoginFlow(testCtx.Context, oauth2Client)
				require.NoError(t, err)

				contactVerificationResult, err := testCtx.OAuth2Client.PerformContactVerification(testCtx.Context, loginRedirect, tc.contact)
				require.NoError(t, err)

				if !contactVerificationResult.Success {
					t.Logf("FAILED: Contact verification was not successful. Error: %s", contactVerificationResult.ErrorMessage)
					t.FailNow()
				}

				require.True(t, contactVerificationResult.Success, "Contact verification submission should succeed")

				verificationCode, err := testCtx.OAuth2Client.GetVerificationCodeByLoginEventID(opCtx, suite.Handler(), contactVerificationResult.LoginEventID)
				require.NoError(t, err)
				require.NotEmpty(t, verificationCode, "Should retrieve verification code from database")

				for i, wrongCode := range tc.badLoginCodes {
					t.Logf("Attempting wrong verification code %d/%d: %s", i+1, len(tc.badLoginCodes), wrongCode)
					result, err2 := testCtx.OAuth2Client.PerformCodeVerification(testCtx.Context,
						contactVerificationResult.LoginEventID, contactVerificationResult.ProfileName, wrongCode)

					if err2 == nil && result.Success {
						t.Errorf("Expected wrong code %s to fail, but it succeeded", wrongCode)
					}

					time.Sleep(1 * time.Second)
				}

				t.Logf("Now attempting correct verification code: %s", verificationCode)
				finalResult, finalErr := testCtx.OAuth2Client.PerformCodeVerification(testCtx.Context,
					contactVerificationResult.LoginEventID, contactVerificationResult.ProfileName, verificationCode)

				if tc.expectSuccess {
					require.NoError(t, finalErr, "Final verification should succeed")
					require.NotNil(t, finalResult, "Final result should not be nil for successful verification")
					require.True(t, finalResult.Success, "Final verification should succeed after wrong attempts")
					t.Logf("Successfully completed verification after %d wrong attempts", len(tc.badLoginCodes))
				} else {
					require.Error(t, finalErr, "Final verification should fail after multiple wrong attempts")
					t.Logf("Verification correctly failed after %d wrong attempts", len(tc.badLoginCodes)+1)
				}

			})
		}
	})
}

func (suite *LoginVerificationTestSuite) TestCodeVerificationFlow_RedirectsToAccessInstructionsWhenAutoAccessDisabled() {
	suite.WithTestDependancies(suite.T(), func(t *testing.T, dep *definition.DependencyOption) {
		testCtx := suite.SetupVerificationTest(t, dep)
		defer suite.TeardownVerificationTest(testCtx)

		opCtx, opCancel := context.WithTimeout(testCtx.Context, HandlerOperationTimeout)
		defer opCancel()

		testCtx.OAuth2Client.SetTestingT(t)

		requestURI := "https://members.example.com/request-access"
		oauth2Client, err := suite.CreateOAuth2ClientWithPartitionProperties(opCtx, testCtx, "members_only_partition", data.JSONMap{
			partitionpolicy.PropertyAllowAutoAccess:  false,
			partitionpolicy.PropertyAccessRequestURI: requestURI,
		})
		require.NoError(t, err)

		loginRedirect, err := testCtx.OAuth2Client.InitiateLoginFlow(opCtx, oauth2Client)
		require.NoError(t, err)

		contactVerificationResult, err := testCtx.OAuth2Client.PerformContactVerification(opCtx, loginRedirect, "members@example.com")
		require.NoError(t, err)
		require.True(t, contactVerificationResult.Success)

		verificationCode, err := testCtx.OAuth2Client.GetVerificationCodeByLoginEventID(opCtx, suite.Handler(), contactVerificationResult.LoginEventID)
		require.NoError(t, err)
		require.NotEmpty(t, verificationCode)

		loginResult, err := testCtx.OAuth2Client.PerformCodeVerification(
			opCtx,
			contactVerificationResult.LoginEventID,
			contactVerificationResult.ProfileName,
			verificationCode,
		)
		require.NoError(t, err)
		require.NotNil(t, loginResult)
		require.False(t, loginResult.Success)
		require.Equal(t, http.StatusSeeOther, loginResult.StatusCode)
		require.Equal(t, requestURI, loginResult.Location)
		require.Empty(t, loginResult.ConsentChallenge)
		require.Empty(t, loginResult.AuthorizationCode)
	})
}

// TestVerificationEndpointBasics tests basic verification endpoint functionality
func (suite *LoginVerificationTestSuite) TestVerificationEndpointBasics() {
	suite.WithTestDependancies(suite.T(), func(t *testing.T, dep *definition.DependencyOption) {
		testCtx := suite.SetupVerificationTest(t, dep)
		defer suite.TeardownVerificationTest(testCtx)

		opCtx, opCancel := context.WithTimeout(testCtx.Context, HandlerOperationTimeout)
		defer opCancel()

		verificationURL := fmt.Sprintf("%s/s/verify/contact/test-event?login_event_id=test-event&profile_name=Test+User", suite.ServerUrl())

		req, err := http.NewRequestWithContext(opCtx, "GET", verificationURL, nil)
		require.NoError(t, err)

		resp, err := http.DefaultClient.Do(req)
		require.NoError(t, err)
		defer util.CloseAndLogOnError(testCtx.Context, resp.Body)

		require.Equal(t, http.StatusOK, resp.StatusCode)
		require.Contains(t, resp.Header.Get("Content-Type"), "text/html")

		t.Log("Verification endpoint basics test completed")
	})
}

func decodeJWTClaims(token string) (map[string]any, error) {
	parts := strings.Split(token, ".")
	if len(parts) < 2 {
		return nil, fmt.Errorf("token is not a JWT")
	}

	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, fmt.Errorf("failed to decode JWT payload: %w", err)
	}

	claims := make(map[string]any)
	if err = json.Unmarshal(payloadBytes, &claims); err != nil {
		return nil, fmt.Errorf("failed to unmarshal JWT claims: %w", err)
	}

	return claims, nil
}

func claimAsString(claims map[string]any, key string) string {
	raw, ok := claims[key]
	if !ok {
		return ""
	}
	val, ok := raw.(string)
	if !ok {
		return ""
	}
	return val
}

func normalizeHydraRedirectURL(rawURL, hydraPublicURL string) string {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return rawURL
	}
	hydraURL, err := url.Parse(hydraPublicURL)
	if err != nil {
		return rawURL
	}
	if parsed.Hostname() == "hydra" && parsed.Port() == "4444" {
		parsed.Host = hydraURL.Host
		return parsed.String()
	}
	return rawURL
}

func isHydraRedirectURL(location, hydraPublicURL string) bool {
	redirectURL, err := url.Parse(location)
	if err != nil {
		return false
	}
	hydraURL, err := url.Parse(hydraPublicURL)
	if err != nil {
		return false
	}
	if redirectURL.Hostname() == "hydra" && redirectURL.Port() == "4444" {
		return true
	}
	if redirectURL.Port() != hydraURL.Port() {
		return false
	}
	if redirectURL.Hostname() == hydraURL.Hostname() {
		return true
	}
	return (redirectURL.Hostname() == "127.0.0.1" && hydraURL.Hostname() == "localhost") ||
		(redirectURL.Hostname() == "localhost" && hydraURL.Hostname() == "127.0.0.1")
}

func refreshTokenExchange(
	ctx context.Context,
	oauth2TestClient *tests.OAuth2TestClient,
	oauth2Client *tests.OAuth2Client,
	refreshToken string,
) (*tests.TokenResult, error) {
	tokenURL := fmt.Sprintf("%s/oauth2/token", oauth2TestClient.HydraPublicURL)

	formData := url.Values{}
	formData.Set("grant_type", "refresh_token")
	formData.Set("refresh_token", refreshToken)
	formData.Set("client_id", oauth2Client.ClientID)
	formData.Set("client_secret", oauth2Client.ClientSecret)

	req, err := http.NewRequestWithContext(ctx, "POST", tokenURL, strings.NewReader(formData.Encode()))
	if err != nil {
		return nil, fmt.Errorf("failed to create refresh token request: %w", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")

	resp, err := oauth2TestClient.Client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("refresh token request failed: %w", err)
	}
	defer util.CloseAndLogOnError(ctx, resp.Body)

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("refresh token exchange failed with status %d: %s", resp.StatusCode, string(body))
	}

	var tokenResult tests.TokenResult
	if err = json.NewDecoder(resp.Body).Decode(&tokenResult); err != nil {
		return nil, fmt.Errorf("failed to decode refresh token response: %w", err)
	}

	return &tokenResult, nil
}

func (suite *LoginVerificationTestSuite) TestAccessTokenClaimsAreBoundToLoginEventAndTenancyAccess() {
	suite.WithTestDependancies(suite.T(), func(t *testing.T, dep *definition.DependencyOption) {
		testCtx := suite.SetupVerificationTest(t, dep)
		defer suite.TeardownVerificationTest(testCtx)

		opCtx, opCancel := context.WithTimeout(testCtx.Context, HandlerOperationTimeout)
		defer opCancel()

		contact := fmt.Sprintf("claims-%d@example.com", time.Now().UnixNano())
		tokenResult, err := testCtx.OAuth2Client.AcquireAccessTokenForContact(opCtx, t, suite.Handler(), contact, "Claims User")
		require.NoError(t, err)
		require.NotNil(t, tokenResult)

		claims, err := decodeJWTClaims(tokenResult.AccessToken)
		require.NoError(t, err)

		require.NotEmpty(t, claimAsString(claims, "tenant_id"), "tenant_id claim should be present")
		require.NotEmpty(t, claimAsString(claims, "partition_id"), "partition_id claim should be present")
		require.NotEmpty(t, claimAsString(claims, "access_id"), "access_id claim should be present")

		loginEvent, err := suite.Handler().LoginEventRepo().GetByID(opCtx, tokenResult.LoginEventID)
		require.NoError(t, err)
		require.NotNil(t, loginEvent, "token flow login_event must be persisted")
		require.Equal(t, claimAsString(claims, "access_id"), loginEvent.AccessID)
		require.Equal(t, claimAsString(claims, "tenant_id"), loginEvent.TenantID)
		require.Equal(t, claimAsString(claims, "partition_id"), loginEvent.PartitionID)

		refreshed, err := refreshTokenExchange(opCtx, testCtx.OAuth2Client, tokenResult.OAuth2Client, tokenResult.RefreshToken)
		require.NoError(t, err)
		require.NotNil(t, refreshed)

		refreshClaims, err := decodeJWTClaims(refreshed.AccessToken)
		require.NoError(t, err)
		require.NotEmpty(t, claimAsString(refreshClaims, "tenant_id"), "refreshed token tenant_id claim should be present")
		require.NotEmpty(t, claimAsString(refreshClaims, "partition_id"), "refreshed token partition_id claim should be present")
		require.NotEmpty(t, claimAsString(refreshClaims, "access_id"), "refreshed token access_id claim should be present")
		require.Equal(t, loginEvent.AccessID, claimAsString(refreshClaims, "access_id"))
		require.Equal(t, loginEvent.TenantID, claimAsString(refreshClaims, "tenant_id"))
		require.Equal(t, loginEvent.PartitionID, claimAsString(refreshClaims, "partition_id"))
	})
}

func (suite *LoginVerificationTestSuite) TestSkippedLoginFlow_AllowsDifferentOAuthClientInSameSession() {
	suite.WithTestDependancies(suite.T(), func(t *testing.T, dep *definition.DependencyOption) {
		testCtx := suite.SetupVerificationTest(t, dep)
		defer suite.TeardownVerificationTest(testCtx)

		opCtx, opCancel := context.WithTimeout(testCtx.Context, HandlerOperationTimeout)
		defer opCancel()

		contact := fmt.Sprintf("skip-%d@example.com", time.Now().UnixNano())
		firstTokenResult, err := testCtx.OAuth2Client.AcquireAccessTokenForContact(opCtx, t, suite.Handler(), contact, "Skip Session User")
		require.NoError(t, err)
		require.NotNil(t, firstTokenResult)
		require.NotEmpty(t, firstTokenResult.AccessToken)

		secondClient, err := testCtx.OAuth2Client.CreateOAuth2Client(opCtx, "skip_session_second_client")
		require.NoError(t, err)
		require.NotNil(t, secondClient)

		loginRedirect, err := testCtx.OAuth2Client.InitiateLoginFlow(opCtx, secondClient)
		require.NoError(t, err)
		require.NotEmpty(t, loginRedirect)

		req, err := http.NewRequestWithContext(opCtx, http.MethodGet, loginRedirect, nil)
		require.NoError(t, err)

		resp, err := testCtx.OAuth2Client.Client.Do(req)
		require.NoError(t, err)
		defer util.CloseAndLogOnError(opCtx, resp.Body)

		require.True(t, resp.StatusCode == http.StatusSeeOther || resp.StatusCode == http.StatusFound,
			"skip-login should redirect instead of rendering an error page")

		location := resp.Header.Get("Location")
		require.NotEmpty(t, location)
		require.NotContains(t, location, "/error")
		require.True(t, isHydraRedirectURL(location, testCtx.OAuth2Client.HydraPublicURL),
			"skip-login should return to Hydra after accepting the login request")

		hydraReq, err := http.NewRequestWithContext(opCtx, http.MethodGet,
			normalizeHydraRedirectURL(location, testCtx.OAuth2Client.HydraPublicURL), nil)
		require.NoError(t, err)

		hydraResp, err := testCtx.OAuth2Client.Client.Do(hydraReq)
		require.NoError(t, err)
		defer util.CloseAndLogOnError(opCtx, hydraResp.Body)

		require.True(t, hydraResp.StatusCode == http.StatusSeeOther || hydraResp.StatusCode == http.StatusFound,
			"Hydra should continue the OAuth2 flow after skipped login")

		finalLocation := hydraResp.Header.Get("Location")
		require.NotEmpty(t, finalLocation)
		require.NotContains(t, finalLocation, "/error")

		var authorizationCode string
		switch {
		case strings.Contains(finalLocation, "consent_challenge"):
			finalURL, parseErr := url.Parse(finalLocation)
			require.NoError(t, parseErr)

			consentResult, consentErr := testCtx.OAuth2Client.PerformConsent(opCtx, finalURL.Query().Get("consent_challenge"))
			require.NoError(t, consentErr)
			require.True(t, consentResult.Success)
			require.NotEmpty(t, consentResult.AuthorizationCode)
			authorizationCode = consentResult.AuthorizationCode
		case strings.Contains(finalLocation, "code="):
			finalURL, parseErr := url.Parse(finalLocation)
			require.NoError(t, parseErr)
			authorizationCode = finalURL.Query().Get("code")
		case strings.Contains(finalLocation, "error="):
			finalURL, parseErr := url.Parse(finalLocation)
			require.NoError(t, parseErr)
			t.Fatalf("unexpected OAuth2 error after skipped login: %s - %s",
				finalURL.Query().Get("error"), finalURL.Query().Get("error_description"))
		default:
			body, _ := io.ReadAll(hydraResp.Body)
			t.Fatalf("unexpected redirect after skipped login: status=%d location=%q body=%s",
				hydraResp.StatusCode, finalLocation, string(body))
		}

		require.NotEmpty(t, authorizationCode)

		secondTokenResult, err := testCtx.OAuth2Client.ExchangeCodeForToken(opCtx, secondClient, authorizationCode)
		require.NoError(t, err)
		require.NotNil(t, secondTokenResult)
		require.NotEmpty(t, secondTokenResult.AccessToken)
	})
}

// extAuthTime returns the auth_time Hydra mirrors under the access token's
// "ext" claim.
func extAuthTime(t *testing.T, accessToken string) (float64, bool) {
	t.Helper()
	claims, err := decodeJWTClaims(accessToken)
	require.NoError(t, err)
	ext, ok := claims["ext"].(map[string]any)
	require.True(t, ok, "the access token mirrors its extras under ext")
	authTime, ok := ext["auth_time"].(float64)
	return authTime, ok
}

// TestAccessTokenAuthTime_IsTheLoginTimeAndSurvivesRefresh runs a real
// Hydra with this service's token hook: a credential login yields auth_time
// (the login time) and a refresh a moment later keeps it unchanged.
func (suite *LoginVerificationTestSuite) TestAccessTokenAuthTime_IsTheLoginTimeAndSurvivesRefresh() {
	suite.WithTestDependancies(suite.T(), func(t *testing.T, dep *definition.DependencyOption) {
		testCtx := suite.SetupVerificationTest(t, dep)
		defer suite.TeardownVerificationTest(testCtx)

		opCtx, opCancel := context.WithTimeout(testCtx.Context, HandlerOperationTimeout)
		defer opCancel()

		before := time.Now().Add(-5 * time.Second).Unix()
		contact := fmt.Sprintf("authtime-%d@example.com", time.Now().UnixNano())
		tokenResult, err := testCtx.OAuth2Client.AcquireAccessTokenForContact(opCtx, t, suite.Handler(), contact, "Auth Time User")
		require.NoError(t, err)

		loginTime, ok := extAuthTime(t, tokenResult.AccessToken)
		require.True(t, ok, "a credential login carries auth_time")

		// The login event records the request and the verified code's time,
		// which a workspace resume is judged against.
		event, err := suite.Handler().LoginEventRepo().GetByID(opCtx, tokenResult.LoginEventID)
		require.NoError(t, err)
		unixProp := func(key string) int64 {
			raw, present := event.Properties[key]
			require.True(t, present, "%s must be recorded: %v", key, event.Properties)
			n, parseErr := strconv.ParseInt(fmt.Sprint(raw), 10, 64)
			require.NoError(t, parseErr, "%s must be unix seconds, got %T %v", key, raw, raw)
			return n
		}
		require.GreaterOrEqual(t, unixProp("credential_at"), unixProp("requested_at"),
			"the code was verified after the login request")
		require.GreaterOrEqual(t, int64(loginTime), before)
		require.LessOrEqual(t, int64(loginTime), time.Now().Add(5*time.Second).Unix())

		time.Sleep(1500 * time.Millisecond)
		refreshed, err := refreshTokenExchange(opCtx, testCtx.OAuth2Client, tokenResult.OAuth2Client, tokenResult.RefreshToken)
		require.NoError(t, err)
		refreshedTime, ok := extAuthTime(t, refreshed.AccessToken)
		require.True(t, ok, "a refreshed token keeps auth_time")
		require.Equal(t, loginTime, refreshedTime, "refreshing does not make a login fresh")
	})
}

// TestRememberMe_ReauthenticationShowsTheCredentialScreen: the remember-me
// cookie alone signs a returning user in, but never when the client asks for
// re-authentication (prompt=login or max_age): Hydra would stamp that login
// as fresh, so the user must present credentials again.
func (suite *LoginVerificationTestSuite) TestRememberMe_ReauthenticationShowsTheCredentialScreen() {
	suite.WithTestDependancies(suite.T(), func(t *testing.T, dep *definition.DependencyOption) {
		testCtx := suite.SetupVerificationTest(t, dep)
		defer suite.TeardownVerificationTest(testCtx)

		opCtx, opCancel := context.WithTimeout(testCtx.Context, HandlerOperationTimeout)
		defer opCancel()

		cli := testCtx.OAuth2Client
		contact := fmt.Sprintf("remember-%d@example.com", time.Now().UnixNano())
		first, err := cli.AcquireAccessTokenForContact(opCtx, t, suite.Handler(), contact, "Remember Me User")
		require.NoError(t, err)

		// The remember-me cookie is Secure: the jar hands it out for https only.
		authURL, err := url.Parse(cli.AuthServiceURL)
		require.NoError(t, err)
		authURL.Scheme = "https"
		var rememberMe *http.Cookie
		for _, c := range cli.Client.Jar.Cookies(authURL) {
			if c.Name == handlers.SessionKeyRememberMeStorageName {
				rememberMe = c
			}
		}
		require.NotNil(t, rememberMe, "a completed login sets the remember-me cookie")

		// showLogin starts a new authorization request with no Hydra session
		// and opens the login page carrying only the remember-me cookie.
		showLogin := func(extra url.Values) *http.Response {
			cli.ClearSession()
			loginURL, initErr := cli.InitiateLoginFlowWithParams(opCtx, first.OAuth2Client, extra)
			require.NoError(t, initErr)
			req, reqErr := http.NewRequestWithContext(opCtx, http.MethodGet, loginURL, nil)
			require.NoError(t, reqErr)
			req.AddCookie(&http.Cookie{Name: rememberMe.Name, Value: rememberMe.Value})
			resp, doErr := cli.Client.Do(req)
			require.NoError(t, doErr)
			return resp
		}

		resp := showLogin(nil)
		util.CloseAndLogOnError(opCtx, resp.Body)
		require.Equal(t, http.StatusSeeOther, resp.StatusCode, "remember-me signs a returning user in")
		location := resp.Header.Get("Location")
		require.True(t, isHydraRedirectURL(location, cli.HydraPublicURL))

		// The remembered login's token is not a fresh login: no auth_time.
		hydraReq, err := http.NewRequestWithContext(opCtx, http.MethodGet,
			normalizeHydraRedirectURL(location, cli.HydraPublicURL), nil)
		require.NoError(t, err)
		hydraResp, err := cli.Client.Do(hydraReq)
		require.NoError(t, err)
		util.CloseAndLogOnError(opCtx, hydraResp.Body)
		next, err := url.Parse(hydraResp.Header.Get("Location"))
		require.NoError(t, err)
		code := next.Query().Get("code")
		if challenge := next.Query().Get("consent_challenge"); challenge != "" {
			consent, consentErr := cli.PerformConsent(opCtx, challenge)
			require.NoError(t, consentErr)
			code = consent.AuthorizationCode
		}
		require.NotEmpty(t, code, "the remembered login completes: %s", next.String())
		remembered, err := cli.ExchangeCodeForToken(opCtx, first.OAuth2Client, code)
		require.NoError(t, err)
		_, hasAuthTime := extAuthTime(t, remembered.AccessToken)
		require.False(t, hasAuthTime, "a remember-me login carries no auth_time")

		for name, extra := range map[string]url.Values{
			"prompt=login": {"prompt": {"login"}},
			"max_age=0":    {"max_age": {"0"}},
		} {
			t.Run(name, func(t *testing.T) {
				resp := showLogin(extra)
				defer util.CloseAndLogOnError(opCtx, resp.Body)
				body, readErr := io.ReadAll(resp.Body)
				require.NoError(t, readErr)
				require.Equal(t, http.StatusOK, resp.StatusCode, "the login page is shown, not skipped")
				require.Regexp(t, `/s/login/[a-zA-Z0-9_-]+/post`, string(body), "the credential form is rendered")
				require.NotContains(t, string(body), "probeAndComplete", "no silent FedCM sign-in")

				// Nor does a FedCM completion answer it. This caller holds no
				// browser-bound token, so it gets the uniform refusal; the bound
				// browser's 403 login_required is covered in tests/fedcm
				// (TestFedCMComplete_ReauthRefusalOnlyReachesTheBoundBrowser).
				eventID := regexp.MustCompile(`/s/login/([a-zA-Z0-9_-]+)/post`).FindStringSubmatch(string(body))[1]
				fedcmReq, reqErr := http.NewRequestWithContext(opCtx, http.MethodPost,
					cli.AuthServiceURL+"/s/login/"+eventID+"/fedcm-complete", strings.NewReader(`{"id_token":"x.y.z"}`))
				require.NoError(t, reqErr)
				fedcmReq.Header.Set("Content-Type", "application/json")
				fedcmResp, doErr := cli.Client.Do(fedcmReq)
				require.NoError(t, doErr)
				defer util.CloseAndLogOnError(opCtx, fedcmResp.Body)
				fedcmBody, _ := io.ReadAll(fedcmResp.Body)
				require.Equal(t, http.StatusUnauthorized, fedcmResp.StatusCode, string(fedcmBody))
				require.Contains(t, string(fedcmBody), "invalid_token")
			})
		}
	})
}

func (suite *LoginVerificationTestSuite) TestPendingUnknownProfileLoginsDoNotShareLoginRecord() {
	suite.WithTestDependancies(suite.T(), func(t *testing.T, dep *definition.DependencyOption) {
		testCtx := suite.SetupVerificationTest(t, dep)
		defer suite.TeardownVerificationTest(testCtx)

		opCtx, opCancel := context.WithTimeout(testCtx.Context, HandlerOperationTimeout)
		defer opCancel()

		suite.Handler().ResetLoginRateLimit(opCtx, "127.0.0.1")
		suite.Handler().ResetLoginRateLimit(opCtx, "::1")

		oauth2Client, err := testCtx.OAuth2Client.CreateOAuth2Client(opCtx, "pending_login_record_isolation")
		require.NoError(t, err)
		require.NotNil(t, oauth2Client)

		loginRedirectA, err := testCtx.OAuth2Client.InitiateLoginFlow(opCtx, oauth2Client)
		require.NoError(t, err)
		contactA := fmt.Sprintf("pending-a-%d@example.com", time.Now().UnixNano())
		submitA, err := testCtx.OAuth2Client.PerformContactVerification(opCtx, loginRedirectA, contactA)
		require.NoError(t, err)
		require.True(t, submitA.Success)
		require.NotEmpty(t, submitA.LoginEventID)

		loginRedirectB, err := testCtx.OAuth2Client.InitiateLoginFlow(opCtx, oauth2Client)
		require.NoError(t, err)
		contactB := fmt.Sprintf("pending-b-%d@example.com", time.Now().UnixNano())
		submitB, err := testCtx.OAuth2Client.PerformContactVerification(opCtx, loginRedirectB, contactB)
		require.NoError(t, err)
		require.True(t, submitB.Success)
		require.NotEmpty(t, submitB.LoginEventID)

		loginEventA, err := suite.Handler().LoginEventRepo().GetByID(opCtx, submitA.LoginEventID)
		require.NoError(t, err)
		require.NotNil(t, loginEventA)
		require.NotEmpty(t, loginEventA.LoginID)

		loginEventB, err := suite.Handler().LoginEventRepo().GetByID(opCtx, submitB.LoginEventID)
		require.NoError(t, err)
		require.NotNil(t, loginEventB)
		require.NotEmpty(t, loginEventB.LoginID)

		require.NotEqual(t, loginEventA.LoginID, loginEventB.LoginID, "distinct pending contacts must not share login records")
	})
}

func TestLoginVerification(t *testing.T) {
	suite.Run(t, new(LoginVerificationTestSuite))
}
