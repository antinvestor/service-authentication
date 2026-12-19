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

package hydra

import (
	"context"
	"errors"
	"fmt"
	"net/http"

	hydraclientgo "github.com/ory/hydra-client-go/v25"
)

type (
	AcceptLoginRequestParams struct {
		LoginChallenge string
		SubjectID      string
		SessionID      string

		ExtendSession    bool
		Remember         bool
		RememberDuration int64
	}
	AcceptConsentRequestParams struct {
		ConsentChallenge string
		GrantScope       []string
		GrantAudience    []string

		Remember         bool
		RememberDuration int64

		AccessTokenExtras map[string]any
		IdTokenExtras     map[string]any
	}

	AcceptLogoutRequestParams struct {
		LogoutChallenge string
	}

	Hydra interface {
		AcceptLoginRequest(ctx context.Context, params *AcceptLoginRequestParams, loginCtx map[string]any, acr string, amr ...string) (string, error)
		GetLoginRequest(ctx context.Context, loginChallenge string) (*hydraclientgo.OAuth2LoginRequest, error)
		AcceptConsentRequest(ctx context.Context, params *AcceptConsentRequestParams) (string, error)
		GetConsentRequest(ctx context.Context, consentChallenge string) (*hydraclientgo.OAuth2ConsentRequest, error)
		AcceptLogoutRequest(ctx context.Context, params *AcceptLogoutRequestParams) (string, error)
		GetLogoutRequest(ctx context.Context, logoutChallenge string) (*hydraclientgo.OAuth2LogoutRequest, error)
		GetOAuth2Client(ctx context.Context, clientID string) (*hydraclientgo.OAuth2Client, error)
		GetJsonWebKeySet(ctx context.Context, set string) (*hydraclientgo.JsonWebKeySet, error)
		// RevokeSubjectSessions ends every Hydra login session of subject
		// and revokes its consents with every client, which revokes the
		// access and refresh tokens issued under them.
		RevokeSubjectSessions(ctx context.Context, subject string) error
	}
	DefaultHydra struct {
		cli      *hydraclientgo.APIClient
		adminURL string
	}
)

func NewDefaultHydra(httpClient *http.Client, adminUrl string) Hydra {
	configuration := hydraclientgo.NewConfiguration()
	configuration.Servers = []hydraclientgo.ServerConfiguration{
		{
			URL: adminUrl,
		},
	}
	configuration.HTTPClient = httpClient
	apiClient := hydraclientgo.NewAPIClient(configuration)

	return &DefaultHydra{
		cli:      apiClient,
		adminURL: adminUrl,
	}
}

func GetLoginChallengeID(r *http.Request) (string, error) {
	return getChallengeID(r, "login_challenge")
}

func GetLogoutChallengeID(r *http.Request) (string, error) {
	return getChallengeID(r, "logout_challenge")
}

func GetConsentChallengeID(r *http.Request) (string, error) {
	return getChallengeID(r, "consent_challenge")
}
func getChallengeID(r *http.Request, query string) (string, error) {
	if !r.URL.Query().Has(query) {
		return "", nil
	}

	consentChallenge := r.URL.Query().Get(query)
	if consentChallenge == "" {
		return "", fmt.Errorf("%s parameter is present but empty", query)
	}

	return consentChallenge, nil
}

func (h *DefaultHydra) Cli() hydraclientgo.OAuth2API {
	return h.cli.OAuth2API
}

func (h *DefaultHydra) JwkCli() hydraclientgo.JwkAPI {
	return h.cli.JwkAPI
}

func (h *DefaultHydra) AcceptLoginRequest(ctx context.Context, params *AcceptLoginRequestParams, loginCtx map[string]any, acr string, amr ...string) (string, error) {
	// Validate required parameters
	if params.LoginChallenge == "" {
		return "", fmt.Errorf("login challenge is required")
	}
	if params.SubjectID == "" {
		return "", fmt.Errorf("subject (profile ID) is required")
	}

	// Build login acceptance request
	alr := hydraclientgo.NewAcceptOAuth2LoginRequest(params.SubjectID)
	alr.SetSubject(params.SubjectID)
	alr.SetRemember(params.Remember)
	alr.SetRememberFor(params.RememberDuration)
	alr.SetIdentityProviderSessionId(params.SessionID)
	alr.SetExtendSessionLifespan(params.ExtendSession)
	alr.SetAcr(acr) // Authentication methods reference
	alr.SetAmr(amr) // Authentication methods reference
	alr.SetContext(loginCtx)

	resp, _, err := h.Cli().AcceptOAuth2LoginRequest(ctx).
		LoginChallenge(params.LoginChallenge).AcceptOAuth2LoginRequest(*alr).Execute()

	if err != nil {
		var apiErr *hydraclientgo.GenericOpenAPIError
		if errors.As(err, &apiErr) {
			return "", fmt.Errorf("accept login request failed (challenge=%s): %w, response: %s",
				params.LoginChallenge, err, string(apiErr.Body()))
		}
		return "", fmt.Errorf("accept login request failed (challenge=%s): %w", params.LoginChallenge, err)
	}

	return resp.RedirectTo, nil
}

func (h *DefaultHydra) GetLoginRequest(ctx context.Context, loginChallenge string) (*hydraclientgo.OAuth2LoginRequest, error) {
	if loginChallenge == "" {
		err := fmt.Errorf("login challenge is required")
		return nil, err
	}

	hlr, _, err := h.Cli().GetOAuth2LoginRequest(ctx).LoginChallenge(loginChallenge).Execute()

	if err != nil {
		return nil, err
	}

	if hlr == nil {
		err = fmt.Errorf("hydra returned empty login request")
		return nil, err
	}

	return hlr, nil
}

func (h *DefaultHydra) AcceptConsentRequest(ctx context.Context, params *AcceptConsentRequestParams) (string, error) {
	// Essential OAuth2 consent validation
	if params.ConsentChallenge == "" {
		err := fmt.Errorf("consent challenge is required")
		return "", err
	}
	if len(params.GrantScope) == 0 {
		err := fmt.Errorf("grant scope cannot be empty")
		return "", err
	}

	// Build consent session data with token extras
	sessionData := hydraclientgo.AcceptOAuth2ConsentRequestSession{
		AccessToken: params.AccessTokenExtras,
		IdToken:     params.IdTokenExtras,
	}

	// Build consent acceptance request
	alr := hydraclientgo.NewAcceptOAuth2ConsentRequest()
	alr.SetGrantScope(params.GrantScope)
	alr.SetGrantAccessTokenAudience(params.GrantAudience)
	alr.SetRemember(params.Remember)
	alr.SetRememberFor(params.RememberDuration)
	alr.SetSession(sessionData)

	resp, _, err := h.Cli().AcceptOAuth2ConsentRequest(ctx).
		ConsentChallenge(params.ConsentChallenge).AcceptOAuth2ConsentRequest(*alr).Execute()

	if err != nil {
		return "", err
	}

	if resp == nil {
		err = fmt.Errorf("hydra returned empty response")
		return "", err
	}

	return resp.RedirectTo, nil
}

func (h *DefaultHydra) GetConsentRequest(ctx context.Context, consentChallenge string) (*hydraclientgo.OAuth2ConsentRequest, error) {
	if consentChallenge == "" {
		err := fmt.Errorf("consent challenge is required")
		return nil, err
	}

	hcr, _, err := h.Cli().GetOAuth2ConsentRequest(ctx).ConsentChallenge(consentChallenge).Execute()

	if err != nil {
		return nil, err
	}

	if hcr == nil {
		err = fmt.Errorf("hydra returned empty consent request")
		return nil, err
	}

	return hcr, nil
}

func (h *DefaultHydra) AcceptLogoutRequest(ctx context.Context, params *AcceptLogoutRequestParams) (string, error) {
	if params.LogoutChallenge == "" {
		err := fmt.Errorf("logout challenge is required")
		return "", err
	}

	resp, _, err := h.Cli().AcceptOAuth2LogoutRequest(ctx).LogoutChallenge(params.LogoutChallenge).Execute()

	if err != nil {
		return "", err
	}

	if resp == nil {
		err = fmt.Errorf("hydra returned empty response")
		return "", err
	}

	return resp.RedirectTo, nil
}

func (h *DefaultHydra) GetLogoutRequest(ctx context.Context, logoutChallenge string) (*hydraclientgo.OAuth2LogoutRequest, error) {
	if logoutChallenge == "" {
		err := fmt.Errorf("logout challenge is required")
		return nil, err
	}

	hlr, _, err := h.Cli().GetOAuth2LogoutRequest(ctx).LogoutChallenge(logoutChallenge).Execute()

	if err != nil {
		return nil, err
	}

	if hlr == nil {
		err = fmt.Errorf("hydra returned empty logout request")
		return nil, err
	}

	return hlr, nil
}

func (h *DefaultHydra) GetOAuth2Client(ctx context.Context, clientID string) (*hydraclientgo.OAuth2Client, error) {
	if clientID == "" {
		return nil, fmt.Errorf("client_id is required")
	}

	client, _, err := h.Cli().GetOAuth2Client(ctx, clientID).Execute()
	if err != nil {
		return nil, fmt.Errorf("failed to get OAuth2 client %s: %w", clientID, err)
	}

	if client == nil {
		return nil, fmt.Errorf("hydra returned empty client for %s", clientID)
	}

	return client, nil
}

func (h *DefaultHydra) GetJsonWebKeySet(ctx context.Context, set string) (*hydraclientgo.JsonWebKeySet, error) {
	if set == "" {
		return nil, fmt.Errorf("JWK set name is required")
	}

	jwks, _, err := h.JwkCli().GetJsonWebKeySet(ctx, set).Execute()
	if err != nil {
		return nil, fmt.Errorf("failed to get JWK set %s: %w", set, err)
	}

	if jwks == nil {
		return nil, fmt.Errorf("hydra returned empty JWK set for %s", set)
	}

	return jwks, nil
}

func (h *DefaultHydra) RevokeSubjectSessions(ctx context.Context, subject string) error {
	if subject == "" {
		return fmt.Errorf("subject is required")
	}
	if _, err := h.Cli().RevokeOAuth2LoginSessions(ctx).Subject(subject).Execute(); err != nil {
		return fmt.Errorf("failed to revoke login sessions: %w", err)
	}
	if _, err := h.Cli().RevokeOAuth2ConsentSessions(ctx).Subject(subject).All(true).Execute(); err != nil {
		return fmt.Errorf("failed to revoke consent sessions: %w", err)
	}
	return nil
}
