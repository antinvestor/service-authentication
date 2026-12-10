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

package providers

import (
	"context"
	"fmt"
	"net/http"
	"strconv"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

type MicrosoftProvider struct {
	provider   *oidc.Provider
	oauth2     oauth2.Config
	httpClient *http.Client
}

func NewMicrosoftProvider(
	ctx context.Context,
	tenant, clientID, clientSecret, redirectURL string,
	httpClient *http.Client,
) (*MicrosoftProvider, error) {

	issuer := fmt.Sprintf(
		"https://login.microsoftonline.com/%s/v2.0",
		tenant, // "common", "organisations", or tenant ID
	)

	p, err := oidc.NewProvider(withOAuthHTTPClient(ctx, httpClient), issuer)
	if err != nil {
		return nil, fmt.Errorf("microsoft: OIDC provider discovery failed for tenant %s: %w", tenant, err)
	}

	return &MicrosoftProvider{
		provider:   p,
		httpClient: httpClient,
		oauth2: oauth2.Config{
			ClientID:     clientID,
			ClientSecret: clientSecret,
			RedirectURL:  redirectURL,
			Endpoint:     p.Endpoint(),
			Scopes:       []string{oidc.ScopeOpenID, "profile", "email"},
		},
	}, nil
}

func (m *MicrosoftProvider) Name() string {
	return "microsoft"
}

// ReauthAuthCodeURL asks Microsoft to re-authenticate the person:
// prompt=login and max_age.
func (m *MicrosoftProvider) ReauthAuthCodeURL(state, challenge, nonce string, maxAge time.Duration) string {
	opts := []oauth2.AuthCodeOption{
		oauth2.SetAuthURLParam("code_challenge", challenge),
		oauth2.SetAuthURLParam("code_challenge_method", "S256"),
		oauth2.SetAuthURLParam("prompt", "login"),
		oauth2.SetAuthURLParam("max_age", strconv.FormatInt(int64(maxAge/time.Second), 10)),
	}
	if nonce != "" {
		opts = append(opts, oauth2.SetAuthURLParam("nonce", nonce))
	}
	return m.oauth2.AuthCodeURL(state, opts...)
}

func (m *MicrosoftProvider) AuthCodeURL(state, challenge, nonce string) string {
	authURL := m.oauth2.AuthCodeURL(
		state,
		oauth2.SetAuthURLParam("code_challenge", challenge),
		oauth2.SetAuthURLParam("code_challenge_method", "S256"),
	)
	if nonce != "" {
		authURL = m.oauth2.AuthCodeURL(
			state,
			oauth2.SetAuthURLParam("code_challenge", challenge),
			oauth2.SetAuthURLParam("code_challenge_method", "S256"),
			oauth2.SetAuthURLParam("nonce", nonce),
		)
	}
	return authURL
}

func (m *MicrosoftProvider) CompleteLogin(
	ctx context.Context,
	code string,
	verifier string,
	nonce string,
) (*AuthenticatedUser, error) {

	token, err := m.oauth2.Exchange(
		withOAuthHTTPClient(ctx, m.httpClient),
		code,
		oauth2.SetAuthURLParam("code_verifier", verifier),
	)
	if err != nil {
		return nil, fmt.Errorf("microsoft: token exchange failed: %w", err)
	}

	rawIDToken, ok := token.Extra("id_token").(string)
	if !ok || rawIDToken == "" {
		return nil, fmt.Errorf("microsoft: missing id_token in token response")
	}

	verifierOIDC := m.provider.Verifier(&oidc.Config{
		ClientID: m.oauth2.ClientID,
	})

	idToken, err := verifierOIDC.Verify(ctx, rawIDToken)
	if err != nil {
		return nil, fmt.Errorf("microsoft: id_token verification failed: %w", err)
	}

	var claims map[string]any
	if claimErr := idToken.Claims(&claims); claimErr != nil {
		return nil, fmt.Errorf("microsoft: failed to parse id_token claims: %w", claimErr)
	}

	if nonce != "" {
		tokenNonce, _ := claims["nonce"].(string)
		if tokenNonce == "" || tokenNonce != nonce {
			return nil, fmt.Errorf("microsoft: nonce verification failed")
		}
	}

	email, _ := claims["preferred_username"].(string)
	if email == "" {
		email, _ = claims["email"].(string)
	}

	name, _ := claims["name"].(string)
	// Some Azure AD tenants include a "picture" claim when the user has a
	// Microsoft Graph photo attached. Most do not — leaving it empty in
	// that case is fine; the avatar-sync consumer is a no-op for empty URLs.
	picture, _ := claims["picture"].(string)

	return &AuthenticatedUser{
		AuthTime:  IDTokenAuthTime(claims),
		Contact:   email,
		Name:      name,
		AvatarURL: picture,
		Raw:       claims,
	}, nil
}
