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
	"crypto/subtle"
	"fmt"
	"net/http"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
	"golang.org/x/oauth2/google"
)

// subtleStringCompare is a tiny shim so the verifier code reads naturally.
// Using crypto/subtle.ConstantTimeCompare here defends against timing attacks
// on nonce equality checks — the nonce is short and attacker-controlled in
// theory, and string equality leaks length differences.
func subtleStringCompare(a, b string) int {
	return subtle.ConstantTimeCompare([]byte(a), []byte(b))
}

const googleIssuer = "https://accounts.google.com"

// GoogleOIDCProvider implements Google login. OIDC discovery is lazy so a
// transient network blip at process start cannot permanently disable Google
// login until the next pod restart.
type GoogleOIDCProvider struct {
	httpClient *http.Client
	oauth2     oauth2.Config

	mu       sync.Mutex
	provider *oidc.Provider
}

// NewGoogleOIDCProvider builds a Google provider without requiring live
// discovery. Auth/token endpoints use Google's well-known OAuth2 endpoints;
// JWKS discovery runs on first token verification.
func NewGoogleOIDCProvider(
	_ context.Context,
	clientID, clientSecret, redirectURL string,
	httpClient *http.Client,
) (*GoogleOIDCProvider, error) {
	if clientID == "" || clientSecret == "" || redirectURL == "" {
		return nil, fmt.Errorf("google: client_id, client_secret, and redirect_url are required")
	}
	return &GoogleOIDCProvider{
		httpClient: httpClient,
		oauth2: oauth2.Config{
			ClientID:     clientID,
			ClientSecret: clientSecret,
			RedirectURL:  redirectURL,
			// Static endpoints: AuthCodeURL and Exchange work without discovery.
			Endpoint: google.Endpoint,
			Scopes:   []string{oidc.ScopeOpenID, "profile", "email"},
		},
	}, nil
}

func (g *GoogleOIDCProvider) Name() string {
	return "google"
}

// ClientID returns the configured Google OAuth client ID. Exposed so handlers
// can pass it into the FedCM IdentityProviderConfig when invoking
// navigator.credentials.get from the browser.
func (g *GoogleOIDCProvider) ClientID() string {
	return g.oauth2.ClientID
}

// ensureOIDCProvider discovers Google's OIDC metadata (incl. JWKS URI) on
// first use. Retries on later calls if discovery previously failed.
func (g *GoogleOIDCProvider) ensureOIDCProvider(ctx context.Context) (*oidc.Provider, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.provider != nil {
		return g.provider, nil
	}
	// Honour caller context; IdP HTTP client applies its own transport timeout.
	p, err := oidc.NewProvider(withOAuthHTTPClient(ctx, g.httpClient), googleIssuer)
	if err != nil {
		return nil, fmt.Errorf("google: OIDC provider discovery failed: %w", err)
	}
	g.provider = p
	return p, nil
}

// ReauthAuthCodeURL asks Google to re-authenticate the person. Google has no
// prompt=login; max_age is its signal, and with it Google returns auth_time
// in the id_token. The request's max_age is not forwarded: it is always 0,
// because Google would otherwise reuse a session up to that age, which our
// "auth_time no older than the login request" check rejects, so the person
// could never step up.
func (g *GoogleOIDCProvider) ReauthAuthCodeURL(state, challenge, nonce string, _ time.Duration) string {
	return g.authCodeURL(state, challenge, nonce, oauth2.SetAuthURLParam("max_age", "0"))
}

func (g *GoogleOIDCProvider) AuthCodeURL(state, challenge, nonce string) string {
	return g.authCodeURL(state, challenge, nonce)
}

func (g *GoogleOIDCProvider) authCodeURL(state, challenge, nonce string, extra ...oauth2.AuthCodeOption) string {
	// oauth2.Config.AuthCodeURL already sets response_type=code. We also pin
	// it explicitly so a future Endpoint/options change cannot produce the
	// Google "Required parameter is missing: response_type" 400 page.
	//
	// prompt=select_account keeps the classic OAuth fallback to an account
	// picker when the user already has a Google session, instead of a full
	// multi-step login form. First-time consent still appears once per client.
	opts := []oauth2.AuthCodeOption{
		oauth2.SetAuthURLParam("response_type", "code"),
		oauth2.SetAuthURLParam("code_challenge", challenge),
		oauth2.SetAuthURLParam("code_challenge_method", "S256"),
		oauth2.SetAuthURLParam("prompt", "select_account"),
		oauth2.AccessTypeOnline,
	}
	if nonce != "" {
		opts = append(opts, oauth2.SetAuthURLParam("nonce", nonce))
	}
	opts = append(opts, extra...)
	return g.oauth2.AuthCodeURL(state, opts...)
}

// VerifyIDToken validates a Google-issued id_token against the discovered
// JWKS, enforces aud/iss/exp via the underlying oidc.Verifier, and additionally
// checks the nonce claim when expectedNonce is non-empty. It is the single
// source of truth for id_token trust — both the OAuth code-exchange callback
// and the FedCM completion endpoint MUST funnel through here so the security
// surface stays identical across flows.
//
// Returns an AuthenticatedUser populated from the id_token claims. The
// returned Raw map carries the full claim set so downstream handlers can
// access provider-specific fields.
func (g *GoogleOIDCProvider) VerifyIDToken(
	ctx context.Context,
	rawIDToken string,
	expectedNonce string,
) (*AuthenticatedUser, error) {
	if rawIDToken == "" {
		return nil, fmt.Errorf("google: id_token is empty")
	}

	p, err := g.ensureOIDCProvider(ctx)
	if err != nil {
		return nil, err
	}

	verifierOIDC := p.Verifier(&oidc.Config{
		ClientID: g.oauth2.ClientID,
	})

	idToken, err := verifierOIDC.Verify(withOAuthHTTPClient(ctx, g.httpClient), rawIDToken)
	if err != nil {
		return nil, fmt.Errorf("google: id_token verification failed: %w", err)
	}

	var claims map[string]any
	if err = idToken.Claims(&claims); err != nil {
		return nil, fmt.Errorf("google: failed to parse id_token claims: %w", err)
	}

	return ValidateGoogleClaims(claims, expectedNonce)
}

// ValidateGoogleClaims applies the nonce + email_verified + claim-extraction
// checks that the OAuth and FedCM flows share. It is exported so the same
// logic can be exercised in unit tests with a hand-built claims map without
// round-tripping a real JWT through Google's live JWKS.
//
// Callers are responsible for first performing signature, iss, aud and exp
// validation through oidc.Verifier; this function trusts that the supplied
// claims already came out of a verified id_token. Returning an error from
// here is what causes both the OAuth callback and the FedCM completion
// handler to refuse the login.
func ValidateGoogleClaims(claims map[string]any, expectedNonce string) (*AuthenticatedUser, error) {
	if claims == nil {
		return nil, fmt.Errorf("google: id_token claims are empty")
	}

	if expectedNonce != "" {
		tokenNonce, _ := claims["nonce"].(string)
		if tokenNonce == "" || subtleStringCompare(tokenNonce, expectedNonce) != 1 {
			return nil, fmt.Errorf("google: nonce verification failed")
		}
	}

	// email_verified MUST be true for any account-binding decision. Google sets
	// this to true for @gmail.com and Workspace-hosted accounts; it can be
	// false (or absent) for older or unverified federated accounts. We refuse
	// the login rather than auto-merging into an existing profile whose email
	// the token can't prove ownership of.
	emailVerified := true
	if v, ok := claims["email_verified"]; ok {
		switch t := v.(type) {
		case bool:
			emailVerified = t
		case string:
			emailVerified = t == "true"
		}
	}
	if !emailVerified {
		return nil, fmt.Errorf("google: email is not verified on the Google account")
	}

	email, _ := claims["email"].(string)
	name, _ := claims["name"].(string)
	picture, _ := claims["picture"].(string)

	return &AuthenticatedUser{
		AuthTime:  IDTokenAuthTime(claims),
		Contact:   email,
		Name:      name,
		AvatarURL: picture,
		Raw:       claims,
	}, nil
}

func (g *GoogleOIDCProvider) CompleteLogin(
	ctx context.Context,
	code string,
	verifier string,
	nonce string,
) (*AuthenticatedUser, error) {

	token, err := g.oauth2.Exchange(
		withOAuthHTTPClient(ctx, g.httpClient),
		code,
		oauth2.SetAuthURLParam("code_verifier", verifier),
	)
	if err != nil {
		return nil, fmt.Errorf("google: token exchange failed: %w", err)
	}

	rawIDToken, ok := token.Extra("id_token").(string)
	if !ok || rawIDToken == "" {
		return nil, fmt.Errorf("google: missing id_token in token response")
	}

	return g.VerifyIDToken(ctx, rawIDToken, nonce)
}
