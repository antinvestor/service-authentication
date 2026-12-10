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

package handlers

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/antinvestor/service-authentication/apps/default/config"
	"github.com/antinvestor/service-authentication/apps/default/service/handlers/providers"
	"github.com/pitabwire/util"
)

const (
	loginSessionProviderAuth = "l_provider_sess"
)

// setupLoginOptions configures which login methods are enabled for the login page template.
func (h *AuthServer) setupLoginOptions(cfg *config.AuthenticationConfig) {

	h.loginOptions = map[string]any{"enableContactLogin": !cfg.AuthProviderContactLoginDisabled}

	if cfg.GoogleLoginConfigured() {
		h.loginOptions["enableGoogleLogin"] = true
	}

	if cfg.AuthProviderMetaClientID != "" {
		h.loginOptions["enableFacebookLogin"] = true
	}

	if cfg.AuthProviderAppleClientID != "" {
		h.loginOptions["enableAppleLogin"] = true
	}

	if cfg.AuthProviderMicrosoftClientID != "" {
		h.loginOptions["enableMicrosoftLogin"] = true
	}
}

func (h *AuthServer) ProviderLoginEndpointV2(rw http.ResponseWriter, req *http.Request) error {
	ctx := req.Context()
	start := time.Now()
	log := util.Log(ctx)

	loginEventID := req.PathValue(pathValueLoginEventID)
	providerName := req.URL.Query().Get("provider")

	log = log.WithFields(map[string]any{
		"login_event_id": loginEventID,
		"provider":       providerName,
	})

	if providerName == "" {
		log.Warn("provider login attempt with empty provider name")
		return fmt.Errorf("provider name is required")
	}

	provider, ok := h.loginAuthProviders[providerName]
	if !ok {
		log.WithField("available_providers", loginAuthProviderNames(h.loginAuthProviders)).
			Warn("provider login attempt with unknown provider")
		return fmt.Errorf("unknown login provider: %s", providerName)
	}

	pkce, err := providers.NewPKCE()
	if err != nil {
		log.WithError(err).Error("failed to generate PKCE challenge")
		return fmt.Errorf("failed to generate PKCE: %w", err)
	}

	authState := &providers.AuthState{
		Provider:     providerName,
		State:        util.RandomAlphaNumericString(32),
		PKCEVerifier: pkce.Verifier,
		Nonce:        util.RandomAlphaNumericString(32),
		LoginEventID: loginEventID,
		ExpiresAt:    time.Now().Add(5 * time.Minute),
	}

	encoded, err := h.cookiesCodec.Encode(loginSessionProviderAuth, authState)
	if err != nil {
		log.WithError(err).Error("failed to encode auth state cookie")
		return fmt.Errorf("failed to encode auth state: %w", err)
	}

	providers.SetAuthStateCookie(rw, encoded)

	// A re-authentication request is forwarded to providers that can honour
	// it; the login event carries the request's flags from the login page.
	var loginProps map[string]any
	if loginEvt, cacheErr := h.getLoginEventFromCache(ctx, loginEventID); cacheErr == nil && loginEvt != nil {
		loginProps = loginEvt.Properties
	}
	authURL := providerAuthURL(provider, authState.State, pkce.Challenge, authState.Nonce, loginProps)

	log.WithFields(map[string]any{
		"duration_ms": time.Since(start).Milliseconds(),
	}).Debug("redirecting to external provider")

	// Browser fetch() cannot read Location when it points at a third-party
	// IdP (opaque redirect). Login JS therefore requests JSON and navigates
	// with window.location.assign so Google always receives response_type=code.
	if prefersJSON(req) {
		rw.Header().Set("Content-Type", "application/json")
		rw.Header().Set("Cache-Control", "no-store")
		return json.NewEncoder(rw).Encode(map[string]string{
			"redirect_url": authURL,
		})
	}

	http.Redirect(rw, req, authURL, http.StatusSeeOther)
	return nil
}

// prefersJSON reports whether the client asked for an application/json body
// (used by the FedCM→OAuth fallback fetch) rather than a 303 redirect.
func prefersJSON(req *http.Request) bool {
	accept := req.Header.Get("Accept")
	if accept == "" {
		return false
	}
	// Prefer explicit JSON over broad */* so normal form POSTs still redirect.
	return strings.Contains(accept, "application/json")
}

// loginAuthProviderNames returns registered provider names for diagnostic logging.
func loginAuthProviderNames(providerMap map[string]providers.AuthProvider) []string {
	names := make([]string, 0, len(providerMap))
	for name := range providerMap {
		names = append(names, name)
	}
	return names
}

// providerAuthURL builds the provider redirect. When the login asks for
// re-authentication and the provider can honour it, the request's max_age
// (0 for prompt=login alone) is forwarded; providers that cannot are sent
// the plain URL and their login simply does not count as fresh.
func providerAuthURL(
	provider providers.AuthProvider, state, challenge, nonce string, loginProps map[string]any,
) string {
	reauth, _ := loginProps[loginEventPropertyReauthRequested].(bool)
	reauthenticator, ok := provider.(providers.Reauthenticator)
	if !reauth || !ok {
		return provider.AuthCodeURL(state, challenge, nonce)
	}
	maxAge, _ := propertyUnixSeconds(loginProps[loginEventPropertyReauthMaxAge])
	return reauthenticator.ReauthAuthCodeURL(state, challenge, nonce, time.Duration(maxAge)*time.Second)
}

// providerLoginACR decides how a provider login is accepted: provider_verified
// when the provider's verified id_token auth_time is no older than the login
// request (less 30 s clock skew), provider_unverified otherwise — including
// providers that give no auth_time and an unknown request time.
func providerLoginACR(authTime time.Time, loginProps map[string]any) string {
	requestedAt, ok := propertyUnixSeconds(loginProps[loginEventPropertyRequestedAt])
	if !ok || authTime.IsZero() {
		return acrProviderUnverified
	}
	if authTime.Before(time.Unix(requestedAt, 0).Add(-providerAuthTimeSkew)) {
		return acrProviderUnverified
	}
	return acrProviderVerified
}

// providerAuthTimeSkew is the clock skew tolerated between a provider's
// auth_time and our login request time.
const providerAuthTimeSkew = 30 * time.Second

// propertyUnixSeconds reads a whole number of seconds from a login event
// property, which a cache round-trip may turn into float64 or json.Number.
func propertyUnixSeconds(v any) (int64, bool) {
	switch n := v.(type) {
	case int64:
		return n, true
	case int:
		return int64(n), true
	case float64:
		return int64(n), true
	case json.Number:
		i, err := n.Int64()
		return i, err == nil
	default:
		return 0, false
	}
}
