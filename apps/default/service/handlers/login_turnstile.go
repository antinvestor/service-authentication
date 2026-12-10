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
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	aconfig "github.com/antinvestor/service-authentication/apps/default/config"
	"github.com/antinvestor/service-authentication/apps/default/service/turnstile"
	"github.com/pitabwire/frame/v3/cache"
	"github.com/pitabwire/frame/v3/client"
	"github.com/pitabwire/util"
)

// Login page error codes. /s/login renders only these (never free text from
// the query string, which would let anyone put words on our sign-in page).
const (
	loginErrorContactRequired      = "contact_required"
	loginErrorRateLimited          = "rate_limited"
	loginErrorAccountNotAllowed    = "account_not_allowed"
	loginErrorTurnstileFailed      = "turnstile_failed"
	loginErrorTurnstileUnavailable = "turnstile_unavailable"
	loginErrorPhoneUnavailable     = "phone_unavailable"
)

// loginErrorMessages maps a login error code to its translation key and the
// English fallback used when no translation is loaded.
var loginErrorMessages = map[string][2]string{
	loginErrorContactRequired:      {"error_contact_required", "Please enter your email or phone number"},
	loginErrorRateLimited:          {"error_rate_limit", "Too many login attempts. Please try again later."},
	loginErrorAccountNotAllowed:    {"error_account_not_allowed", "This account cannot log in through the web interface."},
	loginErrorTurnstileFailed:      {"error_turnstile_failed", "We could not confirm that you are human. Please complete the security check and try again."},
	loginErrorTurnstileUnavailable: {"error_turnstile_unavailable", "The security check is temporarily unavailable. Please try again in a moment."},
	loginErrorPhoneUnavailable:     {"notice_phone_login_coming_soon", phoneLoginComingSoonMessage},
}

// phoneLoginComingSoonMessage is the English copy shown while no phone channel
// can deliver sign-in codes.
const phoneLoginComingSoonMessage = "Phone sign-in is coming soon — please use your email for now."

// loginErrorMessage returns the user-facing message for a known code, "" for
// anything else.
func (h *AuthServer) loginErrorMessage(ctx context.Context, req *http.Request, code string) string {
	entry, ok := loginErrorMessages[code]
	if !ok {
		return ""
	}
	if h.localizationManager != nil {
		if msg := h.localizationManager.Translate(ctx, req, entry[0]); msg != "" && msg != entry[0] {
			return msg
		}
	}
	return entry[1]
}

// setupTurnstile builds the verifier from configuration. A partial or invalid
// configuration is an error: an operator who set one key expects protection.
func (h *AuthServer) setupTurnstile(ctx context.Context, cfg *aconfig.AuthenticationConfig) error {
	tc := turnstile.Config{
		SiteKey:              cfg.TurnstileSiteKey,
		SecretKey:            cfg.TurnstileSecretKey,
		BypassKey:            cfg.TurnstileBypassKey,
		FailOpen:             cfg.TurnstileFailOpen,
		FailOpenMaxPerMinute: cfg.TurnstileFailOpenMaxPerMinute,
		Hostnames:            turnstileHostnames(cfg),
		SiteverifyURL:        cfg.TurnstileSiteverifyURL,
		ReplayGuard:          &cacheReplayGuard{raw: h.rawSharedCache},
	}
	if cfg.TurnstileSiteKey != "" || cfg.TurnstileSecretKey != "" {
		// External API: no service OAuth, bounded once at construction, and
		// a single attempt: a retry multiplies outbound calls per attacker
		// request and cannot re-validate a single-use token anyway.
		tc.HTTPClient = client.NewHTTPClient(ctx,
			client.WithHTTPTimeout(turnstileSiteverifyHTTPTimeout),
			client.WithHTTPNoAuth(),
			client.WithHTTPRetryPolicy(&client.RetryPolicy{MaxAttempts: 1, Backoff: func(int) time.Duration { return 0 }}),
		)
	}
	v, err := turnstile.New(tc)
	if err != nil {
		return fmt.Errorf("setup turnstile: %w", err)
	}
	h.turnstile = v
	util.Log(ctx).WithFields(map[string]any{
		"turnstile_enabled":            v.Enabled(),
		"turnstile_bypass":             v.BypassEnabled(),
		"turnstile_fail_open":          cfg.TurnstileFailOpen,
		"turnstile_fail_open_max":      cfg.TurnstileFailOpenMaxPerMinute,
		"turnstile_expected_hostnames": tc.Hostnames,
	}).Info("turnstile configured")
	return nil
}

// turnstileHostnames is TURNSTILE_HOSTNAMES, or the accounts host taken from
// FEDCM_PUBLIC_ORIGIN when that is empty.
func turnstileHostnames(cfg *aconfig.AuthenticationConfig) []string {
	var out []string
	for _, h := range cfg.TurnstileHostnames {
		if h = strings.TrimSpace(h); h != "" {
			out = append(out, h)
		}
	}
	if len(out) > 0 {
		return out
	}
	if u, err := url.Parse(strings.TrimSpace(cfg.FedCMPublicOrigin)); err == nil && u.Hostname() != "" {
		return []string{u.Hostname()}
	}
	return nil
}

// cacheReplayGuard records used bypass tokens in the shared cache. Increment
// is atomic in every Frame cache backend, so only the first use sees 1.
type cacheReplayGuard struct {
	raw func() cache.RawCache
}

func (g *cacheReplayGuard) FirstUse(ctx context.Context, key string, ttl time.Duration) (bool, error) {
	raw := g.raw()
	if raw == nil {
		return false, errors.New("turnstile replay guard: shared cache unavailable")
	}
	n, err := raw.Increment(ctx, key, 1)
	if err != nil {
		return false, fmt.Errorf("turnstile replay guard: record use: %w", err)
	}
	if n == 1 {
		if expErr := raw.Expire(ctx, key, ttl); expErr != nil {
			util.Log(ctx).WithError(expErr).Debug("turnstile replay record expire failed")
		}
	}
	return n == 1, nil
}

// addTurnstilePayload exposes the widget settings to a login template. The
// keys are absent when Turnstile is disabled, so the templates render no
// widget and load no third-party script.
func (h *AuthServer) addTurnstilePayload(payload map[string]any, action string) {
	if !h.turnstile.Enabled() {
		return
	}
	payload["turnstileSiteKey"] = h.turnstile.SiteKey()
	payload["turnstileAction"] = action
	payload["turnstileScriptURL"] = turnstile.ScriptURL
}

// checkTurnstile verifies the request's Turnstile token and returns the
// login error code to show when it is refused ("" when allowed).
func (h *AuthServer) checkTurnstile(ctx context.Context, req *http.Request, action, bypassSubject string) string {
	res := h.turnstile.Check(ctx, req, action, bypassSubject)
	if res.Outcome == turnstile.OutcomeDisabled {
		return ""
	}
	log := util.Log(ctx).WithFields(map[string]any{
		"turnstile_action":  action,
		"turnstile_outcome": res.Outcome.String(),
	})
	if res.Outcome.Allowed() {
		log.Debug("turnstile check passed")
		return ""
	}
	log.WithField("turnstile_error_codes", res.ErrorCodes).Warn("turnstile check refused the request")
	if res.Outcome == turnstile.OutcomeUnavailableRejected {
		return loginErrorTurnstileUnavailable
	}
	return loginErrorTurnstileFailed
}
