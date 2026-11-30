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
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	aconfig "github.com/antinvestor/service-authentication/apps/default/config"
	"github.com/antinvestor/service-authentication/apps/default/service/turnstile"
	"github.com/pitabwire/frame/v3/cache"
	"github.com/stretchr/testify/require"
)

// Cloudflare's documented test keys: this site key always passes, and the
// secrets always pass / always fail.
const (
	cfTestSiteKey    = "1x00000000000000000000AA"
	cfTestSecretPass = "1x0000000000000000000000000000000AA"
	cfTestSecretFail = "2x0000000000000000000000000000000AA"
	cfTestDummyToken = "XXXX.DUMMY.TOKEN.XXXX"
)

// siteverifyStub answers like Cloudflare for its test secrets.
func siteverifyStub(t *testing.T) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		ok := r.PostForm.Get("secret") == cfTestSecretPass && r.PostForm.Get("response") != ""
		resp := map[string]any{"success": ok, "error-codes": []string{}, "hostname": "accounts.stawi.org", "action": "login"}
		if !ok {
			resp["error-codes"] = []string{"invalid-input-response"}
		}
		_ = json.NewEncoder(w).Encode(resp)
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

func turnstileServer(t *testing.T, cfg aconfig.AuthenticationConfig) *AuthServer {
	t.Helper()
	if cfg.FedCMPublicOrigin == "" {
		cfg.FedCMPublicOrigin = "https://accounts.stawi.org"
	}
	h := &AuthServer{config: &cfg}
	require.NoError(t, h.setupTurnstile(t.Context(), &cfg))
	return h
}

func TestSetupTurnstileConfiguration(t *testing.T) {
	tests := []struct {
		name    string
		cfg     aconfig.AuthenticationConfig
		enabled bool
		wantErr bool
	}{
		{name: "unset keeps today's behaviour", cfg: aconfig.AuthenticationConfig{}},
		{name: "both keys enable", cfg: aconfig.AuthenticationConfig{TurnstileSiteKey: cfTestSiteKey, TurnstileSecretKey: cfTestSecretPass, FedCMPublicOrigin: "https://accounts.stawi.org"}, enabled: true},
		{name: "no expected hostname refuses to start", cfg: aconfig.AuthenticationConfig{TurnstileSiteKey: cfTestSiteKey, TurnstileSecretKey: cfTestSecretPass}, wantErr: true},
		{name: "site key alone refuses to start", cfg: aconfig.AuthenticationConfig{TurnstileSiteKey: cfTestSiteKey}, wantErr: true},
		{name: "secret alone refuses to start", cfg: aconfig.AuthenticationConfig{TurnstileSecretKey: cfTestSecretPass}, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := &AuthServer{}
			err := h.setupTurnstile(t.Context(), &tt.cfg)
			if tt.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tt.enabled, h.turnstile.Enabled())
		})
	}
}

func TestLoginPageTurnstileWidget(t *testing.T) {
	tests := []struct {
		name         string
		cfg          aconfig.AuthenticationConfig
		contactLogin bool
		wantWidget   bool
		wantScript   bool
	}{
		{name: "disabled renders no widget and no third-party script", cfg: aconfig.AuthenticationConfig{}, contactLogin: true},
		{name: "enabled renders widget and script", cfg: aconfig.AuthenticationConfig{TurnstileSiteKey: cfTestSiteKey, TurnstileSecretKey: cfTestSecretPass}, contactLogin: true, wantWidget: true, wantScript: true},
		{name: "enabled without contact login loads nothing", cfg: aconfig.AuthenticationConfig{TurnstileSiteKey: cfTestSiteKey, TurnstileSecretKey: cfTestSecretPass}, contactLogin: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := turnstileServer(t, tt.cfg)
			payload := baseLoginPayload()
			payload["enableContactLogin"] = tt.contactLogin
			h.addTurnstilePayload(payload, turnstile.ActionLogin)
			html := renderLoginPage(t, payload)

			require.Equal(t, tt.wantWidget, strings.Contains(html, `class="cf-turnstile"`))
			require.Equal(t, tt.wantWidget, strings.Contains(html, `data-sitekey="`+cfTestSiteKey+`"`))
			require.Equal(t, tt.wantWidget, strings.Contains(html, `data-action="login"`))
			require.Equal(t, tt.wantScript, strings.Contains(html, "challenges.cloudflare.com"))
			if tt.wantWidget {
				// The widget sits inside the contact form so its token is posted with it.
				form := html[strings.Index(html, `id="contactLoginForm"`):]
				form = form[:strings.Index(form, "</form>")]
				require.Contains(t, form, `class="cf-turnstile"`)
			}
			// FedCM and the Google flow are untouched either way.
			require.Contains(t, html, "stawiFedCM.probeAndComplete")
		})
	}
}

func TestFedCMLoginPageTurnstileWidget(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		cfg := aconfig.AuthenticationConfig{}
		if enabled {
			cfg.TurnstileSiteKey, cfg.TurnstileSecretKey = cfTestSiteKey, cfTestSecretPass
		}
		h := turnstileServer(t, cfg)
		payload := map[string]any{"t": map[string]string{}, "lang": "en", "error": ""}
		h.addTurnstilePayload(payload, turnstile.ActionFedCMLogin)
		var buf bytes.Buffer
		require.NoError(t, fedcmLoginTmpl.Execute(&buf, payload))
		html := buf.String()
		require.Equal(t, enabled, strings.Contains(html, `data-action="fedcm_login"`))
		require.Equal(t, enabled, strings.Contains(html, "challenges.cloudflare.com/turnstile/v0/api.js"))
	}
}

func TestLoginErrorMessageOnlyKnownCodes(t *testing.T) {
	h := &AuthServer{}
	req := httptest.NewRequest(http.MethodGet, "/s/login", nil)
	for code := range loginErrorMessages {
		require.NotEmpty(t, h.loginErrorMessage(t.Context(), req, code), code)
	}
	for _, code := range []string{"", "Your account is locked, call +1 555 0100", "<script>alert(1)</script>", "TURNSTILE_FAILED"} {
		require.Empty(t, h.loginErrorMessage(t.Context(), req, code), code)
	}
	require.Contains(t, h.loginErrorMessage(t.Context(), req, loginErrorTurnstileFailed), "security check")
}

func TestCheckTurnstileErrorCodes(t *testing.T) {
	stub := siteverifyStub(t)
	post := func(token string) *http.Request {
		form := url.Values{"contactDetail": {"a@example.com"}}
		if token != "" {
			form.Set(turnstile.ResponseField, token)
		}
		r := httptest.NewRequest(http.MethodPost, "/s/login/le-1/post", strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		return r
	}
	unreachable := "http://127.0.0.1:1/siteverify"

	tests := []struct {
		name     string
		cfg      aconfig.AuthenticationConfig
		token    string
		wantCode string
	}{
		{name: "disabled", cfg: aconfig.AuthenticationConfig{}, token: "", wantCode: ""},
		{name: "enabled valid", cfg: aconfig.AuthenticationConfig{TurnstileSiteKey: cfTestSiteKey, TurnstileSecretKey: cfTestSecretPass, TurnstileSiteverifyURL: stub}, token: cfTestDummyToken, wantCode: ""},
		{name: "enabled invalid", cfg: aconfig.AuthenticationConfig{TurnstileSiteKey: cfTestSiteKey, TurnstileSecretKey: cfTestSecretFail, TurnstileSiteverifyURL: stub}, token: cfTestDummyToken, wantCode: loginErrorTurnstileFailed},
		{name: "enabled missing", cfg: aconfig.AuthenticationConfig{TurnstileSiteKey: cfTestSiteKey, TurnstileSecretKey: cfTestSecretPass, TurnstileSiteverifyURL: stub}, token: "", wantCode: loginErrorTurnstileFailed},
		{name: "unreachable fail-open", cfg: aconfig.AuthenticationConfig{TurnstileSiteKey: cfTestSiteKey, TurnstileSecretKey: cfTestSecretPass, TurnstileSiteverifyURL: unreachable, TurnstileFailOpen: true, TurnstileFailOpenMaxPerMinute: 5}, token: cfTestDummyToken, wantCode: ""},
		{name: "unreachable fail-closed", cfg: aconfig.AuthenticationConfig{TurnstileSiteKey: cfTestSiteKey, TurnstileSecretKey: cfTestSecretPass, TurnstileSiteverifyURL: unreachable}, token: cfTestDummyToken, wantCode: loginErrorTurnstileUnavailable},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := turnstileServer(t, tt.cfg)
			require.Equal(t, tt.wantCode, h.checkTurnstile(t.Context(), post(tt.token), turnstile.ActionLogin, "le-1"))
		})
	}
}

func TestRateLimitAddressKey(t *testing.T) {
	tests := map[string]string{
		"203.0.113.7":                "203.0.113.7",
		"::ffff:203.0.113.7":         "203.0.113.7",
		"2001:db8:1:2:aaaa::1":       "2001:db8:1:2::/64",
		"2001:db8:1:2:ffff:ffff::99": "2001:db8:1:2::/64",
		"2001:db8:1:3::1":            "2001:db8:1:3::/64",
		"not-an-ip":                  "not-an-ip",
	}
	for in, want := range tests {
		require.Equal(t, want, rateLimitAddressKey(in), in)
	}

	r := httptest.NewRequest(http.MethodPost, "/s/login/x/post", nil)
	r.Header.Set("X-Forwarded-For", "198.51.100.1")
	r.Header.Set("CF-Connecting-IP", "2001:db8:aa:bb:1:2:3:4")
	require.Equal(t, "2001:db8:aa:bb::/64", rateLimitIP(r), "Cloudflare's address wins over X-Forwarded-For")
}

func TestTurnstileHostnames(t *testing.T) {
	require.Equal(t, []string{"accounts.stawi.org"}, turnstileHostnames(&aconfig.AuthenticationConfig{FedCMPublicOrigin: "https://accounts.stawi.org/"}))
	require.Equal(t, []string{"a.example", "b.example"}, turnstileHostnames(&aconfig.AuthenticationConfig{
		FedCMPublicOrigin: "https://accounts.stawi.org", TurnstileHostnames: []string{" a.example", "", "b.example"},
	}))
	require.Empty(t, turnstileHostnames(&aconfig.AuthenticationConfig{}))
}

func TestSiteverifyIsNotRetried(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	t.Cleanup(srv.Close)
	h := turnstileServer(t, aconfig.AuthenticationConfig{
		TurnstileSiteKey: cfTestSiteKey, TurnstileSecretKey: cfTestSecretPass, TurnstileSiteverifyURL: srv.URL,
	})
	form := url.Values{turnstile.ResponseField: {cfTestDummyToken}}
	r := httptest.NewRequest(http.MethodPost, "/s/login/le-1/post", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	require.Equal(t, loginErrorTurnstileUnavailable, h.checkTurnstile(t.Context(), r, turnstile.ActionLogin, "le-1"))
	require.Equal(t, int32(1), calls.Load(), "one siteverify call per request, no client retries")
}

func TestCacheReplayGuard(t *testing.T) {
	raw := cache.NewInMemoryCache()
	g := &cacheReplayGuard{raw: func() cache.RawCache { return raw }}
	first, err := g.FirstUse(t.Context(), "auth_turnstile_bypass_abc", time.Minute)
	require.NoError(t, err)
	require.True(t, first)
	again, err := g.FirstUse(t.Context(), "auth_turnstile_bypass_abc", time.Minute)
	require.NoError(t, err)
	require.False(t, again)

	none := &cacheReplayGuard{raw: func() cache.RawCache { return nil }}
	ok, err := none.FirstUse(t.Context(), "k", time.Minute)
	require.Error(t, err)
	require.False(t, ok)
}
