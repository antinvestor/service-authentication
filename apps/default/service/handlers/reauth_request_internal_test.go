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
	"fmt"
	"testing"
	"time"

	"github.com/antinvestor/service-authentication/apps/default/service/handlers/providers"
	"github.com/antinvestor/service-authentication/apps/default/service/models"

	client "github.com/ory/hydra-client-go/v25"
	"github.com/stretchr/testify/require"
)

func TestLoginRequestWantsReauthentication(t *testing.T) {
	const base = "https://auth.example/oauth2/auth?client_id=c&response_type=code&scope=openid"
	tests := []struct {
		name       string
		requestURL string
		want       bool
	}{
		{"plain request", base, false},
		{"prompt=login", base + "&prompt=login", true},
		{"prompt with several values", base + "&prompt=consent+login", true},
		{"prompt=consent only", base + "&prompt=consent", false},
		{"prompt=none", base + "&prompt=none", false},
		{"max_age=0", base + "&max_age=0", true},
		{"max_age=300", base + "&max_age=300", true},
		{"unparsable url", "://bad\x7f", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req := &client.OAuth2LoginRequest{RequestUrl: tc.requestURL}
			require.Equal(t, tc.want, loginRequestWantsReauthentication(req))
		})
	}
	require.False(t, loginRequestWantsReauthentication(nil))
}

func TestProviderLoginACR(t *testing.T) {
	requestedAt := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	props := map[string]any{loginEventPropertyRequestedAt: float64(requestedAt.Unix())}
	tests := []struct {
		name     string
		authTime time.Time
		props    map[string]any
		want     string
	}{
		{"authenticated after the request", requestedAt.Add(20 * time.Second), props, acrProviderVerified},
		{"authenticated within the 30 s skew before it", requestedAt.Add(-25 * time.Second), props, acrProviderVerified},
		{"authenticated before the request", requestedAt.Add(-31 * time.Second), props, acrProviderUnverified},
		{"provider session from yesterday", requestedAt.Add(-24 * time.Hour), props, acrProviderUnverified},
		{"no verified auth_time (e.g. Meta)", time.Time{}, props, acrProviderUnverified},
		{"unknown request time", requestedAt, nil, acrProviderUnverified},
		{"request time as int64", requestedAt, map[string]any{loginEventPropertyRequestedAt: requestedAt.Unix()}, acrProviderVerified},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.want, providerLoginACR(tc.authTime, tc.props))
		})
	}
}

type stubProvider struct{}

func (stubProvider) Name() string { return "stub" }
func (stubProvider) AuthCodeURL(state, _, _ string) string {
	return "https://idp.example/auth?state=" + state
}
func (stubProvider) CompleteLogin(context.Context, string, string, string) (*providers.AuthenticatedUser, error) {
	return nil, nil
}

type stubReauthProvider struct{ stubProvider }

func (stubReauthProvider) ReauthAuthCodeURL(state, _, _ string, maxAge time.Duration) string {
	return fmt.Sprintf("https://idp.example/auth?state=%s&max_age=%d", state, int64(maxAge/time.Second))
}

func TestProviderAuthURL(t *testing.T) {
	reauth300 := map[string]any{loginEventPropertyReauthRequested: true, loginEventPropertyReauthMaxAge: float64(300)}
	tests := []struct {
		name     string
		provider providers.AuthProvider
		props    map[string]any
		want     string
	}{
		{"plain login", stubReauthProvider{}, nil, "https://idp.example/auth?state=s"},
		{"re-auth with max_age", stubReauthProvider{}, reauth300, "https://idp.example/auth?state=s&max_age=300"},
		{"re-auth with prompt=login only", stubReauthProvider{},
			map[string]any{loginEventPropertyReauthRequested: true}, "https://idp.example/auth?state=s&max_age=0"},
		{"provider that cannot re-authenticate", stubProvider{}, reauth300, "https://idp.example/auth?state=s"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.want, providerAuthURL(tc.provider, "s", "c", "n", tc.props))
		})
	}
}

// A login resumed after workspace selection is never a fresh login, whatever
// the original login was: its acr is never one that carries auth_time.
func TestResumeLoginACR_IsNeverFresh(t *testing.T) {
	events := map[string]*models.LoginEvent{
		"verified provider login": {Properties: map[string]any{
			loginEventPropertyLoginSource: "google", loginEventPropertyACR: acrProviderVerified}},
		"unverified provider login": {Properties: map[string]any{
			loginEventPropertyLoginSource: "google", loginEventPropertyACR: acrProviderUnverified}},
		"stored credential acr":    {Properties: map[string]any{loginEventPropertyACR: acrCredential}},
		"direct (code) login":      {Properties: map[string]any{loginEventPropertyLoginSource: "direct"}},
		"verified code, no source": {VerificationID: "ver-1"},
		"session refresh":          {Properties: map[string]any{loginEventPropertyLoginSource: "session_refresh"}},
		"arbitrary source":         {Properties: map[string]any{loginEventPropertyLoginSource: acrCredential}},
		"no properties":            {},
		"nil event":                nil,
	}
	for name, ev := range events {
		t.Run(name, func(t *testing.T) {
			acr := resumeLoginACR(ev)
			require.NotEmpty(t, acr)
			require.False(t, freshLoginACRs[acr], "a resume must not be fresh, got acr %q", acr)
		})
	}
}
