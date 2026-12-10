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
	"testing"
	"time"

	"github.com/antinvestor/service-authentication/apps/default/service/models"
	"github.com/antinvestor/service-authentication/apps/default/utils"
	"github.com/pitabwire/frame/v3/data"
	"github.com/stretchr/testify/require"
)

// TestResumeFreshACR: a workspace resume keeps the original login's fresh acr
// only when every condition holds; each case breaks exactly one.
func TestResumeFreshACR(t *testing.T) {
	requestedAt := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	credentialAt := requestedAt.Add(40 * time.Second)
	submitAt := credentialAt.Add(2 * time.Minute)
	const challenge, browser = "challenge-1", "browser-session-1"

	codeLogin := func() *models.LoginEvent {
		ev := &models.LoginEvent{
			BaseModel:        data.BaseModel{ID: "ev-1", CreatedAt: requestedAt},
			LoginChallengeID: challenge,
			SessionID:        browser,
			VerificationID:   "ver-1",
			Properties: data.JSONMap{
				loginEventPropertyLoginSource:  "direct",
				loginEventPropertyRequestedAt:  float64(requestedAt.Unix()),
				loginEventPropertyCredentialAt: float64(credentialAt.Unix()),
			},
		}
		return ev
	}
	providerLogin := func(acr string) *models.LoginEvent {
		ev := codeLogin()
		ev.VerificationID = ""
		ev.Properties[loginEventPropertyLoginSource] = "google"
		ev.Properties[loginEventPropertyACR] = acr
		return ev
	}
	browserCtx := utils.SessionIDToContext(context.Background(), browser)

	tests := []struct {
		name      string
		event     func() *models.LoginEvent
		ctx       context.Context
		challenge string
		now       time.Time
		wantACR   string // "" means the resume is not fresh
	}{
		{"all hold: code login stays fresh", codeLogin, browserCtx, challenge, submitAt, acrCredential},
		{"all hold: verified provider login stays fresh", func() *models.LoginEvent {
			return providerLogin(acrProviderVerified)
		}, browserCtx, challenge, submitAt, acrProviderVerified},
		{"1: another login challenge", codeLogin, browserCtx, "challenge-2", submitAt, ""},
		{"1: no login challenge submitted", codeLogin, browserCtx, "", submitAt, ""},
		{"2: another browser session", codeLogin,
			utils.SessionIDToContext(context.Background(), "browser-session-2"), challenge, submitAt, ""},
		{"2: no browser session", codeLogin, context.Background(), challenge, submitAt, ""},
		{"3: event already consumed", func() *models.LoginEvent {
			ev := codeLogin()
			consumed := submitAt.Add(-time.Second)
			ev.WorkspaceSelectedAt = &consumed
			return ev
		}, browserCtx, challenge, submitAt, ""},
		{"4: credential before the login request", func() *models.LoginEvent {
			ev := codeLogin()
			ev.Properties[loginEventPropertyCredentialAt] = float64(requestedAt.Add(-31 * time.Second).Unix())
			return ev
		}, browserCtx, challenge, requestedAt.Add(time.Minute), ""},
		{"4: credential within the 30 s skew stays fresh", func() *models.LoginEvent {
			ev := codeLogin()
			ev.Properties[loginEventPropertyCredentialAt] = float64(requestedAt.Add(-29 * time.Second).Unix())
			return ev
		}, browserCtx, challenge, requestedAt.Add(time.Minute), acrCredential},
		{"4: no credential time recorded", func() *models.LoginEvent {
			ev := codeLogin()
			delete(ev.Properties, loginEventPropertyCredentialAt)
			return ev
		}, browserCtx, challenge, submitAt, ""},
		{"4: credential time 0 is no credential", func() *models.LoginEvent {
			ev := codeLogin()
			ev.Properties[loginEventPropertyCredentialAt] = float64(0)
			return ev
		}, browserCtx, challenge, submitAt, ""},
		{"4: no request time recorded", func() *models.LoginEvent {
			ev := codeLogin()
			delete(ev.Properties, loginEventPropertyRequestedAt)
			return ev
		}, browserCtx, challenge, submitAt, ""},
		{"5: submit more than 300 s after the credential", codeLogin, browserCtx, challenge,
			credentialAt.Add(301 * time.Second), ""},
		{"5: submit at 300 s stays fresh", codeLogin, browserCtx, challenge,
			credentialAt.Add(300 * time.Second), acrCredential},
		{"original login was not fresh: unverified provider", func() *models.LoginEvent {
			return providerLogin(acrProviderUnverified)
		}, browserCtx, challenge, submitAt, ""},
		{"original login was not fresh: session refresh", func() *models.LoginEvent {
			ev := codeLogin()
			ev.VerificationID = ""
			ev.Properties[loginEventPropertyLoginSource] = "session_refresh"
			return ev
		}, browserCtx, challenge, submitAt, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			acr, fresh := resumeFreshACR(tc.ctx, tc.event(), tc.challenge, tc.now)
			if tc.wantACR == "" {
				require.False(t, fresh, "resume must not be fresh, got %q", acr)
				return
			}
			require.True(t, fresh)
			require.Equal(t, tc.wantACR, acr)
		})
	}
}

// storeLoginAttempt replaces a login event's properties; the login request
// time must survive it so a later resume can be judged.
func TestCarryRequestTime(t *testing.T) {
	props := carryLoginRequestProperties(data.JSONMap{
		loginEventPropertyRequestedAt: float64(1796900000),
		loginEventPropertyFedCMNonce:  "n",
	}, map[string]any{"email": "a@b.c"})
	require.Equal(t, float64(1796900000), props[loginEventPropertyRequestedAt])
	require.Equal(t, "a@b.c", props["email"])
	require.NotContains(t, props, loginEventPropertyFedCMNonce)

	require.NotContains(t, carryLoginRequestProperties(nil, nil), loginEventPropertyRequestedAt)
}

// A provider's claims must not set login-event properties this service owns
// (freshness, request time, workspace, roles, ...).
func TestProviderAttemptProperties_StripsReservedKeys(t *testing.T) {
	authTime := time.Unix(1796900000, 0)
	raw := map[string]any{
		"email":                               "a@b.c",
		"sub":                                 "provider-sub",
		loginEventPropertyCredentialAt:        float64(1),
		loginEventPropertyRequestedAt:         float64(1),
		loginEventPropertyACR:                 acrProviderVerified,
		loginEventPropertyLoginSource:         "direct",
		loginEventPropertyReauthRequested:     true,
		loginEventPropertyReauthMaxAge:        float64(9),
		loginEventPropertyFedCMNonce:          "n",
		fedcmColdStartProperty:                true,
		loginEventPropertySelectedPartitionID: "victim-partition",
		loginEventPropertyContactType:         "EMAIL",
		"roles":                               []any{"owner"},
		"token_webhook":                       map[string]any{},
	}

	unverified := providerAttemptProperties(raw, acrProviderUnverified, authTime)
	require.Equal(t, map[string]any{
		"email": "a@b.c", "sub": "provider-sub", loginEventPropertyACR: acrProviderUnverified,
	}, unverified)

	verified := providerAttemptProperties(raw, acrProviderVerified, authTime)
	require.Equal(t, acrProviderVerified, verified[loginEventPropertyACR])
	require.Equal(t, authTime.Unix(), verified[loginEventPropertyCredentialAt])
	require.NotContains(t, verified, loginEventPropertySelectedPartitionID)
	require.NotContains(t, verified, "roles")
	require.Equal(t, "a@b.c", raw["email"], "the provider claims are not modified")
	require.Contains(t, raw, "roles", "the provider claims are not modified")
}
