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
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/antinvestor/service-authentication/apps/default/service/models"
	client "github.com/ory/hydra-client-go/v25"
	"github.com/stretchr/testify/require"
)

func TestRequestedWorkspaceID(t *testing.T) {
	const base = "https://auth.example/oauth2/auth?client_id=c&response_type=code"
	tests := []struct {
		name string
		url  string
		want string
	}{
		{"absent", base, ""},
		{"workspace_id", base + "&workspace_id=business-1", "business-1"},
		{"trimmed", base + "&workspace_id=%20business-2%20", "business-2"},
		{"account selector", base + "&workspace_id=account", "account"},
		{"acr_values", base + "&acr_values=workspace:business-3", "business-3"},
		{"acr_values among others", base + "&acr_values=urn%3Afoo+workspace:business-4", "business-4"},
		{"invalid url", "://bad\x7f", ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req := &client.OAuth2LoginRequest{RequestUrl: tc.url}
			require.Equal(t, tc.want, requestedWorkspaceID(req))
		})
	}
	require.Empty(t, requestedWorkspaceID(nil))
}

func TestApplyRequestedWorkspaceSetsSelectedPartition(t *testing.T) {
	loginEvent := &models.LoginEvent{}
	loginReq := &client.OAuth2LoginRequest{
		RequestUrl: "https://auth.example/oauth2/auth?workspace_id=business-1",
	}
	require.True(t, applyRequestedWorkspace(loginEvent, loginReq))
	require.Equal(t, "business-1", selectedPartitionIDFromLoginEvent(loginEvent))

	loginReq.RequestUrl = "https://auth.example/oauth2/auth?client_id=c"
	require.False(t, applyRequestedWorkspace(loginEvent, loginReq))
	require.Equal(t, "business-1", selectedPartitionIDFromLoginEvent(loginEvent))

	// An authorize-time hint does not bypass access: it is verified later by
	// resolveEffectivePartitionForLoginEvent against selectable workspaces.
	_ = httptest.NewRequest(http.MethodGet, "/", nil)
}
