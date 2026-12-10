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
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/antinvestor/service-authentication/apps/default/service/models"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/authz"
	handlers2 "github.com/gorilla/handlers"
	"github.com/pitabwire/frame/v3/data"
	"github.com/pitabwire/frame/v3/frametests/definition"
	"github.com/pitabwire/util"
	"github.com/stretchr/testify/require"
)

// A user token's roles are rebuilt by the token hook whatever the session
// or the stored login event carries: a reserved name stored before it was
// filtered (or granted by a partition role named internal) never reaches
// the token, a session holding internal is not passed through as a
// non-user token, and internal is kept only for root owners and admins.
func (suite *HandlersTestSuite) TestTokenEnrichment_UserPathDropsReservedRoles() {
	suite.WithTestDependancies(suite.T(), func(t *testing.T, dep *definition.DependencyOption) {
		ctx, authServer, deps := suite.CreateService(t, dep)
		server := httptest.NewServer(handlers2.RecoveryHandler()(authServer.SetupRouterV1(ctx)))
		defer server.Close()

		profileID := util.IDString()
		event := &models.LoginEvent{
			ProfileID: profileID, AccessID: "access-" + util.IDString(), ClientID: "test-api-client",
			Properties: data.JSONMap{"roles": []any{"user", "Internal", "admin", " service"}},
			BaseModel:  data.BaseModel{TenantID: "tenant-r", PartitionID: "part-r"},
		}
		event.ID = util.IDString()
		require.NoError(t, deps.LoginEventRepo.Create(ctx, event))

		cases := []struct {
			name      string
			grantType string
			claims    map[string]any
			want      []any
		}{
			{
				name: "complete session claims carrying internal", grantType: "refresh_token",
				claims: map[string]any{
					"tenant_id": "tenant-r", "partition_id": "part-r", "access_id": "access-1",
					"session_id": event.GetID(), "profile_id": profileID, "roles": []string{"user", "internal"},
				},
				want: []any{"user"},
			},
			{
				name: "incomplete session claims carrying only internal", grantType: "refresh_token",
				claims: map[string]any{
					"tenant_id": "tenant-r", "partition_id": "part-r", "session_id": event.GetID(),
					"roles": []string{"internal"},
				},
				want: []any{"user", "admin"},
			},
			{
				name: "incomplete session claims, roles from the stored login event", grantType: "authorization_code",
				claims: map[string]any{"tenant_id": "tenant-r", "partition_id": "part-r", "session_id": event.GetID()},
				want:   []any{"user", "admin"},
			},
			{
				name: "root admin keeps internal", grantType: "refresh_token",
				claims: map[string]any{
					"tenant_id": authz.RootTenantID, "partition_id": authz.RootPartitionID, "access_id": "access-2",
					"session_id": event.GetID(), "profile_id": profileID, "roles": []string{"user", "admin", "internal"},
				},
				want: []any{"user", "admin", "internal"},
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				roles := enrichUserToken(ctx, t, server.URL, tc.grantType, tc.claims)
				require.Equal(t, tc.want, roles)
			})
		}
	})
}

// enrichUserToken posts a user token to the token hook and returns the
// issued access token's roles.
func enrichUserToken(ctx context.Context, t *testing.T, baseURL, grantType string, claims map[string]any) []any {
	t.Helper()
	body, err := json.Marshal(map[string]any{
		"client_id":      "test-api-client",
		"grant_type":     grantType,
		"granted_scopes": []string{"openid", "offline"},
		"session":        map[string]any{"access_token": claims},
	})
	require.NoError(t, err)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+"/webhook/enrich/access-token", bytes.NewReader(body))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	defer util.CloseAndLogOnError(ctx, resp.Body)
	require.Equal(t, http.StatusOK, resp.StatusCode)

	var response map[string]any
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&response))
	session, ok := response["session"].(map[string]any)
	require.True(t, ok)
	accessToken, ok := session["access_token"].(map[string]any)
	require.True(t, ok)
	roles, _ := accessToken["roles"].([]any)
	return roles
}
