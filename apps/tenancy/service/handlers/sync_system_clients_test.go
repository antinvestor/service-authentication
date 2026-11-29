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
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"buf.build/gen/go/antinvestor/profile/connectrpc/go/v2/profile/v1/profilev1connect"
	profilev1 "buf.build/gen/go/antinvestor/profile/protocolbuffers/go/profile/v1"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/authz"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/handlers"
	"github.com/antinvestor/service-authentication/apps/tenancy/tests"
	"github.com/pitabwire/frame/v3/frametests/definition"
	"github.com/pitabwire/frame/v3/security"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/stretchr/testify/suite"
)

type SyncPartitionsTestSuite struct {
	tests.BaseTestSuite
}

func TestSyncPartitionsTestSuite(t *testing.T) {
	suite.Run(t, new(SyncPartitionsTestSuite))
}

func (suite *SyncPartitionsTestSuite) TestSynchronizePartitions() {
	testCases := []struct {
		name                string
		queryParams         string
		httpMethod          string
		expectedStatus      int
		expectedTriggered   bool
		expectedContentType string
		description         string
	}{
		{
			name:                "sync_triggered",
			queryParams:         "",
			httpMethod:          http.MethodGet,
			expectedStatus:      http.StatusOK,
			expectedTriggered:   true,
			expectedContentType: "application/json",
			description:         "Should return triggered=true and queue sync jobs",
		},
		{
			name:                "with_count_limit",
			queryParams:         "?count=25",
			httpMethod:          http.MethodGet,
			expectedStatus:      http.StatusOK,
			expectedTriggered:   true,
			expectedContentType: "application/json",
			description:         "Should respect optional count limit",
		},
		{
			name:                "invalid_count_uses_default",
			queryParams:         "?count=invalid",
			httpMethod:          http.MethodGet,
			expectedStatus:      http.StatusOK,
			expectedTriggered:   true,
			expectedContentType: "application/json",
			description:         "Should sync all records when count is invalid",
		},
		{
			name:                "post_method",
			queryParams:         "",
			httpMethod:          http.MethodPost,
			expectedStatus:      http.StatusOK,
			expectedTriggered:   true,
			expectedContentType: "application/json",
			description:         "Should work with POST method",
		},
		{
			name:                "put_method",
			queryParams:         "",
			httpMethod:          http.MethodPut,
			expectedStatus:      http.StatusOK,
			expectedTriggered:   true,
			expectedContentType: "application/json",
			description:         "Should work with PUT method",
		},
		{
			name:                "delete_method",
			queryParams:         "",
			httpMethod:          http.MethodDelete,
			expectedStatus:      http.StatusOK,
			expectedTriggered:   true,
			expectedContentType: "application/json",
			description:         "Should work with DELETE method",
		},
	}

	for _, tc := range testCases {
		suite.T().Run(tc.name, func(t *testing.T) {
			suite.WithTestDependancies(t, func(t *testing.T, depOpts *definition.DependencyOption) {

				ctx, svc, dep := suite.CreateService(t, depOpts)

				// Seed the sync-bot with service role so CanPartitionManage passes.
				suite.SeedTenantRole(ctx, svc, "tenant", "partition", "sync-bot", "service")

				// Create test request
				url := "/_system/sync/clients" + tc.queryParams
				req := httptest.NewRequest(tc.httpMethod, url, nil)
				claims := &security.AuthenticationClaims{
					TenantID:    "tenant",
					PartitionID: "partition",
					Roles:       []string{"internal"},
				}
				claims.Subject = "sync-bot"
				req = req.WithContext(claims.ClaimsToContext(ctx))
				rw := httptest.NewRecorder()
				// Call handler
				dep.Server.SynchronizeSystemClients(rw, req)

				// Verify response status and content type
				assert.Equal(t, tc.expectedStatus, rw.Code, tc.description)
				assert.Equal(t, tc.expectedContentType, rw.Header().Get("Content-Type"), tc.expectedContentType)

				// Parse response body
				var response map[string]interface{}
				err := json.Unmarshal(rw.Body.Bytes(), &response)
				require.NoError(t, err, "Response should be valid JSON")

				// Verify triggered field
				triggered, exists := response["triggered"]
				assert.True(t, exists, "Response should contain 'triggered' field")
				assert.Equal(t, tc.expectedTriggered, triggered, tc.description)
			})
		})
	}
}

func (suite *SyncPartitionsTestSuite) TestNewSecureRouterV1() {
	suite.T().Run("router_creation", func(t *testing.T) {
		suite.WithTestDependancies(t, func(t *testing.T, dep *definition.DependencyOption) {
			// Create service with test dependencies
			ctx, svc, _ := suite.CreateService(t, dep)

			// Create partition server
			partitionServer := handlers.NewTenancyServer(ctx, svc, nil)

			// Get router
			router := partitionServer.NewSecureRouterV1()

			// Verify router is not nil
			assert.NotNil(t, router)

			// Test that the route is registered by making a request
			req := httptest.NewRequest(http.MethodGet, handlers.SyncClientsHTTPPath, nil)
			req = req.WithContext(ctx)
			rw := httptest.NewRecorder()

			// Call router
			router.ServeHTTP(rw, req)

			// Should not return 404 (route should be found)
			assert.NotEqual(t, http.StatusNotFound, rw.Code)
		})
	})
}

// Authorization is now handled by TenancyAccessMiddleware (Keto ReBAC)
// instead of manual system_internal role checking in the handler.

// stalledProfiles is a profile service that never answers before the
// caller's deadline.
type stalledProfiles struct {
	profilev1connect.ProfileServiceClient
	calls atomic.Int64
}

func (p *stalledProfiles) GetById(ctx context.Context, _ *profilev1.GetByIdRequest) (*profilev1.GetByIdResponse, error) {
	p.calls.Add(1)
	select {
	case <-time.After(time.Minute):
		return nil, errors.New("unreachable")
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// A slow profile service must not hold up, or fail, the client sync: the
// audit is queued after every re-queue and runs off the request path, and
// its outcome is not reported under a key the sync CronJob greps for
// ("_error\"").
func (suite *SyncPartitionsTestSuite) TestSynchronizeClients_SlowProfileServiceDoesNotBlockSync() {
	suite.WithTestDependancies(suite.T(), func(t *testing.T, depOpts *definition.DependencyOption) {
		ctx, svc, dep := suite.CreateService(t, depOpts)
		suite.SeedTenantRole(ctx, svc, "tenant", "partition", "sync-bot", "service")
		dep.Server.ProfileCli = &stalledProfiles{}

		claims := &security.AuthenticationClaims{TenantID: "tenant", PartitionID: "partition", Roles: []string{"internal"}}
		claims.Subject = "sync-bot"
		req := httptest.NewRequest(http.MethodPost, handlers.SyncClientsHTTPPath, nil)
		req = req.WithContext(claims.ClaimsToContext(ctx))
		rw := httptest.NewRecorder()

		started := time.Now()
		dep.Server.SynchronizeSystemClients(rw, req)
		elapsed := time.Since(started)

		require.Equal(t, http.StatusOK, rw.Code)
		require.Less(t, elapsed, 20*time.Second, "the audit must not run inline against a stalled profile service")
		assert.NotContains(t, rw.Body.String(), `_error"`, "an audit problem must not fail the sync: %s", rw.Body.String())

		var response map[string]any
		require.NoError(t, json.Unmarshal(rw.Body.Bytes(), &response))
		assert.Equal(t, "queued", response["service_account_profile_audit"])
	})
}

// The audit report lists identifiers across every tenant: it must refuse an
// unauthenticated request and any caller that is not a root-tenant internal
// principal.
func (suite *SyncPartitionsTestSuite) TestServiceAccountProfileAudit_RequiresPlatformCaller() {
	suite.WithTestDependancies(suite.T(), func(t *testing.T, depOpts *definition.DependencyOption) {
		ctx, svc, dep := suite.CreateService(t, depOpts)
		dep.Server.ProfileCli = &stalledProfiles{}

		handler := dep.Server.NewServiceAccountProfileAuditHandler(svc.SecurityManager().GetAuthenticator(ctx))
		rw := httptest.NewRecorder()
		handler.ServeHTTP(rw, httptest.NewRequest(http.MethodGet, handlers.ServiceAccountProfileAuditPath, nil).WithContext(ctx))
		assert.Equal(t, http.StatusUnauthorized, rw.Code, "unauthenticated request")
		assert.NotContains(t, rw.Body.String(), "findings")

		rw = httptest.NewRecorder()
		forged := httptest.NewRequest(http.MethodGet, handlers.ServiceAccountProfileAuditPath, nil).WithContext(ctx)
		forged.Header.Set("Authorization", "Bearer not-a-token")
		handler.ServeHTTP(rw, forged)
		assert.GreaterOrEqual(t, rw.Code, http.StatusBadRequest, "invalid token")
		assert.NotContains(t, rw.Body.String(), "findings")

		cases := []struct {
			name   string
			claims *security.AuthenticationClaims
			want   int
		}{
			{"tenant owner", &security.AuthenticationClaims{TenantID: "tenant", PartitionID: "partition", Roles: []string{"owner"}}, http.StatusForbidden},
			{"tenant internal", &security.AuthenticationClaims{TenantID: "tenant", PartitionID: "partition", Roles: []string{"internal"}}, http.StatusForbidden},
			{"root member", &security.AuthenticationClaims{TenantID: authz.RootTenantID, PartitionID: authz.RootPartitionID, Roles: []string{"user"}}, http.StatusForbidden},
			{"root internal", &security.AuthenticationClaims{TenantID: authz.RootTenantID, PartitionID: authz.RootPartitionID, Roles: []string{"internal"}}, http.StatusOK},
		}
		for _, tc := range cases {
			tc.claims.Subject = "caller"
			req := httptest.NewRequest(http.MethodGet, handlers.ServiceAccountProfileAuditPath, nil)
			reqCtx, cancel := context.WithTimeout(tc.claims.ClaimsToContext(ctx), time.Second)
			rw := httptest.NewRecorder()
			dep.Server.ServeServiceAccountProfileAudit(rw, req.WithContext(reqCtx))
			cancel()
			assert.Equal(t, tc.want, rw.Code, tc.name)
		}
	})
}
