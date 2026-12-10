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
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/antinvestor/common/audit"
	aconfig "github.com/antinvestor/service-authentication/apps/tenancy/config"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/authz"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/handlers"
	"github.com/antinvestor/service-authentication/apps/tenancy/tests"
	"github.com/pitabwire/frame/v3/security"
	"github.com/pitabwire/util"
	"github.com/stretchr/testify/suite"
)

// SyncClientsGateTestSuite calls the platform-wide client sync through
// tenancy's real HTTP handler: the public route the gateway exposes, with
// authentication and the tenancy access middleware in front of it.
type SyncClientsGateTestSuite struct {
	tests.BaseTestSuite
	auth   *tokenAuthenticator
	server *httptest.Server
}

func TestSyncClientsGateTestSuite(t *testing.T) {
	suite.Run(t, new(SyncClientsGateTestSuite))
}

func (s *SyncClientsGateTestSuite) SetupSuite() {
	s.BaseTestSuite.SetupSuite()
	s.CreateSuiteService()
	s.auth = &tokenAuthenticator{claims: map[string]*security.AuthenticationClaims{}}
	cfg := s.SuiteSvc.Config().(*aconfig.TenancyConfig)
	authContract, err := handlers.NewAuthContractServer(s.SuiteDeps.Server, cfg.GetOauth2AudienceBaseURL())
	s.Require().NoError(err)
	handler, err := handlers.NewHTTPHandler(s.SuiteCtx, s.auth,
		s.SuiteSvc.SecurityManager().GetAuthorizer(s.SuiteCtx), s.SuiteDeps.Server, authContract,
		audit.NewInterceptor("service_tenancy", nil))
	s.Require().NoError(err)
	s.server = httptest.NewServer(handler)
}

func (s *SyncClientsGateTestSuite) TearDownSuite() {
	if s.server != nil {
		s.server.Close()
	}
	s.BaseTestSuite.TearDownSuite()
}

// caller returns a bearer token for a principal that passes the tenancy
// access middleware on its own partition (member, or service when internal).
func (s *SyncClientsGateTestSuite) caller(tenantID, partitionID string, roles []string) string {
	profileID := util.IDString()
	relation := "member"
	if len(roles) > 0 && roles[0] == security.ConstantSystemInternalRole {
		relation = "service"
	}
	ctx := s.SuiteCtx
	s.Require().NoError(s.SuiteSvc.SecurityManager().GetAuthorizer(ctx).WriteTuple(ctx, security.RelationTuple{
		Object:   security.ObjectRef{Namespace: authz.NamespaceTenancyAccess, ID: fmt.Sprintf("%s/%s", tenantID, partitionID)},
		Relation: relation,
		Subject:  security.SubjectRef{Namespace: security.NamespaceProfile, ID: profileID},
	}))
	claims := &security.AuthenticationClaims{
		TenantID: tenantID, PartitionID: partitionID, AccessID: util.IDString(),
		SessionID: util.IDString(), DeviceID: "test-device", Roles: roles,
	}
	claims.Subject = profileID
	token := util.RandomAlphaNumericString(24)
	s.auth.mu.Lock()
	s.auth.claims[token] = claims
	s.auth.mu.Unlock()
	return token
}

func (s *SyncClientsGateTestSuite) post(token string) (int, string) {
	req, err := http.NewRequestWithContext(s.SuiteCtx, http.MethodPost,
		s.server.URL+"/public"+handlers.SyncClientsHTTPPath, nil)
	s.Require().NoError(err)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	s.Require().NoError(err)
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	s.Require().NoError(err)
	return resp.StatusCode, string(body)
}

// Only a platform operator or a root platform service account (internal
// role on the root tenant) may start the platform-wide sync over the public
// route.
func (s *SyncClientsGateTestSuite) TestPublicSync_OnlyPlatformCallers() {
	tenantID, partitionID := util.IDString(), util.IDString()
	cases := []struct {
		name  string
		token string
		want  int
	}{
		{"unauthenticated", "", http.StatusUnauthorized},
		{"partition member", s.caller(tenantID, partitionID, nil), http.StatusForbidden},
		{"tenant owner role", s.caller(tenantID, partitionID, []string{authz.RoleOwner}), http.StatusForbidden},
		{"tenant-held internal", s.caller(tenantID, partitionID, []string{security.ConstantSystemInternalRole}), http.StatusForbidden},
		{"root member", s.caller(authz.RootTenantID, authz.RootPartitionID, nil), http.StatusForbidden},
		{"platform operator", s.caller(authz.RootTenantID, authz.RootPartitionID,
			[]string{security.ConstantSystemInternalRole}), http.StatusOK},
	}
	for _, tc := range cases {
		s.Run(tc.name, func() {
			code, body := s.post(tc.token)
			s.Equal(tc.want, code, body)
			if tc.want != http.StatusOK {
				s.NotContains(body, "triggered", "a refused caller must not start the sync")
				return
			}
			var response map[string]any
			s.Require().NoError(json.Unmarshal([]byte(body), &response))
			s.Equal(true, response["triggered"])
		})
	}
}

// A failing step is reported under its *_error key (the sync CronJob greps
// for it) with a generic value; the cause is logged, never returned.
func (s *SyncClientsGateTestSuite) TestSync_FailuresDoNotEchoInternalErrors() {
	server := handlers.WithEventsManagerForTest(s.SuiteDeps.Server,
		&failingEmitter{Manager: s.SuiteSvc.EventsManager()})
	claims := &security.AuthenticationClaims{
		TenantID: authz.RootTenantID, PartitionID: authz.RootPartitionID,
		Roles: []string{security.ConstantSystemInternalRole},
	}
	claims.Subject = util.IDString()
	req := httptest.NewRequest(http.MethodPost, handlers.SyncClientsHTTPPath, nil).
		WithContext(claims.ClaimsToContext(s.SuiteCtx))
	rw := httptest.NewRecorder()

	server.SynchronizeSystemClients(rw, req)

	s.Require().Equal(http.StatusOK, rw.Code)
	body := rw.Body.String()
	s.Contains(body, `partition_authz_sync_error"`, "the CronJob must still see the failure")
	s.NotContains(body, "queue unavailable", "internal error text must not reach the caller")
}
