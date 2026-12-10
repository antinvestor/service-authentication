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
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/antinvestor/common/audit"
	aconfig "github.com/antinvestor/service-authentication/apps/tenancy/config"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/authz"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/handlers"
	"github.com/antinvestor/service-authentication/apps/tenancy/tests"
	fevents "github.com/pitabwire/frame/v3/events"
	"github.com/pitabwire/frame/v3/security"
	"github.com/pitabwire/util"
	"github.com/stretchr/testify/suite"
)

// countingEmitter counts the events emitted through it and passes them on.
type countingEmitter struct {
	fevents.Manager
	emitted atomic.Int64
}

func (c *countingEmitter) Emit(ctx context.Context, name string, payload any) error {
	c.emitted.Add(1)
	return c.Manager.Emit(ctx, name, payload)
}

// SyncClientsGateTestSuite calls the platform-wide client sync through
// tenancy's real HTTP handler: the public route the gateway exposes, with
// authentication (header tenancy included) and the tenancy access middleware
// in front of it.
type SyncClientsGateTestSuite struct {
	tests.BaseTestSuite
	auth    *tokenAuthenticator
	emitter *countingEmitter
	server  *httptest.Server
}

func TestSyncClientsGateTestSuite(t *testing.T) {
	suite.Run(t, new(SyncClientsGateTestSuite))
}

func (s *SyncClientsGateTestSuite) SetupSuite() {
	s.BaseTestSuite.SetupSuite()
	s.CreateSuiteService()
	s.auth = &tokenAuthenticator{claims: map[string]*security.AuthenticationClaims{}}
	s.emitter = &countingEmitter{Manager: s.SuiteSvc.EventsManager()}
	server := handlers.WithEventsManagerForTest(s.SuiteDeps.Server, s.emitter)
	cfg := s.SuiteSvc.Config().(*aconfig.TenancyConfig)
	authContract, err := handlers.NewAuthContractServer(server, cfg.GetOauth2AudienceBaseURL())
	s.Require().NoError(err)
	handler, err := handlers.NewHTTPHandler(s.SuiteCtx, s.auth,
		s.SuiteSvc.SecurityManager().GetAuthorizer(s.SuiteCtx), server, authContract,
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

type syncCaller struct {
	token     string
	profileID string
}

// caller returns a principal whose token is bound to tenantID/partitionID
// and that passes the tenancy access check there (member, or service when
// internal).
func (s *SyncClientsGateTestSuite) caller(tenantID, partitionID string, roles []string) syncCaller {
	profileID := util.IDString()
	relation := "member"
	if len(roles) > 0 && roles[0] == security.ConstantSystemInternalRole {
		relation = "service"
	}
	s.Require().NoError(s.authorizer().WriteTuple(s.SuiteCtx, security.RelationTuple{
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
	return syncCaller{token: token, profileID: profileID}
}

func (s *SyncClientsGateTestSuite) authorizer() security.Authorizer {
	return s.SuiteSvc.SecurityManager().GetAuthorizer(s.SuiteCtx)
}

func (s *SyncClientsGateTestSuite) post(token string, headers map[string]string) (int, string) {
	req, err := http.NewRequestWithContext(s.SuiteCtx, http.MethodPost,
		s.server.URL+"/public"+handlers.SyncClientsHTTPPath, nil)
	s.Require().NoError(err)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	for name, value := range headers {
		req.Header.Set(name, value)
	}
	resp, err := http.DefaultClient.Do(req)
	s.Require().NoError(err)
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	s.Require().NoError(err)
	return resp.StatusCode, string(body)
}

// Only a caller whose verified token is homed on the platform root partition
// with the internal role may start the platform-wide sync over the public
// route. A refused call emits nothing.
func (s *SyncClientsGateTestSuite) TestPublicSync_OnlyPlatformCallers() {
	tenantID, partitionID := util.IDString(), util.IDString()
	internal := []string{security.ConstantSystemInternalRole}
	cases := []struct {
		name   string
		caller syncCaller
		want   int
	}{
		{"unauthenticated", syncCaller{}, http.StatusUnauthorized},
		{"partition member", s.caller(tenantID, partitionID, nil), http.StatusForbidden},
		{"tenant owner role", s.caller(tenantID, partitionID, []string{authz.RoleOwner}), http.StatusForbidden},
		{"tenant-held internal", s.caller(tenantID, partitionID, internal), http.StatusForbidden},
		{"root member", s.caller(authz.RootTenantID, authz.RootPartitionID, nil), http.StatusForbidden},
		{"root tenant, other partition, internal", s.caller(authz.RootTenantID, partitionID, internal), http.StatusForbidden},
		{"platform operator", s.caller(authz.RootTenantID, authz.RootPartitionID, internal), http.StatusOK},
	}
	for _, tc := range cases {
		s.Run(tc.name, func() {
			before := s.emitter.emitted.Load()
			code, body := s.post(tc.caller.token, nil)
			s.Equal(tc.want, code, body)
			if tc.want != http.StatusOK {
				s.Equal(before, s.emitter.emitted.Load(), "a refused caller must not start the sync")
				return
			}
			var response map[string]any
			s.Require().NoError(json.Unmarshal([]byte(body), &response))
			s.Equal(true, response["triggered"])
			s.Greater(s.emitter.emitted.Load(), before, "the platform caller's sync re-queues records")
		})
	}
}

// A tenant-held internal token that names the platform root in its tenancy
// headers is refused, emits nothing, and gains no root tenancy access: the
// gate reads the verified token and runs before the tenancy access check,
// whose self-heal would otherwise grant #service on the named partition.
func (s *SyncClientsGateTestSuite) TestPublicSync_RootHeadersDoNotElevateTenantInternal() {
	// The root partition has members, as in production: the tenancy access
	// check counts that as proof the partition exists and would self-heal.
	s.caller(authz.RootTenantID, authz.RootPartitionID, nil)
	spoofer := s.caller(util.IDString(), util.IDString(), []string{security.ConstantSystemInternalRole})
	before := s.emitter.emitted.Load()

	code, body := s.post(spoofer.token, map[string]string{
		"X-Tenant-Id":    authz.RootTenantID,
		"X-Partition-Id": authz.RootPartitionID,
	})

	s.Equal(http.StatusForbidden, code, body)
	s.Equal(before, s.emitter.emitted.Load(), "a refused caller must not start the sync")
	result, err := s.authorizer().Check(s.SuiteCtx, security.CheckRequest{
		Object:     security.ObjectRef{Namespace: authz.NamespaceTenancyAccess, ID: authz.RootTenantID + "/" + authz.RootPartitionID},
		Permission: "service",
		Subject:    security.SubjectRef{Namespace: security.NamespaceProfile, ID: spoofer.profileID},
	})
	s.Require().NoError(err)
	s.False(result.Allowed, "no root #service tuple may be written for the spoofing caller")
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
		WithContext(security.VerifiedTokenClaimsToContext(claims.ClaimsToContext(s.SuiteCtx), claims))
	rw := httptest.NewRecorder()

	server.SynchronizeSystemClients(rw, req)

	s.Require().Equal(http.StatusOK, rw.Code)
	body := rw.Body.String()
	s.Contains(body, `partition_authz_sync_error"`, "the CronJob must still see the failure")
	s.NotContains(body, "queue unavailable", "internal error text must not reach the caller")
}
