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
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/antinvestor/common/audit"

	commonv1 "buf.build/gen/go/antinvestor/common/protocolbuffers/go/common/v1"
	"buf.build/gen/go/antinvestor/tenancy/connectrpc/go/v2/tenancy/v1/tenancyv1connect"
	tenancyv1 "buf.build/gen/go/antinvestor/tenancy/protocolbuffers/go/tenancy/v1"
	"connectrpc.com/connect/v2"
	"connectrpc.com/connect/v2/connecthttp"
	aconfig "github.com/antinvestor/service-authentication/apps/tenancy/config"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/authz"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/handlers"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/models"
	"github.com/antinvestor/service-authentication/apps/tenancy/tests"
	"github.com/pitabwire/frame/v3/data"
	"github.com/pitabwire/frame/v3/security"
	"github.com/pitabwire/util"
	"github.com/stretchr/testify/suite"
)

// tokenAuthenticator stands in for JWT verification: a bearer token names
// the claims it carries. Everything after authentication (validation,
// tenancy access, function access, handlers) is the real chain.
type tokenAuthenticator struct {
	mu     sync.Mutex
	claims map[string]*security.AuthenticationClaims
}

func (a *tokenAuthenticator) Authenticate(
	ctx context.Context, token string, _ ...security.AuthOption,
) (context.Context, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	claims, ok := a.claims[token]
	if !ok {
		return ctx, errors.New("unknown token")
	}
	// As Frame's JWT authenticator does: the token's claims, also recorded
	// as verified so header-supplied tenancy is never taken for them.
	return security.VerifiedTokenClaimsToContext(claims.ClaimsToContext(ctx), claims), nil
}

// bearerTransport adds a bearer token to every request.
type bearerTransport struct{ token string }

func (b bearerTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	req = req.Clone(req.Context())
	req.Header.Set("Authorization", "Bearer "+b.token)
	return http.DefaultTransport.RoundTrip(req)
}

// AdminConsoleTestSuite calls the admin console RPCs through tenancy's real
// HTTP handler and interceptor chain, against real Postgres and Keto.
type AdminConsoleTestSuite struct {
	tests.BaseTestSuite
	auth   *tokenAuthenticator
	server *httptest.Server
}

func TestAdminConsoleTestSuite(t *testing.T) {
	suite.Run(t, new(AdminConsoleTestSuite))
}

func (s *AdminConsoleTestSuite) SetupSuite() {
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
	s.seedManifest()
}

func (s *AdminConsoleTestSuite) TearDownSuite() {
	if s.server != nil {
		s.server.Close()
	}
	s.BaseTestSuite.TearDownSuite()
}

const (
	consoleView = "/admintest.v1.AdminTestService/GetSettings"
	consoleSave = "/admintest.v1.AdminTestService/SaveSettings"
)

func (s *AdminConsoleTestSuite) seedManifest() {
	rpc := func(procedure string) map[string]any { return map[string]any{"procedure": procedure} }
	_, _, err := s.SuiteDeps.Server.AdminManifestRepo.Upsert(security.SkipTenancyChecksOnClaims(s.SuiteCtx),
		&models.ServiceAdminManifest{
			Service: "service_admintest",
			Manifest: data.JSONMap{
				"schemaVersion": 1.0, "service": "service_admintest", "audiencePath": "/admintest",
				"wizards": []any{
					map[string]any{
						"id": "settings", "scope": "PARTITION", "check": rpc(consoleView),
						"steps": []any{map[string]any{"id": "basics", "load": rpc(consoleView), "save": rpc(consoleSave)}},
					},
					map[string]any{
						"id": "platform", "scope": "PLATFORM", "check": rpc(consoleView),
						"steps": []any{map[string]any{"id": "global", "save": rpc(consoleSave)}},
					},
				},
			},
			Procedures:    data.JSONMap{consoleView: []any{"settings_view"}, consoleSave: []any{"settings_manage"}},
			SchemaVersion: 1,
			ContentHash:   util.RandomAlphaNumericString(64),
		})
	s.Require().NoError(err)
}

// partition creates a partition in a new tenant.
func (s *AdminConsoleTestSuite) partition(tenantID string) *models.Partition {
	ctx := security.SkipTenancyChecksOnClaims(s.SuiteCtx)
	if tenantID == "" {
		tenant := &models.Tenant{Name: "Console"}
		s.Require().NoError(s.SuiteDeps.TenantRepo.Create(ctx, tenant))
		tenantID = tenant.GetID()
	}
	id := util.IDString()
	partition := &models.Partition{
		Name:      "Console partition",
		BaseModel: data.BaseModel{ID: id, TenantID: tenantID, PartitionID: id},
	}
	s.Require().NoError(s.SuiteDeps.PartitionRepo.Create(ctx, partition))
	return partition
}

func (s *AdminConsoleTestSuite) grant(namespace, tenantID, partitionID, profileID, relation string) {
	ctx := s.SuiteCtx
	s.Require().NoError(s.SuiteSvc.SecurityManager().GetAuthorizer(ctx).WriteTuple(ctx, security.RelationTuple{
		Object:   security.ObjectRef{Namespace: namespace, ID: fmt.Sprintf("%s/%s", tenantID, partitionID)},
		Relation: relation,
		Subject:  security.SubjectRef{Namespace: security.NamespaceProfile, ID: profileID},
	}))
}

// member gives a new profile access to partition (tenancy_access member)
// with partition_view in service_tenancy, and returns a bearer token for it.
func (s *AdminConsoleTestSuite) member(partition *models.Partition) (string, string) {
	profileID := util.IDString()
	s.grant(authz.NamespaceTenancyAccess, partition.TenantID, partition.GetID(), profileID, "member")
	s.grant(authz.NamespaceTenancy, partition.TenantID, partition.GetID(), profileID, "granted_partition_view")
	return s.token(partition.TenantID, partition.GetID(), profileID, nil), profileID
}

// operator returns a token for a platform operator: internal role on the
// platform root, owner there in service_tenancy and service_admintest.
func (s *AdminConsoleTestSuite) operator() string {
	profileID := util.IDString()
	s.grant(authz.NamespaceTenancyAccess, authz.RootTenantID, authz.RootPartitionID, profileID, "service")
	s.grant(authz.NamespaceTenancy, authz.RootTenantID, authz.RootPartitionID, profileID, authz.RoleOwner)
	s.grant("service_admintest", authz.RootTenantID, authz.RootPartitionID, profileID, authz.RoleOwner)
	return s.token(authz.RootTenantID, authz.RootPartitionID, profileID, []string{security.ConstantSystemInternalRole})
}

func (s *AdminConsoleTestSuite) token(tenantID, partitionID, profileID string, roles []string) string {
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

func (s *AdminConsoleTestSuite) client(token string) tenancyv1connect.TenancyServiceClient {
	httpClient := &http.Client{Transport: bearerTransport{token: token}}
	return tenancyv1connect.NewTenancyServiceClient(connect.NewClient(connecthttp.NewTransport(httpClient, s.server.URL)))
}

func wizardIDs(manifests []map[string]any) []string {
	var ids []string
	for _, manifest := range manifests {
		for _, wizard := range manifest["wizards"].([]any) {
			ids = append(ids, wizard.(map[string]any)["id"].(string))
		}
	}
	return ids
}

func (s *AdminConsoleTestSuite) listWizards(token, partitionID string) ([]string, error) {
	resp, err := s.client(token).ListAdminManifests(s.SuiteCtx, &tenancyv1.ListAdminManifestsRequest{
		PartitionId: partitionID,
	})
	if err != nil {
		return nil, err
	}
	manifests := make([]map[string]any, 0, len(resp.GetManifests()))
	for _, manifest := range resp.GetManifests() {
		manifests = append(manifests, manifest.AsMap())
	}
	return wizardIDs(manifests), nil
}

func (s *AdminConsoleTestSuite) TestListAdminManifests_ThroughTheInterceptorChain() {
	own := s.partition("")
	other := s.partition(own.TenantID)

	adminToken, adminID := s.member(own)
	s.grant("service_admintest", own.TenantID, own.GetID(), adminID, authz.RoleAdmin)
	s.grant("service_admintest", other.TenantID, other.GetID(), adminID, authz.RoleAdmin)
	wizards, err := s.listWizards(adminToken, "")
	s.Require().NoError(err)
	s.Equal([]string{"settings"}, wizards, "an admin sees the partition wizard, not the platform one")

	_, err = s.listWizards(adminToken, other.GetID())
	s.Equal(connect.CodePermissionDenied, connect.CodeOf(err),
		"a non-operator may not name another partition, even holding roles there")

	memberToken, memberID := s.member(own)
	s.grant("service_admintest", own.TenantID, own.GetID(), memberID, "member")
	wizards, err = s.listWizards(memberToken, "")
	s.Require().NoError(err)
	s.Empty(wizards, "a member may not save the only step")

	// Partition access without partition_view: the function-access
	// interceptor refuses before the handler runs.
	viewlessID := util.IDString()
	s.grant(authz.NamespaceTenancyAccess, own.TenantID, own.GetID(), viewlessID, "member")
	_, err = s.listWizards(s.token(own.TenantID, own.GetID(), viewlessID, nil), "")
	s.Equal(connect.CodePermissionDenied, connect.CodeOf(err))

	// No partition access at all: the tenancy-access interceptor refuses.
	_, err = s.listWizards(s.token(own.TenantID, own.GetID(), util.IDString(), nil), "")
	s.Equal(connect.CodePermissionDenied, connect.CodeOf(err))

	_, err = s.listWizards("not-a-token", "")
	s.Equal(connect.CodeUnauthenticated, connect.CodeOf(err))

	// A platform operator sees every wizard, the platform one included, on any partition.
	wizards, err = s.listWizards(s.operator(), other.GetID())
	s.Require().NoError(err)
	s.ElementsMatch([]string{"settings", "platform"}, wizards)
}

func (s *AdminConsoleTestSuite) TestCheckPartitionSetup_ThroughTheInterceptorChain() {
	own := s.partition("")
	other := s.partition(own.TenantID)
	ownerToken, ownerID := s.member(own)
	s.grant(authz.NamespaceTenancy, other.TenantID, other.GetID(), ownerID, authz.RoleOwner)

	resp, err := s.client(ownerToken).CheckPartitionSetup(s.SuiteCtx, &tenancyv1.CheckPartitionSetupRequest{
		PartitionId: own.GetID(),
	})
	s.Require().NoError(err)
	s.Equal(commonv1.ProbeResult_INCOMPLETE, resp.GetResult().GetState())
	s.Contains(resp.GetResult().GetMessage(), "branding name")

	_, err = s.client(ownerToken).CheckPartitionSetup(s.SuiteCtx, &tenancyv1.CheckPartitionSetupRequest{
		PartitionId: other.GetID(),
	})
	s.Equal(connect.CodePermissionDenied, connect.CodeOf(err),
		"a non-operator may not name another partition, even owning it")

	_, err = s.client(ownerToken).CheckPartitionSetup(s.SuiteCtx, &tenancyv1.CheckPartitionSetupRequest{
		PartitionId: "NOT VALID",
	})
	s.Equal(connect.CodeInvalidArgument, connect.CodeOf(err), "the validation interceptor runs")

	resp, err = s.client(s.operator()).CheckPartitionSetup(s.SuiteCtx, &tenancyv1.CheckPartitionSetupRequest{
		PartitionId: other.GetID(),
	})
	s.Require().NoError(err)
	s.Equal(commonv1.ProbeResult_INCOMPLETE, resp.GetResult().GetState())
}

// CheckPartitionSetup with no partition checks the caller's own. Called on
// the server directly: the request validation that admits an empty id ships
// in this change's proto and applies once the generated code is bumped.
func (s *AdminConsoleTestSuite) TestCheckPartitionSetup_EmptyPartitionIsTheCallersOwn() {
	own := s.partition("")
	_, ownerID := s.member(own)
	ctx := s.WithAuthClaims(s.SuiteCtx, own.TenantID, own.GetID(), ownerID)

	resp, err := s.SuiteDeps.Server.CheckPartitionSetup(ctx, &tenancyv1.CheckPartitionSetupRequest{})
	s.Require().NoError(err)
	s.Equal(commonv1.ProbeResult_INCOMPLETE, resp.GetResult().GetState())
}

// postJSON calls a TenancyService procedure with a JSON body, as the admin
// widget does, and decodes the JSON answer.
func (s *AdminConsoleTestSuite) postJSON(token, method string, body any) (int, map[string]any) {
	raw, err := json.Marshal(body)
	s.Require().NoError(err)
	req, err := http.NewRequestWithContext(s.SuiteCtx, http.MethodPost,
		s.server.URL+"/tenancy.v1.TenancyService/"+method, bytes.NewReader(raw))
	s.Require().NoError(err)
	req.Header.Set("Content-Type", "application/json")
	resp, err := (&http.Client{Transport: bearerTransport{token: token}}).Do(req)
	s.Require().NoError(err)
	defer resp.Body.Close()
	payload, err := io.ReadAll(resp.Body)
	s.Require().NoError(err)
	out := map[string]any{}
	s.Require().NoError(json.Unmarshal(payload, &out), string(payload))
	return resp.StatusCode, out
}

// The partition wizard's save binding: the load response's data, with the
// edited values overlaid at their request paths, is a valid update request,
// and its version makes the save compare-and-set.
func (s *AdminConsoleTestSuite) TestPartitionWizard_SaveFromLoadedData() {
	partition := s.partition("")
	ownerToken, ownerID := s.member(partition)
	s.grant(authz.NamespaceTenancy, partition.TenantID, partition.GetID(), ownerID, authz.RoleOwner)

	status, loaded := s.postJSON(ownerToken, "GetPartition", map[string]any{"id": partition.GetID()})
	s.Require().Equal(http.StatusOK, status, loaded)
	data, ok := loaded["data"].(map[string]any)
	s.Require().True(ok)
	s.Equal(partition.GetID(), data["id"])
	s.Require().NotNil(data["version"], "the load response carries the version")

	save := func() (int, map[string]any) {
		body := map[string]any{}
		for key, value := range data {
			body[key] = value
		}
		properties, _ := body["properties"].(map[string]any)
		edited := map[string]any{}
		for key, value := range properties {
			edited[key] = value
		}
		edited["branding_name"] = "Acme"
		edited["branding_primary_colour"] = "#112233"
		body["properties"] = edited
		body["name"] = "Acme partition"
		return s.postJSON(ownerToken, "UpdatePartition", body)
	}

	status, saved := save()
	s.Require().Equal(http.StatusOK, status, saved)
	savedData := saved["data"].(map[string]any)
	s.Equal("Acme partition", savedData["name"])
	s.Equal("Acme", savedData["properties"].(map[string]any)["branding_name"])
	s.NotEqual(data["version"], savedData["version"])

	status, conflict := save()
	s.Equal(http.StatusConflict, status, "a save from stale data is refused: %v", conflict)
	s.Equal("aborted", conflict["code"])
}
