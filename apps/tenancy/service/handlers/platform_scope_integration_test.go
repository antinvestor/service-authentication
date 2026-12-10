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
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"buf.build/gen/go/antinvestor/tenancy/connectrpc/go/v2/tenancy/v1/tenancyv1connect"
	tenancyv1 "buf.build/gen/go/antinvestor/tenancy/protocolbuffers/go/tenancy/v1"
	"connectrpc.com/connect/v2"
	"connectrpc.com/connect/v2/connecthttp"
	"github.com/antinvestor/common/audit"
	aconfig "github.com/antinvestor/service-authentication/apps/tenancy/config"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/authz"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/events"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/handlers"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/models"
	"github.com/antinvestor/service-authentication/apps/tenancy/tests"
	"github.com/pitabwire/frame/v3/data"
	"github.com/pitabwire/frame/v3/security"
	"github.com/pitabwire/util"
	"github.com/stretchr/testify/suite"
)

// PlatformScopeTestSuite covers reads that must reach rows outside the
// caller's bound tenancy: the platform-wide service namespace registry, and
// authz sync events, which run with the tenancy of the request that emitted
// them. Calls go through tenancy's real HTTP handler, interceptor chain and
// event queue, against real Postgres and Keto.
type PlatformScopeTestSuite struct {
	tests.BaseTestSuite
	auth   *tokenAuthenticator
	server *httptest.Server
}

func TestPlatformScopeTestSuite(t *testing.T) {
	suite.Run(t, new(PlatformScopeTestSuite))
}

func (s *PlatformScopeTestSuite) SetupSuite() {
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

func (s *PlatformScopeTestSuite) TearDownSuite() {
	if s.server != nil {
		s.server.Close()
	}
	s.BaseTestSuite.TearDownSuite()
}

func (s *PlatformScopeTestSuite) fixtureCtx() context.Context {
	return security.SkipTenancyChecksOnClaims(s.SuiteCtx)
}

// tenantRoot creates a tenant and its parentless root partition.
func (s *PlatformScopeTestSuite) tenantRoot() *models.Partition {
	tenant := &models.Tenant{Name: "Scope " + util.IDString()}
	s.Require().NoError(s.SuiteDeps.TenantRepo.Create(s.fixtureCtx(), tenant))
	return s.partition(tenant.GetID(), "")
}

func (s *PlatformScopeTestSuite) partition(tenantID, parentID string) *models.Partition {
	id := util.IDString()
	partition := &models.Partition{
		Name:      "Scope partition " + id,
		ParentID:  parentID,
		BaseModel: data.BaseModel{ID: id, TenantID: tenantID, PartitionID: id},
	}
	s.Require().NoError(s.SuiteDeps.PartitionRepo.Create(s.fixtureCtx(), partition))
	return partition
}

func (s *PlatformScopeTestSuite) grant(namespace, tenantID, partitionID, profileID, relation string) {
	ctx := s.SuiteCtx
	s.Require().NoError(s.SuiteSvc.SecurityManager().GetAuthorizer(ctx).WriteTuple(ctx, security.RelationTuple{
		Object:   security.ObjectRef{Namespace: namespace, ID: fmt.Sprintf("%s/%s", tenantID, partitionID)},
		Relation: relation,
		Subject:  security.SubjectRef{Namespace: security.NamespaceProfile, ID: profileID},
	}))
}

// tenantOwner returns the claims and a bearer token of a tenant owner: a
// non-operator (no internal role) holding owner over its tenant root.
func (s *PlatformScopeTestSuite) tenantOwner(root *models.Partition) (*security.AuthenticationClaims, string) {
	profileID := util.IDString()
	s.grant(authz.NamespaceTenancyAccess, root.TenantID, root.GetID(), profileID, "member")
	s.grant(authz.NamespaceTenancy, root.TenantID, root.GetID(), profileID, authz.RoleOwner)
	return s.token(root.TenantID, root.GetID(), profileID, nil)
}

// operator returns the claims and a bearer token of a platform operator.
func (s *PlatformScopeTestSuite) operator() (*security.AuthenticationClaims, string) {
	profileID := util.IDString()
	s.grant(authz.NamespaceTenancyAccess, authz.RootTenantID, authz.RootPartitionID, profileID, "service")
	s.grant(authz.NamespaceTenancy, authz.RootTenantID, authz.RootPartitionID, profileID, authz.RoleOwner)
	return s.token(authz.RootTenantID, authz.RootPartitionID, profileID, []string{security.ConstantSystemInternalRole})
}

func (s *PlatformScopeTestSuite) token(
	tenantID, partitionID, profileID string, roles []string,
) (*security.AuthenticationClaims, string) {
	claims := &security.AuthenticationClaims{
		TenantID: tenantID, PartitionID: partitionID, AccessID: util.IDString(),
		SessionID: util.IDString(), DeviceID: "test-device", Roles: roles,
	}
	claims.Subject = profileID
	token := util.RandomAlphaNumericString(24)
	s.auth.mu.Lock()
	s.auth.claims[token] = claims
	s.auth.mu.Unlock()
	return claims, token
}

func (s *PlatformScopeTestSuite) client(token string) tenancyv1connect.TenancyServiceClient {
	httpClient := &http.Client{Transport: bearerTransport{token: token}}
	return tenancyv1connect.NewTenancyServiceClient(connect.NewClient(connecthttp.NewTransport(httpClient, s.server.URL)))
}

// registerNamespace registers a service namespace the way the permission
// registry does: owned by a platform service account, stamped with the
// platform root tenancy.
func (s *PlatformScopeTestSuite) registerNamespace() string {
	namespace := "service_scope" + util.RandomAlphaNumericString(8)
	_, err := s.SuiteDeps.ServiceNamespaceRepo.RegisterOwned(s.fixtureCtx(), &models.ServiceNamespace{
		BaseModel:    data.BaseModel{TenantID: authz.RootTenantID, PartitionID: authz.RootPartitionID},
		Namespace:    namespace,
		Permissions:  data.JSONMap{"values": []any{"scope_view"}},
		RoleBindings: data.JSONMap{authz.RoleOwner: []any{"scope_view"}},
	}, util.IDString())
	s.Require().NoError(err)
	return namespace
}

func namespaceNames(resp *tenancyv1.ListServiceNamespacesResponse) []string {
	names := make([]string, 0, len(resp.GetData()))
	for _, ns := range resp.GetData() {
		names = append(names, ns.GetNamespace())
	}
	return names
}

// The namespace registry is platform-wide: a tenant owner and an operator
// both see every registered namespace, while the tenant owner's own tenancy
// still scopes everything else in the same request path.
func (s *PlatformScopeTestSuite) TestListServiceNamespaces_RegistryIsPlatformWide() {
	ctx := context.Background()
	namespace := s.registerNamespace()
	root := s.tenantRoot()
	other := s.tenantRoot()
	_, ownerToken := s.tenantOwner(root)
	_, operatorToken := s.operator()

	for name, token := range map[string]string{"tenant owner": ownerToken, "operator": operatorToken} {
		s.Run(name, func() {
			resp, err := s.client(token).ListServiceNamespaces(ctx, &tenancyv1.ListServiceNamespacesRequest{})
			s.Require().NoError(err)
			s.Contains(namespaceNames(resp), namespace)
		})
	}

	s.Run("tenant owner stays scoped to its tenancy", func() {
		_, err := s.client(ownerToken).GetPartition(ctx, &tenancyv1.GetPartitionRequest{Id: other.GetID()})
		s.Require().Error(err, "another tenant's partition must stay invisible")
		_, err = s.client(operatorToken).GetPartition(ctx, &tenancyv1.GetPartitionRequest{Id: other.GetID()})
		s.Require().NoError(err, "the operator reads every tenant")
	})
}

// A partition sync event emitted under a tenant owner's request tenancy
// (bound to the tenant root) must still load the child partition it syncs
// and write the inheritance tuple; the same holds for an operator.
func (s *PlatformScopeTestSuite) TestPartitionSyncEvent_RunsUnderEmitterTenancy() {
	root := s.tenantRoot()
	ownerClaims, _ := s.tenantOwner(root)
	operatorClaims, _ := s.operator()

	for name, claims := range map[string]*security.AuthenticationClaims{
		"tenant owner": ownerClaims, "operator": operatorClaims,
	} {
		s.Run(name, func() {
			child := s.partition(root.TenantID, root.GetID())
			inheritor := util.IDString()
			s.grant(authz.NamespaceTenancyAccess, root.TenantID, root.GetID(), inheritor, "member")

			emitCtx := claims.ClaimsToContext(s.SuiteCtx)
			s.Require().NoError(s.SuiteSvc.EventsManager().Emit(emitCtx, events.EventKeyAuthzPartitionSync,
				data.JSONMap{"id": child.GetID(), "reason": "partition_updated"}))

			auth := s.SuiteSvc.SecurityManager().GetAuthorizer(s.SuiteCtx)
			s.Require().Eventually(func() bool {
				result, err := auth.Check(s.SuiteCtx, security.CheckRequest{
					Object: security.ObjectRef{
						Namespace: authz.NamespaceTenancyAccess,
						ID:        fmt.Sprintf("%s/%s", child.TenantID, child.GetID()),
					},
					Permission: "member",
					Subject:    security.SubjectRef{Namespace: security.NamespaceProfile, ID: inheritor},
				})
				return err == nil && result.Allowed
			}, 20*time.Second, 200*time.Millisecond,
				"members of the parent must inherit the child once the sync event runs")
		})
	}
}
