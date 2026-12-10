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

	profilev1 "buf.build/gen/go/antinvestor/profile/protocolbuffers/go/profile/v1"
	"buf.build/gen/go/antinvestor/tenancy/connectrpc/go/v2/tenancy/v1/tenancyv1connect"
	"buf.build/gen/go/antinvestor/tenancy/connectrpc/go/v2/tenancy/v2/tenancyv2connect"
	tenancyv1 "buf.build/gen/go/antinvestor/tenancy/protocolbuffers/go/tenancy/v1"
	tenancyv2 "buf.build/gen/go/antinvestor/tenancy/protocolbuffers/go/tenancy/v2"
	"connectrpc.com/connect/v2"
	"connectrpc.com/connect/v2/connecthttp"
	"github.com/antinvestor/common/audit"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/authz"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/handlers"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/models"
	"github.com/antinvestor/service-authentication/apps/tenancy/tests"
	"github.com/antinvestor/service-authentication/pkg/partitionpolicy"
	"github.com/pitabwire/frame/v3/data"
	"github.com/pitabwire/frame/v3/security"
	"github.com/pitabwire/util"
	"github.com/stretchr/testify/suite"
	"google.golang.org/protobuf/types/known/structpb"
)

// OwnerScopeTestSuite drives partition management as a tenant owner: a
// non-operator whose token is bound to its tenant root partition and who
// holds owner there. Its authority covers the root's descendants, which lie
// outside the tenancy its token binds. Calls go through tenancy's real HTTP
// handler and interceptor chain, against real Postgres and Keto.
type OwnerScopeTestSuite struct {
	tests.BaseTestSuite
	auth   *tokenAuthenticator
	server *httptest.Server
}

func TestOwnerScopeTestSuite(t *testing.T) {
	suite.Run(t, new(OwnerScopeTestSuite))
}

func (s *OwnerScopeTestSuite) SetupSuite() {
	s.BaseTestSuite.SetupSuite()
	s.CreateSuiteService()
	s.auth = &tokenAuthenticator{claims: map[string]*security.AuthenticationClaims{}}
	// The auth contract business resolves profiles through the suite's
	// profile directory.
	authContract := handlers.NewAuthContractServerForTest(s.SuiteDeps.Server, s.SuiteDeps.AuthContractBusiness)
	handler, err := handlers.NewHTTPHandler(s.SuiteCtx, s.auth,
		s.SuiteSvc.SecurityManager().GetAuthorizer(s.SuiteCtx), s.SuiteDeps.Server, authContract,
		audit.NewInterceptor("service_tenancy", nil))
	s.Require().NoError(err)
	s.server = httptest.NewServer(handler)
}

func (s *OwnerScopeTestSuite) TearDownSuite() {
	if s.server != nil {
		s.server.Close()
	}
	s.BaseTestSuite.TearDownSuite()
}

func (s *OwnerScopeTestSuite) fixtureCtx() context.Context {
	return security.SkipTenancyChecksOnClaims(s.SuiteCtx)
}

// ownedTree is a tenant whose root has a child, and a child marked as an
// authority boundary.
type ownedTree struct {
	root, child, boundary *models.Partition
}

func (s *OwnerScopeTestSuite) tree() ownedTree {
	tenant := &models.Tenant{Name: "Owner scope " + util.IDString()}
	s.Require().NoError(s.SuiteDeps.TenantRepo.Create(s.fixtureCtx(), tenant))
	root := s.partition(tenant.GetID(), "", nil)
	return ownedTree{
		root:     root,
		child:    s.partition(tenant.GetID(), root.GetID(), nil),
		boundary: s.partition(tenant.GetID(), root.GetID(), data.JSONMap{partitionpolicy.PropertyAuthorityBoundary: true}),
	}
}

func (s *OwnerScopeTestSuite) partition(tenantID, parentID string, properties data.JSONMap) *models.Partition {
	id := util.IDString()
	partition := &models.Partition{
		Name:       "Partition " + id,
		ParentID:   parentID,
		Properties: properties,
		BaseModel:  data.BaseModel{ID: id, TenantID: tenantID, PartitionID: id},
	}
	s.Require().NoError(s.SuiteDeps.PartitionRepo.Create(s.fixtureCtx(), partition))
	return partition
}

func (s *OwnerScopeTestSuite) reload(id string) *models.Partition {
	partition, err := s.SuiteDeps.PartitionRepo.GetByID(s.fixtureCtx(), id)
	s.Require().NoError(err)
	return partition
}

func (s *OwnerScopeTestSuite) grant(namespace string, partition *models.Partition, profileID, relation string) {
	ctx := s.SuiteCtx
	s.Require().NoError(s.SuiteSvc.SecurityManager().GetAuthorizer(ctx).WriteTuple(ctx, security.RelationTuple{
		Object:   security.ObjectRef{Namespace: namespace, ID: fmt.Sprintf("%s/%s", partition.TenantID, partition.GetID())},
		Relation: relation,
		Subject:  security.SubjectRef{Namespace: security.NamespaceProfile, ID: profileID},
	}))
}

// holder returns a token for a non-operator bound to partition, holding role
// there in service_tenancy (no role when role is empty).
func (s *OwnerScopeTestSuite) holder(partition *models.Partition, role string) string {
	profileID := util.IDString()
	s.grant(authz.NamespaceTenancyAccess, partition, profileID, "member")
	if role != "" {
		// The role tuples production writes for an access role.
		s.SeedTenantRole(s.SuiteCtx, s.SuiteSvc, partition.TenantID, partition.GetID(), profileID, role)
	}
	claims := &security.AuthenticationClaims{
		TenantID: partition.TenantID, PartitionID: partition.GetID(), AccessID: util.IDString(),
		SessionID: util.IDString(), DeviceID: "test-device",
	}
	claims.Subject = profileID
	token := util.RandomAlphaNumericString(24)
	s.auth.mu.Lock()
	s.auth.claims[token] = claims
	s.auth.mu.Unlock()
	return token
}

// adminOf returns a token for a tenant admin bound to root. The test Keto
// schema permits through owner or granted_* relations only, so the admin's
// partition permissions are granted explicitly, as the production OPL's
// admin role permits them.
func (s *OwnerScopeTestSuite) adminOf(root *models.Partition) string {
	token := s.holder(root, authz.RoleAdmin)
	s.auth.mu.Lock()
	profileID := s.auth.claims[token].Subject
	s.auth.mu.Unlock()
	s.Require().NoError(s.SuiteSvc.SecurityManager().GetAuthorizer(s.SuiteCtx).WriteTuples(s.SuiteCtx,
		authz.BuildServicePermissionTuples(root.TenantID+"/"+root.GetID(), profileID, authz.NamespaceTenancy,
			[]string{authz.PermissionPartitionManage, authz.PermissionPartitionView})))
	return token
}

func (s *OwnerScopeTestSuite) client(token string) tenancyv1connect.TenancyServiceClient {
	httpClient := &http.Client{Transport: bearerTransport{token: token}}
	return tenancyv1connect.NewTenancyServiceClient(connect.NewClient(connecthttp.NewTransport(httpClient, s.server.URL)))
}

func (s *OwnerScopeTestSuite) contract(token string) tenancyv2connect.AuthContractServiceClient {
	httpClient := &http.Client{Transport: bearerTransport{token: token}}
	return tenancyv2connect.NewAuthContractServiceClient(connect.NewClient(connecthttp.NewTransport(httpClient, s.server.URL)))
}

// A tenant owner manages the descendants of its root partition.
func (s *OwnerScopeTestSuite) TestTenantOwner_ManagesDescendants() {
	ctx := context.Background()
	tree := s.tree()
	owner := s.client(s.holder(tree.root, authz.RoleOwner))

	_, err := owner.UpdatePartition(ctx, &tenancyv1.UpdatePartitionRequest{Id: tree.child.GetID(), Name: "Renamed child"})
	s.Require().NoError(err, "update a child partition")
	s.Equal("Renamed child", s.reload(tree.child.GetID()).Name)

	got, err := owner.GetPartition(ctx, &tenancyv1.GetPartitionRequest{Id: tree.child.GetID()})
	s.Require().NoError(err, "read a child partition")
	s.Equal(tree.child.GetID(), got.GetData().GetId())

	created, err := owner.CreatePartition(ctx, &tenancyv1.CreatePartitionRequest{
		TenantId: tree.root.TenantID, ParentId: tree.root.GetID(), Name: "New branch",
		Description: "a branch created by the tenant owner",
	})
	s.Require().NoError(err, "create a child of the root")
	s.Equal(tree.root.GetID(), s.reload(created.GetData().GetId()).ParentID)

	grandchild, err := owner.CreatePartition(ctx, &tenancyv1.CreatePartitionRequest{
		TenantId: tree.root.TenantID, ParentId: tree.child.GetID(), Name: "New desk",
		Description: "a grandchild created by the tenant owner",
	})
	s.Require().NoError(err, "create a child of a child")
	s.Equal(tree.child.GetID(), s.reload(grandchild.GetData().GetId()).ParentID)

	role, err := owner.CreatePartitionRole(ctx, &tenancyv1.CreatePartitionRoleRequest{
		PartitionId: tree.child.GetID(), Name: "cashier",
	})
	s.Require().NoError(err, "create a role on a child partition")
	s.Equal(tree.child.GetID(), role.GetData().GetPartitionId())

	contract := s.contract(s.holder(tree.root, authz.RoleOwner))
	account, err := contract.CreateServiceAccount(ctx,
		serviceAccountRequest(tree.child.GetID(), s.SuiteDeps.Profiles.Add(profilev1.ProfileType_BOT)))
	s.Require().NoError(err, "create a service account in a child partition")
	s.Equal(tree.child.GetID(), account.GetData().GetPartitionId())

	accounts, err := contract.ListServiceAccounts(ctx,
		&tenancyv2.ListServiceAccountsRequest{PartitionId: tree.child.GetID()})
	s.Require().NoError(err, "list a child partition's service accounts")
	s.Len(accounts.GetData(), 1)
}

// Authority does not reach another tenant, a missing partition, or past an
// authority boundary; a member without a role manages nothing. A refusal is
// PermissionDenied whether or not the target exists.
func (s *OwnerScopeTestSuite) TestTenantOwner_ConfinedToItsAuthority() {
	ctx := context.Background()
	tree := s.tree()
	other := s.tree()
	owner := s.client(s.holder(tree.root, authz.RoleOwner))
	member := s.client(s.holder(tree.root, ""))

	boundaryOn, err := structpb.NewStruct(map[string]any{partitionpolicy.PropertyAuthorityBoundary: true})
	s.Require().NoError(err)

	cases := map[string]func() error{
		"owner updates another tenant's partition": func() error {
			_, callErr := owner.UpdatePartition(ctx, &tenancyv1.UpdatePartitionRequest{Id: other.child.GetID(), Name: "Hijacked"})
			return callErr
		},
		"owner reads another tenant's partition": func() error {
			_, callErr := owner.GetPartition(ctx, &tenancyv1.GetPartitionRequest{Id: other.child.GetID()})
			return callErr
		},
		"owner creates in another tenant": func() error {
			_, callErr := owner.CreatePartition(ctx, &tenancyv1.CreatePartitionRequest{
				TenantId: other.root.TenantID, ParentId: other.root.GetID(), Name: "Intruder",
				Description: "should never be created"})
			return callErr
		},
		"owner creates under another tenant's partition": func() error {
			_, callErr := owner.CreatePartition(ctx, &tenancyv1.CreatePartitionRequest{
				TenantId: tree.root.TenantID, ParentId: other.root.GetID(), Name: "Intruder",
				Description: "should never be created"})
			return callErr
		},
		"owner updates a partition that does not exist": func() error {
			_, callErr := owner.UpdatePartition(ctx, &tenancyv1.UpdatePartitionRequest{Id: util.IDString(), Name: "Ghost"})
			return callErr
		},
		"owner updates past an authority boundary": func() error {
			_, callErr := owner.UpdatePartition(ctx, &tenancyv1.UpdatePartitionRequest{Id: tree.boundary.GetID(), Name: "Hijacked"})
			return callErr
		},
		"owner marks a child as a boundary": func() error {
			_, callErr := owner.UpdatePartition(ctx, &tenancyv1.UpdatePartitionRequest{Id: tree.child.GetID(), Properties: boundaryOn})
			return callErr
		},
		"owner lists another tenant's service accounts": func() error {
			_, callErr := s.contract(s.holder(tree.root, authz.RoleOwner)).ListServiceAccounts(ctx,
				&tenancyv2.ListServiceAccountsRequest{PartitionId: other.child.GetID()})
			return callErr
		},
		"member updates a child partition": func() error {
			_, callErr := member.UpdatePartition(ctx, &tenancyv1.UpdatePartitionRequest{Id: tree.child.GetID(), Name: "Hijacked"})
			return callErr
		},
		"member creates a child partition": func() error {
			_, callErr := member.CreatePartition(ctx, &tenancyv1.CreatePartitionRequest{
				TenantId: tree.root.TenantID, ParentId: tree.root.GetID(), Name: "Intruder",
				Description: "should never be created"})
			return callErr
		},
	}
	for name, call := range cases {
		s.Run(name, func() {
			callErr := call()
			s.Require().Error(callErr)
			s.Equal(connect.CodePermissionDenied, connect.CodeOf(callErr), callErr.Error())
		})
	}
	s.NotEqual("Hijacked", s.reload(other.child.GetID()).Name)
	s.NotEqual("Hijacked", s.reload(tree.boundary.GetID()).Name)
	s.NotEqual("Hijacked", s.reload(tree.child.GetID()).Name)
	s.False(partitionpolicy.AuthorityBoundary(s.reload(tree.child.GetID()).Properties))
}

// A holder on the boundary partition itself manages it.
func (s *OwnerScopeTestSuite) TestBoundaryOwner_ManagesBoundary() {
	tree := s.tree()
	_, err := s.client(s.holder(tree.boundary, authz.RoleOwner)).UpdatePartition(context.Background(),
		&tenancyv1.UpdatePartitionRequest{Id: tree.boundary.GetID(), Name: "Boundary renamed"})
	s.Require().NoError(err)
	s.Equal("Boundary renamed", s.reload(tree.boundary.GetID()).Name)
}

func (s *OwnerScopeTestSuite) page(partition *models.Partition) *models.Page {
	page := &models.Page{
		Name: "page-" + util.IDString(), HTML: "<p>private</p>",
		BaseModel: data.BaseModel{TenantID: partition.TenantID, PartitionID: partition.GetID()},
	}
	s.Require().NoError(s.SuiteDeps.PageRepo.Create(s.fixtureCtx(), page))
	return page
}

// Every identifier a page read names is authorised: a tenant owner reads its
// child's page, but not another tenant's page, whether it names that page's
// partition or only its id.
func (s *OwnerScopeTestSuite) TestGetPage_OnlyAuthorisedPages() {
	ctx := context.Background()
	tree := s.tree()
	other := s.tree()
	own := s.page(tree.child)
	foreign := s.page(other.child)
	owner := s.client(s.holder(tree.root, authz.RoleOwner))

	got, err := owner.GetPage(ctx, &tenancyv1.GetPageRequest{PartitionId: tree.child.GetID(), Name: own.Name})
	s.Require().NoError(err, "read a child partition's page by partition and name")
	s.Equal(own.GetID(), got.GetData().GetId())
	got, err = owner.GetPage(ctx, &tenancyv1.GetPageRequest{PageId: own.GetID()})
	s.Require().NoError(err, "read a child partition's page by id")
	s.Equal(own.GetID(), got.GetData().GetId())

	cases := map[string]*tenancyv1.GetPageRequest{
		"foreign page id":                    {PageId: foreign.GetID()},
		"foreign page id with own partition": {PageId: foreign.GetID(), PartitionId: tree.child.GetID(), Name: own.Name},
		"foreign partition":                  {PartitionId: other.child.GetID(), Name: foreign.Name},
		"foreign page id and partition":      {PageId: foreign.GetID(), PartitionId: other.child.GetID(), Name: foreign.Name},
	}
	for name, req := range cases {
		s.Run(name, func() {
			resp, callErr := owner.GetPage(ctx, req)
			s.Require().Error(callErr)
			s.Equal(connect.CodePermissionDenied, connect.CodeOf(callErr), callErr.Error())
			s.Nil(resp)
		})
	}
}

// An authority boundary stops a tenant admin's authority: it may not create
// partitions under the boundary partition, nor act two levels below it.
func (s *OwnerScopeTestSuite) TestTenantAdmin_StoppedByAuthorityBoundary() {
	ctx := context.Background()
	tree := s.tree()
	below := s.partition(tree.root.TenantID, tree.boundary.GetID(), nil)
	grandchild := s.partition(tree.root.TenantID, below.GetID(), nil)
	admin := s.client(s.adminOf(tree.root))

	cases := map[string]func() error{
		"create under the boundary": func() error {
			_, err := admin.CreatePartition(ctx, &tenancyv1.CreatePartitionRequest{
				TenantId: tree.root.TenantID, ParentId: tree.boundary.GetID(), Name: "Intruder",
				Description: "should never be created"})
			return err
		},
		"create under a boundary child": func() error {
			_, err := admin.CreatePartition(ctx, &tenancyv1.CreatePartitionRequest{
				TenantId: tree.root.TenantID, ParentId: below.GetID(), Name: "Intruder",
				Description: "should never be created"})
			return err
		},
		"update a boundary grandchild": func() error {
			_, err := admin.UpdatePartition(ctx, &tenancyv1.UpdatePartitionRequest{Id: grandchild.GetID(), Name: "Hijacked"})
			return err
		},
		"read a boundary grandchild": func() error {
			_, err := admin.GetPartition(ctx, &tenancyv1.GetPartitionRequest{Id: grandchild.GetID()})
			return err
		},
	}
	for name, call := range cases {
		s.Run(name, func() {
			err := call()
			s.Require().Error(err)
			s.Equal(connect.CodePermissionDenied, connect.CodeOf(err), err.Error())
		})
	}
	s.NotEqual("Hijacked", s.reload(grandchild.GetID()).Name)

	_, err := admin.UpdatePartition(ctx, &tenancyv1.UpdatePartitionRequest{Id: tree.child.GetID(), Name: "Admin renamed"})
	s.Require().NoError(err, "the admin still manages children outside the boundary")
}

// Service accounts and OAuth clients of another tenant are refused when
// named by id, by client_id or by service account.
func (s *OwnerScopeTestSuite) TestTenantOwner_ForeignClientsAndServiceAccounts() {
	ctx := context.Background()
	tree := s.tree()
	other := s.tree()
	otherCtx := s.WithAuthClaims(s.SuiteCtx, other.root.TenantID, other.child.GetID(), util.IDString())
	foreign, err := s.SuiteDeps.AuthContractBusiness.CreateServiceAccount(otherCtx,
		serviceAccountRequest(other.child.GetID(), s.SuiteDeps.Profiles.Add(profilev1.ProfileType_BOT)))
	s.Require().NoError(err)
	foreignClientID := foreign.GetData().GetOauthClient().GetClientId()
	s.Require().NotEmpty(foreignClientID)
	owner := s.contract(s.holder(tree.root, authz.RoleOwner))

	cases := map[string]func() error{
		"GetServiceAccount by id": func() error {
			req := &tenancyv2.GetServiceAccountRequest{}
			req.SetId(foreign.GetData().GetId())
			_, callErr := owner.GetServiceAccount(ctx, req)
			return callErr
		},
		"GetOAuthClient by client_id": func() error {
			req := &tenancyv2.GetOAuthClientRequest{}
			req.SetClientId(foreignClientID)
			_, callErr := owner.GetOAuthClient(ctx, req)
			return callErr
		},
		"ListOAuthClients by service account": func() error {
			req := &tenancyv2.ListOAuthClientsRequest{}
			req.SetServiceAccountId(foreign.GetData().GetId())
			_, callErr := owner.ListOAuthClients(ctx, req)
			return callErr
		},
	}
	for name, call := range cases {
		s.Run(name, func() {
			callErr := call()
			s.Require().Error(callErr)
			s.Equal(connect.CodePermissionDenied, connect.CodeOf(callErr), callErr.Error())
		})
	}
}
