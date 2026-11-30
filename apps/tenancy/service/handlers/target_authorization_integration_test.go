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
	"testing"

	profilev1 "buf.build/gen/go/antinvestor/profile/protocolbuffers/go/profile/v1"
	tenancyv1 "buf.build/gen/go/antinvestor/tenancy/protocolbuffers/go/tenancy/v1"
	tenancyv2 "buf.build/gen/go/antinvestor/tenancy/protocolbuffers/go/tenancy/v2"
	"connectrpc.com/connect/v2"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/authz"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/handlers"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/models"
	"github.com/antinvestor/service-authentication/apps/tenancy/tests"
	"github.com/antinvestor/service-authentication/pkg/partitionpolicy"
	"github.com/antinvestor/service-authentication/pkg/tenantenv"
	"github.com/pitabwire/frame/v3/data"
	"github.com/pitabwire/frame/v3/security"
	"github.com/pitabwire/util"
	"github.com/stretchr/testify/suite"
	"google.golang.org/protobuf/types/known/fieldmaskpb"
	"google.golang.org/protobuf/types/known/structpb"
)

// TargetAuthorizationTestSuite checks the access, access-role, page,
// partition-read, tenant and auth-contract RPCs against the partition or
// tenant they act on (real Postgres + Keto), for a caller confined to one
// tenant, a platform admin, and a caller holding a permission only on its own
// partition.
type TargetAuthorizationTestSuite struct {
	tests.BaseTestSuite
}

func TestTargetAuthorizationTestSuite(t *testing.T) {
	suite.Run(t, new(TargetAuthorizationTestSuite))
}

func (s *TargetAuthorizationTestSuite) SetupSuite() {
	s.BaseTestSuite.SetupSuite()
	s.CreateSuiteService()
}

func (s *TargetAuthorizationTestSuite) skip() context.Context {
	return security.SkipTenancyChecksOnClaims(s.SuiteCtx)
}

// tenantFixture is a tenant with a root partition and a child, and in the
// child: an access record with a role, a page, an OAuth client and a service
// account.
type tenantFixture struct {
	tenant         *models.Tenant
	root           *models.Partition
	child          *models.Partition
	access         *models.Access
	accessRole     *models.AccessRole
	page           *models.Page
	clientID       string
	serviceAccount string
}

func (s *TargetAuthorizationTestSuite) newTenant() tenantFixture {
	deps := s.SuiteDeps
	f := tenantFixture{tenant: &models.Tenant{Name: "T " + util.IDString(), Environment: tenantenv.Production}}
	s.Require().NoError(deps.TenantRepo.Create(s.skip(), f.tenant))
	f.root = s.newPartition(f.tenant.GetID(), "")
	f.child = s.newPartition(f.tenant.GetID(), f.root.GetID())

	stamp := data.BaseModel{TenantID: f.tenant.GetID(), PartitionID: f.child.GetID()}
	f.access = &models.Access{ProfileID: util.IDString(), BaseModel: stamp}
	s.Require().NoError(deps.AccessRepo.Create(s.skip(), f.access))
	role := &models.PartitionRole{Name: "editor", BaseModel: stamp}
	s.Require().NoError(deps.PartitionRoleRepo.Create(s.skip(), role))
	f.accessRole = &models.AccessRole{AccessID: f.access.GetID(), PartitionRoleID: role.GetID(), BaseModel: stamp}
	s.Require().NoError(deps.AccessRoleRepo.Create(s.skip(), f.accessRole))
	f.page = &models.Page{Name: "home-" + util.IDString(), HTML: "<p>x</p>", BaseModel: stamp}
	s.Require().NoError(deps.PageRepo.Create(s.skip(), f.page))

	partitionCtx := s.WithAuthClaims(s.SuiteCtx, f.tenant.GetID(), f.child.GetID(), util.IDString())
	client, err := deps.AuthContractBusiness.CreateOAuthClient(partitionCtx, oauthClientRequest(f.child.GetID()))
	s.Require().NoError(err)
	f.clientID = client.GetData().GetId()
	account, err := deps.AuthContractBusiness.CreateServiceAccount(partitionCtx,
		serviceAccountRequest(f.child.GetID(), deps.Profiles.Add(profilev1.ProfileType_BOT)))
	s.Require().NoError(err)
	f.serviceAccount = account.GetData().GetId()
	return f
}

func oauthClientRequest(partitionID string) *tenancyv2.CreateOAuthClientRequest {
	return &tenancyv2.CreateOAuthClientRequest{
		PartitionId: partitionID,
		Name:        "browser-" + util.RandomAlphaNumericString(6),
		Type:        "public",
		Configuration: &tenancyv2.OAuthClientConfiguration{
			GrantTypes:              []string{"authorization_code", "refresh_token"},
			ResponseTypes:           []string{"code"},
			RedirectUris:            []string{"https://app.example.test/callback"},
			ResourceRecipients:      []string{"https://api.example.test/profile"},
			TokenEndpointAuthMethod: "none",
		},
	}
}

func serviceAccountRequest(partitionID, profileID string) *tenancyv2.CreateServiceAccountRequest {
	return &tenancyv2.CreateServiceAccountRequest{
		PartitionId: partitionID,
		ProfileId:   profileID,
		Name:        "bot-" + util.RandomAlphaNumericString(6),
		Type:        "external",
		OauthClient: &tenancyv2.OAuthClientConfiguration{
			GrantTypes:              []string{"client_credentials"},
			ResourceRecipients:      []string{"https://api.example.test/profile"},
			TokenEndpointAuthMethod: "client_secret_post",
		},
		AuthorizationPolicy: &tenancyv2.ServiceAuthorizationPolicyInput{
			SchemaVersion: models.AuthorizationPolicySchemaVersion,
			Grants: []*tenancyv2.ServiceAuthorizationGrant{{
				Namespace:   "service_profile",
				Permissions: []string{"profile_view"},
				Scope:       tenancyv2.AuthorizationScope_AUTHORIZATION_SCOPE_PARTITION_ONLY,
			}},
		},
	}
}

func (s *TargetAuthorizationTestSuite) newPartition(tenantID, parentID string) *models.Partition {
	id := util.IDString()
	partition := &models.Partition{
		Name: "P " + id, ParentID: parentID,
		BaseModel: data.BaseModel{ID: id, TenantID: tenantID, PartitionID: id},
	}
	s.Require().NoError(s.SuiteDeps.PartitionRepo.Create(s.skip(), partition))
	return partition
}

// ownerOf is an internal caller (a tenant-homed service account, say) holding
// the owner role on the tenant root partition only, as production writes it:
// its authority over the child comes from the ancestor walk, not from tuples
// on the child.
func (s *TargetAuthorizationTestSuite) ownerOf(f tenantFixture) context.Context {
	return s.ownerOn(f.tenant.GetID(), f.root.GetID())
}

func (s *TargetAuthorizationTestSuite) ownerOn(tenantID, partitionID string) context.Context {
	profileID := util.IDString()
	s.SeedTenantRole(s.SuiteCtx, s.SuiteSvc, tenantID, partitionID, profileID, authz.RoleOwner)
	return s.WithAuthClaimsAndRoles(s.SuiteCtx, tenantID, partitionID, profileID, []string{"internal"})
}

func (s *TargetAuthorizationTestSuite) platformAdmin() context.Context {
	profileID := util.IDString()
	s.SeedTenantRole(s.SuiteCtx, s.SuiteSvc, authz.RootTenantID, authz.RootPartitionID, profileID, authz.RoleOwner)
	return s.WithAuthClaimsAndRoles(s.SuiteCtx, authz.RootTenantID, authz.RootPartitionID, profileID, []string{"internal"})
}

type rpcCall func(ctx context.Context, f tenantFixture) error

// readAndMutateCalls is every target-checked RPC, run against fixture f.
func (s *TargetAuthorizationTestSuite) readAndMutateCalls() map[string]rpcCall {
	srv := s.SuiteDeps.Server
	contract := handlers.NewAuthContractServerForTest(srv, s.SuiteDeps.AuthContractBusiness)
	return map[string]rpcCall{
		"CreateAccess": func(ctx context.Context, f tenantFixture) error {
			req := &tenancyv1.CreateAccessRequest{ProfileId: util.IDString()}
			req.SetPartitionId(f.child.GetID())
			_, err := srv.CreateAccess(ctx, req)
			return err
		},
		"GetAccess by id": func(ctx context.Context, f tenantFixture) error {
			_, err := srv.GetAccess(ctx, &tenancyv1.GetAccessRequest{AccessId: f.access.GetID()})
			return err
		},
		"GetAccess by partition": func(ctx context.Context, f tenantFixture) error {
			_, err := srv.GetAccess(ctx, &tenancyv1.GetAccessRequest{PartitionId: f.child.GetID(), ProfileId: f.access.ProfileID})
			return err
		},
		"ListAccessRole": func(ctx context.Context, f tenantFixture) error {
			_, err := handlers.ListAccessRoleForTest(srv, ctx, &tenancyv1.ListAccessRoleRequest{AccessId: f.access.GetID()})
			return err
		},
		"ListAccess by partition": func(ctx context.Context, f tenantFixture) error {
			req := &tenancyv1.ListAccessRequest{}
			req.SetPartitionId(f.child.GetID())
			_, err := handlers.ListAccessForTest(srv, ctx, req)
			return err
		},
		"CreateAccessRole": func(ctx context.Context, f tenantFixture) error {
			_, err := srv.CreateAccessRole(ctx, &tenancyv1.CreateAccessRoleRequest{
				AccessId: f.access.GetID(), PartitionRoleId: f.accessRole.PartitionRoleID})
			return err
		},
		"RemoveAccessRole": func(ctx context.Context, f tenantFixture) error {
			_, err := srv.RemoveAccessRole(ctx, &tenancyv1.RemoveAccessRoleRequest{Id: f.accessRole.GetID()})
			return err
		},
		"RemoveAccess": func(ctx context.Context, f tenantFixture) error {
			_, err := srv.RemoveAccess(ctx, &tenancyv1.RemoveAccessRequest{Id: f.access.GetID()})
			return err
		},
		"CreatePage": func(ctx context.Context, f tenantFixture) error {
			_, err := srv.CreatePage(ctx, &tenancyv1.CreatePageRequest{
				PartitionId: f.child.GetID(), Name: "about-" + util.IDString(), Html: "<p>a</p>"})
			return err
		},
		"GetPage": func(ctx context.Context, f tenantFixture) error {
			_, err := srv.GetPage(ctx, &tenancyv1.GetPageRequest{PartitionId: f.child.GetID(), Name: f.page.Name})
			return err
		},
		"ListPage": func(ctx context.Context, f tenantFixture) error {
			_, err := handlers.ListPageForTest(srv, ctx, &tenancyv1.ListPageRequest{PartitionId: f.child.GetID()})
			return err
		},
		"UpdatePage": func(ctx context.Context, f tenantFixture) error {
			_, err := srv.UpdatePage(ctx, &tenancyv1.UpdatePageRequest{Id: f.page.GetID(), Name: f.page.Name, Html: "<p>b</p>"})
			return err
		},
		"RemovePage": func(ctx context.Context, f tenantFixture) error {
			_, err := srv.RemovePage(ctx, &tenancyv1.RemovePageRequest{Id: f.page.GetID()})
			return err
		},
		"GetPartition": func(ctx context.Context, f tenantFixture) error {
			_, err := srv.GetPartition(ctx, &tenancyv1.GetPartitionRequest{Id: f.child.GetID()})
			return err
		},
		"GetPartitionParents": func(ctx context.Context, f tenantFixture) error {
			_, err := srv.GetPartitionParents(ctx, &tenancyv1.GetPartitionParentsRequest{Id: f.child.GetID()})
			return err
		},
		"GetTenant": func(ctx context.Context, f tenantFixture) error {
			_, err := srv.GetTenant(ctx, &tenancyv1.GetTenantRequest{Id: f.tenant.GetID()})
			return err
		},
		"UpdateTenant": func(ctx context.Context, f tenantFixture) error {
			_, err := srv.UpdateTenant(ctx, &tenancyv1.UpdateTenantRequest{Id: f.tenant.GetID(), Name: f.tenant.Name})
			return err
		},
		"ListOAuthClients": func(ctx context.Context, f tenantFixture) error {
			req := &tenancyv2.ListOAuthClientsRequest{}
			req.SetPartitionId(f.child.GetID())
			_, err := contract.ListOAuthClients(ctx, req)
			return err
		},
		"CreateOAuthClient": func(ctx context.Context, f tenantFixture) error {
			_, err := contract.CreateOAuthClient(ctx, oauthClientRequest(f.child.GetID()))
			return err
		},
		"GetOAuthClient": func(ctx context.Context, f tenantFixture) error {
			req := &tenancyv2.GetOAuthClientRequest{}
			req.SetId(f.clientID)
			_, err := contract.GetOAuthClient(ctx, req)
			return err
		},
		"UpdateOAuthClient": func(ctx context.Context, f tenantFixture) error {
			_, err := contract.UpdateOAuthClient(ctx, &tenancyv2.UpdateOAuthClientRequest{
				Id: f.clientID, Name: "renamed-" + util.RandomAlphaNumericString(6),
				UpdateMask: &fieldmaskpb.FieldMask{Paths: []string{"name"}}})
			return err
		},
		"RemoveOAuthClient": func(ctx context.Context, f tenantFixture) error {
			_, err := contract.RemoveOAuthClient(ctx, &tenancyv2.RemoveOAuthClientRequest{Id: f.clientID})
			return err
		},
		"CreateServiceAccount": func(ctx context.Context, f tenantFixture) error {
			_, err := contract.CreateServiceAccount(ctx,
				serviceAccountRequest(f.child.GetID(), s.SuiteDeps.Profiles.Add(profilev1.ProfileType_BOT)))
			return err
		},
		"GetServiceAccount": func(ctx context.Context, f tenantFixture) error {
			req := &tenancyv2.GetServiceAccountRequest{}
			req.SetId(f.serviceAccount)
			_, err := contract.GetServiceAccount(ctx, req)
			return err
		},
		"UpdateServiceAccount": func(ctx context.Context, f tenantFixture) error {
			_, err := contract.UpdateServiceAccount(ctx, &tenancyv2.UpdateServiceAccountRequest{
				Id: f.serviceAccount, Name: "renamed-" + util.RandomAlphaNumericString(6),
				UpdateMask: &fieldmaskpb.FieldMask{Paths: []string{"name"}}})
			return err
		},
		"RemoveServiceAccount": func(ctx context.Context, f tenantFixture) error {
			_, err := contract.RemoveServiceAccount(ctx, &tenancyv2.RemoveServiceAccountRequest{Id: f.serviceAccount})
			return err
		},
		"ReconcileServiceAccountAuthorization": func(ctx context.Context, f tenantFixture) error {
			_, err := contract.ReconcileServiceAccountAuthorization(ctx,
				&tenancyv2.ReconcileServiceAccountAuthorizationRequest{Id: f.serviceAccount})
			return err
		},
		"ListServiceAccounts": func(ctx context.Context, f tenantFixture) error {
			req := &tenancyv2.ListServiceAccountsRequest{}
			req.SetPartitionId(f.child.GetID())
			_, err := contract.ListServiceAccounts(ctx, req)
			return err
		},
	}
}

func (s *TargetAuthorizationTestSuite) TestTenantCaller_ManagesOwnTenantOnly() {
	for name, call := range s.readAndMutateCalls() {
		s.Run(name, func() {
			own, other := s.newTenant(), s.newTenant()
			ctx := s.ownerOf(own)

			s.Require().NoError(call(ctx, own), "own tenant")

			err := call(ctx, other)
			s.Require().Error(err, "another tenant")
			s.Equal(connect.CodePermissionDenied, connect.CodeOf(err), err.Error())
		})
	}
}

func (s *TargetAuthorizationTestSuite) TestPlatformAdmin_ReachesEveryTenant() {
	for name, call := range s.readAndMutateCalls() {
		s.Run(name, func() {
			s.Require().NoError(call(s.platformAdmin(), s.newTenant()))
		})
	}

	_, err := s.SuiteDeps.Server.CreateTenant(s.platformAdmin(), &tenancyv1.CreateTenantRequest{
		Name: "New " + util.IDString(), Environment: tenancyv1.TenantEnvironment_TENANT_ENVIRONMENT_PRODUCTION})
	s.Require().NoError(err)
}

func (s *TargetAuthorizationTestSuite) TestCreateTenant_NeedsPlatformAuthority() {
	_, err := s.SuiteDeps.Server.CreateTenant(s.ownerOf(s.newTenant()), &tenancyv1.CreateTenantRequest{
		Name: "Rogue " + util.IDString(), Environment: tenancyv1.TenantEnvironment_TENANT_ENVIRONMENT_PRODUCTION})
	s.Require().Error(err)
	s.Equal(connect.CodePermissionDenied, connect.CodeOf(err))
}

// An internal caller holding access_manage only on its own partition can no
// longer grant membership elsewhere, e.g. on the Stawi CV Hire container.
func (s *TargetAuthorizationTestSuite) TestAccessManageOnOwnPartition_CannotGrantMembershipElsewhere() {
	own := s.newTenant()
	profileID := util.IDString()
	s.Require().NoError(s.SuiteSvc.SecurityManager().GetAuthorizer(s.SuiteCtx).WriteTuples(s.SuiteCtx,
		authz.BuildServicePermissionTuples(own.tenant.GetID()+"/"+own.child.GetID(), profileID,
			authz.NamespaceTenancy, []string{authz.PermissionAccessManage})))
	ctx := s.WithAuthClaimsAndRoles(s.SuiteCtx, own.tenant.GetID(), own.child.GetID(), profileID, []string{"internal"})

	req := &tenancyv1.CreateAccessRequest{ProfileId: util.IDString()}
	req.SetPartitionId(own.child.GetID())
	_, err := s.SuiteDeps.Server.CreateAccess(ctx, req)
	s.Require().NoError(err, "its own partition")

	for name, partitionID := range map[string]string{
		"Stawi CV Hire container": hireContainerID,
		"own tenant root":         own.root.GetID(),
		"platform root":           authz.RootPartitionID,
	} {
		s.Run(name, func() {
			req := &tenancyv1.CreateAccessRequest{ProfileId: util.IDString()}
			req.SetPartitionId(partitionID)
			_, err := s.SuiteDeps.Server.CreateAccess(ctx, req)
			s.Require().Error(err)
			s.Equal(connect.CodePermissionDenied, connect.CodeOf(err), err.Error())
		})
	}
}

func (s *TargetAuthorizationTestSuite) TestLists_ShowOnlyPermittedTenancy() {
	own, other := s.newTenant(), s.newTenant()
	ctx := s.ownerOf(own)

	partitions, err := handlers.ListPartitionForTest(s.SuiteDeps.Server, ctx, &tenancyv1.ListPartitionRequest{})
	s.Require().NoError(err)
	ids := map[string]bool{}
	for _, partition := range partitions {
		ids[partition.GetId()] = true
	}
	s.True(ids[own.root.GetID()] && ids[own.child.GetID()], "own tenant's partitions are listed")
	s.False(ids[other.root.GetID()] || ids[other.child.GetID()], "another tenant's are not")

	tenants, err := handlers.ListTenantForTest(s.SuiteDeps.Server, ctx, &tenancyv1.ListTenantRequest{})
	s.Require().NoError(err)
	tenantIDs := map[string]bool{}
	for _, tenant := range tenants {
		tenantIDs[tenant.GetId()] = true
	}
	s.True(tenantIDs[own.tenant.GetID()])
	s.False(tenantIDs[other.tenant.GetID()])

	// Listing another profile's accesses shows only partitions the caller may
	// view access in; listing its own needs no further check.
	shared := util.IDString()
	for _, f := range []tenantFixture{own, other} {
		s.Require().NoError(s.SuiteDeps.AccessRepo.Create(s.skip(), &models.Access{ProfileID: shared,
			BaseModel: data.BaseModel{TenantID: f.tenant.GetID(), PartitionID: f.child.GetID()}}))
	}
	byProfile := &tenancyv1.ListAccessRequest{}
	byProfile.SetProfileId(shared)
	accesses, err := handlers.ListAccessForTest(s.SuiteDeps.Server, ctx, byProfile)
	s.Require().NoError(err)
	seen := make([]string, 0, len(accesses))
	for _, access := range accesses {
		seen = append(seen, access.GetPartition().GetId())
	}
	s.Equal([]string{own.child.GetID()}, seen)

	// A platform admin lists every tenant's partitions.
	all, err := handlers.ListPartitionForTest(s.SuiteDeps.Server, s.platformAdmin(), &tenancyv1.ListPartitionRequest{})
	s.Require().NoError(err)
	allIDs := map[string]bool{}
	for _, partition := range all {
		allIDs[partition.GetId()] = true
	}
	s.True(allIDs[own.child.GetID()] && allIDs[other.child.GetID()])
}

func (s *TargetAuthorizationTestSuite) TestMissingTarget_IsInvalidArgument() {
	ctx := s.platformAdmin()
	_, err := s.SuiteDeps.Server.CreateAccess(ctx, &tenancyv1.CreateAccessRequest{ProfileId: util.IDString()})
	s.Equal(connect.CodeInvalidArgument, connect.CodeOf(err))
	_, err = s.SuiteDeps.Server.RemovePage(ctx, &tenancyv1.RemovePageRequest{})
	s.Equal(connect.CodeInvalidArgument, connect.CodeOf(err))
}

// A role can be attached to an access record only from the access's own
// partition, and only by a caller holding permission_grant there.
func (s *TargetAuthorizationTestSuite) TestCreateAccessRole_RoleMustBelongToTheAccessPartition() {
	own, other := s.newTenant(), s.newTenant()
	ctx := s.ownerOf(own)
	rootRole := &models.PartitionRole{Name: "owner",
		BaseModel: data.BaseModel{TenantID: own.tenant.GetID(), PartitionID: own.root.GetID()}}
	s.Require().NoError(s.SuiteDeps.PartitionRoleRepo.Create(s.skip(), rootRole))

	for name, roleID := range map[string]string{
		"role of another partition in the same tenant": rootRole.GetID(),
		"role of another tenant":                       other.accessRole.PartitionRoleID,
	} {
		s.Run(name, func() {
			_, err := s.SuiteDeps.Server.CreateAccessRole(ctx, &tenancyv1.CreateAccessRoleRequest{
				AccessId: own.access.GetID(), PartitionRoleId: roleID})
			s.Require().Error(err)
			s.Equal(connect.CodePermissionDenied, connect.CodeOf(err), err.Error())
		})
	}
	// The platform admin is held to the same rule: the role must match.
	_, err := s.SuiteDeps.Server.CreateAccessRole(s.platformAdmin(), &tenancyv1.CreateAccessRoleRequest{
		AccessId: own.access.GetID(), PartitionRoleId: rootRole.GetID()})
	s.Equal(connect.CodePermissionDenied, connect.CodeOf(err))

	roles, err := s.SuiteDeps.AccessRoleRepo.GetByAccessID(s.skip(), own.access.GetID())
	s.Require().NoError(err)
	s.Len(roles, 1, "only the fixture's same-partition role is attached")

	// Removing another tenant's access role is refused, and it stays.
	_, err = s.SuiteDeps.Server.RemoveAccessRole(ctx, &tenancyv1.RemoveAccessRoleRequest{Id: other.accessRole.GetID()})
	s.Equal(connect.CodePermissionDenied, connect.CodeOf(err))
	_, err = s.SuiteDeps.AccessRoleRepo.GetByID(s.skip(), other.accessRole.GetID())
	s.Require().NoError(err)
}

// A role on a partition covers its descendants (the walk up the ancestor
// chain), not its siblings, and never another tenant.
func (s *TargetAuthorizationTestSuite) TestAncestorAuthority_ReachesDescendantsOnly() {
	f, other := s.newTenant(), s.newTenant()
	grandchild := s.newPartition(f.tenant.GetID(), f.child.GetID())
	sibling := s.newPartition(f.tenant.GetID(), f.root.GetID())
	callers := map[string]struct {
		ctx     context.Context
		allowed bool
	}{
		"owner of the tenant root":     {ctx: s.ownerOf(f), allowed: true},
		"owner of a sibling partition": {ctx: s.ownerOn(f.tenant.GetID(), sibling.GetID())},
		"owner in another tenant":      {ctx: s.ownerOf(other)},
	}
	srv := s.SuiteDeps.Server
	calls := map[string]func(ctx context.Context, partitionID string) error{
		"GetPartition": func(ctx context.Context, partitionID string) error {
			_, err := srv.GetPartition(ctx, &tenancyv1.GetPartitionRequest{Id: partitionID})
			return err
		},
		"UpdatePartition": func(ctx context.Context, partitionID string) error {
			_, err := srv.UpdatePartition(ctx, &tenancyv1.UpdatePartitionRequest{Id: partitionID, Name: "renamed"})
			return err
		},
		"CreatePartition": func(ctx context.Context, partitionID string) error {
			_, err := srv.CreatePartition(ctx, &tenancyv1.CreatePartitionRequest{
				TenantId: f.tenant.GetID(), ParentId: partitionID, Name: "nested"})
			return err
		},
		"CreateAccess": func(ctx context.Context, partitionID string) error {
			req := &tenancyv1.CreateAccessRequest{ProfileId: util.IDString()}
			req.SetPartitionId(partitionID)
			_, err := srv.CreateAccess(ctx, req)
			return err
		},
		"CreatePage": func(ctx context.Context, partitionID string) error {
			_, err := srv.CreatePage(ctx, &tenancyv1.CreatePageRequest{
				PartitionId: partitionID, Name: "p-" + util.IDString(), Html: "<p/>"})
			return err
		},
	}
	for targetName, target := range map[string]*models.Partition{"child": f.child, "grandchild": grandchild} {
		for callerName, caller := range callers {
			for callName, call := range calls {
				s.Run(targetName+"/"+callerName+"/"+callName, func() {
					err := call(caller.ctx, target.GetID())
					if caller.allowed {
						s.Require().NoError(err)
						return
					}
					s.Require().Error(err)
					s.Equal(connect.CodePermissionDenied, connect.CodeOf(err), err.Error())
				})
			}
		}
	}
}

// Only platform authority may set or clear authority_boundary: otherwise a
// partition manager could lock fellow managers out of a subtree, or unmark a
// protected one.
func (s *TargetAuthorizationTestSuite) TestAuthorityBoundary_OnlyPlatformMaySetOrClear() {
	f := s.newTenant()
	ownerA, ownerB := s.ownerOf(f), s.ownerOf(f)
	childOwner := s.ownerOn(f.tenant.GetID(), f.child.GetID())
	srv := s.SuiteDeps.Server
	props := func(value any) *structpb.Struct {
		st, err := structpb.NewStruct(map[string]any{partitionpolicy.PropertyAuthorityBoundary: value})
		s.Require().NoError(err)
		return st
	}
	update := func(ctx context.Context, value any) error {
		_, err := srv.UpdatePartition(ctx, &tenancyv1.UpdatePartitionRequest{Id: f.child.GetID(), Properties: props(value)})
		return err
	}
	denied := func(err error, msg string) {
		s.Require().Error(err, msg)
		s.Equal(connect.CodePermissionDenied, connect.CodeOf(err), msg)
	}
	boundary := func() bool {
		partition, err := s.SuiteDeps.PartitionRepo.GetByID(s.skip(), f.child.GetID())
		s.Require().NoError(err)
		return partitionpolicy.AuthorityBoundary(partition.Properties)
	}

	// A root owner can neither create a boundary child nor mark one, so a
	// fellow root owner is never locked out.
	_, err := srv.CreatePartition(ownerA, &tenancyv1.CreatePartitionRequest{
		TenantId: f.tenant.GetID(), ParentId: f.root.GetID(), Name: "walled", Properties: props(true)})
	denied(err, "create with a boundary")
	_, err = srv.CreatePartition(ownerA, &tenancyv1.CreatePartitionRequest{
		TenantId: f.tenant.GetID(), ParentId: f.root.GetID(), Name: "open", Properties: props(false)})
	s.Require().NoError(err, "stating no boundary changes nothing")
	denied(update(ownerA, true), "mark by a root owner")
	s.False(boundary())
	_, err = srv.UpdatePartition(ownerB, &tenancyv1.UpdatePartitionRequest{Id: f.child.GetID(), Name: "still mine"})
	s.Require().NoError(err, "the other root owner is not locked out")

	// Platform authority marks it; the root owners lose the child.
	admin := s.platformAdmin()
	s.Require().NoError(update(admin, true))
	s.True(boundary())
	_, err = srv.GetPartition(ownerB, &tenancyv1.GetPartitionRequest{Id: f.child.GetID()})
	denied(err, "authority above the boundary stops")

	// The child's own owner manages it but cannot clear the boundary;
	// restating it is fine.
	denied(update(childOwner, false), "clear by the child's owner")
	s.Require().NoError(update(childOwner, true), "restating the boundary")
	s.True(boundary())

	// Platform authority clears it; the root owners are back.
	s.Require().NoError(update(admin, false))
	s.False(boundary())
	_, err = srv.GetPartition(ownerB, &tenancyv1.GetPartitionRequest{Id: f.child.GetID()})
	s.Require().NoError(err)
}

// A top-level partition whose parent sits in another tenant (as the seeded
// tenant roots do) is still covered by its own tenant root, matching
// GetTenantRoot, and not by the parent tenant's owners.
func (s *TargetAuthorizationTestSuite) TestTenantRootAuthority_CoversCrossTenantParentedPartitions() {
	f, other := s.newTenant(), s.newTenant()
	crossParented := s.newPartition(f.tenant.GetID(), other.root.GetID())

	_, err := s.SuiteDeps.Server.GetPartition(s.ownerOf(f), &tenancyv1.GetPartitionRequest{Id: crossParented.GetID()})
	s.Require().NoError(err)

	_, err = s.SuiteDeps.Server.GetPartition(s.ownerOf(other), &tenancyv1.GetPartitionRequest{Id: crossParented.GetID()})
	s.Require().Error(err)
	s.Equal(connect.CodePermissionDenied, connect.CodeOf(err))
}

// authority_boundary must be a JSON boolean, for every caller and on both
// create and update; anything else would be stored yet read as no boundary.
func (s *TargetAuthorizationTestSuite) TestAuthorityBoundary_MustBeBoolean() {
	f := s.newTenant()
	srv := s.SuiteDeps.Server
	admin := s.platformAdmin()
	for name, value := range map[string]any{
		"string true": "true",
		"number":      1,
		"object":      map[string]any{},
	} {
		props, err := structpb.NewStruct(map[string]any{partitionpolicy.PropertyAuthorityBoundary: value})
		s.Require().NoError(err)
		for callerName, ctx := range map[string]context.Context{"platform admin": admin, "root owner": s.ownerOf(f)} {
			s.Run(name+"/"+callerName, func() {
				_, err := srv.CreatePartition(ctx, &tenancyv1.CreatePartitionRequest{
					TenantId: f.tenant.GetID(), ParentId: f.root.GetID(), Name: "typed", Properties: props})
				s.Equal(connect.CodeInvalidArgument, connect.CodeOf(err), "create")

				_, err = srv.UpdatePartition(ctx, &tenancyv1.UpdatePartitionRequest{Id: f.child.GetID(), Properties: props})
				s.Equal(connect.CodeInvalidArgument, connect.CodeOf(err), "update")
			})
		}
	}
	child, err := s.SuiteDeps.PartitionRepo.GetByID(s.skip(), f.child.GetID())
	s.Require().NoError(err)
	s.NotContains(child.Properties, partitionpolicy.PropertyAuthorityBoundary, "nothing was stored")

	boolProps := func(value bool) *structpb.Struct {
		props, structErr := structpb.NewStruct(map[string]any{partitionpolicy.PropertyAuthorityBoundary: value})
		s.Require().NoError(structErr)
		return props
	}
	// A boolean change is still the platform's alone.
	_, err = srv.UpdatePartition(s.ownerOf(f), &tenancyv1.UpdatePartitionRequest{Id: f.child.GetID(), Properties: boolProps(true)})
	s.Equal(connect.CodePermissionDenied, connect.CodeOf(err))
	_, err = srv.UpdatePartition(admin, &tenancyv1.UpdatePartitionRequest{Id: f.child.GetID(), Properties: boolProps(true)})
	s.Require().NoError(err)
	_, err = srv.CreatePartition(admin, &tenancyv1.CreatePartitionRequest{
		TenantId: f.tenant.GetID(), ParentId: f.root.GetID(), Name: "walled", Properties: boolProps(true)})
	s.Require().NoError(err)
}
