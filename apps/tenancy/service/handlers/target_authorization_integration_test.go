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

	tenancyv1 "buf.build/gen/go/antinvestor/tenancy/protocolbuffers/go/tenancy/v1"
	tenancyv2 "buf.build/gen/go/antinvestor/tenancy/protocolbuffers/go/tenancy/v2"
	"connectrpc.com/connect/v2"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/authz"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/handlers"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/models"
	"github.com/antinvestor/service-authentication/apps/tenancy/tests"
	"github.com/antinvestor/service-authentication/pkg/tenantenv"
	"github.com/pitabwire/frame/v3/data"
	"github.com/pitabwire/frame/v3/security"
	"github.com/pitabwire/util"
	"github.com/stretchr/testify/suite"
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

// tenantFixture is a tenant with a root partition and a child, an access
// record with a role in the child, and a page in the child.
type tenantFixture struct {
	tenant     *models.Tenant
	root       *models.Partition
	child      *models.Partition
	access     *models.Access
	accessRole *models.AccessRole
	page       *models.Page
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
	return f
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

// ownerOf is an internal caller (a tenant-homed service account, say) owning
// the tenant root partition; roles on the root reach the child through the
// inheritance tuples, seeded here directly.
func (s *TargetAuthorizationTestSuite) ownerOf(f tenantFixture) context.Context {
	profileID := util.IDString()
	for _, partition := range []*models.Partition{f.root, f.child} {
		s.SeedTenantRole(s.SuiteCtx, s.SuiteSvc, f.tenant.GetID(), partition.GetID(), profileID, authz.RoleOwner)
	}
	return s.WithAuthClaimsAndRoles(s.SuiteCtx, f.tenant.GetID(), f.root.GetID(), profileID, []string{"internal"})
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
	contract, err := handlers.NewAuthContractServer(srv, "https://api.example.test")
	s.Require().NoError(err)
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
