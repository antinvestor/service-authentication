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
	"github.com/antinvestor/common/freshlogin"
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

const freshLoginRequired = "fresh login required (max_age=300)"

// FreshLoginTestSuite calls the owner-role RPCs through tenancy's real HTTP
// handler and interceptor chain with tokens whose auth_time is fresh, stale
// or missing (design §6: changing the owner role needs a login from the
// last five minutes).
type FreshLoginTestSuite struct {
	tests.BaseTestSuite
	auth   *tokenAuthenticator
	server *httptest.Server
}

func TestFreshLoginTestSuite(t *testing.T) {
	suite.Run(t, new(FreshLoginTestSuite))
}

func (s *FreshLoginTestSuite) SetupSuite() {
	s.BaseTestSuite.SetupSuite()
	s.CreateSuiteService()
	s.auth = &tokenAuthenticator{claims: map[string]*security.AuthenticationClaims{}}
	authContract := handlers.NewAuthContractServerForTest(s.SuiteDeps.Server, s.SuiteDeps.AuthContractBusiness)
	handler, err := handlers.NewHTTPHandler(s.SuiteCtx, s.auth,
		s.SuiteSvc.SecurityManager().GetAuthorizer(s.SuiteCtx), s.SuiteDeps.Server, authContract,
		audit.NewInterceptor("service_tenancy", nil))
	s.Require().NoError(err)
	s.server = httptest.NewServer(handler)
}

func (s *FreshLoginTestSuite) TearDownSuite() {
	if s.server != nil {
		s.server.Close()
	}
	s.BaseTestSuite.TearDownSuite()
}

func (s *FreshLoginTestSuite) skip() context.Context {
	return security.SkipTenancyChecksOnClaims(s.SuiteCtx)
}

func (s *FreshLoginTestSuite) newPartition() *models.Partition {
	tenant := &models.Tenant{Name: "T " + util.IDString(), Environment: tenantenv.Production}
	s.Require().NoError(s.SuiteDeps.TenantRepo.Create(s.skip(), tenant))
	id := util.IDString()
	partition := &models.Partition{
		Name:      "P " + id,
		BaseModel: data.BaseModel{ID: id, TenantID: tenant.GetID(), PartitionID: id},
	}
	s.Require().NoError(s.SuiteDeps.PartitionRepo.Create(s.skip(), partition))
	return partition
}

// seedMember gives a new person the roles on partition (rows through a
// freshly signed-in platform operator, tuples written directly) and returns
// the access.
func (s *FreshLoginTestSuite) seedMember(partition *models.Partition, roles ...string) *tenancyv1.AccessObject {
	operatorID := util.IDString()
	s.SeedTenantRole(s.SuiteCtx, s.SuiteSvc, authz.RootTenantID, authz.RootPartitionID, operatorID, authz.RoleOwner)
	operator := s.WithFreshLogin(s.WithAuthClaimsAndRoles(s.SuiteCtx,
		authz.RootTenantID, authz.RootPartitionID, operatorID, []string{"internal"}))
	resp, err := s.SuiteDeps.Server.InviteMember(operator, &tenancyv1.InviteMemberRequest{
		PartitionId: partition.GetID(), Contact: fmt.Sprintf("f-%s@example.test", util.IDString()), Roles: roles,
	})
	s.Require().NoError(err)
	access := resp.GetAccess()
	path := partition.TenantID + "/" + partition.GetID()
	auth := s.SuiteSvc.SecurityManager().GetAuthorizer(s.SuiteCtx)
	s.Require().NoError(auth.WriteTuple(s.SuiteCtx, authz.BuildAccessTuple(path, access.GetProfileId())))
	for _, role := range roles {
		s.SeedTenantRole(s.SuiteCtx, s.SuiteSvc, partition.TenantID, partition.GetID(), access.GetProfileId(), role)
		if role == authz.RoleAdmin {
			s.Require().NoError(auth.WriteTuples(s.SuiteCtx, authz.BuildServicePermissionTuples(path, access.GetProfileId(),
				authz.NamespaceTenancy, []string{
					authz.PermissionAccessManage, authz.PermissionAccessView, authz.PermissionPermissionGrant,
				})))
		}
	}
	return access
}

// token registers a bearer token for profileID on partition whose auth_time
// is now minus loginAge; a negative loginAge leaves auth_time out.
func (s *FreshLoginTestSuite) token(partition *models.Partition, profileID string, loginAge time.Duration) string {
	claims := &security.AuthenticationClaims{
		TenantID: partition.TenantID, PartitionID: partition.GetID(), ProfileID: profileID,
		AccessID: util.IDString(), SessionID: util.IDString(), DeviceID: "test-device",
		Ext: map[string]any{"profile_id": profileID},
	}
	if loginAge >= 0 {
		claims.Ext[freshlogin.ClaimAuthTime] = float64(time.Now().Add(-loginAge).Unix())
	}
	claims.Subject = profileID
	return s.register(claims)
}

func (s *FreshLoginTestSuite) register(claims *security.AuthenticationClaims) string {
	token := util.RandomAlphaNumericString(24)
	s.auth.mu.Lock()
	s.auth.claims[token] = claims
	s.auth.mu.Unlock()
	return token
}

func (s *FreshLoginTestSuite) client(token string) tenancyv1connect.TenancyServiceClient {
	httpClient := &http.Client{Transport: bearerTransport{token: token}}
	return tenancyv1connect.NewTenancyServiceClient(connect.NewClient(connecthttp.NewTransport(httpClient, s.server.URL)))
}

func (s *FreshLoginTestSuite) roles(accessID string) []string {
	held, err := s.SuiteDeps.AccessRoleRepo.RoleNamesByAccessIDs(s.skip(), []string{accessID})
	s.Require().NoError(err)
	return sorted(held[accessID])
}

func (s *FreshLoginTestSuite) ownerAccessRoleID(accessID string) string {
	accessRoles, err := s.SuiteDeps.AccessRoleRepo.GetByAccessID(s.skip(), accessID)
	s.Require().NoError(err)
	for _, accessRole := range accessRoles {
		roles, roleErr := s.SuiteDeps.PartitionRoleRepo.GetRolesByID(s.skip(), accessRole.PartitionRoleID)
		s.Require().NoError(roleErr)
		if len(roles) == 1 && roles[0].Name == authz.RoleOwner {
			return accessRole.GetID()
		}
	}
	s.FailNow("owner access role not found", accessID)
	return ""
}

func (s *FreshLoginTestSuite) ownerPartitionRoleID(partition *models.Partition) string {
	roles, err := s.SuiteDeps.PartitionRoleRepo.GetByPartitionAndNames(s.skip(), partition.GetID(), []string{authz.RoleOwner})
	s.Require().NoError(err)
	s.Require().Len(roles, 1)
	return roles[0].GetID()
}

func (s *FreshLoginTestSuite) requireFreshLogin(err error) {
	s.Require().Error(err)
	s.Equal(connect.CodeUnauthenticated, connect.CodeOf(err), err.Error())
	var cerr *connect.Error
	s.Require().ErrorAs(err, &cerr)
	s.Equal(freshLoginRequired, cerr.Message())
}

// ownerCalls are the owner-role changes an owner of partition can make on
// target (an owner) and plain (a member).
func (s *FreshLoginTestSuite) ownerCalls(
	cli tenancyv1connect.TenancyServiceClient, partition *models.Partition, target, plain *tenancyv1.AccessObject,
) map[string]func() error {
	ctx := context.Background()
	return map[string]func() error{
		"invite as owner": func() error {
			_, err := cli.InviteMember(ctx, &tenancyv1.InviteMemberRequest{
				PartitionId: partition.GetID(), Contact: "o-" + util.IDString() + "@example.test",
				Roles: []string{authz.RoleOwner},
			})
			return err
		},
		"promote to owner": func() error {
			_, err := cli.SetAccessRoles(ctx, &tenancyv1.SetAccessRolesRequest{
				AccessId: plain.GetId(), Roles: []string{authz.RoleOwner}})
			return err
		},
		"demote an owner": func() error {
			_, err := cli.SetAccessRoles(ctx, &tenancyv1.SetAccessRolesRequest{
				AccessId: target.GetId(), Roles: []string{authz.RoleMember}})
			return err
		},
		"grant the owner access role": func() error {
			_, err := cli.CreateAccessRole(ctx, &tenancyv1.CreateAccessRoleRequest{
				AccessId: plain.GetId(), PartitionRoleId: s.ownerPartitionRoleID(partition)})
			return err
		},
		"remove the owner access role": func() error {
			_, err := cli.RemoveAccessRole(ctx, &tenancyv1.RemoveAccessRoleRequest{Id: s.ownerAccessRoleID(target.GetId())})
			return err
		},
		"remove an owner's access": func() error {
			_, err := cli.RemoveAccess(ctx, &tenancyv1.RemoveAccessRequest{Id: target.GetId()})
			return err
		},
	}
}

func (s *FreshLoginTestSuite) TestOwnerChanges_StaleOrMissingLoginIsRefused() {
	for name, loginAge := range map[string]time.Duration{
		"stale login":   10 * time.Minute,
		"no login time": -1,
	} {
		s.Run(name, func() {
			partition := s.newPartition()
			owner := s.seedMember(partition, authz.RoleOwner)
			coOwner := s.seedMember(partition, authz.RoleOwner)
			plain := s.seedMember(partition, authz.RoleMember)
			cli := s.client(s.token(partition, owner.GetProfileId(), loginAge))

			for call, do := range s.ownerCalls(cli, partition, coOwner, plain) {
				s.Run(call, func() { s.requireFreshLogin(do()) })
			}
			s.Equal([]string{authz.RoleOwner}, s.roles(coOwner.GetId()), "co-owner untouched")
			s.Equal([]string{authz.RoleMember}, s.roles(plain.GetId()), "member untouched")

			// Changes that do not touch the owner role need no fresh login.
			resp, err := cli.SetAccessRoles(context.Background(), &tenancyv1.SetAccessRolesRequest{
				AccessId: plain.GetId(), Roles: []string{authz.RoleAdmin, authz.RoleMember}})
			s.Require().NoError(err)
			s.Equal([]string{authz.RoleAdmin, authz.RoleMember}, sorted(resp.GetAccess().GetRoles()))
			_, err = cli.InviteMember(context.Background(), &tenancyv1.InviteMemberRequest{
				PartitionId: partition.GetID(), Contact: "m-" + util.IDString() + "@example.test",
				Roles: []string{authz.RoleMember},
			})
			s.Require().NoError(err)
		})
	}
}

func (s *FreshLoginTestSuite) TestOwnerChanges_FreshLoginSucceeds() {
	for call := range s.ownerCalls(nil, nil, nil, nil) {
		s.Run(call, func() {
			partition := s.newPartition()
			owner := s.seedMember(partition, authz.RoleOwner)
			coOwner := s.seedMember(partition, authz.RoleOwner)
			plain := s.seedMember(partition, authz.RoleMember)
			cli := s.client(s.token(partition, owner.GetProfileId(), 30*time.Second))
			s.Require().NoError(s.ownerCalls(cli, partition, coOwner, plain)[call]())
		})
	}
}

// A caller who may not change the owner role is told so, not sent to sign
// in again.
func (s *FreshLoginTestSuite) TestOwnerChanges_AdminWithStaleLoginIsDeniedNotReauthenticated() {
	partition := s.newPartition()
	admin := s.seedMember(partition, authz.RoleAdmin)
	plain := s.seedMember(partition, authz.RoleMember)
	cli := s.client(s.token(partition, admin.GetProfileId(), time.Hour))
	_, err := cli.SetAccessRoles(context.Background(), &tenancyv1.SetAccessRolesRequest{
		AccessId: plain.GetId(), Roles: []string{authz.RoleOwner}})
	s.Require().Error(err)
	s.Equal(connect.CodePermissionDenied, connect.CodeOf(err), err.Error())
}

// Service accounts never sign in interactively and are exempt.
func (s *FreshLoginTestSuite) TestOwnerChanges_ServiceAccountIsExempt() {
	partition := s.newPartition()
	plain := s.seedMember(partition, authz.RoleMember)
	botID := util.IDString()
	s.SeedTenantRole(s.SuiteCtx, s.SuiteSvc, authz.RootTenantID, authz.RootPartitionID, botID, authz.RoleOwner)
	root := &models.Partition{BaseModel: data.BaseModel{ID: authz.RootPartitionID, TenantID: authz.RootTenantID}}
	claims := &security.AuthenticationClaims{
		TenantID: root.TenantID, PartitionID: root.GetID(), ProfileID: botID,
		AccessID: util.IDString(), SessionID: "sa_sess_" + botID, Roles: []string{"internal"},
		Ext: map[string]any{"profile_id": botID, "service_account_id": "sa-" + botID},
	}
	claims.Subject = botID
	cli := s.client(s.register(claims))

	resp, err := cli.SetAccessRoles(context.Background(), &tenancyv1.SetAccessRolesRequest{
		AccessId: plain.GetId(), Roles: []string{authz.RoleOwner}})
	s.Require().NoError(err)
	s.Equal([]string{authz.RoleOwner}, resp.GetAccess().GetRoles())

	// Removing an owner's access (another owner remains) needs no login either.
	_ = s.seedMember(partition, authz.RoleOwner)
	_, err = cli.RemoveAccess(context.Background(), &tenancyv1.RemoveAccessRequest{Id: plain.GetId()})
	s.Require().NoError(err)
	_, err = s.SuiteDeps.AccessRepo.GetByID(s.skip(), plain.GetId())
	s.Require().Error(err, "the owner's access is gone")
}

// A service account with permission_grant only on the target partition can
// grant the owner role there (workspace provisioning), with no fresh login.
func (s *FreshLoginTestSuite) TestOwnerChanges_ServiceAccountTargetGrantCanGrantOwner() {
	partition := s.newPartition()
	plain := s.seedMember(partition, authz.RoleMember)
	ownerRole := &models.PartitionRole{
		Name: authz.RoleOwner,
		BaseModel: data.BaseModel{
			ID: util.IDString(), TenantID: partition.TenantID, PartitionID: partition.GetID(),
		},
	}
	s.Require().NoError(s.SuiteDeps.PartitionRoleRepo.Create(s.skip(), ownerRole))
	botID := util.IDString()
	path := partition.TenantID + "/" + partition.GetID()
	auth := s.SuiteSvc.SecurityManager().GetAuthorizer(s.SuiteCtx)
	s.Require().NoError(auth.WriteTuples(s.SuiteCtx, authz.BuildServicePermissionTuples(
		path, botID, authz.NamespaceTenancy,
		[]string{authz.PermissionPermissionGrant, authz.PermissionAccessManage},
	)))
	claims := &security.AuthenticationClaims{
		TenantID: partition.TenantID, PartitionID: partition.GetID(), ProfileID: botID,
		AccessID: util.IDString(), SessionID: "sa_sess_" + botID, Roles: []string{"internal"},
		Ext: map[string]any{"profile_id": botID, "service_account_id": "sa-" + botID},
	}
	claims.Subject = botID
	cli := s.client(s.register(claims))

	resp, err := cli.CreateAccessRole(context.Background(), &tenancyv1.CreateAccessRoleRequest{
		AccessId: plain.GetId(), PartitionRoleId: ownerRole.GetID(),
	})
	s.Require().NoError(err)
	s.Equal([]string{authz.RoleOwner}, sorted([]string{resp.GetData().GetRole().GetName()}))
}

// rootToken registers a human platform operator's token (root owner,
// internal role) whose login is loginAge old.
func (s *FreshLoginTestSuite) rootToken(loginAge time.Duration) string {
	operatorID := util.IDString()
	s.SeedTenantRole(s.SuiteCtx, s.SuiteSvc, authz.RootTenantID, authz.RootPartitionID, operatorID, authz.RoleOwner)
	claims := &security.AuthenticationClaims{
		TenantID: authz.RootTenantID, PartitionID: authz.RootPartitionID, ProfileID: operatorID,
		AccessID: util.IDString(), SessionID: util.IDString(), Roles: []string{"internal"},
		Ext: map[string]any{
			"profile_id":             operatorID,
			freshlogin.ClaimAuthTime: float64(time.Now().Add(-loginAge).Unix()),
		},
	}
	claims.Subject = operatorID
	return s.register(claims)
}

// A refused owner grant leaves no trace: the partition's owner role is not
// even created when the login is stale.
func (s *FreshLoginTestSuite) TestOwnerGrant_StaleLoginCreatesNoPartitionRole() {
	partition := s.newPartition()
	plain := s.seedMember(partition, authz.RoleMember)
	cli := s.client(s.rootToken(time.Hour))

	_, err := cli.SetAccessRoles(context.Background(), &tenancyv1.SetAccessRolesRequest{
		AccessId: plain.GetId(), Roles: []string{authz.RoleOwner}})
	s.requireFreshLogin(err)

	// The lookup is a Find: no rows is an empty result, not an error.
	roles, err := s.SuiteDeps.PartitionRoleRepo.GetByPartitionAndNames(s.skip(), partition.GetID(), []string{authz.RoleOwner})
	s.Require().NoError(err)
	s.Empty(roles, "no owner role is created for a refused grant")
	s.Equal([]string{authz.RoleMember}, s.roles(plain.GetId()))
}

// An admin who leaves an owner's owner role as it is does not change the
// owner role, so needs no fresh login.
func (s *FreshLoginTestSuite) TestAdminKeepingAnOwnersRole_NeedsNoFreshLogin() {
	partition := s.newPartition()
	admin := s.seedMember(partition, authz.RoleAdmin)
	owner := s.seedMember(partition, authz.RoleOwner)
	cli := s.client(s.token(partition, admin.GetProfileId(), time.Hour))

	resp, err := cli.SetAccessRoles(context.Background(), &tenancyv1.SetAccessRolesRequest{
		AccessId: owner.GetId(), Roles: []string{authz.RoleOwner, authz.RoleMember}})
	s.Require().NoError(err)
	s.Equal([]string{authz.RoleMember, authz.RoleOwner}, sorted(resp.GetAccess().GetRoles()))
}
