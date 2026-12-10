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
	"testing"
	"time"

	tenancyv1 "buf.build/gen/go/antinvestor/tenancy/protocolbuffers/go/tenancy/v1"
	"connectrpc.com/connect/v2"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/authz"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/events"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/models"
	"github.com/antinvestor/service-authentication/apps/tenancy/tests"
	"github.com/antinvestor/service-authentication/pkg/tenantenv"
	"github.com/pitabwire/frame/v3/data"
	"github.com/pitabwire/frame/v3/security"
	"github.com/pitabwire/util"
	"github.com/stretchr/testify/suite"
	"google.golang.org/protobuf/types/known/structpb"
)

// Seeded identities (migrations 20260704_01, 20260812_02, 20261129_04).
const (
	atsServiceAccountID = "d9ubvfcpf2tcpcf6c8rg"
	atsProfileID        = "d9ubvfcpf2tcpcf6c8s0"
	stawiCVTenantID     = "d7gi6lkpf2t67dlsqre0"
	stawiCVPartitionID  = "d7gi6lkpf2t67dlsqreg"
	hireContainerID     = "dc6fbhjfukkp5dr673hg"
	devHireContainerID  = "dc6g9mbfukksmegu491g"
)

// PartitionAuthorizationTestSuite runs the partition RPCs against real
// Postgres (seeded by the migrations) and Keto: the caller's permission is
// checked on the partition acted on, not on the caller's own tenancy path.
type PartitionAuthorizationTestSuite struct {
	tests.BaseTestSuite
}

func TestPartitionAuthorizationTestSuite(t *testing.T) {
	suite.Run(t, new(PartitionAuthorizationTestSuite))
}

func (s *PartitionAuthorizationTestSuite) SetupSuite() {
	s.BaseTestSuite.SetupSuite()
	s.CreateSuiteService()
	applyATSPolicy(&s.BaseTestSuite)
}

// applyATSPolicy registers the peer namespaces service_ats is granted in and
// applies its seeded policy synchronously, as the setup Job would.
func applyATSPolicy(s *tests.BaseTestSuite) {
	ctx := security.SkipTenancyChecksOnClaims(s.SuiteCtx)
	deps := s.SuiteDeps
	now := time.Now().UTC()
	for namespace, permissions := range map[string][]string{
		"service_calendar": {
			"calendar_availability_manage", "calendar_booking_manage", "calendar_booking_view",
			"calendar_resource_manage", "calendar_resource_view", "calendar_slot_view",
		},
		"service_notification": {"notification_send", "template_view"},
	} {
		_, err := deps.ServiceNamespaceRepo.RegisterOwned(ctx, &models.ServiceNamespace{
			Namespace:    namespace,
			Permissions:  data.JSONMap{"values": permissions},
			RoleBindings: data.JSONMap{"owner": permissions},
			RegisteredAt: &now,
		}, "test-service-account")
		s.Require().NoError(err)
	}
	s.Require().NoError(reconcileATSPolicy(s))
}

func reconcileATSPolicy(s *tests.BaseTestSuite) error {
	ctx := security.SkipTenancyChecksOnClaims(s.SuiteCtx)
	deps := s.SuiteDeps
	state, err := deps.AuthorizationPolicyRepo.GetByServiceAccountID(ctx, atsServiceAccountID)
	if err != nil {
		return err
	}
	reconciler := events.NewAuthzServiceAccountSyncEventHandler(
		deps.ServiceAccountRepo, deps.PartitionRepo, deps.AuthorizationPolicyRepo,
		deps.ServiceNamespaceRepo, deps.AuthContractRepo, s.SuiteSvc.EventsManager(),
		s.SuiteSvc.SecurityManager().GetAuthorizer(ctx),
	)
	payload := map[string]any{"id": atsServiceAccountID, "generation": float64(state.Policy.Generation)}
	return reconciler.Execute(ctx, &payload)
}

// atsAllowed checks a permission for the service_ats profile in Keto.
func atsAllowed(s *tests.BaseTestSuite, namespace, tenantID, partitionID, permission string) bool {
	result, err := s.SuiteSvc.SecurityManager().GetAuthorizer(s.SuiteCtx).Check(s.SuiteCtx, security.CheckRequest{
		Object:     security.ObjectRef{Namespace: namespace, ID: fmt.Sprintf("%s/%s", tenantID, partitionID)},
		Permission: permission,
		Subject:    security.SubjectRef{Namespace: security.NamespaceProfile, ID: atsProfileID},
	})
	s.Require().NoError(err)
	return result.Allowed
}

// atsClaims is the ATS service account calling with its own token tenancy
// (the platform root): partition RPCs need no tenancy headers.
func atsClaims(s *tests.BaseTestSuite) context.Context {
	return s.WithAuthClaimsAndRoles(s.SuiteCtx, authz.RootTenantID, authz.RootPartitionID, atsProfileID, []string{"internal"})
}

func (s *PartitionAuthorizationTestSuite) atsCtx() context.Context {
	return atsClaims(&s.BaseTestSuite)
}

// tenantWithRoot creates a tenant and its root (parentless) partition.
func (s *PartitionAuthorizationTestSuite) tenantWithRoot() (*models.Tenant, *models.Partition) {
	ctx := security.SkipTenancyChecksOnClaims(s.SuiteCtx)
	tenant := &models.Tenant{Name: "T " + util.IDString(), Environment: tenantenv.Production}
	s.Require().NoError(s.SuiteDeps.TenantRepo.Create(ctx, tenant))
	return tenant, s.partition(tenant.GetID(), "")
}

func (s *PartitionAuthorizationTestSuite) partition(tenantID, parentID string) *models.Partition {
	ctx := security.SkipTenancyChecksOnClaims(s.SuiteCtx)
	id := util.IDString()
	partition := &models.Partition{
		Name:      "P " + id,
		ParentID:  parentID,
		BaseModel: data.BaseModel{ID: id, TenantID: tenantID, PartitionID: id},
	}
	partition.SetAllowAutoAccess(false)
	s.Require().NoError(s.SuiteDeps.PartitionRepo.Create(ctx, partition))
	return partition
}

func (s *PartitionAuthorizationTestSuite) reload(id string) *models.Partition {
	partition, err := s.SuiteDeps.PartitionRepo.GetByID(security.SkipTenancyChecksOnClaims(s.SuiteCtx), id)
	s.Require().NoError(err)
	return partition
}

func (s *PartitionAuthorizationTestSuite) allowed(namespace, tenantID, partitionID, permission string) bool {
	return atsAllowed(&s.BaseTestSuite, namespace, tenantID, partitionID, permission)
}

func (s *PartitionAuthorizationTestSuite) createWorkspace(ctx context.Context) *tenancyv1.PartitionObject {
	props, err := structpb.NewStruct(map[string]any{"kind": "hire_workspace", "allow_auto_access": false})
	s.Require().NoError(err)
	resp, err := s.SuiteDeps.Server.CreatePartition(ctx, &tenancyv1.CreatePartitionRequest{
		TenantId: stawiCVTenantID, ParentId: hireContainerID, Name: "Acme hiring", Properties: props,
	})
	s.Require().NoError(err)
	return resp.GetData()
}

func (s *PartitionAuthorizationTestSuite) TestServiceATS_ManagesWorkspacesUnderHireContainer() {
	ctx := s.atsCtx()
	workspace := s.createWorkspace(ctx)
	s.Equal(stawiCVTenantID, workspace.GetTenantId())
	s.Equal(hireContainerID, workspace.GetParentId())
	s.Equal(false, workspace.GetProperties().AsMap()["allow_auto_access"])

	// The grant is materialised onto the new workspace asynchronously; once
	// it is, the ATS can remove an orphan workspace it failed to record.
	s.Require().Eventually(func() bool {
		return s.allowed(authz.NamespaceTenancy, stawiCVTenantID, workspace.GetId(), authz.PermissionPartitionManage)
	}, 30*time.Second, 200*time.Millisecond)
	_, err := s.SuiteDeps.Server.UpdatePartition(ctx, &tenancyv1.UpdatePartitionRequest{
		Id: workspace.GetId(), Name: "Acme hiring (renamed)"})
	s.Require().NoError(err, "a workspace below the container is the ATS's to manage")
	_, err = s.SuiteDeps.Server.RemovePartition(ctx, &tenancyv1.RemovePartitionRequest{Id: workspace.GetId()})
	s.Require().NoError(err)
	_, err = s.SuiteDeps.PartitionRepo.GetByID(security.SkipTenancyChecksOnClaims(s.SuiteCtx), workspace.GetId())
	s.True(data.ErrorIsNoRows(err), "the orphan workspace is removed")
}

func (s *PartitionAuthorizationTestSuite) TestServiceATS_DeniedOutsideHireContainer() {
	ctx := s.atsCtx()
	otherTenant, otherRoot := s.tenantWithRoot()
	otherChild := s.partition(otherTenant.GetID(), otherRoot.GetID())
	strayTopLevel := s.partition(stawiCVTenantID, "")
	stawiCVAutoAccess := s.reload(stawiCVPartitionID).AutoAccessAllowed()
	autoAccessFlip, err := structpb.NewStruct(map[string]any{"allow_auto_access": !stawiCVAutoAccess})
	s.Require().NoError(err)
	autoAccessOn, err := structpb.NewStruct(map[string]any{"allow_auto_access": true})
	s.Require().NoError(err)

	for name, call := range map[string]func() error{
		"create top-level partition in the Stawi CV tenant": func() error {
			_, callErr := s.SuiteDeps.Server.CreatePartition(ctx, &tenancyv1.CreatePartitionRequest{
				TenantId: stawiCVTenantID, Name: "x"})
			return callErr
		},
		"create child of the Stawi CV user partition": func() error {
			_, callErr := s.SuiteDeps.Server.CreatePartition(ctx, &tenancyv1.CreatePartitionRequest{
				TenantId: stawiCVTenantID, ParentId: stawiCVPartitionID, Name: "x"})
			return callErr
		},
		"create top-level partition in another tenant": func() error {
			_, callErr := s.SuiteDeps.Server.CreatePartition(ctx, &tenancyv1.CreatePartitionRequest{
				TenantId: otherTenant.GetID(), Name: "x"})
			return callErr
		},
		"create child partition in another tenant": func() error {
			_, callErr := s.SuiteDeps.Server.CreatePartition(ctx, &tenancyv1.CreatePartitionRequest{
				TenantId: otherTenant.GetID(), ParentId: otherRoot.GetID(), Name: "x"})
			return callErr
		},
		"create partition under the platform root": func() error {
			_, callErr := s.SuiteDeps.Server.CreatePartition(ctx, &tenancyv1.CreatePartitionRequest{
				TenantId: authz.RootTenantID, ParentId: authz.RootPartitionID, Name: "x"})
			return callErr
		},
		"flip allow_auto_access on the Stawi CV user partition": func() error {
			_, callErr := s.SuiteDeps.Server.UpdatePartition(ctx, &tenancyv1.UpdatePartitionRequest{
				Id: stawiCVPartitionID, Properties: autoAccessFlip})
			return callErr
		},
		"flip allow_auto_access in another tenant": func() error {
			_, callErr := s.SuiteDeps.Server.UpdatePartition(ctx, &tenancyv1.UpdatePartitionRequest{
				Id: otherChild.GetID(), Properties: autoAccessOn})
			return callErr
		},
		"remove a partition of another tenant": func() error {
			_, callErr := s.SuiteDeps.Server.RemovePartition(ctx, &tenancyv1.RemovePartitionRequest{Id: otherChild.GetID()})
			return callErr
		},
		"remove a Stawi CV partition outside the container": func() error {
			_, callErr := s.SuiteDeps.Server.RemovePartition(ctx, &tenancyv1.RemovePartitionRequest{Id: strayTopLevel.GetID()})
			return callErr
		},
		"update the Stawi CV Hire container": func() error {
			_, callErr := s.SuiteDeps.Server.UpdatePartition(ctx, &tenancyv1.UpdatePartitionRequest{
				Id: hireContainerID, Name: "renamed", Properties: autoAccessOn})
			return callErr
		},
		"remove the (empty) dev Stawi CV Hire container": func() error {
			_, callErr := s.SuiteDeps.Server.RemovePartition(ctx, &tenancyv1.RemovePartitionRequest{Id: devHireContainerID})
			return callErr
		},
		"create a role in another tenant's partition": func() error {
			_, callErr := s.SuiteDeps.Server.CreatePartitionRole(ctx, &tenancyv1.CreatePartitionRoleRequest{
				PartitionId: otherRoot.GetID(), Name: "x"})
			return callErr
		},
	} {
		s.Run(name, func() {
			callErr := call()
			s.Require().Error(callErr)
			s.Equal(connect.CodePermissionDenied, connect.CodeOf(callErr), callErr.Error())
		})
	}

	s.Equal(stawiCVAutoAccess, s.reload(stawiCVPartitionID).AutoAccessAllowed(), "the Stawi CV partition is unchanged")
	s.False(s.reload(otherChild.GetID()).AutoAccessAllowed(), "another tenant's partition keeps allow_auto_access=false")
	s.reload(strayTopLevel.GetID()) // still present
	s.reload(devHireContainerID)    // still present
	container := s.reload(hireContainerID)
	s.Equal("Stawi CV Hire", container.Name)
	s.False(container.AutoAccessAllowed(), "the container keeps allow_auto_access=false")
}

func (s *PartitionAuthorizationTestSuite) TestServiceATS_PeerGrantsCoverWorkspacesCreatedLater() {
	workspace := s.createWorkspace(s.atsCtx())
	otherTenant, otherRoot := s.tenantWithRoot()
	strayTopLevel := s.partition(stawiCVTenantID, "")

	// Granted on a workspace created after the policy was reconciled.
	s.Require().Eventually(func() bool {
		return s.allowed("service_calendar", stawiCVTenantID, workspace.GetId(), "calendar_booking_manage")
	}, 30*time.Second, 200*time.Millisecond, "calendar grant reaches the new workspace")
	for _, check := range []struct{ namespace, partitionID, permission string }{
		{namespace: "service_calendar", partitionID: workspace.GetId(), permission: "calendar_slot_view"},
		{namespace: "service_notification", partitionID: workspace.GetId(), permission: "notification_send"},
		{namespace: "service_notification", partitionID: stawiCVPartitionID, permission: "notification_send"},
		{namespace: "service_notification", partitionID: stawiCVPartitionID, permission: "template_view"},
		{namespace: "service_profile", partitionID: stawiCVPartitionID, permission: "profile_view"},
		{namespace: authz.NamespaceTenancyAccess, partitionID: workspace.GetId(), permission: "service"},
	} {
		s.True(s.allowed(check.namespace, stawiCVTenantID, check.partitionID, check.permission),
			"%s %s on %s", check.namespace, check.permission, check.partitionID)
	}

	for _, check := range []struct{ namespace, tenantID, partitionID, permission string }{
		{namespace: "service_calendar", tenantID: otherTenant.GetID(), partitionID: otherRoot.GetID(), permission: "calendar_booking_manage"},
		{namespace: "service_calendar", tenantID: stawiCVTenantID, partitionID: stawiCVPartitionID, permission: "calendar_booking_manage"},
		{namespace: "service_calendar", tenantID: stawiCVTenantID, partitionID: strayTopLevel.GetID(), permission: "calendar_booking_manage"},
		{namespace: "service_calendar", tenantID: authz.RootTenantID, partitionID: authz.RootPartitionID, permission: "calendar_booking_manage"},
		{namespace: "service_notification", tenantID: otherTenant.GetID(), partitionID: otherRoot.GetID(), permission: "notification_send"},
		{namespace: "service_notification", tenantID: authz.RootTenantID, partitionID: authz.RootPartitionID, permission: "notification_send"},
		{namespace: "service_profile", tenantID: otherTenant.GetID(), partitionID: otherRoot.GetID(), permission: "profile_view"},
		{namespace: "service_profile", tenantID: stawiCVTenantID, partitionID: workspace.GetId(), permission: "profile_view"},
		{namespace: authz.NamespaceTenancy, tenantID: stawiCVTenantID, partitionID: stawiCVPartitionID, permission: authz.PermissionPartitionManage},
		{namespace: authz.NamespaceTenancy, tenantID: stawiCVTenantID, partitionID: hireContainerID, permission: authz.PermissionPartitionManage},
		{namespace: "service_calendar", tenantID: stawiCVTenantID, partitionID: hireContainerID, permission: "calendar_booking_manage"},
		{namespace: "service_notification", tenantID: stawiCVTenantID, partitionID: hireContainerID, permission: "notification_send"},
		{namespace: authz.NamespaceTenancy, tenantID: authz.RootTenantID, partitionID: authz.RootPartitionID, permission: authz.PermissionPartitionManage},
	} {
		s.False(s.allowed(check.namespace, check.tenantID, check.partitionID, check.permission),
			"%s %s on %s/%s", check.namespace, check.permission, check.tenantID, check.partitionID)
	}
}

// A caller whose authority sits in one tenant (here an internal caller that
// owns the tenant root, e.g. a tenant-homed service account) manages that
// tenant's partitions and nothing in another tenant, even though RLS is
// skipped for it.
func (s *PartitionAuthorizationTestSuite) TestTenantOwner_ConfinedToOwnTenant() {
	tenant, root := s.tenantWithRoot()
	otherTenant, otherRoot := s.tenantWithRoot()
	owner := util.IDString()
	s.SeedTenantRole(s.SuiteCtx, s.SuiteSvc, tenant.GetID(), root.GetID(), owner, authz.RoleOwner)
	ctx := s.WithAuthClaimsAndRoles(s.SuiteCtx, tenant.GetID(), root.GetID(), owner, []string{"internal"})

	// Top-level partitions of its own tenant: create, update, remove.
	created, err := s.SuiteDeps.Server.CreatePartition(ctx, &tenancyv1.CreatePartitionRequest{
		TenantId: tenant.GetID(), Name: "Branch"})
	s.Require().NoError(err)
	_, err = s.SuiteDeps.Server.UpdatePartition(ctx, &tenancyv1.UpdatePartitionRequest{
		Id: created.GetData().GetId(), Name: "Branch renamed"})
	s.Require().NoError(err)
	_, err = s.SuiteDeps.Server.RemovePartition(ctx, &tenancyv1.RemovePartitionRequest{Id: created.GetData().GetId()})
	s.Require().NoError(err)

	otherChild := s.partition(otherTenant.GetID(), otherRoot.GetID())
	for name, tc := range map[string]struct {
		call func() error
		code connect.Code
	}{
		"create in another tenant": {code: connect.CodePermissionDenied, call: func() error {
			_, callErr := s.SuiteDeps.Server.CreatePartition(ctx, &tenancyv1.CreatePartitionRequest{
				TenantId: otherTenant.GetID(), Name: "x"})
			return callErr
		}},
		// Without platform authority a foreign parent is refused like any
		// partition the caller may not manage.
		"create under another tenant's partition": {code: connect.CodePermissionDenied, call: func() error {
			_, callErr := s.SuiteDeps.Server.CreatePartition(ctx, &tenancyv1.CreatePartitionRequest{
				TenantId: tenant.GetID(), ParentId: otherRoot.GetID(), Name: "x"})
			return callErr
		}},
		"update another tenant's partition": {code: connect.CodePermissionDenied, call: func() error {
			_, callErr := s.SuiteDeps.Server.UpdatePartition(ctx, &tenancyv1.UpdatePartitionRequest{
				Id: otherChild.GetID(), Name: "hijacked"})
			return callErr
		}},
		"remove another tenant's partition": {code: connect.CodePermissionDenied, call: func() error {
			_, callErr := s.SuiteDeps.Server.RemovePartition(ctx, &tenancyv1.RemovePartitionRequest{Id: otherChild.GetID()})
			return callErr
		}},
	} {
		s.Run(name, func() {
			callErr := tc.call()
			s.Require().Error(callErr)
			s.Equal(tc.code, connect.CodeOf(callErr), callErr.Error())
		})
	}
	s.NotEqual("hijacked", s.reload(otherChild.GetID()).Name)
}

func (s *PartitionAuthorizationTestSuite) TestPlatformAdmin_ManagesEveryTenant() {
	admin := util.IDString()
	s.SeedTenantRole(s.SuiteCtx, s.SuiteSvc, authz.RootTenantID, authz.RootPartitionID, admin, authz.RoleOwner)
	ctx := s.WithAuthClaimsAndRoles(s.SuiteCtx, authz.RootTenantID, authz.RootPartitionID, admin, []string{"internal"})

	// A brand-new tenant has no partition yet: only platform authority may
	// create its first one.
	fresh := &models.Tenant{Name: "Fresh " + util.IDString(), Environment: tenantenv.Production}
	s.Require().NoError(s.SuiteDeps.TenantRepo.Create(security.SkipTenancyChecksOnClaims(s.SuiteCtx), fresh))
	first, err := s.SuiteDeps.Server.CreatePartition(ctx, &tenancyv1.CreatePartitionRequest{
		TenantId: fresh.GetID(), Name: "First"})
	s.Require().NoError(err)

	_, otherRoot := s.tenantWithRoot()
	autoAccessOn, err := structpb.NewStruct(map[string]any{"allow_auto_access": true})
	s.Require().NoError(err)
	_, err = s.SuiteDeps.Server.UpdatePartition(ctx, &tenancyv1.UpdatePartitionRequest{
		Id: otherRoot.GetID(), Properties: autoAccessOn})
	s.Require().NoError(err)
	s.True(s.reload(otherRoot.GetID()).AutoAccessAllowed())

	_, err = s.SuiteDeps.Server.RemovePartition(ctx, &tenancyv1.RemovePartitionRequest{Id: first.GetData().GetId()})
	s.Require().NoError(err)
}

// The Stawi CV Hire container is an authority boundary: a Stawi CV tenant
// admin (owner of the tenant root d7gi6lkpf2t67dlsqreg) reaches neither the
// container nor a workspace below it, while service_ats keeps managing
// workspaces and the admin keeps its other partitions.
func (s *PartitionAuthorizationTestSuite) TestStawiCVTenantAdmin_CannotReachHireContainer() {
	workspace := s.createWorkspace(s.atsCtx())
	stray := s.partition(stawiCVTenantID, "")
	admin := util.IDString()
	s.SeedTenantRole(s.SuiteCtx, s.SuiteSvc, stawiCVTenantID, stawiCVPartitionID, admin, authz.RoleOwner)
	ctx := s.WithAuthClaimsAndRoles(s.SuiteCtx, stawiCVTenantID, stawiCVPartitionID, admin, []string{"internal"})
	srv := s.SuiteDeps.Server

	createAccess := func(partitionID string) error {
		req := &tenancyv1.CreateAccessRequest{ProfileId: admin}
		req.SetPartitionId(partitionID)
		_, err := srv.CreateAccess(ctx, req)
		return err
	}
	for name, call := range map[string]func() error{
		"update the container": func() error {
			_, err := srv.UpdatePartition(ctx, &tenancyv1.UpdatePartitionRequest{Id: hireContainerID, Name: "mine"})
			return err
		},
		"create under the container": func() error {
			_, err := srv.CreatePartition(ctx, &tenancyv1.CreatePartitionRequest{
				TenantId: stawiCVTenantID, ParentId: hireContainerID, Name: "x"})
			return err
		},
		"read the container": func() error {
			_, err := srv.GetPartition(ctx, &tenancyv1.GetPartitionRequest{Id: hireContainerID})
			return err
		},
		"join the container": func() error { return createAccess(hireContainerID) },
		"join a workspace":   func() error { return createAccess(workspace.GetId()) },
		"read a workspace": func() error {
			_, err := srv.GetPartition(ctx, &tenancyv1.GetPartitionRequest{Id: workspace.GetId()})
			return err
		},
		"remove a workspace": func() error {
			_, err := srv.RemovePartition(ctx, &tenancyv1.RemovePartitionRequest{Id: workspace.GetId()})
			return err
		},
	} {
		s.Run(name, func() {
			err := call()
			s.Require().Error(err)
			s.Equal(connect.CodePermissionDenied, connect.CodeOf(err), err.Error())
		})
	}

	// Outside the boundary the admin's authority is intact.
	_, err := srv.GetPartition(ctx, &tenancyv1.GetPartitionRequest{Id: stawiCVPartitionID})
	s.Require().NoError(err)
	_, err = srv.UpdatePartition(ctx, &tenancyv1.UpdatePartitionRequest{Id: stray.GetID(), Name: "tidied"})
	s.Require().NoError(err, "a top-level partition outside the boundary is the tenant root's")

	// service_ats still manages the workspace.
	s.Require().Eventually(func() bool {
		return s.allowed(authz.NamespaceTenancy, stawiCVTenantID, workspace.GetId(), authz.PermissionPartitionManage)
	}, 30*time.Second, 200*time.Millisecond)
	_, err = srv.RemovePartition(s.atsCtx(), &tenancyv1.RemovePartitionRequest{Id: workspace.GetId()})
	s.Require().NoError(err)
}
