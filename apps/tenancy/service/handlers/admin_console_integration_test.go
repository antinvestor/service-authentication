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

	commonv1 "buf.build/gen/go/antinvestor/common/protocolbuffers/go/common/v1"
	tenancyv1 "buf.build/gen/go/antinvestor/tenancy/protocolbuffers/go/tenancy/v1"
	"connectrpc.com/connect/v2"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/authz"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/models"
	"github.com/antinvestor/service-authentication/apps/tenancy/tests"
	"github.com/pitabwire/frame/v3/data"
	"github.com/pitabwire/frame/v3/security"
	"github.com/pitabwire/util"
	"github.com/stretchr/testify/suite"
	"google.golang.org/protobuf/types/known/structpb"
)

// AdminConsoleTestSuite runs the admin console RPCs against real Postgres and
// Keto.
type AdminConsoleTestSuite struct {
	tests.BaseTestSuite
}

func TestAdminConsoleTestSuite(t *testing.T) {
	suite.Run(t, new(AdminConsoleTestSuite))
}

func (s *AdminConsoleTestSuite) SetupSuite() {
	s.BaseTestSuite.SetupSuite()
	s.CreateSuiteService()
}

const (
	consoleView = "/admintest.v1.AdminTestService/GetSettings"
	consoleSave = "/admintest.v1.AdminTestService/SaveSettings"
)

func (s *AdminConsoleTestSuite) partition() *models.Partition {
	ctx := security.SkipTenancyChecksOnClaims(s.SuiteCtx)
	tenant := &models.Tenant{Name: "Console"}
	s.Require().NoError(s.SuiteDeps.TenantRepo.Create(ctx, tenant))
	id := util.IDString()
	partition := &models.Partition{
		Name:      "Console partition",
		BaseModel: data.BaseModel{ID: id, TenantID: tenant.GetID(), PartitionID: id},
	}
	s.Require().NoError(s.SuiteDeps.PartitionRepo.Create(ctx, partition))
	return partition
}

func (s *AdminConsoleTestSuite) grant(ctx context.Context, namespace, tenantID, partitionID, profileID, relation string) {
	s.Require().NoError(s.SuiteSvc.SecurityManager().GetAuthorizer(ctx).WriteTuple(ctx, security.RelationTuple{
		Object:   security.ObjectRef{Namespace: namespace, ID: fmt.Sprintf("%s/%s", tenantID, partitionID)},
		Relation: relation,
		Subject:  security.SubjectRef{Namespace: security.NamespaceProfile, ID: profileID},
	}))
}

func (s *AdminConsoleTestSuite) TestListAdminManifests_ReturnsFilteredStructs() {
	ctx := security.SkipTenancyChecksOnClaims(s.SuiteCtx)
	_, _, err := s.SuiteDeps.Server.AdminManifestRepo.Upsert(ctx, &models.ServiceAdminManifest{
		Service: "service_admintest",
		Manifest: data.JSONMap{
			"schemaVersion": 1.0, "service": "service_admintest", "audiencePath": "/admintest",
			"wizards": []any{map[string]any{
				"id": "settings", "scope": "PARTITION", "check": map[string]any{"procedure": consoleView},
				"steps": []any{map[string]any{
					"id": "basics", "load": map[string]any{"procedure": consoleView},
					"save": map[string]any{"procedure": consoleSave},
				}},
			}},
		},
		Procedures:    data.JSONMap{consoleView: []any{"settings_view"}, consoleSave: []any{"settings_manage"}},
		SchemaVersion: 1,
		ContentHash:   util.RandomAlphaNumericString(64),
	})
	s.Require().NoError(err)
	partition := s.partition()

	adminID := util.IDString()
	s.grant(ctx, "service_admintest", partition.TenantID, partition.GetID(), adminID, "admin")
	adminCtx := s.WithAuthClaims(s.SuiteCtx, partition.TenantID, partition.GetID(), adminID)
	resp, err := s.SuiteDeps.Server.ListAdminManifests(adminCtx, &tenancyv1.ListAdminManifestsRequest{})
	s.Require().NoError(err)
	s.Require().Len(resp.GetManifests(), 1)
	manifest := resp.GetManifests()[0].AsMap()
	s.Equal("/admintest", manifest["audiencePath"])
	s.Len(manifest["wizards"], 1)

	memberID := util.IDString()
	s.grant(ctx, "service_admintest", partition.TenantID, partition.GetID(), memberID, "member")
	memberCtx := s.WithAuthClaims(s.SuiteCtx, partition.TenantID, partition.GetID(), memberID)
	resp, err = s.SuiteDeps.Server.ListAdminManifests(memberCtx, &tenancyv1.ListAdminManifestsRequest{})
	s.Require().NoError(err)
	s.Empty(resp.GetManifests(), "a member may not save the only step")

	_, err = s.SuiteDeps.Server.ListAdminManifests(adminCtx, &tenancyv1.ListAdminManifestsRequest{
		PartitionId: s.partition().GetID(),
	})
	s.Equal(connect.CodePermissionDenied, connect.CodeOf(err))
}

func (s *AdminConsoleTestSuite) TestCheckPartitionSetup_AuthorisedOnTargetPartition() {
	ctx := security.SkipTenancyChecksOnClaims(s.SuiteCtx)
	partition := s.partition()
	ownerID := util.IDString()
	s.grant(ctx, authz.NamespaceTenancy, partition.TenantID, partition.GetID(), ownerID, authz.RoleOwner)
	ownerCtx := s.WithAuthClaims(s.SuiteCtx, partition.TenantID, partition.GetID(), ownerID)

	resp, err := s.SuiteDeps.Server.CheckPartitionSetup(ownerCtx, &tenancyv1.CheckPartitionSetupRequest{
		PartitionId: partition.GetID(),
	})
	s.Require().NoError(err)
	s.Equal(commonv1.ProbeResult_INCOMPLETE, resp.GetResult().GetState())
	s.Contains(resp.GetResult().GetMessage(), "branding name")

	_, err = s.SuiteDeps.Server.CheckPartitionSetup(ownerCtx, &tenancyv1.CheckPartitionSetupRequest{
		PartitionId: s.partition().GetID(),
	})
	s.Equal(connect.CodePermissionDenied, connect.CodeOf(err))
}

func (s *AdminConsoleTestSuite) TestUpdatePartition_VersionIsCompareAndSet() {
	ctx := security.SkipTenancyChecksOnClaims(s.SuiteCtx)
	partition := s.partition()
	ownerID := util.IDString()
	s.grant(ctx, authz.NamespaceTenancy, partition.TenantID, partition.GetID(), ownerID, authz.RoleOwner)
	ownerCtx := s.WithAuthClaims(s.SuiteCtx, partition.TenantID, partition.GetID(), ownerID)

	got, err := s.SuiteDeps.Server.GetPartition(ownerCtx, &tenancyv1.GetPartitionRequest{Id: partition.GetID()})
	s.Require().NoError(err)
	version := got.GetData().GetVersion()
	s.Require().NotZero(version)

	props, err := structpb.NewStruct(map[string]any{"branding_name": "Acme"})
	s.Require().NoError(err)
	updated, err := s.SuiteDeps.Server.UpdatePartition(ownerCtx, &tenancyv1.UpdatePartitionRequest{
		Id: partition.GetID(), Properties: props, Version: version,
	})
	s.Require().NoError(err)
	s.Equal(version+1, updated.GetData().GetVersion())

	_, err = s.SuiteDeps.Server.UpdatePartition(ownerCtx, &tenancyv1.UpdatePartitionRequest{
		Id: partition.GetID(), Properties: props, Version: version,
	})
	s.Equal(connect.CodeAborted, connect.CodeOf(err), "a stale version is refused")

	_, err = s.SuiteDeps.Server.UpdatePartition(ownerCtx, &tenancyv1.UpdatePartitionRequest{
		Id: partition.GetID(), Properties: props,
	})
	s.Require().NoError(err, "version 0 skips the check")
}

// Only platform operators may name a partition other than their own, even
// when they hold permissions on it.
func (s *AdminConsoleTestSuite) TestOtherPartitionNeedsOperator() {
	ctx := security.SkipTenancyChecksOnClaims(s.SuiteCtx)
	own := s.partition()
	other := s.partition()
	ownerID := util.IDString()
	for _, partition := range []*models.Partition{own, other} {
		s.grant(ctx, authz.NamespaceTenancy, partition.TenantID, partition.GetID(), ownerID, authz.RoleOwner)
	}
	ownerCtx := s.WithAuthClaims(s.SuiteCtx, own.TenantID, own.GetID(), ownerID)

	_, err := s.SuiteDeps.Server.CheckPartitionSetup(ownerCtx, &tenancyv1.CheckPartitionSetupRequest{
		PartitionId: other.GetID(),
	})
	s.Equal(connect.CodePermissionDenied, connect.CodeOf(err), "CheckPartitionSetup on another partition")
	_, err = s.SuiteDeps.Server.ListAdminManifests(ownerCtx, &tenancyv1.ListAdminManifestsRequest{
		PartitionId: other.GetID(),
	})
	s.Equal(connect.CodePermissionDenied, connect.CodeOf(err), "ListAdminManifests on another partition")

	operatorID := util.IDString()
	s.grant(ctx, authz.NamespaceTenancy, authz.RootTenantID, authz.RootPartitionID, operatorID, authz.RoleOwner)
	operatorCtx := s.WithAuthClaimsAndRoles(s.SuiteCtx, authz.RootTenantID, authz.RootPartitionID, operatorID,
		[]string{security.ConstantSystemInternalRole})
	resp, err := s.SuiteDeps.Server.CheckPartitionSetup(operatorCtx, &tenancyv1.CheckPartitionSetupRequest{
		PartitionId: other.GetID(),
	})
	s.Require().NoError(err)
	s.Equal(commonv1.ProbeResult_INCOMPLETE, resp.GetResult().GetState())
	_, err = s.SuiteDeps.Server.ListAdminManifests(operatorCtx, &tenancyv1.ListAdminManifestsRequest{
		PartitionId: other.GetID(),
	})
	s.Require().NoError(err)
}
