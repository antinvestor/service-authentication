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

package business_test

import (
	commonv1 "buf.build/gen/go/antinvestor/common/protocolbuffers/go/common/v1"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/authz"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/business"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/models"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/repository"
	"github.com/pitabwire/frame/v3/data"
	"github.com/pitabwire/frame/v3/security"
	"github.com/pitabwire/util"
)

func (s *BusinessTestSuite) setupStatus(partitionID string) *commonv1.ProbeResult {
	ctx := s.WithAuthClaims(s.SuiteCtx, util.IDString(), util.IDString(), util.IDString())
	result, err := business.CheckPartitionSetup(ctx, business.PartitionSetupDeps{
		PartitionRepo:  s.SuiteDeps.PartitionRepo,
		AccessRoleRepo: s.SuiteDeps.AccessRoleRepo,
	}, partitionID)
	s.Require().NoError(err)
	return result
}

// grantPartitionRole gives a new profile an access with role on partition.
func (s *BusinessTestSuite) grantPartitionRole(partition *models.Partition, role string, state commonv1.STATE) {
	ctx := security.SkipTenancyChecksOnClaims(s.SuiteCtx)
	scope := data.BaseModel{TenantID: partition.TenantID, PartitionID: partition.GetID()}
	roles, err := s.SuiteDeps.PartitionRoleRepo.GetByPartitionAndNames(ctx, partition.GetID(), []string{role})
	s.Require().NoError(err)
	var partitionRole *models.PartitionRole
	if len(roles) > 0 {
		partitionRole = roles[0]
	} else {
		partitionRole = &models.PartitionRole{Name: role, BaseModel: scope}
		s.Require().NoError(s.SuiteDeps.PartitionRoleRepo.Create(ctx, partitionRole))
	}
	access := &models.Access{ProfileID: util.IDString(), State: int32(state), BaseModel: scope}
	s.Require().NoError(s.SuiteDeps.AccessRepo.Create(ctx, access))
	s.Require().NoError(s.SuiteDeps.AccessRoleRepo.Create(ctx, &models.AccessRole{
		AccessID: access.GetID(), PartitionRoleID: partitionRole.GetID(), BaseModel: scope,
	}))
}

func (s *BusinessTestSuite) TestCheckPartitionSetup_CompleteNeedsBrandingAndAnActiveOwner() {
	ctx := security.SkipTenancyChecksOnClaims(s.SuiteCtx)
	tenant := s.createTestTenant("Setup check")
	partition := s.createTestPartition(tenant.GetID())

	result := s.setupStatus(partition.GetID())
	s.Equal(commonv1.ProbeResult_INCOMPLETE, result.GetState())
	s.Contains(result.GetMessage(), "branding name")
	s.Contains(result.GetMessage(), "primary colour")
	s.Contains(result.GetMessage(), "owner")

	partition.Properties = data.JSONMap{"branding_name": "Acme", "branding_primary_colour": "#112233"}
	s.Require().NoError(repository.UpdateVersioned(ctx, s.SuiteDeps.PartitionRepo, partition, "properties"))
	s.grantPartitionRole(partition, authz.RoleAdmin, commonv1.STATE_ACTIVE)
	s.grantPartitionRole(partition, authz.RoleOwner, commonv1.STATE_INACTIVE)

	result = s.setupStatus(partition.GetID())
	s.Equal(commonv1.ProbeResult_INCOMPLETE, result.GetState(), "admins and inactive owners do not count")
	s.NotContains(result.GetMessage(), "branding")
	s.Contains(result.GetMessage(), "owner")

	s.grantPartitionRole(partition, authz.RoleOwner, commonv1.STATE_CREATED)
	result = s.setupStatus(partition.GetID())
	s.Equal(commonv1.ProbeResult_COMPLETE, result.GetState())
	s.Empty(result.GetMessage())
}

func (s *BusinessTestSuite) TestCheckPartitionSetup_InvalidColourIsIncomplete() {
	ctx := security.SkipTenancyChecksOnClaims(s.SuiteCtx)
	tenant := s.createTestTenant("Setup colour")
	partition := s.createTestPartition(tenant.GetID())
	partition.Properties = data.JSONMap{"branding_name": "Acme", "branding_primary_colour": "blue"}
	s.Require().NoError(repository.UpdateVersioned(ctx, s.SuiteDeps.PartitionRepo, partition, "properties"))
	s.grantPartitionRole(partition, authz.RoleOwner, commonv1.STATE_ACTIVE)

	result := s.setupStatus(partition.GetID())
	s.Equal(commonv1.ProbeResult_INCOMPLETE, result.GetState())
	s.Contains(result.GetMessage(), "primary colour")
}
