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
	"testing"

	"buf.build/gen/go/antinvestor/tenancy/connectrpc/go/v2/tenancy/v1/tenancyv1connect"
	tenancyv1 "buf.build/gen/go/antinvestor/tenancy/protocolbuffers/go/tenancy/v1"
	"github.com/antinvestor/common/v3/permissions"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/handlers"
	"github.com/stretchr/testify/require"
)

// The interceptor would check partition RPCs on the caller's own path; they
// are authorised on their target instead, and every other RPC keeps its
// interceptor check.
func TestFunctionAccessProcedures_LeavesPartitionRPCsToTargetChecks(t *testing.T) {
	all := permissions.BuildProcedureMap(
		tenancyv1.File_tenancy_v1_tenancy_proto.Services().ByName("TenancyService"))
	filtered := handlers.FunctionAccessProcedures(all)

	targetChecked := []string{
		tenancyv1connect.TenancyServiceCreatePartitionProcedure,
		tenancyv1connect.TenancyServiceUpdatePartitionProcedure,
		tenancyv1connect.TenancyServiceRemovePartitionProcedure,
		tenancyv1connect.TenancyServiceCreatePartitionRoleProcedure,
		tenancyv1connect.TenancyServiceListPartitionRoleProcedure,
		tenancyv1connect.TenancyServiceUpdatePartitionRoleProcedure,
		tenancyv1connect.TenancyServiceRemovePartitionRoleProcedure,
		tenancyv1connect.TenancyServiceCheckPartitionSetupProcedure,
		tenancyv1connect.TenancyServiceCreateAccessProcedure,
		tenancyv1connect.TenancyServiceGetAccessProcedure,
		tenancyv1connect.TenancyServiceListAccessProcedure,
		tenancyv1connect.TenancyServiceRemoveAccessProcedure,
		tenancyv1connect.TenancyServiceCreateAccessRoleProcedure,
		tenancyv1connect.TenancyServiceListAccessRoleProcedure,
		tenancyv1connect.TenancyServiceRemoveAccessRoleProcedure,
		tenancyv1connect.TenancyServiceInviteMemberProcedure,
		tenancyv1connect.TenancyServiceSetAccessRolesProcedure,
	}
	for _, procedure := range targetChecked {
		require.Contains(t, all, procedure, "the proto annotates %s", procedure)
		require.NotContains(t, filtered, procedure)
	}
	require.Len(t, filtered, len(all)-len(targetChecked))
	for _, procedure := range []string{
		tenancyv1connect.TenancyServiceCreateTenantProcedure,
		tenancyv1connect.TenancyServiceGetPartitionProcedure,
		tenancyv1connect.TenancyServiceListPartitionProcedure,
	} {
		require.Equal(t, all[procedure], filtered[procedure])
	}
	require.Contains(t, all, tenancyv1connect.TenancyServiceCreatePartitionProcedure, "input is not modified")
}
