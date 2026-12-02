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

package business

import (
	"testing"

	commonv1 "buf.build/gen/go/antinvestor/common/protocolbuffers/go/common/v1"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/authz"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/models"
	"github.com/pitabwire/frame/v3/data"
	"github.com/stretchr/testify/require"
)

func TestCollectServiceBotProfilesUsesProfileIDNotClientID(t *testing.T) {
	t.Parallel()

	accounts := []*models.ServiceAccount{
		{ClientID: "service-authentication", ProfileID: "d75qclkpf2t1uum8ij40"},
		{ClientID: "service-profile", ProfileID: "d75qclkpf2t1uum8ij4g"},
		{ClientID: "orphan-client-only"}, // no profile → skipped
		nil,
	}
	profiles, paths := collectServiceBotProfilesAndPaths(accounts, nil)

	require.Contains(t, profiles, "d75qclkpf2t1uum8ij40")
	require.Contains(t, profiles, "d75qclkpf2t1uum8ij4g")
	require.NotContains(t, profiles, "service-authentication")
	require.NotContains(t, profiles, "service-profile")
	require.NotContains(t, profiles, "orphan-client-only")
	require.Contains(t, paths, authz.RootTenantID+"/"+authz.RootPartitionID)
}

// A removed account (STATE_DELETED, awaiting reconciliation) gets no Plane-1
// access written back: its removal withdraws it.
func TestCollectServiceBotProfilesSkipsRemovedAccounts(t *testing.T) {
	t.Parallel()

	accounts := []*models.ServiceAccount{
		{
			ClientID: "service-payment", ProfileID: "live-profile",
			BaseModel: data.BaseModel{TenantID: "t1", PartitionID: "p1"},
		},
		{
			ClientID: "service-payment-stripe", ProfileID: "removed-profile",
			BaseModel: data.BaseModel{TenantID: "t2", PartitionID: "p2"},
			State:     int32(commonv1.STATE_DELETED),
		},
	}
	profiles, paths := collectServiceBotProfilesAndPaths(accounts, nil)

	require.Contains(t, profiles, "live-profile")
	require.NotContains(t, profiles, "removed-profile")
	require.Contains(t, paths, "t1/p1")
	require.NotContains(t, paths, "t2/p2")
}

func TestServiceBotAccessTupleShapes(t *testing.T) {
	t.Parallel()

	// Keto subject is always the bot profile_id.
	saProfile := "d75qclkpf2t1uum8ij40"
	rootPath := authz.RootTenantID + "/" + authz.RootPartitionID
	childPath := "d7gi6lkpf2t67dlsqre0/d7gi6lkpf2t67dlsqreg"

	t1 := authz.BuildServiceAccessTuple(rootPath, saProfile)
	require.Equal(t, authz.NamespaceTenancyAccess, t1.Object.Namespace)
	require.Equal(t, rootPath, t1.Object.ID)
	require.Equal(t, authz.RoleService, t1.Relation)
	require.Equal(t, authz.NamespaceProfile, t1.Subject.Namespace)
	require.Equal(t, saProfile, t1.Subject.ID)

	t2 := authz.BuildServicePartitionInheritanceTuple(rootPath, childPath)
	require.Equal(t, authz.NamespaceTenancyAccess, t2.Object.Namespace)
	require.Equal(t, childPath, t2.Object.ID)
	require.Equal(t, authz.RoleService, t2.Relation)
	require.Equal(t, authz.NamespaceTenancyAccess, t2.Subject.Namespace)
	require.Equal(t, rootPath, t2.Subject.ID)
	require.Equal(t, authz.RoleService, t2.Subject.Relation)
}
