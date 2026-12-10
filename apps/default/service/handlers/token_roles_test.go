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

	"github.com/antinvestor/service-authentication/apps/default/service/handlers"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/authz"
	"github.com/stretchr/testify/require"
)

// Stored partition role names (and a partition's default_role) never put a
// reserved role into a token: internal comes only from the root owner/admin
// rule.
func TestUserTokenRoles(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name        string
		tenantID    string
		partitionID string
		defaultRole string
		stored      []string
		want        []string
	}{
		{
			name: "stored internal is dropped", tenantID: "t1", partitionID: "p1",
			stored: []string{"internal", "member"}, want: []string{"user", "member"},
		},
		{
			name: "case and space variants are dropped", tenantID: "t1", partitionID: "p1",
			stored: []string{"Internal", " system ", "SERVICE", "external", "system_internal", "admin"},
			want:   []string{"user", "admin"},
		},
		{
			name: "reserved default role falls back to user", tenantID: "t1", partitionID: "p1",
			defaultRole: "Internal", stored: []string{"member"}, want: []string{"user", "member"},
		},
		{
			name: "custom default role is kept", tenantID: "t1", partitionID: "p1",
			defaultRole: "guest", stored: []string{"member", "member"}, want: []string{"guest", "member"},
		},
		{
			name: "root owner gets internal", tenantID: authz.RootTenantID, partitionID: authz.RootPartitionID,
			stored: []string{"owner"}, want: []string{"user", "owner", "internal"},
		},
		{
			name: "root admin with a stored internal gets it once", tenantID: authz.RootTenantID,
			partitionID: authz.RootPartitionID, stored: []string{"Internal", "admin"},
			want: []string{"user", "admin", "internal"},
		},
		{
			name: "root member with a stored internal gets none", tenantID: authz.RootTenantID,
			partitionID: authz.RootPartitionID, stored: []string{"internal", "member"},
			want: []string{"user", "member"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			roles := handlers.TokenRoleNames(tc.defaultRole, tc.stored)
			require.Equal(t, tc.want, handlers.UserTokenRoles(tc.tenantID, tc.partitionID, roles))
		})
	}
}

// A service account's consent roles carry no reserved stored name either.
func TestTokenRoleNames_DropsReservedNames(t *testing.T) {
	t.Parallel()

	require.Equal(t, []string{"user"}, handlers.TokenRoleNames("", []string{"internal", "service", ""}))
}
