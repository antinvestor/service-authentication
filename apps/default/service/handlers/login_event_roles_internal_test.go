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

package handlers

import (
	"testing"

	"github.com/antinvestor/service-authentication/apps/default/service/models"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/authz"
	"github.com/pitabwire/frame/v3/data"
	"github.com/stretchr/testify/require"
)

// The roles a login event stored (the token hook's fallback on refresh) are
// recomputed: a reserved name stored before the fix never reaches a token,
// and internal comes back only for root owners and admins.
func TestLoginEventRoles_DropsReservedNames(t *testing.T) {
	t.Parallel()

	event := func(tenantID, partitionID string, roles any) *models.LoginEvent {
		ev := &models.LoginEvent{Properties: data.JSONMap{"roles": roles}}
		ev.TenantID, ev.PartitionID = tenantID, partitionID
		return ev
	}
	cases := []struct {
		name  string
		event *models.LoginEvent
		want  []string
	}{
		{"stored internal on a tenant partition", event("t1", "p1", []any{"user", "Internal", "admin"}), []string{"user", "admin"}},
		{"stored service and system", event("t1", "p1", []string{"user", " service", "system_internal"}), []string{"user"}},
		{"root owner keeps internal", event(authz.RootTenantID, authz.RootPartitionID, []any{"user", "owner", "internal"}),
			[]string{"user", "owner", "internal"}},
		{"root member loses a stored internal", event(authz.RootTenantID, authz.RootPartitionID, []any{"user", "member", "internal"}),
			[]string{"user", "member"}},
		{"only reserved names falls back", event("t1", "p1", []any{"internal"}), nil},
		{"no roles", &models.LoginEvent{}, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			require.Equal(t, tc.want, loginEventRoles(tc.event))
		})
	}
}
