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

package authz_test

import (
	"testing"

	"github.com/antinvestor/service-authentication/apps/tenancy/service/authz"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/models"
	"github.com/pitabwire/frame/v3/data"
	"github.com/stretchr/testify/require"
)

// Role names that grant platform privilege are reserved in any case and
// with surrounding space: Frame matches internal case-insensitively and may
// trim the roles claim.
func TestIsReservedRoleName(t *testing.T) {
	t.Parallel()

	reserved := []string{
		"internal", "Internal", "INTERNAL", " internal ", "external", "External",
		"service", " Service", "system", "System ", "system_internal", "system_external",
		"SYSTEM_INT", "system_ext",
	}
	for _, name := range reserved {
		require.True(t, authz.IsReservedRoleName(name), "%q is reserved", name)
	}
	allowed := []string{"owner", "admin", "member", "moderator", "reviewer", "user", "systems", "internals", "servicedesk", ""}
	for _, name := range allowed {
		require.False(t, authz.IsReservedRoleName(name), "%q is not reserved", name)
	}
}

// A namespace that binds a reserved name never makes it assignable.
func TestAssignableRoles_SkipReservedNames(t *testing.T) {
	t.Parallel()

	roles := authz.AssignableRoles([]*models.ServiceNamespace{{
		Namespace: "service_x",
		RoleBindings: data.JSONMap{
			"internal": []string{"x"}, "System": []string{"x"}, "service": []string{"x"}, "reviewer": []string{"x"},
		},
	}})
	require.Equal(t, []string{"admin", "member", "owner", "reviewer"}, roles)
}
