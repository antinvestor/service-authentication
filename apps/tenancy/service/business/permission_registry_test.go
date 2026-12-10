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
	"strings"
	"testing"

	"github.com/antinvestor/service-authentication/apps/tenancy/service/models"
	"github.com/stretchr/testify/require"
)

func TestServiceAccountOwnsNamespace(t *testing.T) {
	t.Parallel()

	require.True(t, serviceAccountOwnsNamespace(&models.ServiceAccount{
		Name:     "service_profile",
		ClientID: "service-profile",
	}, "service_profile"))
	require.True(t, serviceAccountOwnsNamespace(&models.ServiceAccount{
		Name:     "other",
		ClientID: "service-profile",
	}, "service_profile"), "client_id hyphen form must match underscore namespace")
	require.False(t, serviceAccountOwnsNamespace(&models.ServiceAccount{
		Name:     "service_payment",
		ClientID: "service-payment",
	}, "service_profile"))
	require.False(t, serviceAccountOwnsNamespace(nil, "service_profile"))
}

func TestNormalizePermissionManifest(t *testing.T) {
	t.Parallel()

	valid, err := normalizePermissionManifest(PermissionManifest{
		Namespace:   " service_records ",
		Permissions: []string{"record_view", "record_manage", "record_view"},
		RoleBindings: map[string][]string{
			"service": {"record_view", "record_manage"},
		},
	})
	require.NoError(t, err)
	require.Equal(t, "service_records", valid.Namespace)
	require.Equal(t, "platform", valid.Domain)
	require.Equal(t, []string{"record_manage", "record_view"}, valid.Permissions)
	require.Equal(t, []string{"record_manage", "record_view"}, valid.RoleBindings["service"])

	tests := []struct {
		name     string
		manifest PermissionManifest
	}{
		{
			name:     "invalid namespace",
			manifest: PermissionManifest{Namespace: "Records", Permissions: []string{"record_view"}},
		},
		{
			name:     "wildcard permission",
			manifest: PermissionManifest{Namespace: "service_records", Permissions: []string{"*"}},
		},
		{
			name:     "empty permissions",
			manifest: PermissionManifest{Namespace: "service_records"},
		},
		{
			name: "uppercase role",
			manifest: PermissionManifest{
				Namespace: "service_records", Permissions: []string{"record_view"},
				RoleBindings: map[string][]string{"Superuser": {"record_view"}},
			},
		},
		{
			name: "dashed role",
			manifest: PermissionManifest{
				Namespace: "service_records", Permissions: []string{"record_view"},
				RoleBindings: map[string][]string{"has-dash": {"record_view"}},
			},
		},
		{
			name: "empty role",
			manifest: PermissionManifest{
				Namespace: "service_records", Permissions: []string{"record_view"},
				RoleBindings: map[string][]string{"": {"record_view"}},
			},
		},
		{
			name: "one-letter role",
			manifest: PermissionManifest{
				Namespace: "service_records", Permissions: []string{"record_view"},
				RoleBindings: map[string][]string{"r": {"record_view"}},
			},
		},
		{
			name: "leading digit role",
			manifest: PermissionManifest{
				Namespace: "service_records", Permissions: []string{"record_view"},
				RoleBindings: map[string][]string{"9role": {"record_view"}},
			},
		},
		{
			name: "too long role",
			manifest: PermissionManifest{
				Namespace: "service_records", Permissions: []string{"record_view"},
				RoleBindings: map[string][]string{"raaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa": {"record_view"}},
			},
		},
		{
			name: "reserved internal role",
			manifest: PermissionManifest{
				Namespace: "service_records", Permissions: []string{"record_view"},
				RoleBindings: map[string][]string{"internal": {"record_view"}},
			},
		},
		{
			name: "reserved external role",
			manifest: PermissionManifest{
				Namespace: "service_records", Permissions: []string{"record_view"},
				RoleBindings: map[string][]string{"external": {"record_view"}},
			},
		},
		{
			name: "reserved system role",
			manifest: PermissionManifest{
				Namespace: "service_records", Permissions: []string{"record_view"},
				RoleBindings: map[string][]string{"system": {"record_view"}},
			},
		},
		{
			name: "undeclared role permission",
			manifest: PermissionManifest{
				Namespace: "service_records", Permissions: []string{"record_view"},
				RoleBindings: map[string][]string{"service": {"record_manage"}},
			},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			_, testErr := normalizePermissionManifest(test.manifest)
			require.ErrorIs(t, testErr, ErrInvalidPermissionManifest)
		})
	}
}

// A service declares its own roles: any well-formed name except the
// platform-reserved ones registers, with no tenancy release.
func TestNormalizePermissionManifest_AcceptsServiceDeclaredRoles(t *testing.T) {
	t.Parallel()

	for _, role := range []string{
		"owner", "admin", "operator", "viewer", "moderator", "member", "service", "reviewer", "r2", "a" + strings.Repeat("b", 62),
	} {
		t.Run(role, func(t *testing.T) {
			t.Parallel()
			got, err := normalizePermissionManifest(PermissionManifest{
				Namespace:    "service_records",
				Permissions:  []string{"record_review", "record_view"},
				RoleBindings: map[string][]string{" " + role + " ": {"record_review"}},
			})
			require.NoError(t, err)
			require.Equal(t, []string{"record_review"}, got.RoleBindings[role])
		})
	}
}
