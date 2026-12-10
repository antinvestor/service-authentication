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
	"testing"

	"github.com/antinvestor/service-authentication/apps/tenancy/service/authz"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/business"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/models"
	"github.com/pitabwire/frame/v3/data"
	"github.com/pitabwire/frame/v3/security"
	"github.com/stretchr/testify/require"
)

func TestDiffRoles(t *testing.T) {
	cases := []struct {
		name         string
		held         []string
		desired      []string
		add, remove  []string
		ownerChanged bool
	}{
		{name: "same set", held: []string{"admin"}, desired: []string{"admin"}},
		{name: "add only", held: nil, desired: []string{"member"}, add: []string{"member"}},
		{name: "replace", held: []string{"member"}, desired: []string{"admin"}, add: []string{"admin"}, remove: []string{"member"}},
		{name: "grant owner", held: []string{"admin"}, desired: []string{"admin", "owner"}, add: []string{"owner"}, ownerChanged: true},
		{name: "revoke owner", held: []string{"owner", "member"}, desired: []string{"member"}, remove: []string{"owner"}, ownerChanged: true},
		{name: "duplicate held rows removed once", held: []string{"member", "member"}, desired: []string{"admin"},
			add: []string{"admin"}, remove: []string{"member"}},
		{name: "keep owner", held: []string{"owner"}, desired: []string{"owner", "member"}, add: []string{"member"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			change := business.DiffRoles(tc.held, tc.desired)
			require.Equal(t, tc.add, change.Add)
			require.Equal(t, tc.remove, change.Remove)
			require.Equal(t, tc.ownerChanged, change.OwnerChanged())
		})
	}
}

func TestAssignableRoleNames(t *testing.T) {
	namespaces := []*models.ServiceNamespace{
		{Namespace: "service_profile", RoleBindings: data.JSONMap{"owner": []string{"x"}, "service": []string{"x"}}},
		{Namespace: "service_opportunities", RoleBindings: data.JSONMap{"moderator": []string{"y"}, "operator": []string{"y"}}},
		{Namespace: "service_empty"},
	}
	require.Equal(t, []string{"admin", "member", "moderator", "operator", "owner"}, business.AssignableRoleNames(namespaces))
	require.Equal(t, []string{"admin", "member", "owner"}, business.AssignableRoleNames(nil))
}

func TestRemovedRoleTuples(t *testing.T) {
	namespaces := []*models.ServiceNamespace{
		{Namespace: "service_profile", RoleBindings: data.JSONMap{"admin": []string{"x"}, "member": []string{"x"}}},
	}
	access := func(partitionID string) *models.Access {
		return &models.Access{ProfileID: "p1", BaseModel: data.BaseModel{TenantID: "t1", PartitionID: partitionID}}
	}
	tuple := func(namespace, object, relation string) security.RelationTuple {
		return security.RelationTuple{
			Object:   security.ObjectRef{Namespace: namespace, ID: object},
			Relation: relation,
			Subject:  security.SubjectRef{Namespace: authz.NamespaceProfile, ID: "p1"},
		}
	}
	rootObject := "t1/" + authz.RootPartitionID
	cases := []struct {
		name    string
		access  *models.Access
		removed []string
		kept    []string
		want    []security.RelationTuple
	}{
		{
			name: "member role keeps the data-access tuple", access: access("part1"), removed: []string{"member"},
			want: []security.RelationTuple{tuple("service_profile", "t1/part1", "member")},
		},
		{
			name: "admin role", access: access("part1"), removed: []string{"admin"}, kept: []string{"member"},
			want: []security.RelationTuple{
				tuple("service_profile", "t1/part1", "admin"),
				tuple(authz.NamespaceTenancyAccess, "t1/part1", "admin"),
			},
		},
		{
			name: "root owner keeping admin keeps the service tuple", access: access(authz.RootPartitionID),
			removed: []string{"owner"}, kept: []string{"admin"},
			want: []security.RelationTuple{tuple(authz.NamespaceTenancyAccess, rootObject, "owner")},
		},
		{
			name: "root owner losing all privilege loses the service tuple", access: access(authz.RootPartitionID),
			removed: []string{"owner"}, kept: []string{"member"},
			want: []security.RelationTuple{
				tuple(authz.NamespaceTenancyAccess, rootObject, "owner"),
				tuple(authz.NamespaceTenancyAccess, rootObject, "service"),
			},
		},
	}
	cases = append(cases, struct {
		name    string
		access  *models.Access
		removed []string
		kept    []string
		want    []security.RelationTuple
	}{
		// A row whose partition role was deleted has no name: deleting an
		// empty relation would wipe every relation of the object in Keto.
		name: "unnamed role yields no tuple", access: access("part1"), removed: []string{""}, kept: []string{"member"},
	})
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.want, business.RemovedRoleTuples(tc.access, tc.removed, tc.kept, namespaces))
		})
	}
}
