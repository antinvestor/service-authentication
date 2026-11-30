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

package models_test

import (
	"testing"

	"github.com/antinvestor/service-authentication/apps/tenancy/service/models"
	"github.com/stretchr/testify/require"
)

// Grants the v2 API cannot express must survive an API policy replacement.
func TestServiceAccountAuthorizationGrant_PlatformManaged(t *testing.T) {
	for name, tc := range map[string]struct {
		grant models.ServiceAccountAuthorizationGrant
		want  bool
	}{
		"home partition_only": {models.ServiceAccountAuthorizationGrant{Scope: models.AuthorizationScopePartitionOnly}, false},
		"home partition_tree": {models.ServiceAccountAuthorizationGrant{Scope: models.AuthorizationScopePartitionTree}, false},
		"targeted partition_tree": {models.ServiceAccountAuthorizationGrant{
			Scope: models.AuthorizationScopePartitionTree, TargetPartitionID: "p"}, true},
		"home partition_descendants": {models.ServiceAccountAuthorizationGrant{
			Scope: models.AuthorizationScopePartitionDescendants}, true},
	} {
		t.Run(name, func(t *testing.T) {
			require.Equal(t, tc.want, tc.grant.PlatformManaged())
		})
	}
}
