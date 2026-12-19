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
	"context"
	"encoding/json"
	"os"
	"slices"

	"github.com/pitabwire/util"
)

// serviceProfileV15810 is what service-profile v1.58.10 registered, sorted
// the way registration stores it.
var serviceProfileV15810 = struct {
	permissions []string
	bindings    map[string][]string
}{
	permissions: []string{
		"account_resolve", "address_manage", "contact_manage", "profile_create", "profile_merge",
		"profile_update", "profile_view", "relationship_manage", "relationship_view", "roster_manage", "roster_view",
	},
	bindings: map[string][]string{
		"owner": {"address_manage", "contact_manage", "profile_create", "profile_merge", "profile_update",
			"profile_view", "relationship_manage", "relationship_view", "roster_manage", "roster_view"},
		"admin": {"address_manage", "contact_manage", "profile_create", "profile_merge", "profile_update",
			"profile_view", "relationship_manage", "relationship_view", "roster_manage", "roster_view"},
		"operator": {"contact_manage", "profile_update", "profile_view", "relationship_view", "roster_manage", "roster_view"},
		"viewer":   {"profile_view", "relationship_view", "roster_view"},
		"member":   {"address_manage", "contact_manage", "profile_update", "profile_view", "relationship_view", "roster_view"},
		"service": {"account_resolve", "address_manage", "contact_manage", "profile_create", "profile_merge",
			"profile_update", "profile_view", "relationship_manage", "relationship_view", "roster_manage", "roster_view"},
	},
}

// serviceProfileV15811Bindings is what service-profile v1.58.11 registers:
// no member binding, and no human role changes another person's profile.
var serviceProfileV15811Bindings = map[string][]string{
	"owner":    {"profile_create", "profile_view", "relationship_manage", "relationship_view", "roster_manage", "roster_view"},
	"admin":    {"profile_create", "profile_view", "relationship_manage", "relationship_view", "roster_manage", "roster_view"},
	"operator": {"relationship_view", "roster_manage", "roster_view"},
	"viewer":   {"relationship_view", "roster_view"},
	"service": {"account_resolve", "address_manage", "contact_manage", "profile_create", "profile_merge",
		"profile_update", "profile_view", "relationship_manage", "relationship_view", "roster_manage", "roster_view"},
}

// 20261219_03 narrows the v1.58.10 service_profile registration to the
// v1.58.11 manifest so the additive-only registration accepts v1.58.11:
// every stored role is one the manifest binds, holding only permissions the
// manifest binds to it. A re-run changes nothing.
func (s *BusinessTestSuite) TestServiceProfileHumanRoleBindingsMigration() {
	ctx := s.SuiteCtx
	sqlFile, err := os.ReadFile("../../migrations/0001/20261219_03_service_profile_human_role_bindings.sql")
	s.Require().NoError(err)

	permissions, err := json.Marshal(map[string][]string{"values": serviceProfileV15810.permissions})
	s.Require().NoError(err)
	bindings, err := json.Marshal(serviceProfileV15810.bindings)
	s.Require().NoError(err)

	conn := s.adminConn()
	tx, err := conn.Begin(ctx)
	s.Require().NoError(err)
	defer func() { _ = tx.Rollback(context.Background()) }()

	_, err = tx.Exec(ctx, `DELETE FROM service_namespaces WHERE namespace = 'service_profile'`)
	s.Require().NoError(err)
	_, err = tx.Exec(ctx, `INSERT INTO service_namespaces
		(id, created_at, modified_at, version, tenant_id, partition_id, namespace,
		 owner_service_account_id, domain, permissions, role_bindings, registered_at,
		 generation, reconciled_generation)
		VALUES ($1, NOW(), NOW(), 1, '', '', 'service_profile', 'service-profile-sa', 'platform',
		        $2, $3, NOW(), 7, 7)`,
		util.IDString(), permissions, bindings)
	s.Require().NoError(err)

	read := func() (map[string][]string, []string, int64) {
		var rawBindings, rawPermissions []byte
		var generation int64
		s.Require().NoError(tx.QueryRow(ctx, `SELECT role_bindings, permissions, generation
			FROM service_namespaces WHERE namespace = 'service_profile'`).
			Scan(&rawBindings, &rawPermissions, &generation))
		stored := map[string][]string{}
		s.Require().NoError(json.Unmarshal(rawBindings, &stored))
		for role := range stored {
			slices.Sort(stored[role])
		}
		values := map[string][]string{}
		s.Require().NoError(json.Unmarshal(rawPermissions, &values))
		return stored, values["values"], generation
	}

	_, err = tx.Exec(ctx, string(sqlFile))
	s.Require().NoError(err)
	stored, storedPermissions, generation := read()
	s.Equal(serviceProfileV15811Bindings, stored,
		"the stored bindings must equal the v1.58.11 manifest so registration finds no removal")
	s.NotContains(stored, "member", "the member binding is removed, not left empty")
	s.Equal(serviceProfileV15810.permissions, storedPermissions, "declared permissions are untouched")
	s.Equal(int64(8), generation, "the narrowing bumps the generation so the next registration reconciles")

	_, err = tx.Exec(ctx, string(sqlFile))
	s.Require().NoError(err)
	stored, _, generation = read()
	s.Equal(serviceProfileV15811Bindings, stored)
	s.Equal(int64(8), generation, "a re-run is a no-op")
}
