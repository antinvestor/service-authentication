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
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/antinvestor/service-authentication/apps/tenancy/service/authz"
	"github.com/stretchr/testify/require"
)

const bindingMigration = "../../migrations/0001/20261129_02_platform_bot_profile_bindings.sql"

// botProfileType is service-profile's BOT profile_type_id.
const botProfileType = "bjt4h376abi8cg3kgr80"

var quotedID = regexp.MustCompile(`'([0-9a-z_]{3,40})'`)

func sortedUnique(ids []string) []string {
	ids = slices.Clone(ids)
	slices.Sort(ids)
	return slices.Compact(ids)
}

// The root binding migration must seed exactly the platform bot list.
func TestPlatformBotProfiles_MatchBindingMigration(t *testing.T) {
	sql, err := os.ReadFile(bindingMigration)
	require.NoError(t, err)
	body := string(sql)
	values := body[strings.Index(body, "FROM (VALUES"):strings.Index(body, ") AS bot(id)")]

	var seeded []string
	for _, match := range quotedID.FindAllStringSubmatch(values, -1) {
		seeded = append(seeded, match[1])
	}
	require.Equal(t, sortedUnique(authz.PlatformBotProfileIDs()), sortedUnique(seeded))
	require.Len(t, seeded, len(authz.PlatformBotProfileIDs()), "no duplicates")
	require.Contains(t, body, "'"+authz.RootTenantID+"', '"+authz.RootPartitionID+"'")
}

// Every BOT profile service-profile's migrations create must be reserved.
// Set SERVICE_PROFILE_MIGRATIONS_DIR to a checkout's
// apps/default/migrations/0001 to run this.
func TestPlatformBotProfiles_CoverServiceProfileBootstrapBots(t *testing.T) {
	dir := os.Getenv("SERVICE_PROFILE_MIGRATIONS_DIR")
	if dir == "" {
		t.Skip("SERVICE_PROFILE_MIGRATIONS_DIR not set")
	}
	files, err := filepath.Glob(filepath.Join(dir, "*.sql"))
	require.NoError(t, err)
	require.NotEmpty(t, files)

	// A bot row is a parenthesised tuple: ('<id>', ..., 'bjt4h376abi8cg3kgr80', ...
	row := regexp.MustCompile(`\(\s*'([0-9a-z_]{3,40})'\s*,[^']*'` + botProfileType + `'`)
	var bots []string
	for _, file := range files {
		sql, readErr := os.ReadFile(file)
		require.NoError(t, readErr)
		for _, match := range row.FindAllStringSubmatch(string(sql), -1) {
			bots = append(bots, match[1])
		}
	}
	require.NotEmpty(t, bots)
	for _, bot := range sortedUnique(bots) {
		require.True(t, authz.IsPlatformBotProfile(bot), "bootstrap bot %s is not reserved for root", bot)
	}
}
