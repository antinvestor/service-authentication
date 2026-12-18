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
	"github.com/antinvestor/service-authentication/apps/tenancy/service/authz"
	"github.com/pitabwire/frame/v3/security"
)

// TestDaymarkPublicClients checks the Daymark mobile app's two public PKCE
// clients: production and development, each in its own partition under the
// platform root. Both sign in through org.stawi.daymark://sso/redirect (and
// the FedCM callback every user-facing client carries), take no secret, and
// receive the two audiences the app calls: the profile service and Daymark's
// own, which no other client may have because that audience is all the Daymark
// service checks. Re-running the migrations inserts nothing.
func (s *BusinessTestSuite) TestDaymarkPublicClients() {
	ctx := security.SkipTenancyChecksOnClaims(s.SuiteCtx)
	deps := s.SuiteDeps

	audiences := []string{"https://api.stawi.org/daymark", "https://api.stawi.org/profile"}
	cases := []struct {
		migration, clientID, tenant, partition, name, environment string
	}{
		{
			migration: "20261217_partition_daymark.sql", clientID: "dchut14pf2t1tsu24sr0",
			tenant: "dchut14pf2t1tsu24so0", partition: "dchut14pf2t1tsu24sog",
			name: "Daymark", environment: "production",
		},
		{
			migration: "20261217_partition_daymark_development.sql", clientID: "dchut1spf2t1vemum170",
			tenant: "dchut1spf2t1vemum140", partition: "dchut1spf2t1vemum14g",
			name: "Daymark Development", environment: "staging",
		},
	}

	for _, tc := range cases {
		client, err := deps.ClientRepo.GetByClientID(ctx, tc.clientID)
		s.Require().NoError(err, tc.name)
		s.Equal(tc.name, client.Name)
		s.Equal("public", client.Type)
		s.Equal("none", client.TokenEndpointAuthMethod)
		s.Empty(client.ClientSecret)
		s.Empty(client.ServiceAccountID)
		s.Equal(tc.tenant, client.TenantID)
		s.Equal(tc.partition, client.PartitionID)
		s.ElementsMatch(
			[]any{"org.stawi.daymark://sso/redirect", "https://accounts.stawi.org/_internal/fedcm-callback"},
			client.RedirectURIs["uris"], tc.name)
		s.ElementsMatch(audiences, s.clientAudiences(ctx, tc.clientID), tc.name)

		partition, err := deps.PartitionRepo.GetByID(ctx, tc.partition)
		s.Require().NoError(err, tc.name)
		s.Equal(authz.RootPartitionID, partition.ParentID, tc.name)
		s.Equal(tc.tenant, partition.TenantID, tc.name)

		tenant, err := deps.TenantRepo.GetByID(ctx, tc.tenant)
		s.Require().NoError(err, tc.name)
		s.Equal(tc.environment, tenant.Environment, tc.name)
	}

	s.runMigrations(ctx, []string{
		cases[0].migration, cases[1].migration, "20261218_01_daymark_service_audience.sql",
	})
	for _, tc := range cases {
		s.ElementsMatch(audiences, s.clientAudiences(ctx, tc.clientID),
			"re-running the migrations must not add audiences")
	}
}
