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
	"slices"

	"github.com/jackc/pgx/v5"
	"github.com/pitabwire/frame/v3/security"
)

const (
	trustageBillingAudienceMigration = "20261204_03_trustage_billing_audience.sql"
	trustageBillingRecipientID       = "dc8q56rfukkr88foam40"
	billingAudience                  = "https://api.stawi.org/billing"
)

// TestTrustageBillingAudience starts from production before 20261204_03
// (trustage synced, no billing recipient), runs it and checks that trustage
// gains exactly the billing audience, keeps every other audience, is queued
// for Hydra re-sync and keeps its policy generation; then that a re-run
// changes nothing.
func (s *BusinessTestSuite) TestTrustageBillingAudience() {
	ctx := security.SkipTenancyChecksOnClaims(s.SuiteCtx)
	const clientID = "trustage"

	s.deleteRecipient(ctx, trustageBillingRecipientID)
	s.markClientsSynced(ctx, []string{clientID})
	before := s.clientAudiences(ctx, clientID)
	s.Require().NotContains(before, billingAudience)
	s.Require().NotEmpty(before, "trustage has its seeded audiences")
	generation := s.policyGenerations(ctx, []string{clientID})
	want := append(slices.Clone(before), billingAudience)
	slices.Sort(want)

	s.runMigrations(ctx, []string{trustageBillingAudienceMigration})

	s.Equal(want, s.clientAudiences(ctx, clientID),
		"trustage gains the billing audience and keeps the rest")
	s.Nil(s.clientSyncedAt(ctx, clientID), "trustage is queued for Hydra re-sync")
	s.Equal(generation, s.policyGenerations(ctx, []string{clientID}), "no policy generation moves")

	// A re-run inserts nothing and leaves the client synced.
	s.markClientsSynced(ctx, []string{clientID})
	s.runMigrations(ctx, []string{trustageBillingAudienceMigration})
	s.Equal(want, s.clientAudiences(ctx, clientID))
	s.NotNil(s.clientSyncedAt(ctx, clientID), "a re-run does not re-queue the client")
	s.Equal(generation, s.policyGenerations(ctx, []string{clientID}))
}

func (s *BusinessTestSuite) deleteRecipient(ctx context.Context, id string) {
	conn, err := pgx.Connect(ctx, s.SuiteDeps.AdminDSN)
	s.Require().NoError(err)
	defer func() { _ = conn.Close(ctx) }()
	_, err = conn.Exec(ctx, `DELETE FROM oauth_client_recipients WHERE id = $1`, id)
	s.Require().NoError(err)
}
