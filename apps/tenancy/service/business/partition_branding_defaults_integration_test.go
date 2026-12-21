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
	"time"
)

const (
	partitionBrandingDefaultsMigration = "20261221_01_partition_branding_defaults.sql"
	fixInvalidClientLogosMigration     = "20261221_02_fix_invalid_client_logos.sql"
)

// TestPartitionBrandingDefaultsMigration runs the sign-in branding seed over
// a pre-migration state: a product partition without branding keeps its
// support contacts and gains the Stawi defaults, a partition with its own
// branding keeps every value, and a re-run changes no row.
func (s *BusinessTestSuite) TestPartitionBrandingDefaultsMigration() {
	ctx := s.SuiteCtx
	conn := s.adminConn()
	tx, err := conn.Begin(ctx)
	s.Require().NoError(err)
	defer func() { _ = tx.Rollback(context.Background()) }()

	_, err = tx.Exec(ctx, `UPDATE public.partitions
		SET properties = '{"default_role": "user", "support_contacts": {"email": "hello@daymark.example", "msisdn": "+256700000000"}}'::jsonb,
		    version = 3
		WHERE id = 'dchut14pf2t1tsu24sog'`)
	s.Require().NoError(err)

	_, err = tx.Exec(ctx, `UPDATE public.partitions
		SET properties = '{"branding_name": "Stawi CV", "branding_logo_url": "https://stawicv.com/images/leaf-mark.svg",
		                    "branding_primary_colour": "#123456", "support_email": "hello@stawicv.com"}'::jsonb,
		    version = 5
		WHERE id = 'd7gi6lkpf2t67dlsqreg'`)
	s.Require().NoError(err)

	readPartition := func(id string) (map[string]any, int64) {
		var raw []byte
		var version int64
		s.Require().NoError(tx.QueryRow(ctx,
			`SELECT properties, COALESCE(version, 0) FROM public.partitions WHERE id = $1`, id).
			Scan(&raw, &version))
		props := map[string]any{}
		if len(raw) > 0 {
			s.Require().NoError(json.Unmarshal(raw, &props))
		}
		return props, version
	}

	sqlFile, err := os.ReadFile("../../migrations/0001/" + partitionBrandingDefaultsMigration)
	s.Require().NoError(err)
	_, err = tx.Exec(ctx, string(sqlFile))
	s.Require().NoError(err)

	daymark, daymarkVersion := readPartition("dchut14pf2t1tsu24sog")
	s.Equal("https://stawi.org/images/logo.png", daymark["branding_logo_url"], "a product without a logo gets the Stawi one")
	s.Equal("#0f8534", daymark["branding_primary_colour"])
	s.Equal("https://stawi.org/", daymark["branding_website_url"])
	s.Equal("https://stawi.org/legal/privacy/", daymark["privacy_policy_url"])
	s.Equal("https://stawi.org/legal/terms/", daymark["terms_of_service_url"])
	s.NotContains(daymark, "branding_name", "the partition name stays the display name fallback")
	s.NotContains(daymark, "support_email", "the existing support contact is not shadowed")
	s.Equal(map[string]any{"email": "hello@daymark.example", "msisdn": "+256700000000"}, daymark["support_contacts"])
	s.Equal(int64(4), daymarkVersion, "one bump per partition, not one per key")

	cv, cvVersion := readPartition("d7gi6lkpf2t67dlsqreg")
	s.Equal("Stawi CV", cv["branding_name"], "existing keys win the merge")
	s.Equal("https://stawicv.com/images/leaf-mark.svg", cv["branding_logo_url"], "the product's own logo is kept")
	s.Equal("#123456", cv["branding_primary_colour"])
	s.Equal("hello@stawicv.com", cv["support_email"])
	s.Equal(int64(6), cvVersion)

	_, err = tx.Exec(ctx, string(sqlFile))
	s.Require().NoError(err)
	_, daymarkVersion = readPartition("dchut14pf2t1tsu24sog")
	s.Equal(int64(4), daymarkVersion, "a re-run changes no row")
	_, cvVersion = readPartition("d7gi6lkpf2t67dlsqreg")
	s.Equal(int64(6), cvVersion, "a re-run changes no row")
}

// TestFixInvalidClientLogosMigration replaces seeded logo URLs on hosts that
// serve nothing, clears synced_at so the client sync pushes the fix to Hydra,
// leaves valid clients alone and is a no-op when re-run.
func (s *BusinessTestSuite) TestFixInvalidClientLogosMigration() {
	ctx := s.SuiteCtx
	conn := s.adminConn()
	tx, err := conn.Begin(ctx)
	s.Require().NoError(err)
	defer func() { _ = tx.Rollback(context.Background()) }()

	const (
		invalidClient = "d6q1aekpf2taeg5iovq0"
		validClient   = "d7gi6lkpf2t67dlsqrgg"
	)
	synced := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
	_, err = tx.Exec(ctx, `UPDATE public.clients
		SET logo_uri = 'https://static.stawi.org/logo.png', synced_at = $2, version = 2 WHERE id = $1`,
		invalidClient, synced)
	s.Require().NoError(err)
	_, err = tx.Exec(ctx, `UPDATE public.clients
		SET logo_uri = 'https://stawi.org/images/logo.png', synced_at = $2, version = 4 WHERE id = $1`,
		validClient, synced)
	s.Require().NoError(err)

	readClient := func(id string) (string, *time.Time, int64) {
		var logo string
		var syncedAt *time.Time
		var version int64
		s.Require().NoError(tx.QueryRow(ctx,
			`SELECT logo_uri, synced_at, COALESCE(version, 0) FROM public.clients WHERE id = $1`, id).
			Scan(&logo, &syncedAt, &version))
		return logo, syncedAt, version
	}

	sqlFile, err := os.ReadFile("../../migrations/0001/" + fixInvalidClientLogosMigration)
	s.Require().NoError(err)
	_, err = tx.Exec(ctx, string(sqlFile))
	s.Require().NoError(err)

	logo, syncedAt, version := readClient(invalidClient)
	s.Equal("https://stawi.org/images/logo.png", logo)
	s.Nil(syncedAt, "clearing synced_at makes the sync re-push the logo to Hydra")
	s.Equal(int64(3), version)

	logo, syncedAt, version = readClient(validClient)
	s.Equal("https://stawi.org/images/logo.png", logo)
	s.NotNil(syncedAt, "a valid client is not re-synced")
	s.Equal(synced, syncedAt.UTC())
	s.Equal(int64(4), version, "a valid client is untouched")

	_, err = tx.Exec(ctx, string(sqlFile))
	s.Require().NoError(err)
	_, _, version = readClient(invalidClient)
	s.Equal(int64(3), version, "a re-run changes no row")
	_, _, version = readClient(validClient)
	s.Equal(int64(4), version, "a re-run changes no row")
}
