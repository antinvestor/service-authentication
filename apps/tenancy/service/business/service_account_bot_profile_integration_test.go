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
	"errors"
	"testing"

	commonv1 "buf.build/gen/go/antinvestor/common/protocolbuffers/go/common/v1"
	profilev1 "buf.build/gen/go/antinvestor/profile/protocolbuffers/go/profile/v1"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/authz"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/business"
	"github.com/antinvestor/service-authentication/apps/tenancy/tests"
	"github.com/jackc/pgx/v5"
	"github.com/pitabwire/frame/v3/security"
	"github.com/pitabwire/util"
	"github.com/stretchr/testify/require"
)

const tenancyBotProfileEnsureMigration = "20261218_02_tenancy_bot_profile_ensure.sql"

// legacyBotProfileID is the one profile id that is neither generated nor a
// placeholder: the synchronise-partitions service account's binding, kept
// because about 200 grants name it. Its bot profile is ensured.
const legacyBotProfileID = "synchronise_partitions"

func notFoundFinding(profileID, name string) business.ServiceAccountProfileFinding {
	return business.ServiceAccountProfileFinding{
		ServiceAccountID: util.IDString(),
		Name:             name,
		ClientID:         name,
		TenantID:         util.IDString(),
		ProfileID:        profileID,
		Reason:           business.ProfileFindingNotFound,
	}
}

func TestEnsureMissingBotProfiles(t *testing.T) {
	ctx := context.Background()
	missing := util.IDString()
	generated := "01m9v31fv2a86z6dhm111tgn1d"
	person := util.IDString()
	failing := util.IDString()
	shared := util.IDString()
	platformBot := "d75qclkpf2t1uum8ij4g"

	testcases := []struct {
		name         string
		findings     []business.ServiceAccountProfileFinding
		wantReasons  []string
		wantEnsured  int
		wantCalls    map[string]int
		wantBotAfter []string
	}{
		{
			name:         "a missing xid profile is created and its finding dropped",
			findings:     []business.ServiceAccountProfileFinding{notFoundFinding(missing, "service-payment-dodo")},
			wantReasons:  []string{},
			wantEnsured:  1,
			wantCalls:    map[string]int{missing: 1},
			wantBotAfter: []string{missing},
		},
		{
			name:         "a missing longer generated id is created too",
			findings:     []business.ServiceAccountProfileFinding{notFoundFinding(generated, "service-payment-dodo")},
			wantReasons:  []string{},
			wantEnsured:  1,
			wantCalls:    map[string]int{generated: 1},
			wantBotAfter: []string{generated},
		},
		{
			name: "a retired account gets no profile",
			findings: []business.ServiceAccountProfileFinding{func() business.ServiceAccountProfileFinding {
				f := notFoundFinding(missing, "service-payment-flutterwave")
				f.State = int32(commonv1.STATE_DELETED)
				return f
			}()},
			wantReasons: []string{business.ProfileFindingNotFound},
			wantCalls:   map[string]int{missing: 0},
		},
		{
			name: "accounts sharing one missing id call the profile service once",
			findings: []business.ServiceAccountProfileFinding{
				notFoundFinding(missing, "a"), notFoundFinding(missing, "b"),
			},
			wantReasons: []string{},
			wantEnsured: 2,
			wantCalls:   map[string]int{missing: 1},
		},
		{
			name: "a retired account sharing an id with a live one does not block the live one",
			findings: []business.ServiceAccountProfileFinding{
				func() business.ServiceAccountProfileFinding {
					f := notFoundFinding(missing, "retired")
					f.State = int32(commonv1.STATE_DELETED)
					return f
				}(),
				notFoundFinding(missing, "live"),
			},
			wantReasons:  []string{business.ProfileFindingNotFound},
			wantEnsured:  1,
			wantCalls:    map[string]int{missing: 1},
			wantBotAfter: []string{missing},
		},
		{
			name: "a live account processed before a retired one sharing its id is ensured",
			findings: []business.ServiceAccountProfileFinding{
				notFoundFinding(missing, "live"),
				func() business.ServiceAccountProfileFinding {
					f := notFoundFinding(missing, "retired")
					f.State = int32(commonv1.STATE_DELETED)
					return f
				}(),
			},
			wantReasons:  []string{business.ProfileFindingNotFound},
			wantEnsured:  1,
			wantCalls:    map[string]int{missing: 1},
			wantBotAfter: []string{missing},
		},
		{
			name:         "the legacy synchronise_partitions id is ensured",
			findings:     []business.ServiceAccountProfileFinding{notFoundFinding(legacyBotProfileID, "synchronise-partitions")},
			wantReasons:  []string{},
			wantEnsured:  1,
			wantCalls:    map[string]int{legacyBotProfileID: 1},
			wantBotAfter: []string{legacyBotProfileID},
		},
		{
			name: "other underscore ids and near misses of the legacy id are left to be retired",
			findings: []business.ServiceAccountProfileFinding{
				notFoundFinding("service_authentication", "service-authentication"),
				notFoundFinding("synchronise_partitions2", "svc-suffix"),
				notFoundFinding("xsynchronise_partitions", "svc-prefix"),
				notFoundFinding("synchronise_partition", "svc-short"),
				notFoundFinding("Synchronise_partitions", "svc-upper"),
				notFoundFinding("synchronise-partitions", "svc-hyphen"),
			},
			wantReasons: []string{
				business.ProfileFindingNotFound, business.ProfileFindingNotFound, business.ProfileFindingNotFound,
				business.ProfileFindingNotFound, business.ProfileFindingNotFound, business.ProfileFindingNotFound,
			},
			wantCalls: map[string]int{
				"service_authentication": 0, "synchronise_partitions2": 0, "xsynchronise_partitions": 0,
				"synchronise_partition": 0, "Synchronise_partitions": 0, "synchronise-partitions": 0,
			},
		},
		{
			name:        "an id held by a person is refused and keeps its finding",
			findings:    []business.ServiceAccountProfileFinding{notFoundFinding(person, "squatter")},
			wantReasons: []string{business.ProfileFindingNotFound},
			wantCalls:   map[string]int{person: 1},
		},
		{
			name:        "a profile service failure keeps the finding",
			findings:    []business.ServiceAccountProfileFinding{notFoundFinding(failing, "flaky")},
			wantReasons: []string{business.ProfileFindingNotFound},
			wantCalls:   map[string]int{failing: 1},
		},
		{
			name: "an id shared across tenants is not ensured",
			findings: []business.ServiceAccountProfileFinding{
				notFoundFinding(shared, "a"),
				{ServiceAccountID: util.IDString(), ProfileID: shared, Reason: business.ProfileFindingSharedAcrossTenants},
			},
			wantReasons: []string{business.ProfileFindingNotFound, business.ProfileFindingSharedAcrossTenants},
			wantCalls:   map[string]int{shared: 0},
		},
		{
			name: "a platform bot held outside root is not ensured",
			findings: []business.ServiceAccountProfileFinding{
				notFoundFinding(platformBot, "squatter"),
				{ServiceAccountID: util.IDString(), ProfileID: platformBot, Reason: business.ProfileFindingPlatformBotOutsideRoot},
			},
			wantReasons: []string{business.ProfileFindingNotFound, business.ProfileFindingPlatformBotOutsideRoot},
			wantCalls:   map[string]int{platformBot: 0},
		},
		{
			name: "other findings are kept untouched",
			findings: []business.ServiceAccountProfileFinding{
				{ServiceAccountID: util.IDString(), ProfileID: person, Reason: business.ProfileFindingNotBot},
				{ClientID: "orphan", ProfileID: "orphan", Reason: business.ProfileFindingClientWithoutServiceAccount},
			},
			wantReasons: []string{business.ProfileFindingNotBot, business.ProfileFindingClientWithoutServiceAccount},
			wantCalls:   map[string]int{person: 0, "orphan": 0},
		},
	}

	for _, tt := range testcases {
		t.Run(tt.name, func(t *testing.T) {
			directory := tests.NewProfileDirectory()
			directory.Set(person, profilev1.ProfileType_PERSON)
			directory.FailEnsureWith(failing, errors.New("profile service unavailable"))
			audit := &business.ServiceAccountProfileAudit{Findings: tt.findings}

			business.EnsureMissingBotProfiles(ctx, audit, directory)

			reasons := []string{}
			for _, finding := range audit.Findings {
				reasons = append(reasons, finding.Reason)
			}
			require.Equal(t, tt.wantReasons, reasons)
			require.Equal(t, tt.wantEnsured, audit.Ensured)
			for profileID, calls := range tt.wantCalls {
				require.Equal(t, calls, directory.EnsureCalls(profileID), "EnsureBotProfile calls for %s", profileID)
			}
			for _, profileID := range tt.wantBotAfter {
				profileType, err := directory.ProfileType(ctx, profileID)
				require.NoError(t, err)
				require.Equal(t, profilev1.ProfileType_BOT, profileType)
			}
		})
	}
}

func TestEnsureMissingBotProfiles_NilEnsurerReportsOnly(t *testing.T) {
	audit := &business.ServiceAccountProfileAudit{
		Findings: []business.ServiceAccountProfileFinding{notFoundFinding(util.IDString(), "svc")},
	}
	business.EnsureMissingBotProfiles(context.Background(), audit, nil)
	require.Len(t, audit.Findings, 1)
	require.Zero(t, audit.Ensured)
}

func TestEnsureMissingBotProfiles_StopsWhenCancelled(t *testing.T) {
	directory := tests.NewProfileDirectory()
	profileID := util.IDString()
	audit := &business.ServiceAccountProfileAudit{
		Findings: []business.ServiceAccountProfileFinding{notFoundFinding(profileID, "svc")},
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	business.EnsureMissingBotProfiles(ctx, audit, directory)

	require.Len(t, audit.Findings, 1, "the finding stays when no call was made")
	require.Zero(t, directory.EnsureCalls(profileID))
}

// TestEveryServiceAccountHasAnEnsuredProfilePath is the guard that no
// service account can exist without a bot profile: starting from a profile
// service that holds only the platform bootstrap bots, one queued audit run must leave
// every live service account in the database (every seeded one included)
// with its bot profile. The only exceptions are retired accounts (state
// deleted) and bindings the token hook refuses whatever the profile service holds
// (shared across tenants, platform bot outside root), which the audit keeps
// reporting.
func (s *BusinessTestSuite) TestEveryServiceAccountHasAnEnsuredProfilePath() {
	deps := s.SuiteDeps
	ctx := security.SkipTenancyChecksOnClaims(s.SuiteCtx)
	directory := tests.NewProfileDirectory()
	// The profile service's own migrations create the platform bootstrap
	// bots; every other bot profile must come from the audit run.
	for _, platformBot := range authz.PlatformBotProfileIDs() {
		directory.Set(platformBot, profilev1.ProfileType_BOT)
	}

	event := business.NewServiceAccountProfileAuditEventHandler(
		deps.ServiceAccountRepo, deps.ClientRepo, directory, directory)
	payload := map[string]any{}
	s.Require().NoError(event.Execute(ctx, &payload))

	accounts, err := deps.ServiceAccountRepo.ListAll(ctx)
	s.Require().NoError(err)
	s.Require().NotEmpty(accounts, "the seed migrations create service accounts")

	audit, err := business.AuditServiceAccountProfiles(ctx, deps.ServiceAccountRepo, deps.ClientRepo, directory)
	s.Require().NoError(err)
	refused := map[string]bool{}
	for _, finding := range audit.Findings {
		if finding.Reason == business.ProfileFindingSharedAcrossTenants ||
			finding.Reason == business.ProfileFindingPlatformBotOutsideRoot {
			refused[finding.ProfileID] = true
		}
	}

	for _, account := range accounts {
		profileType, lookupErr := directory.ProfileType(ctx, account.ProfileID)
		switch {
		case lookupErr == nil:
			s.Equal(profilev1.ProfileType_BOT, profileType, "%s (%s) has a bot profile", account.Name, account.ClientID)
		case account.State == int32(commonv1.STATE_DELETED):
			s.Zero(directory.EnsureCalls(account.ProfileID), "a retired account gets no profile")
		case refused[account.ProfileID]:
		default:
			s.Failf("service account without an ensured bot profile",
				"%s (client %s, profile %s): %v", account.Name, account.ClientID, account.ProfileID, lookupErr)
		}
	}

	// The seeded synchronise-partitions account keeps its legacy profile id
	// and gets its bot profile like any generated id.
	s.Equal(1, directory.EnsureCalls(legacyBotProfileID), "the legacy id is sent to the profile service once")
	legacyType, err := directory.ProfileType(ctx, legacyBotProfileID)
	s.Require().NoError(err)
	s.Equal(profilev1.ProfileType_BOT, legacyType)
}

// TestTenancyBotProfileEnsureGrant starts from production before 20261218_02,
// runs it and checks the tenancy account gains service_profile
// bot_profile_ensure on its root grant, its policy moves to one new pending
// generation, and a re-run changes nothing. No other account gains it.
func (s *BusinessTestSuite) TestTenancyBotProfileEnsureGrant() {
	ctx := security.SkipTenancyChecksOnClaims(s.SuiteCtx)
	clients := []string{"service-tenancy"}
	s.undoTenancyBotProfileEnsureMigration(ctx)
	s.NotContains(s.tenancyProfilePermissions(ctx), "bot_profile_ensure")
	before := s.policyGenerations(ctx, clients)

	s.runMigrations(ctx, []string{tenancyBotProfileEnsureMigration})
	s.Contains(s.tenancyProfilePermissions(ctx), "bot_profile_ensure")
	s.assertPendingGeneration(ctx, "service-tenancy", before["service-tenancy"]+1)
	s.Equal([]string{"service-tenancy"}, s.botProfileEnsureHolders(ctx), "only tenancy holds bot_profile_ensure")

	generations := s.policyGenerations(ctx, clients)
	permissions := s.tenancyProfilePermissions(ctx)
	s.runMigrations(ctx, []string{tenancyBotProfileEnsureMigration})
	s.Equal(generations, s.policyGenerations(ctx, clients), "a re-run bumps no policy")
	s.Equal(permissions, s.tenancyProfilePermissions(ctx), "a re-run inserts nothing")
}

// tenancyProfilePermissions lists the tenancy account's live service_profile
// permissions on its root partition_tree grant.
func (s *BusinessTestSuite) tenancyProfilePermissions(ctx context.Context) []string {
	conn, err := pgx.Connect(ctx, s.SuiteDeps.AdminDSN)
	s.Require().NoError(err)
	defer func() { _ = conn.Close(ctx) }()
	rows, err := conn.Query(ctx, `SELECT perm.permission
		FROM service_account_authorization_permissions perm
		JOIN service_account_authorization_grants g ON g.id = perm.grant_id
		JOIN service_account_authorization_policies p ON p.id = g.policy_id
		JOIN service_accounts sa ON sa.id = p.service_account_id
		WHERE sa.client_id = 'service-tenancy' AND g.namespace = 'service_profile'
		  AND g.scope = 'partition_tree' AND g.target_partition_id = ''
		  AND perm.deleted_at IS NULL AND g.deleted_at IS NULL
		ORDER BY perm.permission`)
	s.Require().NoError(err)
	permissions, err := pgx.CollectRows(rows, pgx.RowTo[string])
	s.Require().NoError(err)
	return permissions
}

// botProfileEnsureHolders lists the clients of every account holding
// bot_profile_ensure.
func (s *BusinessTestSuite) botProfileEnsureHolders(ctx context.Context) []string {
	conn, err := pgx.Connect(ctx, s.SuiteDeps.AdminDSN)
	s.Require().NoError(err)
	defer func() { _ = conn.Close(ctx) }()
	rows, err := conn.Query(ctx, `SELECT DISTINCT sa.client_id
		FROM service_account_authorization_permissions perm
		JOIN service_account_authorization_grants g ON g.id = perm.grant_id
		JOIN service_account_authorization_policies p ON p.id = g.policy_id
		JOIN service_accounts sa ON sa.id = p.service_account_id
		WHERE perm.permission = 'bot_profile_ensure' AND perm.deleted_at IS NULL
		ORDER BY sa.client_id`)
	s.Require().NoError(err)
	holders, err := pgx.CollectRows(rows, pgx.RowTo[string])
	s.Require().NoError(err)
	return holders
}

// undoTenancyBotProfileEnsureMigration removes the row 20261218_02 inserted
// with the suite and marks the tenancy policy applied, as production holds it
// before.
func (s *BusinessTestSuite) undoTenancyBotProfileEnsureMigration(ctx context.Context) {
	conn, err := pgx.Connect(ctx, s.SuiteDeps.AdminDSN)
	s.Require().NoError(err)
	defer func() { _ = conn.Close(ctx) }()
	for _, stmt := range []string{
		`DELETE FROM service_account_authorization_permissions WHERE id = 'dcilf4bfukkt5hmufm80'`,
		`UPDATE service_account_authorization_policies p SET applied_generation = p.generation, status = 'applied'
		 FROM service_accounts sa WHERE p.service_account_id = sa.id AND sa.client_id = 'service-tenancy'`,
	} {
		_, err = conn.Exec(ctx, stmt)
		s.Require().NoError(err)
	}
}
