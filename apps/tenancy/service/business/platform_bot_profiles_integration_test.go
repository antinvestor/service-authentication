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
	"os"
	"testing"
	"time"

	profilev1 "buf.build/gen/go/antinvestor/profile/protocolbuffers/go/profile/v1"
	"connectrpc.com/connect/v2"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/authz"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/business"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/models"
	"github.com/pitabwire/frame/v3/data"
	"github.com/pitabwire/util"
)

const platformBotBindingMigration = "../../migrations/0001/20261129_02_platform_bot_profile_bindings.sql"

// Platform bootstrap bots that no tenancy seed references. Before the fix
// they were absent from the deny-list and unbound, so any tenant could claim
// them first and lock the root tenant out.
var unseededPlatformBots = []string{
	"system_bot_profile_01", // service-profile system bot
	"d75qclkpf2t1uum8ijag",  // foundry
	"d75qclkpf2t1uum8ijb0",  // gitvault
	"d75qclkpf2t1uum8ijd0",  // service-lender
	"d75qclkpf2t1uum8ijdg",  // service-identity
	"d75qclkpf2t1uum8ije0",  // service-loans
	"d75qclkpf2t1uum8ijeg",  // service-origination
	"d75qclkpf2t1uum8ijf0",  // service-funding
	"d75qclkpf2t1uum8ijfg",  // service-savings
	"d75qclkpf2t1uum8ijg0",  // service-operations
	"d75qclkpf2t1uum8ijgg",  // service-seed
	"d75qclkpf2t1uum8ijh0",  // service-stawi
	"d75qclkpf2t1uum8ijhg",  // stawi-jobs-candidates
	"d75qclkpf2t1uum8iji0",  // stawi-jobs-crawler
	"d75qclkpf2t1uum8ijig",  // stawi-jobs-api
	"d75qclkpf2t1uum8ijj0",  // stawi-jobs-scheduler
}

func (s *BusinessTestSuite) rootOwnerCtxForTest() context.Context {
	return s.WithAuthClaimsAndRoles(s.SuiteCtx, authz.RootTenantID, authz.RootPartitionID, util.IDString(), []string{"owner"})
}

// No tenant other than root may bind any platform bootstrap bot, and root can
// still bind each of them afterwards.
func (s *BusinessTestSuite) TestCreateServiceAccountV2_PlatformBootstrapBotsReservedForRoot() {
	deps := s.SuiteDeps
	for _, bot := range unseededPlatformBots {
		s.Run(bot, func() {
			deps.Profiles.Set(bot, profilev1.ProfileType_BOT)
			partition := s.setupTenantAndPartition()
			ownerCtx := s.WithAuthClaimsAndRoles(s.SuiteCtx, partition.TenantID, partition.GetID(),
				util.IDString(), []string{"owner"})

			_, err := deps.AuthContractBusiness.CreateServiceAccount(ownerCtx,
				serviceAccountRequest(partition.GetID(), bot, "squatter"))
			s.Require().Error(err, "a tenant must not claim platform bot %s", bot)
			s.Equal(connect.CodeInvalidArgument, connect.CodeOf(err), err.Error())
			accounts, listErr := deps.ServiceAccountRepo.ListByPartition(ownerCtx, partition.GetID())
			s.Require().NoError(listErr)
			s.Empty(accounts)

			rootCtx := s.rootOwnerCtxForTest()
			_, err = deps.AuthContractBusiness.CreateServiceAccount(rootCtx,
				serviceAccountRequest(authz.RootPartitionID, bot, "platform-"+util.RandomAlphaNumericString(6)))
			s.Require().NoError(err, "root binds its platform bot %s", bot)
		})
	}
}

// A binding a non-root tenant took on a platform bot before the fix does not
// lock root out: root reclaims it, and the squatting account is reported.
func (s *BusinessTestSuite) TestCreateServiceAccountV2_RootReclaimsSquattedPlatformBot() {
	deps := s.SuiteDeps
	const bot = "d75qclkpf2t1uum8ijeg" // service-origination
	deps.Profiles.Set(bot, profilev1.ProfileType_BOT)

	squatter := s.setupTenantAndPartition()
	squatterCtx := s.WithAuthClaims(s.SuiteCtx, squatter.TenantID, squatter.GetID(), util.IDString())
	squat := &models.ServiceAccount{
		Name: "squatter", ProfileID: bot, ClientID: util.IDString(), Type: "external",
		BaseModel: data.BaseModel{TenantID: squatter.TenantID, PartitionID: squatter.GetID()},
	}
	s.Require().NoError(deps.ServiceAccountRepo.Create(squatterCtx, squat))
	conn := s.adminConn()
	_, err := conn.Exec(s.SuiteCtx, `
INSERT INTO public.service_account_profile_bindings (id, created_at, modified_at, version, tenant_id, partition_id)
VALUES ($1, NOW(), NOW(), 1, $2, $3)
ON CONFLICT (id) DO UPDATE SET tenant_id = EXCLUDED.tenant_id, partition_id = EXCLUDED.partition_id`,
		bot, squatter.TenantID, squatter.GetID())
	s.Require().NoError(err)

	_, err = deps.AuthContractBusiness.CreateServiceAccount(s.rootOwnerCtxForTest(),
		serviceAccountRequest(authz.RootPartitionID, bot, "service-origination"))
	s.Require().NoError(err, "root must be able to reclaim its platform bot")

	var owner string
	s.Require().NoError(conn.QueryRow(s.SuiteCtx,
		"SELECT tenant_id FROM public.service_account_profile_bindings WHERE id = $1", bot).Scan(&owner))
	s.Equal(authz.RootTenantID, owner)

	audit, err := business.AuditServiceAccountProfiles(s.SuiteCtx, deps.ServiceAccountRepo, deps.ClientRepo, deps.Profiles)
	s.Require().NoError(err)
	var reasons []string
	for _, finding := range audit.Findings {
		if finding.ServiceAccountID == squat.GetID() {
			reasons = append(reasons, finding.Reason)
		}
	}
	s.Contains(reasons, business.ProfileFindingPlatformBotOutsideRoot)
}

// The seed migration binds every platform bootstrap bot to root, reclaims a
// binding a tenant took before it ran, and is idempotent.
func (s *BusinessTestSuite) TestPlatformBotBindingMigration_BindsEveryBootstrapBotToRoot() {
	conn := s.adminConn()
	squatter := s.setupTenantAndPartition()
	const squatted = "d75qclkpf2t1uum8ijhg"
	_, err := conn.Exec(s.SuiteCtx, `
INSERT INTO public.service_account_profile_bindings (id, created_at, modified_at, version, tenant_id, partition_id)
VALUES ($1, NOW(), NOW(), 1, $2, $3)
ON CONFLICT (id) DO UPDATE SET tenant_id = EXCLUDED.tenant_id, partition_id = EXCLUDED.partition_id`,
		squatted, squatter.TenantID, squatter.GetID())
	s.Require().NoError(err)

	migration, err := os.ReadFile(platformBotBindingMigration)
	s.Require().NoError(err)
	for range 2 {
		_, err = conn.Exec(s.SuiteCtx, string(migration))
		s.Require().NoError(err)
	}

	for _, bot := range authz.PlatformBotProfileIDs() {
		var tenantID, partitionID string
		s.Require().NoError(conn.QueryRow(s.SuiteCtx,
			"SELECT tenant_id, partition_id FROM public.service_account_profile_bindings WHERE id = $1", bot,
		).Scan(&tenantID, &partitionID), "binding for %s", bot)
		s.Equal(authz.RootTenantID, tenantID, bot)
		s.Equal(authz.RootPartitionID, partitionID, bot)
	}
}

// Refusals must not tell a tenant whether a profile exists, what type it is,
// or that another tenant owns it.
func (s *BusinessTestSuite) TestCreateServiceAccountV2_RefusalsAreIndistinguishable() {
	deps := s.SuiteDeps
	other := s.setupTenantAndPartition()
	otherCtx := s.WithAuthClaims(s.SuiteCtx, other.TenantID, other.GetID(), util.IDString())
	otherBot := deps.Profiles.Add(profilev1.ProfileType_BOT)
	_, err := deps.AuthContractBusiness.CreateServiceAccount(otherCtx,
		serviceAccountRequest(other.GetID(), otherBot, "other-bot"))
	s.Require().NoError(err)

	partition := s.setupTenantAndPartition()
	ctx := s.WithAuthClaimsAndRoles(s.SuiteCtx, partition.TenantID, partition.GetID(), util.IDString(), []string{"owner"})
	candidates := map[string]string{
		"missing":       util.IDString(),
		"person":        deps.Profiles.Add(profilev1.ProfileType_PERSON),
		"foreign bot":   otherBot,
		"platform bot":  business.PlatformServiceProfiles["service-profile"],
		"bootstrap bot": "d75qclkpf2t1uum8ijb0",
	}
	deps.Profiles.Set(business.PlatformServiceProfiles["service-profile"], profilev1.ProfileType_BOT)
	deps.Profiles.Set("d75qclkpf2t1uum8ijb0", profilev1.ProfileType_BOT)

	var first error
	for name, profileID := range candidates {
		_, createErr := deps.AuthContractBusiness.CreateServiceAccount(ctx,
			serviceAccountRequest(partition.GetID(), profileID, "probe"))
		s.Require().Error(createErr, name)
		s.Require().ErrorIs(createErr, business.ErrServiceAccountProfileRefused, name)
		if first == nil {
			first = createErr
			continue
		}
		s.Equal(connect.CodeOf(first), connect.CodeOf(createErr), name)
		s.Equal(first.Error(), createErr.Error(), name)
	}
}

// A non-root client that can use client_credentials but has no service
// account mints tokens whose subject falls back to its client id; the token
// hook refuses them, so the pre-deploy audit must list the client.
func (s *BusinessTestSuite) TestAuditServiceAccountProfiles_ReportsClientCredentialsClientsWithoutServiceAccount() {
	deps := s.SuiteDeps
	partition := s.setupTenantAndPartition()
	ctx := s.WithAuthClaims(s.SuiteCtx, partition.TenantID, partition.GetID(), util.IDString())
	plantClient := func(tenantID, partitionID, grant string) *models.Client {
		client := &models.Client{
			Name:       "client-" + util.RandomAlphaNumericString(6),
			ClientID:   util.IDString(),
			Type:       "confidential",
			GrantTypes: data.JSONMap{"types": []any{grant}},
			BaseModel:  data.BaseModel{TenantID: tenantID, PartitionID: partitionID},
		}
		s.Require().NoError(deps.ClientRepo.Create(ctx, client))
		return client
	}
	orphan := plantClient(partition.TenantID, partition.GetID(), "client_credentials")
	browser := plantClient(partition.TenantID, partition.GetID(), "authorization_code")
	rootCtx := s.rootOwnerCtxForTest()
	rootClient := &models.Client{
		Name: "root-client", ClientID: util.IDString(), Type: "confidential",
		GrantTypes: data.JSONMap{"types": []any{"client_credentials"}},
		BaseModel:  data.BaseModel{TenantID: authz.RootTenantID, PartitionID: authz.RootPartitionID},
	}
	s.Require().NoError(deps.ClientRepo.Create(rootCtx, rootClient))
	withAccount, err := deps.AuthContractBusiness.CreateServiceAccount(ctx,
		serviceAccountRequest(partition.GetID(), deps.Profiles.Add(profilev1.ProfileType_BOT), "bot"))
	s.Require().NoError(err)

	audit, err := business.AuditServiceAccountProfiles(s.SuiteCtx, deps.ServiceAccountRepo, deps.ClientRepo, deps.Profiles)
	s.Require().NoError(err)
	reasons := map[string][]string{}
	for _, finding := range audit.Findings {
		reasons[finding.ClientID] = append(reasons[finding.ClientID], finding.Reason)
	}
	s.Equal([]string{business.ProfileFindingClientWithoutServiceAccount}, reasons[orphan.ClientID])
	s.NotContains(reasons, browser.ClientID)
	s.NotContains(reasons, rootClient.ClientID)
	s.NotContains(reasons, withAccount.GetData().GetOauthClient().GetClientId())
	s.Positive(audit.ScannedClients)
}

// A cancelled caller stops the audit's lookups instead of waiting on a slow
// profile service; lookups not made are reported.
func (s *BusinessTestSuite) TestAuditServiceAccountProfiles_HonoursCancellation() {
	deps := s.SuiteDeps
	slow := &slowProfiles{delay: 5 * time.Second}
	ctx, cancel := context.WithTimeout(s.SuiteCtx, 300*time.Millisecond)
	defer cancel()

	started := time.Now()
	audit, err := business.AuditServiceAccountProfiles(ctx, deps.ServiceAccountRepo, nil, slow)
	s.Require().NoError(err)
	s.Less(time.Since(started), 2*time.Second)
	s.Positive(audit.Scanned)
	s.Equal(audit.Scanned, audit.LookupFailures(), "every lookup cancellation cut short is reported")
}

type slowProfiles struct{ delay time.Duration }

func (p *slowProfiles) ProfileType(ctx context.Context, _ string) (profilev1.ProfileType, error) {
	select {
	case <-time.After(p.delay):
		return profilev1.ProfileType_BOT, nil
	case <-ctx.Done():
		return 0, ctx.Err()
	}
}

// Every seeded platform service account's bot is reserved for root.
func TestPlatformServiceProfilesAreReservedForRoot(t *testing.T) {
	for clientID, profileID := range business.PlatformServiceProfiles {
		if !authz.IsPlatformBotProfile(profileID) {
			t.Errorf("%s bot %s is missing from authz.PlatformBotProfileIDs", clientID, profileID)
		}
	}
}

// The queued audit runs to completion; without a profile client it is
// skipped instead of retried forever.
func (s *BusinessTestSuite) TestServiceAccountProfileAuditEvent_Execute() {
	deps := s.SuiteDeps
	event := business.NewServiceAccountProfileAuditEventHandler(deps.ServiceAccountRepo, deps.ClientRepo, deps.Profiles, deps.Profiles)
	payload := map[string]any{}
	s.Require().NoError(event.Validate(s.SuiteCtx, &payload))
	s.Require().NoError(event.Execute(s.SuiteCtx, &payload))

	withoutProfiles := business.NewServiceAccountProfileAuditEventHandler(deps.ServiceAccountRepo, deps.ClientRepo, nil, nil)
	s.Require().NoError(withoutProfiles.Execute(s.SuiteCtx, &payload))
}
