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
	"sync"
	"testing"

	profilev1 "buf.build/gen/go/antinvestor/profile/protocolbuffers/go/profile/v1"
	tenancyv1 "buf.build/gen/go/antinvestor/tenancy/protocolbuffers/go/tenancy/v1"
	tenancyv2 "buf.build/gen/go/antinvestor/tenancy/protocolbuffers/go/tenancy/v2"
	"connectrpc.com/connect/v2"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/authz"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/business"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/events"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/models"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/repository"
	"github.com/antinvestor/service-authentication/apps/tenancy/tests"
	"github.com/antinvestor/service-authentication/pkg/partitionpolicy"
	"github.com/antinvestor/service-authentication/pkg/tenantenv"
	"github.com/pitabwire/frame/v3/data"
	"github.com/pitabwire/frame/v3/security"
	"github.com/pitabwire/frame/v3/security/authorizer"
	"github.com/pitabwire/util"
	"github.com/stretchr/testify/suite"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/fieldmaskpb"
	"google.golang.org/protobuf/types/known/structpb"
)

type BusinessTestSuite struct {
	tests.BaseTestSuite
}

type schemaMissingAuthorizer struct{}

func (schemaMissingAuthorizer) Check(context.Context, security.CheckRequest) (security.CheckResult, error) {
	return security.CheckResult{}, nil
}

func (schemaMissingAuthorizer) BatchCheck(context.Context, []security.CheckRequest) ([]security.CheckResult, error) {
	return nil, nil
}

func (schemaMissingAuthorizer) WriteTuple(context.Context, security.RelationTuple) error {
	return authorizer.NewAuthzServiceError("write_tuples", status.Error(codes.NotFound, "namespace is not deployed"))
}

func (schemaMissingAuthorizer) WriteTuples(context.Context, []security.RelationTuple) error {
	return authorizer.NewAuthzServiceError("write_tuples", status.Error(codes.NotFound, "namespace is not deployed"))
}

func (schemaMissingAuthorizer) DeleteTuple(context.Context, security.RelationTuple) error { return nil }

func (schemaMissingAuthorizer) DeleteTuples(context.Context, []security.RelationTuple) error {
	return nil
}

func (schemaMissingAuthorizer) ListRelations(context.Context, security.ObjectRef) ([]security.RelationTuple, error) {
	return nil, nil
}

func (schemaMissingAuthorizer) ListSubjectRelations(context.Context, security.SubjectRef, string) ([]security.RelationTuple, error) {
	return nil, nil
}

func (schemaMissingAuthorizer) Expand(context.Context, security.ObjectRef, string) ([]security.SubjectRef, error) {
	return nil, nil
}

func TestBusinessTestSuite(t *testing.T) {
	suite.Run(t, new(BusinessTestSuite))
}

func (s *BusinessTestSuite) SetupSuite() {
	s.BaseTestSuite.SetupSuite()
	s.CreateSuiteService()
}

// createTestTenant creates a tenant via repo without claims (unscoped).
func (s *BusinessTestSuite) createTestTenant(name string) *models.Tenant {
	tenant := &models.Tenant{Name: name, Environment: tenantenv.Production}
	err := s.SuiteDeps.TenantRepo.Create(s.SuiteCtx, tenant)
	s.Require().NoError(err)
	return tenant
}

// createTestPartition creates a partition with PartitionID = its own ID (matching production pattern).
func (s *BusinessTestSuite) createTestPartition(tenantID string) *models.Partition {
	partitionID := util.IDString()
	partition := &models.Partition{
		Name: "P",
		BaseModel: data.BaseModel{
			ID:          partitionID,
			TenantID:    tenantID,
			PartitionID: partitionID, // self-referencing, matches production migration pattern
		},
	}
	err := s.SuiteDeps.PartitionRepo.Create(s.SuiteCtx, partition)
	s.Require().NoError(err)
	return partition
}

// setupTenantAndPartition creates a tenant+partition and returns claims-scoped context.
func (s *BusinessTestSuite) setupTenantAndPartition() *models.Partition {
	tenant := s.createTestTenant("T")
	partition := s.createTestPartition(tenant.GetID())
	return partition
}

// Auth Contract v2 Tests
// ========================

func (s *BusinessTestSuite) TestCreateOAuthClientV2PersistsRecipientsSeparately() {
	ctx := s.SuiteCtx
	deps := s.SuiteDeps
	partition := s.setupTenantAndPartition()
	ctx = s.WithAuthClaims(ctx, partition.TenantID, partition.GetID(), util.IDString())

	result, err := deps.AuthContractBusiness.CreateOAuthClient(ctx, &tenancyv2.CreateOAuthClientRequest{
		PartitionId: partition.GetID(),
		Name:        "browser-client",
		Type:        "public",
		Configuration: &tenancyv2.OAuthClientConfiguration{
			GrantTypes:              []string{"authorization_code", "refresh_token"},
			ResponseTypes:           []string{"code"},
			RedirectUris:            []string{"https://app.example.test/callback"},
			ResourceRecipients:      []string{"https://api.example.test/profile"},
			TokenEndpointAuthMethod: "none",
		},
	})

	s.Require().NoError(err)
	s.Empty(result.GetClientSecret())
	s.Equal([]string{"https://api.example.test/profile"}, result.GetData().GetConfiguration().GetResourceRecipients())
	recipients, err := deps.OAuthRecipientRepo.ListByClientRef(ctx, result.GetData().GetId())
	s.Require().NoError(err)
	s.Require().Len(recipients, 1)
	s.Equal("https://api.example.test/profile", recipients[0].ResourceAudience)
}

func (s *BusinessTestSuite) TestCreateOAuthClientV2RejectsUnauthenticatedConfidentialClient() {
	ctx := s.SuiteCtx
	deps := s.SuiteDeps
	partition := s.setupTenantAndPartition()
	ctx = s.WithAuthClaims(ctx, partition.TenantID, partition.GetID(), util.IDString())

	_, err := deps.AuthContractBusiness.CreateOAuthClient(ctx, &tenancyv2.CreateOAuthClientRequest{
		PartitionId: partition.GetID(),
		Name:        "invalid-confidential-client",
		Type:        "confidential",
		Configuration: &tenancyv2.OAuthClientConfiguration{
			GrantTypes:              []string{"authorization_code"},
			ResponseTypes:           []string{"code"},
			RedirectUris:            []string{"https://app.example.test/callback"},
			ResourceRecipients:      []string{"https://api.example.test/profile"},
			TokenEndpointAuthMethod: "none",
		},
	})

	s.Require().EqualError(err, "confidential OAuth client cannot use token_endpoint_auth_method none")
}

func (s *BusinessTestSuite) TestCreateServiceAccountV2SeparatesRecipientsAndGrants() {
	ctx := s.SuiteCtx
	deps := s.SuiteDeps
	partition := s.setupTenantAndPartition()
	ctx = s.WithAuthClaims(ctx, partition.TenantID, partition.GetID(), util.IDString())

	result, err := deps.AuthContractBusiness.CreateServiceAccount(ctx, &tenancyv2.CreateServiceAccountRequest{
		PartitionId: partition.GetID(),
		ProfileId:   deps.Profiles.Add(profilev1.ProfileType_BOT),
		Name:        "profile-reader",
		Type:        "external",
		OauthClient: &tenancyv2.OAuthClientConfiguration{
			GrantTypes:              []string{"client_credentials"},
			ResourceRecipients:      []string{"https://api.example.test/profile"},
			TokenEndpointAuthMethod: "client_secret_post",
		},
		AuthorizationPolicy: &tenancyv2.ServiceAuthorizationPolicyInput{
			SchemaVersion: models.AuthorizationPolicySchemaVersion,
			Grants: []*tenancyv2.ServiceAuthorizationGrant{{
				Namespace:   "service_profile",
				Permissions: []string{"profile_view"},
				Scope:       tenancyv2.AuthorizationScope_AUTHORIZATION_SCOPE_PARTITION_ONLY,
			}},
		},
	})

	s.Require().NoError(err)
	s.NotEmpty(result.GetClientSecret())
	s.Equal(partition.TenantID, result.GetData().GetTenantId())
	s.Equal(partition.GetID(), result.GetData().GetPartitionId())
	s.Equal([]string{"https://api.example.test/profile"}, result.GetData().GetOauthClient().GetConfiguration().GetResourceRecipients())
	policy, err := deps.AuthorizationPolicyRepo.GetByServiceAccountID(ctx, result.GetData().GetId())
	s.Require().NoError(err)
	s.Require().Len(policy.Grants, 1)
	s.Equal("service_profile", policy.Grants[0].Namespace)
	s.Equal([]string{"profile_view"}, policy.Grants[0].Permissions)
}

func (s *BusinessTestSuite) TestCreateServiceAccountV2_RequiresIdentityFields() {
	ctx := s.SuiteCtx
	deps := s.SuiteDeps
	partition := s.setupTenantAndPartition()
	ctx = s.WithAuthClaims(ctx, partition.TenantID, partition.GetID(), util.IDString())

	base := func() *tenancyv2.CreateServiceAccountRequest {
		return &tenancyv2.CreateServiceAccountRequest{
			PartitionId: partition.GetID(),
			ProfileId:   deps.Profiles.Add(profilev1.ProfileType_BOT),
			Name:        "sa-name",
			Type:        "external",
			OauthClient: &tenancyv2.OAuthClientConfiguration{
				GrantTypes:              []string{"client_credentials"},
				ResourceRecipients:      []string{"https://api.example.test/profile"},
				TokenEndpointAuthMethod: "client_secret_post",
			},
			AuthorizationPolicy: &tenancyv2.ServiceAuthorizationPolicyInput{
				SchemaVersion: models.AuthorizationPolicySchemaVersion,
				Grants: []*tenancyv2.ServiceAuthorizationGrant{{
					Namespace:   "service_profile",
					Permissions: []string{"profile_view"},
					Scope:       tenancyv2.AuthorizationScope_AUTHORIZATION_SCOPE_PARTITION_ONLY,
				}},
			},
		}
	}

	missingPartition := base()
	missingPartition.PartitionId = ""
	_, err := deps.AuthContractBusiness.CreateServiceAccount(ctx, missingPartition)
	s.Require().Error(err)
	s.Contains(err.Error(), "partition_id")

	missingProfile := base()
	missingProfile.ProfileId = ""
	_, err = deps.AuthContractBusiness.CreateServiceAccount(ctx, missingProfile)
	s.Require().Error(err)
	s.Contains(err.Error(), "profile_id")

	missingName := base()
	missingName.Name = "  "
	_, err = deps.AuthContractBusiness.CreateServiceAccount(ctx, missingName)
	s.Require().Error(err)
	s.Contains(err.Error(), "name")
}

func serviceAccountRequest(partitionID, profileID, name string) *tenancyv2.CreateServiceAccountRequest {
	return &tenancyv2.CreateServiceAccountRequest{
		PartitionId: partitionID,
		ProfileId:   profileID,
		Name:        name,
		Type:        "external",
		OauthClient: &tenancyv2.OAuthClientConfiguration{
			GrantTypes:              []string{"client_credentials"},
			ResourceRecipients:      []string{"https://api.example.test/profile"},
			TokenEndpointAuthMethod: "client_secret_post",
		},
		AuthorizationPolicy: &tenancyv2.ServiceAuthorizationPolicyInput{
			SchemaVersion: models.AuthorizationPolicySchemaVersion,
			Grants: []*tenancyv2.ServiceAuthorizationGrant{{
				Namespace:   "service_profile",
				Permissions: []string{"profile_view"},
				Scope:       tenancyv2.AuthorizationScope_AUTHORIZATION_SCOPE_PARTITION_ONLY,
			}},
		},
	}
}

// A service account's profile_id becomes the subject of every token it mints,
// so a tenant owner must only ever bind their own tenant's bot profiles.
func (s *BusinessTestSuite) TestCreateServiceAccountV2_ProfileBinding() {
	deps := s.SuiteDeps

	// Tenant B: a person with access, and a bot already serving B.
	victimPartition := s.setupTenantAndPartition()
	victimCtx := s.WithAuthClaims(s.SuiteCtx, victimPartition.TenantID, victimPartition.GetID(), util.IDString())
	victimPerson := deps.Profiles.Add(profilev1.ProfileType_PERSON)
	s.Require().NoError(deps.AccessRepo.Create(victimCtx, &models.Access{
		ProfileID: victimPerson,
		BaseModel: data.BaseModel{TenantID: victimPartition.TenantID, PartitionID: victimPartition.GetID()},
	}))
	victimBot := deps.Profiles.Add(profilev1.ProfileType_BOT)
	_, err := deps.AuthContractBusiness.CreateServiceAccount(victimCtx,
		serviceAccountRequest(victimPartition.GetID(), victimBot, "victim-bot"))
	s.Require().NoError(err)
	victimMemberBot := deps.Profiles.Add(profilev1.ProfileType_BOT)
	s.Require().NoError(deps.AccessRepo.Create(victimCtx, &models.Access{
		ProfileID: victimMemberBot,
		BaseModel: data.BaseModel{TenantID: victimPartition.TenantID, PartitionID: victimPartition.GetID()},
	}))

	testCases := []struct {
		name     string
		profile  func(*models.Partition) string
		wantCode connect.Code
		wantErr  error
	}{
		{
			name:     "another tenant's person profile",
			profile:  func(*models.Partition) string { return victimPerson },
			wantCode: connect.CodeInvalidArgument,
			wantErr:  business.ErrServiceAccountProfileNotBot,
		},
		{
			name:     "own tenant person profile",
			profile:  func(*models.Partition) string { return deps.Profiles.Add(profilev1.ProfileType_PERSON) },
			wantCode: connect.CodeInvalidArgument,
			wantErr:  business.ErrServiceAccountProfileNotBot,
		},
		{
			name:     "institution profile",
			profile:  func(*models.Partition) string { return deps.Profiles.Add(profilev1.ProfileType_INSTITUTION) },
			wantCode: connect.CodeInvalidArgument,
			wantErr:  business.ErrServiceAccountProfileNotBot,
		},
		{
			name:     "unknown profile",
			profile:  func(*models.Partition) string { return util.IDString() },
			wantCode: connect.CodeInvalidArgument,
			wantErr:  business.ErrServiceAccountProfileMissing,
		},
		{
			name:     "bot bound to a service account in another tenant",
			profile:  func(*models.Partition) string { return victimBot },
			wantCode: connect.CodeInvalidArgument,
			wantErr:  business.ErrServiceAccountProfileForeignTenant,
		},
		{
			name:     "bot with access in another tenant",
			profile:  func(*models.Partition) string { return victimMemberBot },
			wantCode: connect.CodeInvalidArgument,
			wantErr:  business.ErrServiceAccountProfileForeignTenant,
		},
		{
			name: "platform service bot not yet bound in tenancy",
			profile: func(*models.Partition) string {
				platformBot := business.PlatformServiceProfiles["service-tenancy"]
				deps.Profiles.Set(platformBot, profilev1.ProfileType_BOT)
				return platformBot
			},
			wantCode: connect.CodeInvalidArgument,
			wantErr:  business.ErrServiceAccountProfileForeignTenant,
		},
		{
			name:    "own unbound bot profile",
			profile: func(*models.Partition) string { return deps.Profiles.Add(profilev1.ProfileType_BOT) },
		},
	}

	for _, tc := range testCases {
		s.Run(tc.name, func() {
			partition := s.setupTenantAndPartition()
			ownerCtx := s.WithAuthClaimsAndRoles(s.SuiteCtx, partition.TenantID, partition.GetID(), util.IDString(), []string{"owner"})
			profileID := tc.profile(partition)

			result, createErr := deps.AuthContractBusiness.CreateServiceAccount(ownerCtx,
				serviceAccountRequest(partition.GetID(), profileID, "tenant-bot"))

			accounts, listErr := deps.ServiceAccountRepo.ListByPartition(ownerCtx, partition.GetID())
			s.Require().NoError(listErr)
			if tc.wantErr != nil {
				s.Require().Error(createErr)
				s.Equal(tc.wantCode, connect.CodeOf(createErr), createErr.Error())
				s.Require().ErrorIs(createErr, tc.wantErr)
				s.Empty(accounts, "a refused binding must not persist a service account")
				return
			}
			s.Require().NoError(createErr)
			s.Equal(profileID, result.GetData().GetProfileId())
			s.Require().Len(accounts, 1)
			s.Equal(profileID, accounts[0].ProfileID)
		})
	}
}

func (s *BusinessTestSuite) TestCreateServiceAccountV2_ReusesOwnBotAcrossPartitions() {
	deps := s.SuiteDeps
	first := s.setupTenantAndPartition()
	second := s.createTestPartition(first.TenantID)
	ctx := s.WithAuthClaims(s.SuiteCtx, first.TenantID, first.GetID(), util.IDString())
	bot := deps.Profiles.Add(profilev1.ProfileType_BOT)

	_, err := deps.AuthContractBusiness.CreateServiceAccount(ctx, serviceAccountRequest(first.GetID(), bot, "bot-one"))
	s.Require().NoError(err)
	secondCtx := s.WithAuthClaims(s.SuiteCtx, second.TenantID, second.GetID(), util.IDString())
	_, err = deps.AuthContractBusiness.CreateServiceAccount(secondCtx, serviceAccountRequest(second.GetID(), bot, "bot-two"))
	s.Require().NoError(err, "a tenant may bind its own bot in each of its partitions")
}

func (s *BusinessTestSuite) TestCreateServiceAccountV2_FailsClosedWhenProfileServiceUnavailable() {
	deps := s.SuiteDeps
	partition := s.setupTenantAndPartition()
	ctx := s.WithAuthClaims(s.SuiteCtx, partition.TenantID, partition.GetID(), util.IDString())
	bot := deps.Profiles.Add(profilev1.ProfileType_BOT)

	deps.Profiles.FailWith(connect.NewError(connect.CodeUnavailable, "profile service down"))
	defer deps.Profiles.FailWith(nil)
	_, err := deps.AuthContractBusiness.CreateServiceAccount(ctx, serviceAccountRequest(partition.GetID(), bot, "bot"))
	s.Require().ErrorIs(err, business.ErrServiceAccountProfileCheckUnavailable)
	s.Equal(connect.CodeUnavailable, connect.CodeOf(err))

	withoutLookup, err := business.NewAuthContractBusiness(
		"https://api.example.test", s.SuiteSvc.EventsManager(), deps.PartitionRepo, deps.ClientRepo,
		deps.OAuthRecipientRepo, deps.ServiceAccountRepo, deps.AuthorizationPolicyRepo,
		deps.ServiceNamespaceRepo, deps.AuthContractRepo, deps.AccessRepo, nil,
	)
	s.Require().NoError(err)
	_, err = withoutLookup.CreateServiceAccount(ctx, serviceAccountRequest(partition.GetID(), bot, "bot"))
	s.Require().ErrorIs(err, business.ErrServiceAccountProfileCheckUnavailable)

	accounts, err := deps.ServiceAccountRepo.ListByPartition(ctx, partition.GetID())
	s.Require().NoError(err)
	s.Empty(accounts)
}

// The internal role skips tenancy filters and honours tenant-switching
// headers, so only the platform root tenant may hold internal accounts.
func (s *BusinessTestSuite) TestCreateServiceAccountV2_InternalTypeReservedForRootTenant() {
	deps := s.SuiteDeps
	partition := s.setupTenantAndPartition()
	ownerCtx := s.WithAuthClaimsAndRoles(s.SuiteCtx, partition.TenantID, partition.GetID(), util.IDString(), []string{"owner"})

	request := serviceAccountRequest(partition.GetID(), deps.Profiles.Add(profilev1.ProfileType_BOT), "tenant-internal")
	request.Type = "internal"
	_, err := deps.AuthContractBusiness.CreateServiceAccount(ownerCtx, request)
	s.Require().ErrorIs(err, business.ErrInternalServiceAccountOutsideRoot)
	s.Equal(connect.CodePermissionDenied, connect.CodeOf(err))
	accounts, err := deps.ServiceAccountRepo.ListByPartition(ownerCtx, partition.GetID())
	s.Require().NoError(err)
	s.Empty(accounts)

	// An external account cannot be switched to internal afterwards.
	created, err := deps.AuthContractBusiness.CreateServiceAccount(ownerCtx,
		serviceAccountRequest(partition.GetID(), deps.Profiles.Add(profilev1.ProfileType_BOT), "tenant-external"))
	s.Require().NoError(err)
	_, err = deps.AuthContractBusiness.UpdateServiceAccount(ownerCtx, &tenancyv2.UpdateServiceAccountRequest{
		Id:         created.GetData().GetId(),
		Type:       "internal",
		UpdateMask: &fieldmaskpb.FieldMask{Paths: []string{"type"}},
	})
	s.Require().ErrorIs(err, business.ErrInternalServiceAccountOutsideRoot)
	stored, err := deps.ServiceAccountRepo.GetByID(ownerCtx, created.GetData().GetId())
	s.Require().NoError(err)
	s.Equal("external", stored.Type)

	// The platform root tenant still creates internal accounts.
	rootCtx := s.WithAuthClaimsAndRoles(s.SuiteCtx, authz.RootTenantID, authz.RootPartitionID, util.IDString(), []string{"owner"})
	rootRequest := serviceAccountRequest(authz.RootPartitionID, deps.Profiles.Add(profilev1.ProfileType_BOT), "platform-internal")
	rootRequest.Type = "internal"
	rootCreated, err := deps.AuthContractBusiness.CreateServiceAccount(rootCtx, rootRequest)
	s.Require().NoError(err)
	s.Equal("internal", rootCreated.GetData().GetType())
}

// The pre-insert checks race; the binding's primary key decides. Tenants
// racing to claim one unbound bot get exactly one winner. (The race runs at
// the binding layer: concurrent tenant-scoped requests through the full
// create path trip the test RLS session binding, not this code.)
func (s *BusinessTestSuite) TestBindServiceAccountProfile_ConcurrentClaimsHaveOneWinner() {
	deps := s.SuiteDeps
	for round := range 10 {
		bot := util.IDString()
		const contenders = 8
		tenants := make([]string, contenders)
		for i := range contenders {
			tenants[i] = util.IDString()
		}

		errs := make([]error, contenders)
		var start, done sync.WaitGroup
		start.Add(1)
		for i := range contenders {
			done.Add(1)
			go func(i int) {
				defer done.Done()
				start.Wait()
				errs[i] = deps.AuthContractRepo.BindServiceAccountProfile(s.SuiteCtx, bot, tenants[i], tenants[i])
			}(i)
		}
		start.Done()
		done.Wait()

		winners := 0
		for i, err := range errs {
			if err == nil {
				winners++
				continue
			}
			s.Require().ErrorIs(err, repository.ErrProfileBoundToAnotherTenant, "round %d contender %d", round, i)
		}
		s.Equal(1, winners, "round %d", round)
	}
}

// A bot claimed by another tenant is refused by the binding even when the
// claimant has no service account yet, i.e. when the pre-insert checks
// cannot see the competing claim.
func (s *BusinessTestSuite) TestCreateServiceAccountV2_RefusesBotClaimedByAnotherTenant() {
	deps := s.SuiteDeps
	claimant := s.setupTenantAndPartition()
	bot := deps.Profiles.Add(profilev1.ProfileType_BOT)
	s.Require().NoError(deps.AuthContractRepo.BindServiceAccountProfile(
		s.SuiteCtx, bot, claimant.TenantID, claimant.GetID()))

	partition := s.setupTenantAndPartition()
	ctx := s.WithAuthClaims(s.SuiteCtx, partition.TenantID, partition.GetID(), util.IDString())
	_, err := deps.AuthContractBusiness.CreateServiceAccount(ctx, serviceAccountRequest(partition.GetID(), bot, "late-bot"))
	s.Require().ErrorIs(err, business.ErrServiceAccountProfileForeignTenant)
	s.Require().ErrorIs(err, repository.ErrProfileBoundToAnotherTenant)
	s.Equal(connect.CodeInvalidArgument, connect.CodeOf(err))
	accounts, err := deps.ServiceAccountRepo.ListByPartition(ctx, partition.GetID())
	s.Require().NoError(err)
	s.Empty(accounts)

	claimantCtx := s.WithAuthClaims(s.SuiteCtx, claimant.TenantID, claimant.GetID(), util.IDString())
	_, err = deps.AuthContractBusiness.CreateServiceAccount(claimantCtx,
		serviceAccountRequest(claimant.GetID(), bot, "claimed-bot"))
	s.Require().NoError(err, "the claiming tenant can still bind its bot")
}

// The backfill migration must apply on any existing data: bots bound in one
// tenant get a binding, bots already shared across tenants are skipped (and
// reported by the audit), and re-running it changes nothing.
func (s *BusinessTestSuite) TestProfileBindingBackfillMigration_SkipsSharedProfiles() {
	deps := s.SuiteDeps
	tenantA := s.setupTenantAndPartition()
	tenantB := s.setupTenantAndPartition()
	ctxA := s.WithAuthClaims(s.SuiteCtx, tenantA.TenantID, tenantA.GetID(), util.IDString())
	ctxB := s.WithAuthClaims(s.SuiteCtx, tenantB.TenantID, tenantB.GetID(), util.IDString())
	plant := func(ctx context.Context, partition *models.Partition, profileID string) {
		s.Require().NoError(deps.ServiceAccountRepo.Create(ctx, &models.ServiceAccount{
			Name: "legacy", ProfileID: profileID, ClientID: util.IDString(), Type: "external",
			BaseModel: data.BaseModel{TenantID: partition.TenantID, PartitionID: partition.GetID()},
		}))
	}
	ownBot, sharedBot := util.IDString(), util.IDString()
	plant(ctxA, tenantA, ownBot)
	plant(ctxA, tenantA, ownBot)
	plant(ctxA, tenantA, sharedBot)
	plant(ctxB, tenantB, sharedBot)

	migration, err := os.ReadFile("../../migrations/0001/20261129_01_service_account_profile_bindings.sql")
	s.Require().NoError(err)
	conn := s.adminConn()
	for range 2 {
		_, err = conn.Exec(s.SuiteCtx, string(migration))
		s.Require().NoError(err)
	}

	var owner string
	s.Require().NoError(conn.QueryRow(s.SuiteCtx,
		"SELECT tenant_id FROM public.service_account_profile_bindings WHERE id = $1", ownBot).Scan(&owner))
	s.Equal(tenantA.TenantID, owner)
	var shared int
	s.Require().NoError(conn.QueryRow(s.SuiteCtx,
		"SELECT count(*) FROM public.service_account_profile_bindings WHERE id = $1", sharedBot).Scan(&shared))
	s.Zero(shared, "a profile shared across tenants is left for the audit, not bound")
}

// Accounts created before creation-time validation (or seeded directly) may
// carry any profile; the audit must surface each unsafe binding.
func (s *BusinessTestSuite) TestAuditServiceAccountProfiles_ReportsUnsafeBindings() {
	deps := s.SuiteDeps
	tenantA := s.setupTenantAndPartition()
	tenantB := s.setupTenantAndPartition()
	ctxA := s.WithAuthClaims(s.SuiteCtx, tenantA.TenantID, tenantA.GetID(), util.IDString())
	ctxB := s.WithAuthClaims(s.SuiteCtx, tenantB.TenantID, tenantB.GetID(), util.IDString())

	plantTyped := func(ctx context.Context, partition *models.Partition, profileID, accountType string) *models.ServiceAccount {
		account := &models.ServiceAccount{
			Name:      "legacy-" + util.RandomAlphaNumericString(6),
			ProfileID: profileID,
			ClientID:  util.IDString(),
			Type:      accountType,
			BaseModel: data.BaseModel{TenantID: partition.TenantID, PartitionID: partition.GetID()},
		}
		s.Require().NoError(deps.ServiceAccountRepo.Create(ctx, account))
		return account
	}
	plant := func(ctx context.Context, partition *models.Partition, profileID string) *models.ServiceAccount {
		return plantTyped(ctx, partition, profileID, "external")
	}

	tenantInternal := plantTyped(ctxA, tenantA, deps.Profiles.Add(profilev1.ProfileType_BOT), "internal")
	personBound := plant(ctxA, tenantA, deps.Profiles.Add(profilev1.ProfileType_PERSON))
	missing := plant(ctxA, tenantA, util.IDString())
	sharedBot := deps.Profiles.Add(profilev1.ProfileType_BOT)
	sharedA := plant(ctxA, tenantA, sharedBot)
	sharedB := plant(ctxB, tenantB, sharedBot)
	healthy := plant(ctxA, tenantA, deps.Profiles.Add(profilev1.ProfileType_BOT))

	audit, err := business.AuditServiceAccountProfiles(s.SuiteCtx, deps.ServiceAccountRepo, deps.ClientRepo, deps.Profiles)
	s.Require().NoError(err)

	reasons := map[string][]string{}
	for _, finding := range audit.Findings {
		reasons[finding.ServiceAccountID] = append(reasons[finding.ServiceAccountID], finding.Reason)
	}
	s.Equal([]string{business.ProfileFindingNotBot}, reasons[personBound.GetID()])
	s.Equal([]string{business.ProfileFindingNotFound}, reasons[missing.GetID()])
	s.Equal([]string{business.ProfileFindingSharedAcrossTenants}, reasons[sharedA.GetID()])
	s.Equal([]string{business.ProfileFindingSharedAcrossTenants}, reasons[sharedB.GetID()])
	s.Equal([]string{business.ProfileFindingInternalOutsideRoot}, reasons[tenantInternal.GetID()])
	s.NotContains(reasons, healthy.GetID())
	s.GreaterOrEqual(audit.Scanned, 6)

	deps.Profiles.FailWith(connect.NewError(connect.CodeUnavailable, "profile service down"))
	defer deps.Profiles.FailWith(nil)
	audit, err = business.AuditServiceAccountProfiles(s.SuiteCtx, deps.ServiceAccountRepo, deps.ClientRepo, deps.Profiles)
	s.Require().NoError(err)
	for _, finding := range audit.Findings {
		if finding.ServiceAccountID == healthy.GetID() {
			s.Equal(business.ProfileFindingLookupFailed, finding.Reason)
		}
	}

	_, err = business.AuditServiceAccountProfiles(s.SuiteCtx, deps.ServiceAccountRepo, deps.ClientRepo, nil)
	s.Require().ErrorIs(err, business.ErrServiceAccountProfileCheckUnavailable)
}

func (s *BusinessTestSuite) TestAuthorizationSchemaFailureRemainsPendingAndFailsReconciliation() {
	ctx := s.SuiteCtx
	deps := s.SuiteDeps
	partition := s.setupTenantAndPartition()
	ctx = s.WithAuthClaims(ctx, partition.TenantID, partition.GetID(), util.IDString())

	serviceAccount := &models.ServiceAccount{
		Name:      "schema-test",
		ProfileID: util.IDString(),
		ClientID:  util.IDString(),
		Type:      "internal",
		BaseModel: data.BaseModel{TenantID: partition.TenantID, PartitionID: partition.GetID()},
	}
	s.Require().NoError(deps.ServiceAccountRepo.Create(ctx, serviceAccount))
	policy, err := deps.AuthorizationPolicyRepo.Replace(ctx, serviceAccount, []repository.AuthorizationGrant{{
		Namespace:   "service_profile",
		Scope:       models.AuthorizationScopePartitionOnly,
		Permissions: []string{"profile_view"},
	}})
	s.Require().NoError(err)

	reconciler := events.NewAuthzServiceAccountSyncEventHandler(
		deps.ServiceAccountRepo,
		deps.PartitionRepo,
		deps.AuthorizationPolicyRepo,
		deps.ServiceNamespaceRepo,
		deps.AuthContractRepo,
		nil,
		schemaMissingAuthorizer{},
	)
	payload := map[string]any{"id": serviceAccount.GetID(), "generation": float64(policy.Generation)}
	err = reconciler.Execute(ctx, &payload)
	s.Require().NoError(err)

	failed, err := deps.AuthorizationPolicyRepo.GetByServiceAccountID(ctx, serviceAccount.GetID())
	s.Require().NoError(err)
	s.Equal(models.AuthorizationPolicyFailed, failed.Policy.Status)
	s.Equal(int32(1), failed.Policy.RetryCount)
	s.Equal("schema_not_ready", failed.Policy.LastErrorCode)
	s.NotNil(failed.Policy.NextAttemptAt)

	// Schema-not-ready (missing Keto OPL) must not fail the whole setup reconcile;
	// policies stay non-applied and can be retried after OPL lands.
	err = reconciler.ReconcilePending(ctx)
	s.Require().NoError(err)
	failed, err = deps.AuthorizationPolicyRepo.GetByServiceAccountID(ctx, serviceAccount.GetID())
	s.Require().NoError(err)
	s.Equal(models.AuthorizationPolicyFailed, failed.Policy.Status)
	s.Equal("schema_not_ready", failed.Policy.LastErrorCode)
	s.Equal(int32(2), failed.Policy.RetryCount)
}

// A grant anchored on a partition that no longer exists is skipped (and
// logged); the account's other grants still apply and the policy is applied.
func (s *BusinessTestSuite) TestPolicyReconciliation_SkipsGrantWithMissingAnchor() {
	deps := s.SuiteDeps
	partition := s.setupTenantAndPartition()
	ctx := s.WithAuthClaims(s.SuiteCtx, partition.TenantID, partition.GetID(), util.IDString())
	serviceAccount := &models.ServiceAccount{
		Name: "anchor-test", ProfileID: util.IDString(), ClientID: util.IDString(), Type: "internal",
		BaseModel: data.BaseModel{TenantID: partition.TenantID, PartitionID: partition.GetID()},
	}
	s.Require().NoError(deps.ServiceAccountRepo.Create(ctx, serviceAccount))
	policy, err := deps.AuthorizationPolicyRepo.Replace(ctx, serviceAccount, []repository.AuthorizationGrant{
		{Namespace: "service_profile", Scope: models.AuthorizationScopePartitionOnly, Permissions: []string{"profile_view"}},
		{Namespace: "service_profile", Scope: models.AuthorizationScopePartitionTree, Permissions: []string{"profile_update"},
			TargetPartitionID: util.IDString()},
	})
	s.Require().NoError(err)

	auth := s.SuiteSvc.SecurityManager().GetAuthorizer(ctx)
	reconciler := events.NewAuthzServiceAccountSyncEventHandler(
		deps.ServiceAccountRepo, deps.PartitionRepo, deps.AuthorizationPolicyRepo,
		deps.ServiceNamespaceRepo, deps.AuthContractRepo, nil, auth,
	)
	payload := map[string]any{"id": serviceAccount.GetID(), "generation": float64(policy.Generation)}
	s.Require().NoError(reconciler.Execute(ctx, &payload))

	state, err := deps.AuthorizationPolicyRepo.GetByServiceAccountID(ctx, serviceAccount.GetID())
	s.Require().NoError(err)
	s.Equal(models.AuthorizationPolicyApplied, state.Policy.Status, state.Policy.LastError)
	s.Equal(policy.Generation, state.Policy.AppliedGeneration)
	result, err := auth.Check(ctx, security.CheckRequest{
		Object:     security.ObjectRef{Namespace: "service_profile", ID: partition.TenantID + "/" + partition.GetID()},
		Permission: "profile_view",
		Subject:    security.SubjectRef{Namespace: security.NamespaceProfile, ID: serviceAccount.ProfileID},
	})
	s.Require().NoError(err)
	s.True(result.Allowed, "the grant with a live anchor is applied")
}

// Tenant Business Tests
// ========================

func (s *BusinessTestSuite) TestCreateTenant() {
	ctx := s.SuiteCtx
	deps := s.SuiteDeps

	profileID := util.IDString()
	tenantID := util.IDString()
	ctx = s.WithAuthClaims(ctx, tenantID, tenantID, profileID)

	resp, err := deps.TenantBusiness.CreateTenant(ctx, &tenancyv1.CreateTenantRequest{
		Name:        "Test Tenant",
		Description: "A test tenant",
		Environment: tenancyv1.TenantEnvironment_TENANT_ENVIRONMENT_PRODUCTION,
	})

	s.Require().NoError(err)
	s.Require().NotEmpty(resp.Id)
	s.Require().Equal("Test Tenant", resp.Name)
	s.Require().Equal("A test tenant", resp.Description)
	s.Require().Equal(tenancyv1.TenantEnvironment_TENANT_ENVIRONMENT_PRODUCTION, resp.GetEnvironment())
}

func (s *BusinessTestSuite) TestCreateTenant_RequiresNameAndEnvironment() {
	ctx := s.SuiteCtx
	deps := s.SuiteDeps
	ctx = s.WithAuthClaims(ctx, util.IDString(), util.IDString(), util.IDString())

	_, err := deps.TenantBusiness.CreateTenant(ctx, &tenancyv1.CreateTenantRequest{
		Name:        "  ",
		Environment: tenancyv1.TenantEnvironment_TENANT_ENVIRONMENT_PRODUCTION,
	})
	s.Require().Error(err)
	s.Contains(err.Error(), "name")

	_, err = deps.TenantBusiness.CreateTenant(ctx, &tenancyv1.CreateTenantRequest{
		Name: "Valid Name",
	})
	s.Require().Error(err)
	s.Contains(err.Error(), "environment")
}

func (s *BusinessTestSuite) TestGetTenant() {
	ctx := s.SuiteCtx
	deps := s.SuiteDeps

	tenant := s.createTestTenant("Get Me")
	tenant.Description = "Desc"

	// Match the scoping fields from the unscoped create
	ctx = s.WithAuthClaims(ctx, tenant.TenantID, tenant.PartitionID, util.IDString())

	fetched, err := deps.TenantBusiness.GetTenant(ctx, tenant.GetID())
	s.Require().NoError(err)
	s.Equal(tenant.GetID(), fetched.Id)
	s.Equal("Get Me", fetched.Name)
}

func (s *BusinessTestSuite) TestGetTenant_NotFound() {
	ctx := s.SuiteCtx
	deps := s.SuiteDeps

	ctx = s.WithAuthClaims(ctx, util.IDString(), util.IDString(), util.IDString())

	_, err := deps.TenantBusiness.GetTenant(ctx, "nonexistent")
	s.Require().Error(err)
}

func (s *BusinessTestSuite) TestUpdateTenant_Name() {
	ctx := s.SuiteCtx
	deps := s.SuiteDeps

	tenant := s.createTestTenant("OldName")
	ctx = s.WithAuthClaims(ctx, tenant.TenantID, tenant.PartitionID, util.IDString())

	updated, err := deps.TenantBusiness.UpdateTenant(ctx, &tenancyv1.UpdateTenantRequest{
		Id:   tenant.GetID(),
		Name: "NewName",
	})

	s.Require().NoError(err)
	s.Equal("NewName", updated.Name)
}

func (s *BusinessTestSuite) TestUpdateTenant_Properties() {
	ctx := s.SuiteCtx
	deps := s.SuiteDeps

	tenant := s.createTestTenant("PropsTest")
	ctx = s.WithAuthClaims(ctx, tenant.TenantID, tenant.PartitionID, util.IDString())

	props, _ := structpb.NewStruct(map[string]any{"key": "value"})

	updated, err := deps.TenantBusiness.UpdateTenant(ctx, &tenancyv1.UpdateTenantRequest{
		Id:         tenant.GetID(),
		Properties: props,
	})

	s.Require().NoError(err)
	s.NotNil(updated.Properties)

	fetchedProps := updated.Properties.AsMap()
	s.Equal("value", fetchedProps["key"])
}

func (s *BusinessTestSuite) TestListTenant() {
	ctx := s.SuiteCtx
	deps := s.SuiteDeps

	// Create in unscoped context
	for _, n := range []string{"L1", "L2"} {
		s.createTestTenant(n)
	}

	// ListTenant uses profile_id from claims Subject as search filter.
	// Use claims with empty tenant/partition to match unscoped tenants,
	// and empty Subject to avoid profile_id filtering.
	claims := &security.AuthenticationClaims{
		AccessID:  util.IDString(),
		SessionID: util.IDString(),
		DeviceID:  "test-device",
	}
	ctx = claims.ClaimsToContext(ctx)

	tenants, err := deps.TenantBusiness.ListTenant(ctx, &tenancyv1.ListTenantRequest{})
	s.Require().NoError(err)
	s.GreaterOrEqual(len(tenants), 2)
}

func (s *BusinessTestSuite) TestListTenantByEnvironment() {
	ctx := s.SuiteCtx
	deps := s.SuiteDeps

	productionTenant := &models.Tenant{Name: "Prod", Environment: tenantenv.Production}
	err := deps.TenantRepo.Create(ctx, productionTenant)
	s.Require().NoError(err)

	stagingTenant := &models.Tenant{Name: "Stage", Environment: tenantenv.Staging}
	err = deps.TenantRepo.Create(ctx, stagingTenant)
	s.Require().NoError(err)

	claims := &security.AuthenticationClaims{
		AccessID:  util.IDString(),
		SessionID: util.IDString(),
		DeviceID:  "test-device",
	}
	ctx = claims.ClaimsToContext(ctx)

	tenants, err := deps.TenantBusiness.ListTenant(ctx, &tenancyv1.ListTenantRequest{
		Environment: tenancyv1.TenantEnvironment_TENANT_ENVIRONMENT_STAGING,
	})
	s.Require().NoError(err)
	// Seed migrations include staging tenants (Stawi Development, etc.), so
	// assert the just-created tenant is in the result and every returned
	// tenant has the requested environment, not an exact count.
	var found *tenancyv1.TenantObject
	for _, t := range tenants {
		s.Equal(tenancyv1.TenantEnvironment_TENANT_ENVIRONMENT_STAGING, t.GetEnvironment())
		if t.GetId() == stagingTenant.GetID() {
			found = t
		}
	}
	s.Require().NotNil(found, "created staging tenant should be in the listing")
}

// ========================
// Partition Business Tests
// ========================

func (s *BusinessTestSuite) TestCreatePartition() {
	ctx := s.SuiteCtx
	deps := s.SuiteDeps

	tenant := s.createTestTenant("CP Tenant")

	claims := &security.AuthenticationClaims{
		TenantID:    tenant.TenantID,
		PartitionID: tenant.PartitionID,
		AccessID:    util.IDString(),
		SessionID:   util.IDString(),
		DeviceID:    "test-device",
	}
	ctx = claims.ClaimsToContext(ctx)

	resp, err := deps.PartitionBusiness.CreatePartition(ctx, &tenancyv1.CreatePartitionRequest{
		TenantId:    tenant.GetID(),
		Name:        "Partition A",
		Description: "desc",
		Properties: func() *structpb.Struct {
			props, _ := structpb.NewStruct(map[string]any{
				partitionpolicy.PropertyAllowAutoAccess:  false,
				partitionpolicy.PropertyAccessRequestURI: "https://members.example.com/apply",
			})
			return props
		}(),
	})

	s.Require().NoError(err)
	s.NotEmpty(resp.Id)
	s.Equal("Partition A", resp.Name)
	s.Equal(tenant.GetID(), resp.GetTenantId(), "partition must belong to the target tenant")
	s.Equal(false, resp.GetProperties().AsMap()[partitionpolicy.PropertyAllowAutoAccess])
	s.Equal("https://members.example.com/apply", resp.GetProperties().AsMap()[partitionpolicy.PropertyAccessRequestURI])

	// Stored row must be self-scoped: partition_id == id for RLS child resources.
	stored, err := deps.PartitionRepo.GetByID(security.SkipTenancyChecksOnClaims(ctx), resp.GetId())
	s.Require().NoError(err)
	s.Equal(tenant.GetID(), stored.TenantID)
	s.Equal(stored.GetID(), stored.PartitionID, "partition_id must self-reference the partition id")
}

func (s *BusinessTestSuite) TestCreatePartition_RequiresNameAndTenant() {
	ctx := s.SuiteCtx
	deps := s.SuiteDeps
	tenant := s.createTestTenant("CP Validation")
	ctx = s.WithAuthClaims(ctx, tenant.GetID(), tenant.GetID(), util.IDString())

	_, err := deps.PartitionBusiness.CreatePartition(ctx, &tenancyv1.CreatePartitionRequest{
		TenantId: tenant.GetID(),
		Name:     "  ",
	})
	s.Require().Error(err)
	s.Contains(err.Error(), "name")

	_, err = deps.PartitionBusiness.CreatePartition(ctx, &tenancyv1.CreatePartitionRequest{
		Name: "orphan",
	})
	s.Require().Error(err)
	s.Contains(err.Error(), "tenant_id")
}

func (s *BusinessTestSuite) TestCreatePartition_ParentMustSameTenant() {
	ctx := s.SuiteCtx
	deps := s.SuiteDeps

	tenantA := s.createTestTenant("Parent A")
	tenantB := s.createTestTenant("Parent B")
	partitionB := s.createTestPartition(tenantB.GetID())

	// System path so create can resolve parent across tenants for the negative check;
	// CreatePartition still rejects when parent.TenantID != target tenant.
	ctx = security.SkipTenancyChecksOnClaims(ctx)

	_, err := deps.PartitionBusiness.CreatePartition(ctx, &tenancyv1.CreatePartitionRequest{
		TenantId: tenantA.GetID(),
		ParentId: partitionB.GetID(),
		Name:     "cross-tenant-child",
	})
	s.Require().Error(err)
	s.Contains(err.Error(), "same tenant")
}

func (s *BusinessTestSuite) TestCreatePartition_InvalidTenant() {
	ctx := s.SuiteCtx
	deps := s.SuiteDeps

	claims := &security.AuthenticationClaims{
		TenantID:    util.IDString(),
		PartitionID: util.IDString(),
		AccessID:    util.IDString(),
		SessionID:   util.IDString(),
		DeviceID:    "test-device",
	}
	ctx = claims.ClaimsToContext(ctx)

	_, err := deps.PartitionBusiness.CreatePartition(ctx, &tenancyv1.CreatePartitionRequest{
		TenantId: "nonexistent-tenant",
		Name:     "Bad",
	})
	s.Require().Error(err)
}

func (s *BusinessTestSuite) TestGetPartition() {
	ctx := s.SuiteCtx
	deps := s.SuiteDeps

	tenant := s.createTestTenant("GP")
	partition := s.createTestPartition(tenant.GetID())
	ctx = s.WithAuthClaims(ctx, tenant.GetID(), partition.GetID(), util.IDString())

	fetched, err := deps.PartitionBusiness.GetPartition(ctx, &tenancyv1.GetPartitionRequest{Id: partition.GetID()})
	s.Require().NoError(err)
	s.Equal(partition.GetID(), fetched.Id)
}

func (s *BusinessTestSuite) TestGetPartition_ServiceMatrix() {
	ctx := s.SuiteCtx
	deps := s.SuiteDeps

	tenant := s.createTestTenant("SM")
	partition := s.createTestPartition(tenant.GetID())

	partition.Properties = data.JSONMap{
		"client_secret": "top-secret",
	}
	_, err := deps.PartitionRepo.Update(ctx, partition, "properties")
	s.Require().NoError(err)

	// Set subject to "service_matrix" to trigger enrichment
	claims := &security.AuthenticationClaims{
		TenantID:    tenant.GetID(),
		PartitionID: partition.GetID(),
		AccessID:    util.IDString(),
		SessionID:   util.IDString(),
		DeviceID:    "test-device",
	}
	claims.Subject = "service_matrix"
	ctx = claims.ClaimsToContext(ctx)

	fetched, err := deps.PartitionBusiness.GetPartition(ctx, &tenancyv1.GetPartitionRequest{Id: partition.GetID()})
	s.Require().NoError(err)
	s.Equal("top-secret", fetched.Properties.AsMap()["client_secret"])
	s.NotEmpty(fetched.Properties.AsMap()["client_discovery_uri"])
}

func (s *BusinessTestSuite) TestGetPartition_NoClaims() {
	ctx := s.SuiteCtx
	deps := s.SuiteDeps

	tenant := s.createTestTenant("NC")
	partition := s.createTestPartition(tenant.GetID())

	_, err := deps.PartitionBusiness.GetPartition(ctx, &tenancyv1.GetPartitionRequest{Id: partition.GetID()})
	s.Require().Error(err)
	s.Contains(err.Error(), "known entities")
}

func (s *BusinessTestSuite) TestUpdatePartition() {
	ctx := s.SuiteCtx
	deps := s.SuiteDeps

	tenant := s.createTestTenant("UP")
	partition := s.createTestPartition(tenant.GetID())
	ctx = s.WithAuthClaims(ctx, tenant.GetID(), partition.GetID(), util.IDString())

	updated, err := deps.PartitionBusiness.UpdatePartition(ctx, &tenancyv1.UpdatePartitionRequest{
		Id:          partition.GetID(),
		Name:        "Updated Name",
		Description: "Updated Desc",
		Properties: func() *structpb.Struct {
			props, _ := structpb.NewStruct(map[string]any{
				partitionpolicy.PropertyAllowAutoAccess:  false,
				partitionpolicy.PropertyAccessRequestURI: "https://members.example.com/request",
			})
			return props
		}(),
	})
	s.Require().NoError(err)
	s.Equal("Updated Name", updated.Name)
	s.Equal("Updated Desc", updated.Description)
	s.Equal(false, updated.GetProperties().AsMap()[partitionpolicy.PropertyAllowAutoAccess])
	s.Equal("https://members.example.com/request", updated.GetProperties().AsMap()[partitionpolicy.PropertyAccessRequestURI])
}

func (s *BusinessTestSuite) TestListPartition() {
	ctx := s.SuiteCtx
	deps := s.SuiteDeps

	tenant := s.createTestTenant("LP")
	partition := s.createTestPartition(tenant.GetID())

	// ListPartition applies TenancyPartition scope and buildSearchQuery adds
	// profile_id filter from claims Subject. Use claims with matching
	// tenant+partition but no Subject to avoid the profile_id filter.
	claims := &security.AuthenticationClaims{
		TenantID:    tenant.GetID(),
		PartitionID: partition.GetID(),
		AccessID:    util.IDString(),
		SessionID:   util.IDString(),
		DeviceID:    "test-device",
	}
	ctx = claims.ClaimsToContext(ctx)

	partitions, err := deps.PartitionBusiness.ListPartition(ctx, &tenancyv1.ListPartitionRequest{})
	s.Require().NoError(err)
	s.Require().NotEmpty(partitions)
	// Seed migrations create partitions for Thesa/Stawi/Ant Investor that
	// share the listing with the test-created partition, so assert
	// presence rather than position.
	var found bool
	for _, p := range partitions {
		if p.GetId() == partition.GetID() {
			found = true
			break
		}
	}
	s.True(found, "created partition should appear in the listing")
}

func (s *BusinessTestSuite) TestGetPartitionParents() {
	ctx := s.SuiteCtx
	deps := s.SuiteDeps

	tenant := s.createTestTenant("PP")
	parent := s.createTestPartition(tenant.GetID())

	childID := util.IDString()
	child := &models.Partition{
		Name:     "Child",
		ParentID: parent.GetID(),
		BaseModel: data.BaseModel{
			ID:          childID,
			TenantID:    tenant.GetID(),
			PartitionID: childID,
		},
	}
	err := deps.PartitionRepo.Create(ctx, child)
	s.Require().NoError(err)

	ctx = s.WithAuthClaims(ctx, tenant.GetID(), childID, util.IDString())

	parents, err := deps.PartitionBusiness.GetPartitionParents(ctx, &tenancyv1.GetPartitionParentsRequest{Id: childID})
	s.Require().NoError(err)
	s.GreaterOrEqual(len(parents), 1)
	s.Equal(parent.GetID(), parents[0].Id)
}

// ========================
// Partition Role Tests
// ========================

func (s *BusinessTestSuite) TestCreatePartitionRole() {
	ctx := s.SuiteCtx
	deps := s.SuiteDeps

	tenant := s.createTestTenant("PR")
	partition := s.createTestPartition(tenant.GetID())
	ctx = s.WithAuthClaims(ctx, tenant.GetID(), partition.GetID(), util.IDString())

	role, err := deps.PartitionBusiness.CreatePartitionRole(ctx, &tenancyv1.CreatePartitionRoleRequest{
		PartitionId: partition.GetID(),
		Name:        "admin",
	})
	s.Require().NoError(err)
	s.NotEmpty(role.GetId())
	s.Equal(partition.GetID(), role.GetPartitionId())
	s.Equal("admin", role.Name)
}

// A partition role may not take a reserved name: internal in a user's roles
// claim makes Frame treat them as an internal caller, and a service role
// becomes tenancy_access#service.
func (s *BusinessTestSuite) TestPartitionRole_RejectsReservedNames() {
	tenant := s.createTestTenant("PRR")
	partition := s.createTestPartition(tenant.GetID())
	ctx := s.WithAuthClaims(s.SuiteCtx, tenant.GetID(), partition.GetID(), util.IDString())

	reserved := []string{"internal", "Internal", " internal ", "service", "system", "external", "system_internal"}
	for _, name := range reserved {
		_, err := s.SuiteDeps.PartitionBusiness.CreatePartitionRole(ctx, &tenancyv1.CreatePartitionRoleRequest{
			PartitionId: partition.GetID(),
			Name:        name,
		})
		s.Require().Error(err, name)
		s.Equal(connect.CodeInvalidArgument, connect.CodeOf(err), name)
	}

	role, err := s.SuiteDeps.PartitionBusiness.CreatePartitionRole(ctx, &tenancyv1.CreatePartitionRoleRequest{
		PartitionId: partition.GetID(),
		Name:        "reviewer",
	})
	s.Require().NoError(err)
	for _, name := range reserved {
		_, err = s.SuiteDeps.PartitionBusiness.UpdatePartitionRole(ctx, &tenancyv1.UpdatePartitionRoleRequest{
			Id:   role.GetId(),
			Name: name,
		})
		s.Require().Error(err, name)
		s.Equal(connect.CodeInvalidArgument, connect.CodeOf(err), name)
	}
	stored, err := s.SuiteDeps.PartitionRoleRepo.GetByID(s.SuiteCtx, role.GetId())
	s.Require().NoError(err)
	s.Equal("reviewer", stored.Name, "a refused rename changes nothing")
}

func (s *BusinessTestSuite) TestListPartitionRoles() {
	ctx := s.SuiteCtx
	deps := s.SuiteDeps

	tenant := s.createTestTenant("LPR")
	partition := s.createTestPartition(tenant.GetID())

	for _, name := range []string{"admin", "viewer"} {
		role := &models.PartitionRole{
			Name: name,
			BaseModel: data.BaseModel{
				TenantID:    tenant.GetID(),
				PartitionID: partition.GetID(),
			},
		}
		err := deps.PartitionRoleRepo.Create(ctx, role)
		s.Require().NoError(err)
	}

	ctx = s.WithAuthClaims(ctx, tenant.GetID(), partition.GetID(), util.IDString())

	resp, err := deps.PartitionBusiness.ListPartitionRoles(ctx, &tenancyv1.ListPartitionRoleRequest{
		PartitionId: partition.GetID(),
	})
	s.Require().NoError(err)
	s.GreaterOrEqual(len(resp.Data), 2)
}

func (s *BusinessTestSuite) TestRemovePartitionRole() {
	ctx := s.SuiteCtx
	deps := s.SuiteDeps

	tenant := s.createTestTenant("RPR")
	partition := s.createTestPartition(tenant.GetID())

	role := &models.PartitionRole{
		Name: "doomed",
		BaseModel: data.BaseModel{
			TenantID:    tenant.GetID(),
			PartitionID: partition.GetID(),
		},
	}
	err := deps.PartitionRoleRepo.Create(ctx, role)
	s.Require().NoError(err)

	ctx = s.WithAuthClaims(ctx, tenant.GetID(), partition.GetID(), util.IDString())

	err = deps.PartitionBusiness.RemovePartitionRole(ctx, &tenancyv1.RemovePartitionRoleRequest{
		Id: role.GetID(),
	})
	s.Require().NoError(err)

	_, err = deps.PartitionRoleRepo.GetByID(ctx, role.GetID())
	s.Require().Error(err)
}

// ========================
// Access Business Tests
// ========================

func (s *BusinessTestSuite) newGetPageByPartitionAndName(partitionID, name string) *tenancyv1.GetPageRequest {
	req := &tenancyv1.GetPageRequest{}
	req.SetPartitionId(partitionID)
	req.SetName(name)
	return req
}

func (s *BusinessTestSuite) newCreateAccessReq(partitionID, profileID string) *tenancyv1.CreateAccessRequest {
	req := &tenancyv1.CreateAccessRequest{}
	req.SetPartitionId(partitionID)
	req.SetProfileId(profileID)
	return req
}

func (s *BusinessTestSuite) newGetAccessByIDReq(accessID string) *tenancyv1.GetAccessRequest {
	req := &tenancyv1.GetAccessRequest{}
	req.SetAccessId(accessID)
	return req
}

func (s *BusinessTestSuite) newGetAccessByPartitionProfileReq(partitionID, profileID string) *tenancyv1.GetAccessRequest {
	req := &tenancyv1.GetAccessRequest{}
	req.SetPartitionId(partitionID)
	req.SetProfileId(profileID)
	return req
}

func (s *BusinessTestSuite) TestCreateAccess() {
	ctx := s.SuiteCtx
	deps := s.SuiteDeps

	tenant := s.createTestTenant("CA")
	partition := s.createTestPartition(tenant.GetID())

	profileID := util.IDString()
	ctx = s.WithAuthClaims(ctx, tenant.GetID(), partition.GetID(), profileID)

	resp, err := deps.AccessBusiness.CreateAccess(ctx, s.newCreateAccessReq(partition.GetID(), profileID))
	s.Require().NoError(err)
	s.NotEmpty(resp.GetId())
	s.Equal(partition.GetID(), resp.GetPartition().GetId())
	s.Equal(tenant.GetID(), resp.GetPartition().GetTenantId())

	// Access row must carry the full tenancy pair from the partition.
	stored, err := deps.AccessRepo.GetByID(ctx, resp.GetId())
	s.Require().NoError(err)
	s.Equal(tenant.GetID(), stored.TenantID)
	s.Equal(partition.GetID(), stored.PartitionID)
	s.Equal(profileID, stored.ProfileID)
}

func (s *BusinessTestSuite) TestCreateAccess_RequiresPartitionAndProfile() {
	ctx := s.SuiteCtx
	deps := s.SuiteDeps
	tenant := s.createTestTenant("CA Val")
	partition := s.createTestPartition(tenant.GetID())
	ctx = s.WithAuthClaims(ctx, tenant.GetID(), partition.GetID(), util.IDString())

	_, err := deps.AccessBusiness.CreateAccess(ctx, s.newCreateAccessReq(partition.GetID(), ""))
	s.Require().Error(err)
	s.Contains(err.Error(), "profile_id")

	_, err = deps.AccessBusiness.CreateAccess(ctx, s.newCreateAccessReq("", util.IDString()))
	s.Require().Error(err)
	s.Contains(err.Error(), "partition_id")
}

func (s *BusinessTestSuite) TestCreateAccess_Idempotent() {
	ctx := s.SuiteCtx
	deps := s.SuiteDeps

	tenant := s.createTestTenant("CAI")
	partition := s.createTestPartition(tenant.GetID())

	profileID := util.IDString()
	ctx = s.WithAuthClaims(ctx, tenant.GetID(), partition.GetID(), profileID)

	req := s.newCreateAccessReq(partition.GetID(), profileID)

	first, err := deps.AccessBusiness.CreateAccess(ctx, req)
	s.Require().NoError(err)

	second, err := deps.AccessBusiness.CreateAccess(ctx, req)
	s.Require().NoError(err)
	s.Equal(first.GetId(), second.GetId())
}

func (s *BusinessTestSuite) TestGetAccess_ByID() {
	ctx := s.SuiteCtx
	deps := s.SuiteDeps

	tenant := s.createTestTenant("GAI")
	partition := s.createTestPartition(tenant.GetID())

	profileID := util.IDString()
	ctx = s.WithAuthClaims(ctx, tenant.GetID(), partition.GetID(), profileID)

	created, err := deps.AccessBusiness.CreateAccess(ctx, s.newCreateAccessReq(partition.GetID(), profileID))
	s.Require().NoError(err)

	fetched, err := deps.AccessBusiness.GetAccess(ctx, s.newGetAccessByIDReq(created.GetId()))
	s.Require().NoError(err)
	s.Equal(created.GetId(), fetched.GetId())
	s.Equal(partition.GetID(), fetched.GetPartition().GetId())
}

func (s *BusinessTestSuite) TestGetAccess_ByPartitionAndProfile() {
	ctx := s.SuiteCtx
	deps := s.SuiteDeps

	tenant := s.createTestTenant("GAPP")
	partition := s.createTestPartition(tenant.GetID())

	profileID := util.IDString()
	ctx = s.WithAuthClaims(ctx, tenant.GetID(), partition.GetID(), profileID)

	created, err := deps.AccessBusiness.CreateAccess(ctx, s.newCreateAccessReq(partition.GetID(), profileID))
	s.Require().NoError(err)

	fetched, err := deps.AccessBusiness.GetAccess(ctx, s.newGetAccessByPartitionProfileReq(partition.GetID(), profileID))
	s.Require().NoError(err)
	s.Equal(created.GetId(), fetched.GetId())
}

func (s *BusinessTestSuite) TestRemoveAccess() {
	ctx := s.SuiteCtx
	deps := s.SuiteDeps

	tenant := s.createTestTenant("RA")
	partition := s.createTestPartition(tenant.GetID())

	profileID := util.IDString()
	ctx = s.WithAuthClaims(ctx, tenant.GetID(), partition.GetID(), profileID)

	created, err := deps.AccessBusiness.CreateAccess(ctx, s.newCreateAccessReq(partition.GetID(), profileID))
	s.Require().NoError(err)

	removeReq := &tenancyv1.RemoveAccessRequest{}
	removeReq.SetId(created.GetId())
	err = deps.AccessBusiness.RemoveAccess(ctx, removeReq)
	s.Require().NoError(err)

	_, err = deps.AccessBusiness.GetAccess(ctx, s.newGetAccessByIDReq(created.GetId()))
	s.Require().Error(err)
}

func (s *BusinessTestSuite) TestCreateAccessRole() {
	ctx := s.SuiteCtx
	deps := s.SuiteDeps

	tenant := s.createTestTenant("CAR")
	partition := s.createTestPartition(tenant.GetID())

	profileID := util.IDString()
	ctx = s.WithAuthClaims(ctx, tenant.GetID(), partition.GetID(), profileID)

	created, err := deps.AccessBusiness.CreateAccess(ctx, s.newCreateAccessReq(partition.GetID(), profileID))
	s.Require().NoError(err)

	role := &models.PartitionRole{
		Name: "editor",
		BaseModel: data.BaseModel{
			TenantID:    tenant.GetID(),
			PartitionID: partition.GetID(),
		},
	}
	err = deps.PartitionRoleRepo.Create(ctx, role)
	s.Require().NoError(err)

	createRoleReq := &tenancyv1.CreateAccessRoleRequest{}
	createRoleReq.SetAccessId(created.GetId())
	createRoleReq.SetPartitionRoleId(role.GetID())
	resp, err := deps.AccessBusiness.CreateAccessRole(ctx, createRoleReq)
	s.Require().NoError(err)
	s.NotEmpty(resp.GetId())
	s.Equal(created.GetId(), resp.GetAccessId())
}

func (s *BusinessTestSuite) TestListAccessRoles() {
	ctx := s.SuiteCtx
	deps := s.SuiteDeps

	tenant := s.createTestTenant("LAR")
	partition := s.createTestPartition(tenant.GetID())

	profileID := util.IDString()
	ctx = s.WithAuthClaims(ctx, tenant.GetID(), partition.GetID(), profileID)

	created, err := deps.AccessBusiness.CreateAccess(ctx, s.newCreateAccessReq(partition.GetID(), profileID))
	s.Require().NoError(err)

	for _, roleName := range []string{"admin", "viewer"} {
		role := &models.PartitionRole{
			Name: roleName,
			BaseModel: data.BaseModel{
				TenantID:    tenant.GetID(),
				PartitionID: partition.GetID(),
			},
		}
		err = deps.PartitionRoleRepo.Create(ctx, role)
		s.Require().NoError(err)

		createRoleReq := &tenancyv1.CreateAccessRoleRequest{}
		createRoleReq.SetAccessId(created.GetId())
		createRoleReq.SetPartitionRoleId(role.GetID())
		_, err = deps.AccessBusiness.CreateAccessRole(ctx, createRoleReq)
		s.Require().NoError(err)
	}

	listReq := &tenancyv1.ListAccessRoleRequest{}
	listReq.SetAccessId(created.GetId())
	resp, err := deps.AccessBusiness.ListAccessRoles(ctx, listReq)
	s.Require().NoError(err)
	s.GreaterOrEqual(len(resp.GetData()), 2)
}

func (s *BusinessTestSuite) TestRemoveAccessRole() {
	ctx := s.SuiteCtx
	deps := s.SuiteDeps

	tenant := s.createTestTenant("RAR")
	partition := s.createTestPartition(tenant.GetID())

	profileID := util.IDString()
	ctx = s.WithAuthClaims(ctx, tenant.GetID(), partition.GetID(), profileID)

	created, err := deps.AccessBusiness.CreateAccess(ctx, s.newCreateAccessReq(partition.GetID(), profileID))
	s.Require().NoError(err)

	role := &models.PartitionRole{
		Name: "temp-role",
		BaseModel: data.BaseModel{
			TenantID:    tenant.GetID(),
			PartitionID: partition.GetID(),
		},
	}
	err = deps.PartitionRoleRepo.Create(ctx, role)
	s.Require().NoError(err)

	createRoleReq := &tenancyv1.CreateAccessRoleRequest{}
	createRoleReq.SetAccessId(created.GetId())
	createRoleReq.SetPartitionRoleId(role.GetID())
	accessRole, err := deps.AccessBusiness.CreateAccessRole(ctx, createRoleReq)
	s.Require().NoError(err)

	removeReq := &tenancyv1.RemoveAccessRoleRequest{}
	removeReq.SetId(accessRole.GetId())
	err = deps.AccessBusiness.RemoveAccessRole(ctx, removeReq)
	s.Require().NoError(err)

	listReq := &tenancyv1.ListAccessRoleRequest{}
	listReq.SetAccessId(created.GetId())
	resp, err := deps.AccessBusiness.ListAccessRoles(ctx, listReq)
	s.Require().NoError(err)
	s.Empty(resp.GetData())
}

// ========================
// Page Business Tests
// ========================

func (s *BusinessTestSuite) TestCreatePage() {
	ctx := s.SuiteCtx
	deps := s.SuiteDeps

	tenant := s.createTestTenant("CPg")
	partition := s.createTestPartition(tenant.GetID())
	ctx = s.WithAuthClaims(ctx, tenant.GetID(), partition.GetID(), util.IDString())

	page, err := deps.PageBusiness.CreatePage(ctx, &tenancyv1.CreatePageRequest{
		PartitionId: partition.GetID(),
		Name:        "login",
		Html:        "<h1>Login</h1>",
	})
	s.Require().NoError(err)
	s.Equal("login", page.Name)
}

func (s *BusinessTestSuite) TestCreatePage_InvalidPartition() {
	ctx := s.SuiteCtx
	deps := s.SuiteDeps

	ctx = s.WithAuthClaims(ctx, util.IDString(), util.IDString(), util.IDString())

	_, err := deps.PageBusiness.CreatePage(ctx, &tenancyv1.CreatePageRequest{
		PartitionId: "nonexistent",
		Name:        "bad",
		Html:        "<h1>Bad</h1>",
	})
	s.Require().Error(err)
}

func (s *BusinessTestSuite) TestGetPage() {
	ctx := s.SuiteCtx
	deps := s.SuiteDeps

	tenant := s.createTestTenant("GPg")
	partition := s.createTestPartition(tenant.GetID())

	page := &models.Page{
		Name: "consent",
		HTML: "<h1>Consent</h1>",
		BaseModel: data.BaseModel{
			TenantID:    tenant.GetID(),
			PartitionID: partition.GetID(),
		},
	}
	err := deps.PageRepo.Create(ctx, page)
	s.Require().NoError(err)

	ctx = s.WithAuthClaims(ctx, tenant.GetID(), partition.GetID(), util.IDString())

	fetched, err := deps.PageBusiness.GetPage(ctx, s.newGetPageByPartitionAndName(partition.GetID(), "consent"))
	s.Require().NoError(err)
	s.Equal("consent", fetched.GetName())
}

func (s *BusinessTestSuite) TestGetPage_NotFound() {
	ctx := s.SuiteCtx
	deps := s.SuiteDeps

	ctx = s.WithAuthClaims(ctx, util.IDString(), util.IDString(), util.IDString())

	_, err := deps.PageBusiness.GetPage(ctx, s.newGetPageByPartitionAndName("nonexistent", "nonexistent"))
	s.Require().Error(err)
}

func (s *BusinessTestSuite) TestRemovePage() {
	ctx := s.SuiteCtx
	deps := s.SuiteDeps

	tenant := s.createTestTenant("RPg")
	partition := s.createTestPartition(tenant.GetID())

	page := &models.Page{
		Name: "temp",
		HTML: "<h1>Temp</h1>",
		BaseModel: data.BaseModel{
			TenantID:    tenant.GetID(),
			PartitionID: partition.GetID(),
		},
	}
	err := deps.PageRepo.Create(ctx, page)
	s.Require().NoError(err)

	ctx = s.WithAuthClaims(ctx, tenant.GetID(), partition.GetID(), util.IDString())

	removePageReq := &tenancyv1.RemovePageRequest{}
	removePageReq.SetId(page.GetID())
	err = deps.PageBusiness.RemovePage(ctx, removePageReq)
	s.Require().NoError(err)

	_, err = deps.PageBusiness.GetPage(ctx, s.newGetPageByPartitionAndName(partition.GetID(), "temp"))
	s.Require().Error(err)
}

// ========================
// Remove Guards Tests
// ========================

func (s *BusinessTestSuite) TestRemoveTenant_Empty() {
	ctx := s.SuiteCtx
	deps := s.SuiteDeps

	tenant := s.createTestTenant("EmptyTenant")
	ctx = s.WithAuthClaims(ctx, tenant.TenantID, tenant.PartitionID, util.IDString())

	err := deps.TenantBusiness.RemoveTenant(ctx, tenant.GetID())
	s.Require().NoError(err)
}

func (s *BusinessTestSuite) TestRemoveTenant_WithPartitions() {
	ctx := s.SuiteCtx
	deps := s.SuiteDeps

	tenant := s.createTestTenant("BusyTenant")
	partition := s.createTestPartition(tenant.GetID())

	// Use the partition's tenant/partition scope so CountByTenantID can find the partition
	ctx = s.WithAuthClaims(ctx, tenant.GetID(), partition.GetID(), util.IDString())

	err := deps.TenantBusiness.RemoveTenant(ctx, tenant.GetID())
	s.Require().Error(err)
	s.Contains(err.Error(), "partition(s) still exist")
}

func (s *BusinessTestSuite) TestRemovePartition_Empty() {
	ctx := s.SuiteCtx
	deps := s.SuiteDeps

	tenant := s.createTestTenant("T")
	partition := s.createTestPartition(tenant.GetID())
	ctx = s.WithAuthClaims(ctx, tenant.GetID(), partition.GetID(), util.IDString())

	err := deps.PartitionBusiness.RemovePartition(ctx, partition.GetID())
	s.Require().NoError(err)
}

func (s *BusinessTestSuite) TestRemovePartition_WithAccess() {
	ctx := s.SuiteCtx
	deps := s.SuiteDeps

	tenant := s.createTestTenant("T")
	partition := s.createTestPartition(tenant.GetID())

	access := &models.Access{
		ProfileID: util.IDString(),
		BaseModel: data.BaseModel{
			TenantID:    tenant.GetID(),
			PartitionID: partition.GetID(),
		},
	}
	err := deps.AccessRepo.Create(ctx, access)
	s.Require().NoError(err)

	ctx = s.WithAuthClaims(ctx, tenant.GetID(), partition.GetID(), util.IDString())

	err = deps.PartitionBusiness.RemovePartition(ctx, partition.GetID())
	s.Require().Error(err)
	s.Contains(err.Error(), "access record(s) still exist")
}

func (s *BusinessTestSuite) TestRemovePartition_WithClients() {
	ctx := s.SuiteCtx
	deps := s.SuiteDeps

	tenant := s.createTestTenant("T")
	partition := s.createTestPartition(tenant.GetID())

	client := &models.Client{
		Name:     "test-client",
		ClientID: util.IDString(),
		Type:     "public",
		BaseModel: data.BaseModel{
			TenantID:    tenant.GetID(),
			PartitionID: partition.GetID(),
		},
	}
	err := deps.ClientRepo.Create(ctx, client)
	s.Require().NoError(err)

	ctx = s.WithAuthClaims(ctx, tenant.GetID(), partition.GetID(), util.IDString())

	err = deps.PartitionBusiness.RemovePartition(ctx, partition.GetID())
	s.Require().Error(err)
	s.Contains(err.Error(), "client(s) still exist")
}

func (s *BusinessTestSuite) TestRemovePartition_WithServiceAccounts() {
	ctx := s.SuiteCtx
	deps := s.SuiteDeps

	tenant := s.createTestTenant("T")
	partition := s.createTestPartition(tenant.GetID())

	sa := &models.ServiceAccount{
		ProfileID: util.IDString(),
		ClientID:  util.IDString(),
		Type:      "internal",
		BaseModel: data.BaseModel{
			TenantID:    tenant.GetID(),
			PartitionID: partition.GetID(),
		},
	}
	err := deps.ServiceAccountRepo.Create(ctx, sa)
	s.Require().NoError(err)

	ctx = s.WithAuthClaims(ctx, tenant.GetID(), partition.GetID(), util.IDString())

	err = deps.PartitionBusiness.RemovePartition(ctx, partition.GetID())
	s.Require().Error(err)
	s.Contains(err.Error(), "service account(s) still exist")
}

// ========================
// Update Partition Role Tests
// ========================

func (s *BusinessTestSuite) TestUpdatePartitionRole() {
	ctx := s.SuiteCtx
	deps := s.SuiteDeps

	tenant := s.createTestTenant("T")
	partition := s.createTestPartition(tenant.GetID())

	role := &models.PartitionRole{
		Name: "original",
		BaseModel: data.BaseModel{
			TenantID:    tenant.GetID(),
			PartitionID: partition.GetID(),
		},
	}
	err := deps.PartitionRoleRepo.Create(ctx, role)
	s.Require().NoError(err)

	ctx = s.WithAuthClaims(ctx, tenant.GetID(), partition.GetID(), util.IDString())

	updated, err := deps.PartitionBusiness.UpdatePartitionRole(ctx, &tenancyv1.UpdatePartitionRoleRequest{
		Id:   role.GetID(),
		Name: "renamed",
	})

	s.Require().NoError(err)
	s.Equal("renamed", updated.Name)
}

// ========================
// ListPage / UpdatePage Tests
// ========================

func (s *BusinessTestSuite) TestListPages() {
	ctx := s.SuiteCtx
	deps := s.SuiteDeps

	tenant := s.createTestTenant("T")
	partition := s.createTestPartition(tenant.GetID())

	for _, name := range []string{"login", "consent"} {
		page := &models.Page{
			Name: name,
			HTML: "<h1>" + name + "</h1>",
			BaseModel: data.BaseModel{
				TenantID:    tenant.GetID(),
				PartitionID: partition.GetID(),
			},
		}
		err := deps.PageRepo.Create(ctx, page)
		s.Require().NoError(err)
	}

	ctx = s.WithAuthClaims(ctx, tenant.GetID(), partition.GetID(), util.IDString())

	pages, err := deps.PageBusiness.ListPages(ctx, partition.GetID())
	s.Require().NoError(err)
	s.GreaterOrEqual(len(pages), 2)
}

func (s *BusinessTestSuite) TestUpdatePage() {
	ctx := s.SuiteCtx
	deps := s.SuiteDeps

	tenant := s.createTestTenant("T")
	partition := s.createTestPartition(tenant.GetID())

	page := &models.Page{
		Name: "login",
		HTML: "<h1>Old</h1>",
		BaseModel: data.BaseModel{
			TenantID:    tenant.GetID(),
			PartitionID: partition.GetID(),
		},
	}
	err := deps.PageRepo.Create(ctx, page)
	s.Require().NoError(err)

	ctx = s.WithAuthClaims(ctx, tenant.GetID(), partition.GetID(), util.IDString())

	updated, err := deps.PageBusiness.UpdatePage(ctx, &tenancyv1.UpdatePageRequest{
		Id:   page.GetID(),
		Html: "<h1>New</h1>",
	})

	s.Require().NoError(err)
	s.Equal("<h1>New</h1>", updated.Html)
}

// ========================
// ListAccess Tests
// ========================

func (s *BusinessTestSuite) TestListAccess_ByPartition() {
	ctx := s.SuiteCtx
	deps := s.SuiteDeps

	tenant := s.createTestTenant("T")
	partition := s.createTestPartition(tenant.GetID())

	for range 2 {
		access := &models.Access{
			ProfileID: util.IDString(),
			BaseModel: data.BaseModel{
				TenantID:    tenant.GetID(),
				PartitionID: partition.GetID(),
			},
		}
		err := deps.AccessRepo.Create(ctx, access)
		s.Require().NoError(err)
	}

	ctx = s.WithAuthClaims(ctx, tenant.GetID(), partition.GetID(), util.IDString())

	req := &tenancyv1.ListAccessRequest{}
	req.SetPartitionId(partition.GetID())
	accesses, err := deps.AccessBusiness.ListAccess(ctx, req)
	s.Require().NoError(err)
	s.GreaterOrEqual(len(accesses), 2)
}

func (s *BusinessTestSuite) TestListAccess_ByProfile() {
	ctx := s.SuiteCtx
	deps := s.SuiteDeps

	tenant := s.createTestTenant("T")
	partition := s.createTestPartition(tenant.GetID())

	profileID := util.IDString()
	access := &models.Access{
		ProfileID: profileID,
		BaseModel: data.BaseModel{
			TenantID:    tenant.GetID(),
			PartitionID: partition.GetID(),
		},
	}
	err := deps.AccessRepo.Create(ctx, access)
	s.Require().NoError(err)

	ctx = s.WithAuthClaims(ctx, tenant.GetID(), partition.GetID(), util.IDString())

	req := &tenancyv1.ListAccessRequest{}
	req.SetProfileId(profileID)
	accesses, err := deps.AccessBusiness.ListAccess(ctx, req)
	s.Require().NoError(err)
	s.GreaterOrEqual(len(accesses), 1)
}

func (s *BusinessTestSuite) TestOAuthClientAdminConsoleFlag_OnlyPlatformOperatorsMaySetIt() {
	deps := s.SuiteDeps
	partition := s.setupTenantAndPartition()
	adminCtx := s.WithAuthClaims(s.SuiteCtx, partition.TenantID, partition.GetID(), util.IDString())
	flagged, err := structpb.NewStruct(map[string]any{"admin_console": true, "label": "kept"})
	s.Require().NoError(err)
	configuration := func() *tenancyv2.OAuthClientConfiguration {
		return &tenancyv2.OAuthClientConfiguration{
			GrantTypes:              []string{"authorization_code", "refresh_token"},
			ResponseTypes:           []string{"code"},
			RedirectUris:            []string{"https://admin.example.test/callback"},
			ResourceRecipients:      []string{"https://api.example.test/profile"},
			TokenEndpointAuthMethod: "none",
			Properties:              flagged,
		}
	}
	stored := func(ctx context.Context, id string) map[string]any {
		client, getErr := deps.ClientRepo.GetByID(security.SkipTenancyChecksOnClaims(ctx), id)
		s.Require().NoError(getErr)
		return client.Properties
	}

	created, err := deps.AuthContractBusiness.CreateOAuthClient(adminCtx, &tenancyv2.CreateOAuthClientRequest{
		PartitionId: partition.GetID(), Name: "tenant-admin-console", Type: "public", Configuration: configuration(),
	})
	s.Require().NoError(err)
	props := stored(adminCtx, created.GetData().GetId())
	s.NotContains(props, "admin_console", "a tenant admin cannot flag its client")
	s.Equal("kept", props["label"])

	_, err = deps.AuthContractBusiness.UpdateOAuthClient(adminCtx, &tenancyv2.UpdateOAuthClientRequest{
		Id: created.GetData().GetId(), Configuration: configuration(),
		UpdateMask: &fieldmaskpb.FieldMask{Paths: []string{"configuration"}},
	})
	s.Require().NoError(err)
	s.NotContains(stored(adminCtx, created.GetData().GetId()), "admin_console")

	operatorCtx := s.WithAuthClaimsAndRoles(s.SuiteCtx, partition.TenantID, partition.GetID(), util.IDString(),
		[]string{security.ConstantSystemInternalRole})
	operatorCreated, err := deps.AuthContractBusiness.CreateOAuthClient(operatorCtx, &tenancyv2.CreateOAuthClientRequest{
		PartitionId: partition.GetID(), Name: "operator-admin-console", Type: "public", Configuration: configuration(),
	})
	s.Require().NoError(err)
	s.Equal(true, stored(operatorCtx, operatorCreated.GetData().GetId())["admin_console"])

	// A tenant admin editing the operator's client keeps the operator's flag.
	unflagged, err := structpb.NewStruct(map[string]any{"label": "edited"})
	s.Require().NoError(err)
	edit := configuration()
	edit.Properties = unflagged
	_, err = deps.AuthContractBusiness.UpdateOAuthClient(adminCtx, &tenancyv2.UpdateOAuthClientRequest{
		Id: operatorCreated.GetData().GetId(), Configuration: edit,
		UpdateMask: &fieldmaskpb.FieldMask{Paths: []string{"configuration"}},
	})
	s.Require().NoError(err)
	s.Equal(true, stored(operatorCtx, operatorCreated.GetData().GetId())["admin_console"])
}
