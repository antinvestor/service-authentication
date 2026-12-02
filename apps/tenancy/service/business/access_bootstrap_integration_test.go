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

	tenancyv1 "buf.build/gen/go/antinvestor/tenancy/protocolbuffers/go/tenancy/v1"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/authz"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/business"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/events"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/models"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/repository"
	"github.com/antinvestor/service-authentication/apps/tenancy/tests"
	"github.com/pitabwire/frame/v3"
	"github.com/pitabwire/frame/v3/data"
	"github.com/pitabwire/frame/v3/frametests/definition"
	"github.com/pitabwire/frame/v3/security"
	"github.com/pitabwire/util"
	"github.com/stretchr/testify/suite"
)

// Seeded Stawi CV partition and its roles
// (migrations/0001/20260704_01_greenfield_seed.sql).
const (
	stawiTenantID     = "d7gi6lkpf2t67dlsqre0"
	stawiPartitionID  = "d7gi6lkpf2t67dlsqreg"
	stawiOwnerRoleID  = "d7gi6lkpf2t67dlsqrf0"
	stawiMemberRoleID = "d7gi6lkpf2t67dlsqrg0"
)

var stawiPath = stawiTenantID + "/" + stawiPartitionID //nolint:gochecknoglobals // test constant

// AccessBootstrapTestSuite applies declarative access grants against a
// migrated database with RLS enforced and a real Keto.
type AccessBootstrapTestSuite struct {
	tests.BaseTestSuite
}

func TestAccessBootstrapTestSuite(t *testing.T) {
	suite.Run(t, new(AccessBootstrapTestSuite))
}

type accessBootstrapEnv struct {
	ctx  context.Context
	deps *tests.DepsBuilder
	auth security.Authorizer
	boot business.AccessBootstrapDeps
}

func (s *AccessBootstrapTestSuite) env(t *testing.T, depOpts *definition.DependencyOption) accessBootstrapEnv {
	ctx, svc, deps := s.CreateService(t, depOpts)
	auth := authz.SerialisedAuthorizer(ctx, svc)
	return accessBootstrapEnv{ctx: ctx, deps: deps, auth: auth, boot: setupAccessBootstrapDeps(svc, deps, auth)}
}

// setupAccessBootstrapDeps wires the bootstrap the way the setup Job does: an
// AccessBusiness without an events manager and a synchronous tuple sync.
func setupAccessBootstrapDeps(svc *frame.Service, deps *tests.DepsBuilder, auth security.Authorizer) business.AccessBootstrapDeps {
	return business.AccessBootstrapDeps{
		Access: business.NewAccessBusiness(svc, nil, deps.AccessRepo, deps.AccessRoleRepo,
			deps.PartitionRepo, deps.PartitionRoleRepo, deps.ServiceNamespaceRepo),
		AccessRepo:        deps.AccessRepo,
		AccessRoleRepo:    deps.AccessRoleRepo,
		PartitionRepo:     deps.PartitionRepo,
		PartitionRoleRepo: deps.PartitionRoleRepo,
		AccessSync: events.NewAuthzAccessSync(deps.AccessRepo, deps.AccessRoleRepo,
			deps.PartitionRoleRepo, deps.ServiceNamespaceRepo, auth),
		Profiles: deps.Profiles,
	}
}

func (s *AccessBootstrapTestSuite) allowed(e accessBootstrapEnv, namespace, path, permission, profileID string) bool {
	result, err := e.auth.Check(e.ctx, security.CheckRequest{
		Object:     security.ObjectRef{Namespace: namespace, ID: path},
		Permission: permission,
		Subject:    security.SubjectRef{Namespace: authz.NamespaceProfile, ID: profileID},
	})
	s.Require().NoError(err)
	return result.Allowed
}

func (s *AccessBootstrapTestSuite) roleIDs(e accessBootstrapEnv, profileID string) []string {
	ctx := security.SkipTenancyChecksOnClaims(e.ctx)
	access, err := e.deps.AccessRepo.GetByPartitionAndProfile(ctx, stawiPartitionID, profileID)
	s.Require().NoError(err)
	held, err := e.deps.AccessRoleRepo.GetByAccessID(ctx, access.GetID())
	s.Require().NoError(err)
	ids := make([]string, 0, len(held))
	for _, accessRole := range held {
		ids = append(ids, accessRole.PartitionRoleID)
	}
	return ids
}

func (s *AccessBootstrapTestSuite) TestEnsureAccessGrants_ContactWithoutAccessBecomesOwner() {
	s.WithTestDependancies(s.T(), func(t *testing.T, depOpts *definition.DependencyOption) {
		e := s.env(t, depOpts)
		contact := util.IDString() + "@example.test"
		profileID := e.deps.Profiles.AddContact(contact)
		s.Require().False(s.allowed(e, "service_opportunities", stawiPath, "crawl_operate", profileID))

		result, err := business.EnsureAccessGrants(e.ctx, e.boot, []business.AccessGrant{
			{PartitionID: stawiPartitionID, Contact: contact, Role: authz.RoleOwner},
		})

		s.Require().NoError(err)
		s.Equal(business.AccessBootstrapResult{Granted: 1}, result)
		s.ElementsMatch([]string{stawiMemberRoleID, stawiOwnerRoleID}, s.roleIDs(e, profileID),
			"the partition's default member role and the granted owner role")
		access, err := e.deps.AccessRepo.GetByPartitionAndProfile(
			security.SkipTenancyChecksOnClaims(e.ctx), stawiPartitionID, profileID)
		s.Require().NoError(err)
		s.Equal(stawiTenantID, access.TenantID)
		s.Equal(business.AccessBootstrapActor, access.CreatedBy, "rows are attributable to the setup step")

		// The tuple sync ran: data access, the role, and what the role permits.
		s.True(s.allowed(e, authz.NamespaceTenancyAccess, stawiPath, "member", profileID))
		s.True(s.allowed(e, authz.NamespaceTenancy, stawiPath, authz.PermissionPermissionGrant, profileID))
		s.True(s.allowed(e, "service_opportunities", stawiPath, "crawl_operate", profileID))
	})
}

func (s *AccessBootstrapTestSuite) TestEnsureAccessGrants_ExistingMemberGetsRole() {
	s.WithTestDependancies(s.T(), func(t *testing.T, depOpts *definition.DependencyOption) {
		e := s.env(t, depOpts)
		profileID := util.IDString()
		ctx := security.SkipTenancyChecksOnClaims(e.ctx)
		access := &models.Access{
			ProfileID: profileID,
			BaseModel: data.BaseModel{TenantID: stawiTenantID, PartitionID: stawiPartitionID},
		}
		s.Require().NoError(e.deps.AccessRepo.Create(ctx, access))
		s.Require().NoError(e.deps.AccessRoleRepo.Create(ctx, &models.AccessRole{
			AccessID:        access.GetID(),
			PartitionRoleID: stawiMemberRoleID,
			BaseModel:       data.BaseModel{TenantID: stawiTenantID, PartitionID: stawiPartitionID},
		}))

		result, err := business.EnsureAccessGrants(e.ctx, e.boot, []business.AccessGrant{
			{PartitionID: stawiPartitionID, ProfileID: profileID, Role: authz.RoleOwner},
		})

		s.Require().NoError(err)
		s.Equal(business.AccessBootstrapResult{Granted: 1}, result)
		s.ElementsMatch([]string{stawiMemberRoleID, stawiOwnerRoleID}, s.roleIDs(e, profileID))
		count, err := e.deps.AccessRepo.CountByPartitionID(ctx, stawiPartitionID)
		s.Require().NoError(err)
		s.Equal(int64(1), count, "the existing access is reused, not duplicated")
		s.True(s.allowed(e, "service_opportunities", stawiPath, "crawl_operate", profileID))
	})
}

func (s *AccessBootstrapTestSuite) TestEnsureAccessGrants_RerunIsNoOp() {
	s.WithTestDependancies(s.T(), func(t *testing.T, depOpts *definition.DependencyOption) {
		e := s.env(t, depOpts)
		contact := util.IDString() + "@example.test"
		profileID := e.deps.Profiles.AddContact(contact)
		grants := []business.AccessGrant{{PartitionID: stawiPartitionID, Contact: contact, Role: authz.RoleOwner}}

		first, err := business.EnsureAccessGrants(e.ctx, e.boot, grants)
		s.Require().NoError(err)
		s.Equal(business.AccessBootstrapResult{Granted: 1}, first)

		second, err := business.EnsureAccessGrants(e.ctx, e.boot, grants)
		s.Require().NoError(err)
		s.Equal(business.AccessBootstrapResult{AlreadyGranted: 1}, second)
		s.ElementsMatch([]string{stawiMemberRoleID, stawiOwnerRoleID}, s.roleIDs(e, profileID),
			"no duplicate access roles")

		ownerTuple := security.RelationTuple{
			Object:   security.ObjectRef{Namespace: authz.NamespaceTenancy, ID: stawiPath},
			Relation: authz.RoleOwner,
			Subject:  security.SubjectRef{Namespace: authz.NamespaceProfile, ID: profileID},
		}
		stored, err := e.auth.ListRelations(e.ctx, ownerTuple.Object)
		s.Require().NoError(err)
		s.Equal(1, countTuple(stored, ownerTuple), "the owner tuple is written exactly once")
	})
}

// A grant that cannot be applied is counted and skipped; the grants after it
// still apply and nothing is written for it.
func (s *AccessBootstrapTestSuite) TestEnsureAccessGrants_SkipsGrantsItCannotApply() {
	s.WithTestDependancies(s.T(), func(t *testing.T, depOpts *definition.DependencyOption) {
		e := s.env(t, depOpts)
		validContact := util.IDString() + "@example.test"
		validProfileID := e.deps.Profiles.AddContact(validContact)
		knownProfileID := e.deps.Profiles.AddContact(util.IDString() + "@example.test")

		testCases := []struct {
			name  string
			grant business.AccessGrant
			want  business.AccessBootstrapResult
		}{
			{
				name:  "unknown contact",
				grant: business.AccessGrant{PartitionID: stawiPartitionID, Contact: "nobody@example.test", Role: authz.RoleOwner},
				want:  business.AccessBootstrapResult{Unresolved: 1},
			},
			{
				name:  "role the partition does not define",
				grant: business.AccessGrant{PartitionID: stawiPartitionID, ProfileID: knownProfileID, Role: "superuser"},
				want:  business.AccessBootstrapResult{Invalid: 1},
			},
			{
				name:  "unknown partition",
				grant: business.AccessGrant{PartitionID: util.IDString(), ProfileID: knownProfileID, Role: authz.RoleOwner},
				want:  business.AccessBootstrapResult{Invalid: 1},
			},
			{
				name: "both contact and profile id",
				grant: business.AccessGrant{
					PartitionID: stawiPartitionID, Contact: validContact, ProfileID: knownProfileID, Role: authz.RoleOwner,
				},
				want: business.AccessBootstrapResult{Invalid: 1},
			},
			{
				name:  "missing role",
				grant: business.AccessGrant{PartitionID: stawiPartitionID, ProfileID: knownProfileID},
				want:  business.AccessBootstrapResult{Invalid: 1},
			},
		}
		for _, tc := range testCases {
			s.Run(tc.name, func() {
				result, err := business.EnsureAccessGrants(e.ctx, e.boot, []business.AccessGrant{tc.grant})
				s.Require().NoError(err, "a bad entry must not fail the setup Job")
				s.Equal(tc.want, result)
			})
		}

		_, err := e.deps.AccessRepo.GetByPartitionAndProfile(
			security.SkipTenancyChecksOnClaims(e.ctx), stawiPartitionID, knownProfileID)
		s.True(data.ErrorIsNoRows(err), "no access is created for a skipped grant: %v", err)
		s.False(s.allowed(e, authz.NamespaceTenancyAccess, stawiPath, "member", knownProfileID))

		result, err := business.EnsureAccessGrants(e.ctx, e.boot, []business.AccessGrant{
			{PartitionID: stawiPartitionID, Contact: "nobody@example.test", Role: authz.RoleOwner},
			{PartitionID: stawiPartitionID, Contact: validContact, Role: authz.RoleAdmin},
		})
		s.Require().NoError(err)
		s.Equal(business.AccessBootstrapResult{Granted: 1, Unresolved: 1}, result)
		s.True(s.allowed(e, "service_opportunities", stawiPath, "crawl_operate", validProfileID))
	})
}

func (s *AccessBootstrapTestSuite) TestEnsureAccessGrants_ProfileServiceUnavailable() {
	s.WithTestDependancies(s.T(), func(t *testing.T, depOpts *definition.DependencyOption) {
		e := s.env(t, depOpts)
		contact := util.IDString() + "@example.test"
		e.deps.Profiles.AddContact(contact)
		grant := []business.AccessGrant{{PartitionID: stawiPartitionID, Contact: contact, Role: authz.RoleOwner}}

		e.deps.Profiles.FailWith(errors.New("profile service unavailable"))
		failing, err := business.EnsureAccessGrants(e.ctx, e.boot, grant)
		e.deps.Profiles.FailWith(nil)
		s.Require().NoError(err)
		s.Equal(business.AccessBootstrapResult{Unresolved: 1}, failing)

		withoutLookup := e.boot
		withoutLookup.Profiles = nil
		missing, err := business.EnsureAccessGrants(e.ctx, withoutLookup, grant)
		s.Require().NoError(err)
		s.Equal(business.AccessBootstrapResult{Unresolved: 1}, missing)
	})
}

// A root-partition grant makes a platform super-user, so it is refused
// unless root grants are explicitly allowed; once allowed, the access sync
// adds the tenancy_access#service tuple root owners need for "internal".
func (s *AccessBootstrapTestSuite) TestEnsureAccessGrants_RootGrantNeedsOptIn() {
	s.WithTestDependancies(s.T(), func(t *testing.T, depOpts *definition.DependencyOption) {
		e := s.env(t, depOpts)
		profileID := util.IDString()
		grants := []business.AccessGrant{{PartitionID: authz.RootPartitionID, ProfileID: profileID, Role: authz.RoleOwner}}

		refused, err := business.EnsureAccessGrants(e.ctx, e.boot, grants)
		s.Require().NoError(err)
		s.Equal(business.AccessBootstrapResult{Invalid: 1}, refused)
		_, err = e.deps.AccessRepo.GetByPartitionAndProfile(
			security.SkipTenancyChecksOnClaims(e.ctx), authz.RootPartitionID, profileID)
		s.True(data.ErrorIsNoRows(err), "a refused root grant creates no access: %v", err)

		allowRoot := e.boot
		allowRoot.AllowRoot = true
		granted, err := business.EnsureAccessGrants(e.ctx, allowRoot, grants)
		s.Require().NoError(err)
		s.Equal(business.AccessBootstrapResult{Granted: 1}, granted)
		s.True(s.allowed(e, authz.NamespaceTenancyAccess, rootPath, "service", profileID))
	})
}

// failingRoleNames makes the access sync unable to resolve role names.
type failingRoleNames struct {
	repository.PartitionRoleRepository
}

func (failingRoleNames) GetRolesByID(context.Context, ...string) ([]*models.PartitionRole, error) {
	return nil, errors.New("partition roles unavailable")
}

// When the sync cannot load the access's roles it writes only the member
// tuple; the grant is reported partial, and a re-run completes it.
func (s *AccessBootstrapTestSuite) TestEnsureAccessGrants_RoleSyncFailureIsPartial() {
	s.WithTestDependancies(s.T(), func(t *testing.T, depOpts *definition.DependencyOption) {
		e := s.env(t, depOpts)
		profileID := util.IDString()
		grants := []business.AccessGrant{{PartitionID: stawiPartitionID, ProfileID: profileID, Role: authz.RoleOwner}}
		degraded := e.boot
		degraded.AccessSync = events.NewAuthzAccessSync(e.deps.AccessRepo, e.deps.AccessRoleRepo,
			failingRoleNames{e.deps.PartitionRoleRepo}, e.deps.ServiceNamespaceRepo, e.auth)

		partial, err := business.EnsureAccessGrants(e.ctx, degraded, grants)

		s.Require().NoError(err)
		s.Equal(business.AccessBootstrapResult{Partial: 1}, partial)
		s.True(s.allowed(e, authz.NamespaceTenancyAccess, stawiPath, "member", profileID))
		s.False(s.allowed(e, "service_opportunities", stawiPath, "crawl_operate", profileID),
			"the owner role tuples were not written")

		rerun, err := business.EnsureAccessGrants(e.ctx, e.boot, grants)
		s.Require().NoError(err)
		s.Equal(business.AccessBootstrapResult{AlreadyGranted: 1}, rerun)
		s.True(s.allowed(e, "service_opportunities", stawiPath, "crawl_operate", profileID))
	})
}

// failingAccessCreation fails every CreateAccess, as a storage error would.
type failingAccessCreation struct {
	business.AccessBusiness
}

func (failingAccessCreation) CreateAccess(context.Context, *tenancyv1.CreateAccessRequest) (*tenancyv1.AccessObject, error) {
	return nil, errors.New("access storage unavailable")
}

// A failed grant does not stop the rest of the bootstrap: root super-user
// tuples and service-bot access are still written, then the grant error is
// returned so the Job fails and is re-run.
func (s *AccessBootstrapTestSuite) TestRunSetupBootstrap_GrantFailureStillRunsLaterSteps() {
	s.WithTestDependancies(s.T(), func(t *testing.T, depOpts *definition.DependencyOption) {
		ctx, svc, deps := s.CreateService(t, depOpts)
		auth := authz.SerialisedAuthorizer(ctx, svc)
		e := accessBootstrapEnv{ctx: ctx, deps: deps, auth: auth}
		skip := security.SkipTenancyChecksOnClaims(ctx)

		rootAdminID := util.IDString()
		rootAccess := &models.Access{
			ProfileID: rootAdminID,
			BaseModel: data.BaseModel{TenantID: authz.RootTenantID, PartitionID: authz.RootPartitionID},
		}
		s.Require().NoError(deps.AccessRepo.Create(skip, rootAccess))
		s.Require().NoError(deps.AccessRoleRepo.Create(skip, &models.AccessRole{
			AccessID:        rootAccess.GetID(),
			PartitionRoleID: seededRootAdminRoleID,
			BaseModel:       data.BaseModel{TenantID: authz.RootTenantID, PartitionID: authz.RootPartitionID},
		}))
		partitionID := util.IDString()
		s.Require().NoError(deps.PartitionRepo.Create(skip, &models.Partition{
			Name:      "Fresh",
			BaseModel: data.BaseModel{ID: partitionID, TenantID: stawiTenantID, PartitionID: partitionID},
		}))
		boot := setupAccessBootstrapDeps(svc, deps, auth)

		err := business.RunSetupBootstrap(ctx, business.SetupBootstrapDeps{
			Registry:              tests.SetupRegistryDeps(svc, deps.Server, auth),
			AuthContractRepo:      deps.AuthContractRepo,
			PermissionDescriptors: business.TenancyPermissionDescriptors(),
			AccessGrants: []business.AccessGrant{
				{PartitionID: stawiPartitionID, ProfileID: util.IDString(), Role: authz.RoleOwner},
			},
			Access: failingAccessCreation{boot.Access},
		})

		s.Require().ErrorContains(err, "access storage unavailable")
		s.True(s.allowed(e, authz.NamespaceTenancyAccess, rootPath, "service", rootAdminID),
			"root super-user tuples are written despite the failed grant")
		s.True(s.allowed(e, authz.NamespaceTenancyAccess, stawiTenantID+"/"+partitionID, "service",
			seededNotificationProfileID), "service-bot access is written despite the failed grant")
	})
}

// The setup bootstrap applies configured grants after registering the
// tenancy manifest.
func (s *AccessBootstrapTestSuite) TestRunSetupBootstrap_AppliesAccessGrants() {
	s.WithTestDependancies(s.T(), func(t *testing.T, depOpts *definition.DependencyOption) {
		ctx, svc, deps := s.CreateService(t, depOpts)
		auth := authz.SerialisedAuthorizer(ctx, svc)
		e := accessBootstrapEnv{ctx: ctx, deps: deps, auth: auth}
		contact := util.IDString() + "@example.test"
		profileID := deps.Profiles.AddContact(contact)
		boot := setupAccessBootstrapDeps(svc, deps, auth)

		err := business.RunSetupBootstrap(ctx, business.SetupBootstrapDeps{
			Registry:              tests.SetupRegistryDeps(svc, deps.Server, auth),
			AuthContractRepo:      deps.AuthContractRepo,
			PermissionDescriptors: business.TenancyPermissionDescriptors(),
			AccessGrants:          []business.AccessGrant{{PartitionID: stawiPartitionID, Contact: contact, Role: authz.RoleOwner}},
			Access:                boot.Access,
			Profiles:              deps.Profiles,
		})

		s.Require().NoError(err)
		s.ElementsMatch([]string{stawiMemberRoleID, stawiOwnerRoleID}, s.roleIDs(e, profileID))
		s.True(s.allowed(e, "service_opportunities", stawiPath, "crawl_operate", profileID))
	})
}

func TestParseAccessGrants(t *testing.T) {
	testCases := []struct {
		name    string
		raw     string
		want    []business.AccessGrant
		wantErr bool
	}{
		{name: "empty", raw: "  ", want: nil},
		{
			name: "contact and profile entries",
			raw: `[{"partition_id":"p1","contact":"a@example.test","role":"owner"},
				{"partition_id":"p2","profile_id":"x1","role":"admin"}]`,
			want: []business.AccessGrant{
				{PartitionID: "p1", Contact: "a@example.test", Role: "owner"},
				{PartitionID: "p2", ProfileID: "x1", Role: "admin"},
			},
		},
		{name: "unknown field", raw: `[{"partition":"p1","contact":"a@example.test","role":"owner"}]`, wantErr: true},
		{name: "not an array", raw: `{"partition_id":"p1"}`, wantErr: true},
		{name: "trailing data", raw: `[] []`, wantErr: true},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := business.ParseAccessGrants(tc.raw)
			if tc.wantErr {
				if !errors.Is(err, business.ErrInvalidAccessGrants) {
					t.Fatalf("want ErrInvalidAccessGrants, got %v", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if len(got) != len(tc.want) {
				t.Fatalf("got %d grants, want %d", len(got), len(tc.want))
			}
			for i := range got {
				if got[i] != tc.want[i] {
					t.Fatalf("grant %d: got %+v, want %+v", i, got[i], tc.want[i])
				}
			}
		})
	}
}
