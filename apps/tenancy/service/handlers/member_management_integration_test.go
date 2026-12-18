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

package handlers_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	profilev1 "buf.build/gen/go/antinvestor/profile/protocolbuffers/go/profile/v1"

	tenancyv1 "buf.build/gen/go/antinvestor/tenancy/protocolbuffers/go/tenancy/v1"
	"connectrpc.com/connect/v2"
	aconfig "github.com/antinvestor/service-authentication/apps/tenancy/config"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/authz"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/business"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/events"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/handlers"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/models"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/repository"
	"github.com/antinvestor/service-authentication/apps/tenancy/tests"
	"github.com/antinvestor/service-authentication/pkg/tenantenv"
	"github.com/jackc/pgx/v5"
	"github.com/pitabwire/frame/v3/data"
	fevents "github.com/pitabwire/frame/v3/events"
	"github.com/pitabwire/frame/v3/security"
	"github.com/pitabwire/util"
	"github.com/stretchr/testify/suite"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
)

// MemberManagementTestSuite covers InviteMember, SetAccessRoles and the
// owner guards on the access RPCs against real Postgres and Keto: partition
// owners and admins managing their own partition, platform operators managing
// any, and nobody managing another partition's members.
type MemberManagementTestSuite struct {
	tests.BaseTestSuite
}

func TestMemberManagementTestSuite(t *testing.T) {
	suite.Run(t, new(MemberManagementTestSuite))
}

func (s *MemberManagementTestSuite) SetupSuite() {
	s.BaseTestSuite.SetupSuite()
	s.CreateSuiteService()
}

func (s *MemberManagementTestSuite) skip() context.Context {
	return security.SkipTenancyChecksOnClaims(s.SuiteCtx)
}

func (s *MemberManagementTestSuite) srv() *handlers.TenancyServer { return s.SuiteDeps.Server }

// newPartition creates a tenant with one top-level partition.
func (s *MemberManagementTestSuite) newPartition() *models.Partition {
	tenant := &models.Tenant{Name: "T " + util.IDString(), Environment: tenantenv.Production}
	s.Require().NoError(s.SuiteDeps.TenantRepo.Create(s.skip(), tenant))
	id := util.IDString()
	partition := &models.Partition{
		Name:      "P " + id,
		BaseModel: data.BaseModel{ID: id, TenantID: tenant.GetID(), PartitionID: id},
	}
	s.Require().NoError(s.SuiteDeps.PartitionRepo.Create(s.skip(), partition))
	return partition
}

func (s *MemberManagementTestSuite) platformOperator() context.Context {
	profileID := util.IDString()
	s.SeedTenantRole(s.SuiteCtx, s.SuiteSvc, authz.RootTenantID, authz.RootPartitionID, profileID, authz.RoleOwner)
	return s.WithFreshLogin(
		s.WithAuthClaimsAndRoles(s.SuiteCtx, authz.RootTenantID, authz.RootPartitionID, profileID, []string{"internal"}))
}

// member makes a person (no internal role) with the given roles on partition:
// the rows through the platform operator, the Keto tuples written directly so
// the test does not wait on the queue. Admins also get the tenancy
// permissions the production OPL derives from the admin role (the test OPL
// derives them from owner only).
func (s *MemberManagementTestSuite) member(partition *models.Partition, roles ...string) (context.Context, *tenancyv1.AccessObject) {
	contact := fmt.Sprintf("m-%s@example.test", util.IDString())
	resp, err := s.srv().InviteMember(s.platformOperator(), inviteRequest(partition.GetID(), contact, roles...))
	s.Require().NoError(err)
	access := resp.GetAccess()
	path := partition.TenantID + "/" + partition.GetID()
	auth := s.SuiteSvc.SecurityManager().GetAuthorizer(s.SuiteCtx)
	s.Require().NoError(auth.WriteTuple(s.SuiteCtx, authz.BuildAccessTuple(path, access.GetProfileId())))
	for _, role := range roles {
		s.SeedTenantRole(s.SuiteCtx, s.SuiteSvc, partition.TenantID, partition.GetID(), access.GetProfileId(), role)
		if role == authz.RoleAdmin {
			s.Require().NoError(auth.WriteTuples(s.SuiteCtx, authz.BuildServicePermissionTuples(path, access.GetProfileId(),
				authz.NamespaceTenancy, []string{
					authz.PermissionAccessManage, authz.PermissionAccessView, authz.PermissionPermissionGrant,
				})))
		}
	}
	ctx := s.WithFreshLogin(s.WithAuthClaims(s.SuiteCtx, partition.TenantID, partition.GetID(), access.GetProfileId()))
	return ctx, access
}

func inviteRequest(partitionID, contact string, roles ...string) *tenancyv1.InviteMemberRequest {
	return &tenancyv1.InviteMemberRequest{PartitionId: partitionID, Contact: contact, Roles: roles}
}

func sorted(values []string) []string {
	out := slices.Clone(values)
	slices.Sort(out)
	return out
}

func (s *MemberManagementTestSuite) TestInviteMember_NewContactCreatesProfile() {
	partition := s.newPartition()
	ownerCtx, _ := s.member(partition, authz.RoleOwner)
	contact := fmt.Sprintf("new-%s@example.test", util.IDString())

	resp, err := s.srv().InviteMember(ownerCtx, inviteRequest(partition.GetID(), contact, authz.RoleMember, authz.RoleAdmin))
	s.Require().NoError(err)

	s.True(resp.GetProfileCreated())
	s.True(resp.GetAccessCreated())
	s.Equal([]string{authz.RoleAdmin, authz.RoleMember}, sorted(resp.GetAccess().GetRoles()))
	s.Equal(partition.GetID(), resp.GetAccess().GetPartition().GetId())
	properties, created := s.SuiteDeps.Profiles.CreatedWith(resp.GetAccess().GetProfileId())
	s.Require().True(created, "the profile is created through the profile service")
	s.Equal(map[string]any{"src": "invite"}, properties)
	profileID, err := s.SuiteDeps.Profiles.ProfileIDByContact(s.SuiteCtx, contact)
	s.Require().NoError(err)
	s.Equal(profileID, resp.GetAccess().GetProfileId(), "sign-in with the contact lands on the invited profile")
}

func (s *MemberManagementTestSuite) TestInviteMember_ExistingContactReusesProfile() {
	partition := s.newPartition()
	ownerCtx, _ := s.member(partition, authz.RoleOwner)
	contact := fmt.Sprintf("known-%s@example.test", util.IDString())
	profileID := s.SuiteDeps.Profiles.AddContact(contact)

	resp, err := s.srv().InviteMember(ownerCtx, inviteRequest(partition.GetID(), contact, authz.RoleMember))
	s.Require().NoError(err)

	s.False(resp.GetProfileCreated())
	s.True(resp.GetAccessCreated())
	s.Equal(profileID, resp.GetAccess().GetProfileId())
	s.Equal([]string{authz.RoleMember}, resp.GetAccess().GetRoles())
}

func (s *MemberManagementTestSuite) TestInviteMember_ExistingMemberHasRolesReplaced() {
	partition := s.newPartition()
	ownerCtx, _ := s.member(partition, authz.RoleOwner)
	contact := fmt.Sprintf("again-%s@example.test", util.IDString())

	first, err := s.srv().InviteMember(ownerCtx, inviteRequest(partition.GetID(), contact, authz.RoleMember))
	s.Require().NoError(err)
	second, err := s.srv().InviteMember(ownerCtx, inviteRequest(partition.GetID(), contact, authz.RoleAdmin))
	s.Require().NoError(err)

	s.False(second.GetProfileCreated())
	s.False(second.GetAccessCreated())
	s.Equal(first.GetAccess().GetId(), second.GetAccess().GetId())
	s.Equal([]string{authz.RoleAdmin}, second.GetAccess().GetRoles())

	got, err := s.srv().GetAccess(ownerCtx, &tenancyv1.GetAccessRequest{AccessId: first.GetAccess().GetId()})
	s.Require().NoError(err)
	s.Equal([]string{authz.RoleAdmin}, got.GetData().GetRoles())
}

func (s *MemberManagementTestSuite) TestRoles_UnknownNameIsInvalid() {
	partition := s.newPartition()
	ownerCtx, owner := s.member(partition, authz.RoleOwner)
	_, target := s.member(partition, authz.RoleMember)

	_, err := s.srv().InviteMember(ownerCtx, inviteRequest(partition.GetID(), "x-"+util.IDString()+"@example.test", "overlord"))
	s.Require().Error(err)
	s.Equal(connect.CodeInvalidArgument, connect.CodeOf(err), err.Error())

	for name, roles := range map[string][]string{
		"unknown":  {authz.RoleMember, "overlord"},
		"service":  {authz.RoleService},
		"no roles": {},
	} {
		s.Run(name, func() {
			_, err := s.srv().SetAccessRoles(ownerCtx, &tenancyv1.SetAccessRolesRequest{AccessId: target.GetId(), Roles: roles})
			s.Require().Error(err)
			s.Equal(connect.CodeInvalidArgument, connect.CodeOf(err), err.Error())
		})
	}
	s.Require().NotEmpty(owner.GetId())
}

func (s *MemberManagementTestSuite) TestRoles_ModeratorValidOnceANamespaceBindsIt() {
	partition := s.newPartition()
	ownerCtx, _ := s.member(partition, authz.RoleOwner)
	_, target := s.member(partition, authz.RoleMember)
	role := "moderator_" + util.RandomAlphaNumericString(6)

	_, err := s.srv().SetAccessRoles(ownerCtx, &tenancyv1.SetAccessRolesRequest{AccessId: target.GetId(), Roles: []string{role}})
	s.Require().Error(err)
	s.Equal(connect.CodeInvalidArgument, connect.CodeOf(err), "not bound by any namespace yet")

	now := time.Now().UTC()
	registration, err := s.SuiteDeps.ServiceNamespaceRepo.RegisterOwned(s.SuiteCtx, &models.ServiceNamespace{
		Namespace:    "service_members_" + util.RandomAlphaNumericString(6),
		Permissions:  data.JSONMap{"values": []string{"listing_moderate"}},
		RoleBindings: data.JSONMap{role: []string{"listing_moderate"}, authz.RoleService: []string{"listing_moderate"}},
		RegisteredAt: &now,
	}, "test-service-account-"+util.RandomAlphaNumericString(6))
	s.Require().NoError(err)
	// The test Keto schema has no such namespace, and every access sync
	// writes role tuples for every registered namespace: left registered, it
	// would fail the access syncs of the tests that run after this one.
	s.T().Cleanup(func() {
		s.Require().NoError(s.SuiteDeps.ServiceNamespaceRepo.Delete(s.skip(), registration.Namespace.GetID()))
	})

	resp, err := s.srv().SetAccessRoles(ownerCtx, &tenancyv1.SetAccessRolesRequest{
		AccessId: target.GetId(), Roles: []string{authz.RoleMember, role}})
	s.Require().NoError(err)
	s.Equal(sorted([]string{authz.RoleMember, role}), sorted(resp.GetAccess().GetRoles()))

	roles, err := s.SuiteDeps.PartitionRoleRepo.GetByPartitionAndNames(s.skip(), partition.GetID(), []string{role})
	s.Require().NoError(err)
	s.Len(roles, 1, "the partition role is created once")
}

func (s *MemberManagementTestSuite) TestOwnerRole_OnlyOwnersAndOperatorsChangeIt() {
	partition := s.newPartition()
	ownerCtx, _ := s.member(partition, authz.RoleOwner)
	adminCtx, _ := s.member(partition, authz.RoleAdmin)
	_, coOwner := s.member(partition, authz.RoleOwner)
	_, plain := s.member(partition, authz.RoleMember)

	denied := map[string]func() error{
		"invite as owner": func() error {
			_, err := s.srv().InviteMember(adminCtx,
				inviteRequest(partition.GetID(), "o-"+util.IDString()+"@example.test", authz.RoleOwner))
			return err
		},
		"promote to owner": func() error {
			_, err := s.srv().SetAccessRoles(adminCtx, &tenancyv1.SetAccessRolesRequest{
				AccessId: plain.GetId(), Roles: []string{authz.RoleOwner}})
			return err
		},
		"demote an owner": func() error {
			_, err := s.srv().SetAccessRoles(adminCtx, &tenancyv1.SetAccessRolesRequest{
				AccessId: coOwner.GetId(), Roles: []string{authz.RoleMember}})
			return err
		},
		"remove an owner's access": func() error {
			_, err := s.srv().RemoveAccess(adminCtx, &tenancyv1.RemoveAccessRequest{Id: coOwner.GetId()})
			return err
		},
		"remove the owner access role": func() error {
			_, err := s.srv().RemoveAccessRole(adminCtx, &tenancyv1.RemoveAccessRoleRequest{
				Id: s.accessRoleID(coOwner.GetId(), authz.RoleOwner)})
			return err
		},
	}
	for name, call := range denied {
		s.Run("admin cannot "+name, func() {
			err := call()
			s.Require().Error(err)
			s.Equal(connect.CodePermissionDenied, connect.CodeOf(err), err.Error())
		})
	}

	// An admin still manages non-owner roles.
	resp, err := s.srv().SetAccessRoles(adminCtx, &tenancyv1.SetAccessRolesRequest{
		AccessId: plain.GetId(), Roles: []string{authz.RoleAdmin, authz.RoleMember}})
	s.Require().NoError(err)
	s.Equal([]string{authz.RoleAdmin, authz.RoleMember}, sorted(resp.GetAccess().GetRoles()))

	// An owner may grant and revoke owner.
	resp, err = s.srv().SetAccessRoles(ownerCtx, &tenancyv1.SetAccessRolesRequest{
		AccessId: plain.GetId(), Roles: []string{authz.RoleOwner}})
	s.Require().NoError(err)
	s.Equal([]string{authz.RoleOwner}, resp.GetAccess().GetRoles())
	_, err = s.srv().SetAccessRoles(ownerCtx, &tenancyv1.SetAccessRolesRequest{
		AccessId: coOwner.GetId(), Roles: []string{authz.RoleMember}})
	s.Require().NoError(err)
}

func (s *MemberManagementTestSuite) TestLastOwner_IsKept() {
	partition := s.newPartition()
	operator := s.platformOperator()
	_, sole := s.member(partition, authz.RoleOwner)

	refused := map[string]func() error{
		"SetAccessRoles": func() error {
			_, err := s.srv().SetAccessRoles(operator, &tenancyv1.SetAccessRolesRequest{
				AccessId: sole.GetId(), Roles: []string{authz.RoleAdmin}})
			return err
		},
		"RemoveAccess": func() error {
			_, err := s.srv().RemoveAccess(operator, &tenancyv1.RemoveAccessRequest{Id: sole.GetId()})
			return err
		},
		"RemoveAccessRole": func() error {
			_, err := s.srv().RemoveAccessRole(operator, &tenancyv1.RemoveAccessRoleRequest{
				Id: s.accessRoleID(sole.GetId(), authz.RoleOwner)})
			return err
		},
	}
	for name, call := range refused {
		s.Run(name, func() {
			err := call()
			s.Require().Error(err)
			s.Equal(connect.CodeFailedPrecondition, connect.CodeOf(err), err.Error())
		})
	}

	// With a second owner the first may step down.
	_, _ = s.member(partition, authz.RoleOwner)
	resp, err := s.srv().SetAccessRoles(operator, &tenancyv1.SetAccessRolesRequest{
		AccessId: sole.GetId(), Roles: []string{authz.RoleAdmin}})
	s.Require().NoError(err)
	s.Equal([]string{authz.RoleAdmin}, resp.GetAccess().GetRoles())
}

// Two owners demoting each other at once: one demotion wins, the other is
// refused, and the partition keeps an owner.
func (s *MemberManagementTestSuite) TestLastOwner_ConcurrentDemotionsKeepOne() {
	for round := range 5 {
		s.Run(fmt.Sprintf("round %d", round), func() {
			partition := s.newPartition()
			operator := s.platformOperator()
			_, first := s.member(partition, authz.RoleOwner)
			_, second := s.member(partition, authz.RoleOwner)

			errs := make([]error, 2)
			var wg sync.WaitGroup
			start := make(chan struct{})
			for i, access := range []*tenancyv1.AccessObject{first, second} {
				wg.Add(1)
				go func() {
					defer wg.Done()
					<-start
					_, errs[i] = s.srv().SetAccessRoles(operator, &tenancyv1.SetAccessRolesRequest{
						AccessId: access.GetId(), Roles: []string{authz.RoleAdmin}})
				}()
			}
			close(start)
			wg.Wait()

			succeeded := 0
			for _, err := range errs {
				if err == nil {
					succeeded++
					continue
				}
				s.Equal(connect.CodeFailedPrecondition, connect.CodeOf(err), err.Error())
				s.Contains(err.Error(), "at least one owner")
			}
			s.Equal(1, succeeded, "exactly one demotion succeeds")
			owners, err := s.SuiteDeps.AccessRoleRepo.CountAccessesWithRole(s.skip(), partition.GetID(), authz.RoleOwner, "")
			s.Require().NoError(err)
			s.Equal(int64(1), owners)
		})
	}
}

// RemoveAccess and RemoveAccessRole race each other the same way.
func (s *MemberManagementTestSuite) TestLastOwner_ConcurrentRemovalsKeepOne() {
	for round := range 8 {
		s.Run(fmt.Sprintf("round %d", round), func() {
			partition := s.newPartition()
			operator := s.platformOperator()
			_, first := s.member(partition, authz.RoleOwner)
			_, second := s.member(partition, authz.RoleOwner)
			ownerRole := s.accessRoleID(second.GetId(), authz.RoleOwner)

			errs := make([]error, 2)
			var wg sync.WaitGroup
			start := make(chan struct{})
			calls := []func() error{
				func() error {
					_, err := s.srv().RemoveAccess(operator, &tenancyv1.RemoveAccessRequest{Id: first.GetId()})
					return err
				},
				func() error {
					_, err := s.srv().RemoveAccessRole(operator, &tenancyv1.RemoveAccessRoleRequest{Id: ownerRole})
					return err
				},
			}
			for i, call := range calls {
				wg.Add(1)
				go func() {
					defer wg.Done()
					<-start
					errs[i] = call()
				}()
			}
			close(start)
			wg.Wait()

			failed := 0
			for _, err := range errs {
				if err != nil {
					failed++
					s.Equal(connect.CodeFailedPrecondition, connect.CodeOf(err), err.Error())
				}
			}
			s.Equal(1, failed, "exactly one removal is refused")
			owners, err := s.SuiteDeps.AccessRoleRepo.CountAccessesWithRole(s.skip(), partition.GetID(), authz.RoleOwner, "")
			s.Require().NoError(err)
			s.Equal(int64(1), owners)
		})
	}
}

// inlineEvents runs tuple and access-sync events inside Emit instead of
// queueing them, so when a call returns, Keto holds its outcome and nothing is
// left in flight. rejected collects the events their handler refused.
type inlineEvents struct {
	fevents.Manager
	handlers map[string]fevents.EventI
	// dropSyncs stands in for a queue that delivers access syncs only after
	// the access is deleted (the sync then finds no access and skips).
	dropSyncs bool
	rejected  []string
	// hold, when set, picks the events kept back until deliver, standing in
	// for a queue that delivers them late.
	hold func(name string) bool
	held []heldEvent
}

type heldEvent struct {
	name    string
	payload any
}

// deliver runs the held events, in the order they were emitted.
func (m *inlineEvents) deliver(ctx context.Context) error {
	held := m.held
	m.hold, m.held = nil, nil
	for _, event := range held {
		if err := m.Emit(ctx, event.name, event.payload); err != nil {
			return err
		}
	}
	return nil
}

func (m *inlineEvents) Emit(ctx context.Context, name string, payload any) error {
	if m.dropSyncs && name == events.EventKeyAuthzAccessSync {
		return nil
	}
	if m.hold != nil && m.hold(name) {
		m.held = append(m.held, heldEvent{name: name, payload: payload})
		return nil
	}
	handler, ok := m.handlers[name]
	if !ok {
		return fmt.Errorf("unexpected event %s", name)
	}
	// Decode into the handler's payload type, as the queue does.
	raw, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	decoded := handler.PayloadType()
	if err = json.Unmarshal(raw, decoded); err != nil {
		return err
	}
	if err = handler.Validate(ctx, decoded); err != nil {
		m.rejected = append(m.rejected, fmt.Sprintf("%s: %v", name, err))
		return err
	}
	return handler.Execute(ctx, decoded)
}

func (s *MemberManagementTestSuite) newInlineEvents() *inlineEvents {
	srv := s.srv()
	auth := s.SuiteSvc.SecurityManager().GetAuthorizer(s.SuiteCtx)
	manager := &inlineEvents{Manager: s.SuiteSvc.EventsManager(), handlers: map[string]fevents.EventI{}}
	accessSync := events.NewAuthzAccessSync(srv.AccessRepo, srv.AccessRoleRepo, srv.PartitionRoleRepo,
		srv.ServiceNamespaceRepo, auth)
	for _, handler := range []fevents.EventI{
		events.NewTupleWriteEventHandler(auth, accessSync),
		events.NewTupleDeleteEventHandler(auth, accessSync),
		accessSync,
	} {
		manager.handlers[handler.Name()] = handler
	}
	return manager
}

// inlineMembers is the server's member business over inline events.
func (s *MemberManagementTestSuite) inlineMembers(eventsMan fevents.Manager) business.MemberBusiness {
	srv := s.srv()
	return business.NewMemberBusiness(business.MemberDeps{
		EventsManager:        eventsMan,
		Access:               s.inlineAccesses(eventsMan),
		AccessRepo:           srv.AccessRepo,
		AccessRoleRepo:       srv.AccessRoleRepo,
		PartitionRepo:        srv.PartitionRepo,
		PartitionRoleRepo:    srv.PartitionRoleRepo,
		ServiceNamespaceRepo: srv.ServiceNamespaceRepo,
		Profiles:             s.SuiteDeps.Profiles,
	})
}

func (s *MemberManagementTestSuite) inlineAccesses(eventsMan fevents.Manager) business.AccessBusiness {
	srv := s.srv()
	return business.NewAccessBusiness(s.SuiteSvc, eventsMan, srv.AccessRepo, srv.AccessRoleRepo,
		srv.PartitionRepo, srv.PartitionRoleRepo, srv.ServiceNamespaceRepo)
}

// inlineMember gives a new person the roles on partition through members;
// with inline events their tuples are written on return and no sync of the
// fixture is left to run later.
func (s *MemberManagementTestSuite) inlineMember(
	members business.MemberBusiness, partition *models.Partition, roles ...string,
) *tenancyv1.AccessObject {
	return s.inlineInvite(members, partition, fmt.Sprintf("i-%s@example.test", util.IDString()), roles...)
}

func (s *MemberManagementTestSuite) inlineInvite(
	members business.MemberBusiness, partition *models.Partition, contact string, roles ...string,
) *tenancyv1.AccessObject {
	resp, err := members.InviteMember(s.platformOperator(), inviteRequest(partition.GetID(), contact, roles...),
		business.MemberAuthority{ManagesOwners: true})
	s.Require().NoError(err)
	return resp.GetAccess()
}

func (s *MemberManagementTestSuite) inlineRemove(members business.MemberBusiness, accessID string) {
	s.Require().NoError(members.RemoveAccess(s.platformOperator(),
		&tenancyv1.RemoveAccessRequest{Id: accessID}, business.MemberAuthority{ManagesOwners: true}))
}

// Removing an owner's access deletes the owner tuples itself: the queued
// access sync may run after the access is gone and skip, so it cannot be
// relied on.
func (s *MemberManagementTestSuite) TestRemoveAccess_OwnerLeavesNoOwnerTuples() {
	partition := s.newPartition()
	eventsMan := s.newInlineEvents()
	members := s.inlineMembers(eventsMan)
	leaving := s.inlineMember(members, partition, authz.RoleOwner)
	s.inlineMember(members, partition, authz.RoleOwner)
	path := partition.TenantID + "/" + partition.GetID()
	auth := s.SuiteSvc.SecurityManager().GetAuthorizer(s.SuiteCtx)
	holds := func(namespace string) bool {
		result, err := auth.Check(s.SuiteCtx, security.CheckRequest{
			Object:     security.ObjectRef{Namespace: namespace, ID: path},
			Permission: authz.RoleOwner,
			Subject:    security.SubjectRef{Namespace: security.NamespaceProfile, ID: leaving.GetProfileId()},
		})
		s.Require().NoError(err)
		return result.Allowed
	}
	s.Require().True(holds(authz.NamespaceTenancyAccess))
	s.Require().True(holds("service_profile"), "service_profile binds owner")

	srv := s.srv()
	eventsMan.dropSyncs = true
	s.Require().NoError(members.RemoveAccess(s.platformOperator(),
		&tenancyv1.RemoveAccessRequest{Id: leaving.GetId()}, business.MemberAuthority{ManagesOwners: true}))

	// The late sync of the removed access is a no-op.
	sync := events.NewAuthzAccessSync(srv.AccessRepo, srv.AccessRoleRepo, srv.PartitionRoleRepo,
		srv.ServiceNamespaceRepo, auth)
	s.Require().NoError(sync.SyncAccess(s.SuiteCtx, leaving.GetId()))

	s.False(holds(authz.NamespaceTenancyAccess), "no tenancy_access owner tuple survives the removal")
	s.False(holds("service_profile"), "no service namespace owner tuple survives the removal")
}

// failingAddRoles corrupts the role insert inside the replacement (a role id
// longer than the column allows), so Postgres fails the transaction after the
// owner row was already deleted in it.
type failingAddRoles struct {
	repository.AccessRoleRepository
}

func (f failingAddRoles) ReplaceRoles(
	ctx context.Context, access *models.Access, desired map[string]string, guard func(held []string) error,
) error {
	broken := make(map[string]string, len(desired))
	for name := range desired {
		broken[name] = strings.Repeat("x", 80)
	}
	return f.AccessRoleRepository.ReplaceRoles(ctx, access, broken, guard)
}

// A replacement that fails part-way changes nothing: the owner row deleted
// earlier in the same transaction is rolled back with it, so rows and Keto
// still agree that the access is owner.
func (s *MemberManagementTestSuite) TestSetAccessRoles_FailedReplacementChangesNothing() {
	partition := s.newPartition()
	_, target := s.member(partition, authz.RoleOwner)
	_, _ = s.member(partition, authz.RoleOwner)
	srv := s.srv()
	broken := business.NewMemberBusiness(business.MemberDeps{
		EventsManager:        s.SuiteSvc.EventsManager(),
		Access:               srv.AccessBusiness,
		AccessRepo:           srv.AccessRepo,
		AccessRoleRepo:       failingAddRoles{AccessRoleRepository: srv.AccessRoleRepo},
		PartitionRepo:        srv.PartitionRepo,
		PartitionRoleRepo:    srv.PartitionRoleRepo,
		ServiceNamespaceRepo: srv.ServiceNamespaceRepo,
		Profiles:             s.SuiteDeps.Profiles,
	})

	_, err := broken.SetAccessRoles(s.platformOperator(), &tenancyv1.SetAccessRolesRequest{
		AccessId: target.GetId(), Roles: []string{authz.RoleAdmin}}, business.MemberAuthority{ManagesOwners: true})
	s.Require().Error(err)

	held, err := s.SuiteDeps.AccessRoleRepo.RoleNamesByAccessIDs(s.skip(), []string{target.GetId()})
	s.Require().NoError(err)
	s.Equal([]string{authz.RoleOwner}, held[target.GetId()], "the owner row is rolled back")
	result, err := s.SuiteSvc.SecurityManager().GetAuthorizer(s.SuiteCtx).Check(s.SuiteCtx, security.CheckRequest{
		Object:     security.ObjectRef{Namespace: authz.NamespaceTenancyAccess, ID: partition.TenantID + "/" + partition.GetID()},
		Permission: authz.RoleOwner,
		Subject:    security.SubjectRef{Namespace: security.NamespaceProfile, ID: target.GetProfileId()},
	})
	s.Require().NoError(err)
	s.True(result.Allowed, "and Keto still holds the owner tuple")
}

func (s *MemberManagementTestSuite) TestPartitionAdmin_CannotTouchAnotherPartition() {
	own, other := s.newPartition(), s.newPartition()
	adminCtx, _ := s.member(own, authz.RoleAdmin)
	_, stranger := s.member(other, authz.RoleMember)

	calls := map[string]func() error{
		"InviteMember": func() error {
			_, err := s.srv().InviteMember(adminCtx,
				inviteRequest(other.GetID(), "x-"+util.IDString()+"@example.test", authz.RoleMember))
			return err
		},
		"SetAccessRoles": func() error {
			_, err := s.srv().SetAccessRoles(adminCtx, &tenancyv1.SetAccessRolesRequest{
				AccessId: stranger.GetId(), Roles: []string{authz.RoleAdmin}})
			return err
		},
		"ListAccess": func() error {
			req := &tenancyv1.ListAccessRequest{}
			req.SetPartitionId(other.GetID())
			_, err := handlers.ListAccessForTest(s.srv(), adminCtx, req)
			return err
		},
		"GetAccess": func() error {
			_, err := s.srv().GetAccess(adminCtx, &tenancyv1.GetAccessRequest{AccessId: stranger.GetId()})
			return err
		},
		"RemoveAccess": func() error {
			_, err := s.srv().RemoveAccess(adminCtx, &tenancyv1.RemoveAccessRequest{Id: stranger.GetId()})
			return err
		},
		"RemoveAccessRole": func() error {
			_, err := s.srv().RemoveAccessRole(adminCtx, &tenancyv1.RemoveAccessRoleRequest{
				Id: s.accessRoleID(stranger.GetId(), authz.RoleMember)})
			return err
		},
	}
	for name, call := range calls {
		s.Run(name, func() {
			err := call()
			s.Require().Error(err)
			s.Equal(connect.CodePermissionDenied, connect.CodeOf(err), err.Error())
		})
	}

	got, err := s.srv().GetAccess(s.platformOperator(), &tenancyv1.GetAccessRequest{AccessId: stranger.GetId()})
	s.Require().NoError(err)
	s.Equal([]string{authz.RoleMember}, got.GetData().GetRoles(), "the stranger's roles are unchanged")
}

func (s *MemberManagementTestSuite) TestPlatformOperator_ManagesAnyPartition() {
	partition := s.newPartition()
	operator := s.platformOperator()

	resp, err := s.srv().InviteMember(operator,
		inviteRequest(partition.GetID(), "first-"+util.IDString()+"@example.test", authz.RoleOwner))
	s.Require().NoError(err)
	s.Equal([]string{authz.RoleOwner}, resp.GetAccess().GetRoles())

	set, err := s.srv().SetAccessRoles(operator, &tenancyv1.SetAccessRolesRequest{
		AccessId: resp.GetAccess().GetId(), Roles: []string{authz.RoleOwner, authz.RoleAdmin}})
	s.Require().NoError(err)
	s.Equal([]string{authz.RoleAdmin, authz.RoleOwner}, sorted(set.GetAccess().GetRoles()))
}

func (s *MemberManagementTestSuite) TestListAccess_FillsRoles() {
	partition := s.newPartition()
	ownerCtx, owner := s.member(partition, authz.RoleOwner)
	_, admin := s.member(partition, authz.RoleAdmin, authz.RoleMember)
	_, plain := s.member(partition, authz.RoleMember)

	req := &tenancyv1.ListAccessRequest{}
	req.SetPartitionId(partition.GetID())
	accesses, err := handlers.ListAccessForTest(s.srv(), ownerCtx, req)
	s.Require().NoError(err)

	got := map[string][]string{}
	for _, access := range accesses {
		got[access.GetId()] = sorted(access.GetRoles())
	}
	s.Equal(map[string][]string{
		owner.GetId(): {authz.RoleOwner},
		admin.GetId(): {authz.RoleAdmin, authz.RoleMember},
		plain.GetId(): {authz.RoleMember},
	}, got)
}

// SetAccessRoles moves the Keto role tuples with the rows: the added role's
// tuple appears, the removed role's goes, and the data-access member tuple
// (the same relation as the member role) stays.
func (s *MemberManagementTestSuite) TestSetAccessRoles_KetoFollows() {
	partition := s.newPartition()
	ownerCtx, _ := s.member(partition, authz.RoleOwner)
	_, target := s.member(partition, authz.RoleAdmin, authz.RoleMember)

	auth := s.SuiteSvc.SecurityManager().GetAuthorizer(s.SuiteCtx)
	holds := func(role string) bool {
		result, checkErr := auth.Check(s.SuiteCtx, security.CheckRequest{
			Object:     security.ObjectRef{Namespace: authz.NamespaceTenancyAccess, ID: partition.TenantID + "/" + partition.GetID()},
			Permission: role,
			Subject:    security.SubjectRef{Namespace: security.NamespaceProfile, ID: target.GetProfileId()},
		})
		return checkErr == nil && result.Allowed
	}

	_, err := s.srv().SetAccessRoles(ownerCtx, &tenancyv1.SetAccessRolesRequest{
		AccessId: target.GetId(), Roles: []string{authz.RoleOwner}})
	s.Require().NoError(err)
	s.Require().Eventually(func() bool { return holds(authz.RoleOwner) && !holds(authz.RoleAdmin) },
		30*time.Second, 200*time.Millisecond, "owner tuple written, admin tuple deleted")
	s.True(holds(authz.RoleMember), "dropping the member role keeps data access")
}

// A role whose relation a service namespace's Keto class lacks (moderator in
// the test service_opportunities class) does not break the access sync: Keto stores the
// tuple without checking it against the schema, the access's other tuples are
// written, and checks on the undefined relation fail with InvalidArgument
// until the schema defines it, after which the stored tuple takes effect.
func (s *MemberManagementTestSuite) TestAccessSync_UndefinedRelationDoesNotBlockTheSync() {
	partition := s.newPartition()
	role := "moderator"
	now := time.Now().UTC()
	// service_opportunities is in the test Keto schema without a moderator
	// relation; its manifest now binds moderator, as opportunities will.
	namespaces, err := s.SuiteDeps.ServiceNamespaceRepo.ListAll(s.SuiteCtx)
	s.Require().NoError(err)
	var current *models.ServiceNamespace
	for _, ns := range namespaces {
		if ns.Namespace == "service_opportunities" {
			current = ns
		}
	}
	s.Require().NotNil(current, "service_opportunities is seeded")
	bindings := data.JSONMap{}
	for name, perms := range current.RoleBindings {
		bindings[name] = perms
	}
	bindings[role] = []string{"crawl_operate"}
	_, err = s.SuiteDeps.ServiceNamespaceRepo.RegisterOwned(s.SuiteCtx, &models.ServiceNamespace{
		Namespace:    current.Namespace,
		Domain:       current.Domain,
		Permissions:  current.Permissions,
		RoleBindings: bindings,
		RegisteredAt: &now,
	}, current.OwnerServiceAccountID)
	s.Require().NoError(err)

	resp, err := s.srv().InviteMember(s.platformOperator(),
		inviteRequest(partition.GetID(), "mod-"+util.IDString()+"@example.test", authz.RoleAdmin, role))
	s.Require().NoError(err)
	access := resp.GetAccess()

	srv := s.srv()
	sync := events.NewAuthzAccessSync(srv.AccessRepo, srv.AccessRoleRepo, srv.PartitionRoleRepo,
		srv.ServiceNamespaceRepo, s.SuiteSvc.SecurityManager().GetAuthorizer(s.SuiteCtx))
	s.Require().NoError(sync.SyncAccess(s.SuiteCtx, access.GetId()))

	auth := s.SuiteSvc.SecurityManager().GetAuthorizer(s.SuiteCtx)
	for _, relation := range []string{authz.RoleMember, authz.RoleAdmin} {
		result, checkErr := auth.Check(s.SuiteCtx, security.CheckRequest{
			Object:     security.ObjectRef{Namespace: authz.NamespaceTenancyAccess, ID: partition.TenantID + "/" + partition.GetID()},
			Permission: relation,
			Subject:    security.SubjectRef{Namespace: security.NamespaceProfile, ID: access.GetProfileId()},
		})
		s.Require().NoError(checkErr)
		s.True(result.Allowed, "%s tuple written despite the undefined moderator relation", relation)
	}
	_, err = auth.Check(s.SuiteCtx, security.CheckRequest{
		Object:     security.ObjectRef{Namespace: current.Namespace, ID: partition.TenantID + "/" + partition.GetID()},
		Permission: role,
		Subject:    security.SubjectRef{Namespace: security.NamespaceProfile, ID: access.GetProfileId()},
	})
	s.Require().Error(err, "the relation is not in the schema yet")
	s.Contains(err.Error(), "InvalidArgument")
}

// Concurrent role changes on one access converge: once the syncs have run,
// Keto holds exactly the roles the rows hold.
func (s *MemberManagementTestSuite) TestSetAccessRoles_ConcurrentChangesConverge() {
	partition := s.newPartition()
	ownerCtx, _ := s.member(partition, authz.RoleOwner)
	_, target := s.member(partition, authz.RoleMember)
	sets := [][]string{{authz.RoleAdmin}, {authz.RoleMember}, {authz.RoleAdmin, authz.RoleMember}, {authz.RoleMember}}

	var wg sync.WaitGroup
	start := make(chan struct{})
	for _, roles := range sets {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			_, _ = s.srv().SetAccessRoles(ownerCtx, &tenancyv1.SetAccessRolesRequest{AccessId: target.GetId(), Roles: roles})
		}()
	}
	close(start)
	wg.Wait()

	held, err := s.SuiteDeps.AccessRoleRepo.RoleNamesByAccessIDs(s.skip(), []string{target.GetId()})
	s.Require().NoError(err)
	holdsAdmin := slices.Contains(held[target.GetId()], authz.RoleAdmin)
	// One more sync, as the last emitted event, settles any interleaving.
	_, err = s.srv().SetAccessRoles(ownerCtx, &tenancyv1.SetAccessRolesRequest{AccessId: target.GetId(), Roles: held[target.GetId()]})
	s.Require().NoError(err)

	auth := s.SuiteSvc.SecurityManager().GetAuthorizer(s.SuiteCtx)
	s.Require().Eventually(func() bool {
		result, checkErr := auth.Check(s.SuiteCtx, security.CheckRequest{
			Object:     security.ObjectRef{Namespace: authz.NamespaceTenancyAccess, ID: partition.TenantID + "/" + partition.GetID()},
			Permission: authz.RoleAdmin,
			Subject:    security.SubjectRef{Namespace: security.NamespaceProfile, ID: target.GetProfileId()},
		})
		return checkErr == nil && result.Allowed == holdsAdmin
	}, 30*time.Second, 200*time.Millisecond, "Keto admin tuple matches the rows (admin held: %t)", holdsAdmin)
}

// Concurrent SetAccessRoles calls on one access each replace the whole role
// set: whichever commits last wins, so the rows end up exactly one caller's
// set, never empty and never a mix of two.
func (s *MemberManagementTestSuite) TestSetAccessRoles_ConcurrentReplacementsKeepOneCallersSet() {
	partition := s.newPartition()
	ownerCtx, _ := s.member(partition, authz.RoleOwner)
	sets := [][]string{
		{authz.RoleAdmin},
		{authz.RoleMember},
		{authz.RoleAdmin, authz.RoleMember},
		{authz.RoleMember},
		{authz.RoleAdmin},
		{authz.RoleAdmin, authz.RoleMember},
	}
	for round := range 10 {
		s.Run(fmt.Sprintf("round %d", round), func() {
			// Starts as owner, a set no caller asks for: a round in which
			// every call failed cannot pass.
			_, target := s.member(partition, authz.RoleOwner)

			errs := make([]error, len(sets))
			var wg sync.WaitGroup
			start := make(chan struct{})
			for i, roles := range sets {
				wg.Add(1)
				go func() {
					defer wg.Done()
					<-start
					_, errs[i] = s.srv().SetAccessRoles(ownerCtx,
						&tenancyv1.SetAccessRolesRequest{AccessId: target.GetId(), Roles: roles})
				}()
			}
			close(start)
			wg.Wait()

			for i, err := range errs {
				s.Require().NoError(err, "call %d (%v)", i, sets[i])
			}
			held, err := s.SuiteDeps.AccessRoleRepo.RoleNamesByAccessIDs(s.skip(), []string{target.GetId()})
			s.Require().NoError(err)
			got := held[target.GetId()]
			matches := false
			for _, roles := range sets {
				if slices.Equal(sorted(roles), got) {
					matches = true
				}
			}
			s.True(matches, "rows hold exactly one caller's set, got %v", got)
		})
	}
}

// withoutAccessRoleIndex drops the access_roles unique index for the rest of
// the test and builds it again at cleanup.
func (s *MemberManagementTestSuite) withoutAccessRoleIndex() {
	conn, err := pgx.Connect(s.SuiteCtx, s.SuiteDeps.AdminDSN)
	s.Require().NoError(err)
	defer func() { _ = conn.Close(s.SuiteCtx) }()
	_, err = conn.Exec(s.SuiteCtx, `DROP INDEX IF EXISTS `+repository.AccessRoleIndex)
	s.Require().NoError(err)
	s.T().Cleanup(func() {
		db, openErr := gorm.Open(postgres.Open(s.SuiteDeps.AdminDSN), &gorm.Config{})
		s.Require().NoError(openErr)
		s.Require().NoError(db.Migrator().CreateIndex(&models.AccessRole{}, repository.AccessRoleIndex))
	})
}

// liveRoleRows counts each role's live access_roles rows on the access.
func (s *MemberManagementTestSuite) liveRoleRows(accessID string) map[string]int {
	rows, err := s.SuiteDeps.AccessRoleRepo.GetByAccessID(s.skip(), accessID)
	s.Require().NoError(err)
	counts := map[string]int{}
	for _, row := range rows {
		roles, roleErr := s.SuiteDeps.PartitionRoleRepo.GetRolesByID(s.skip(), row.PartitionRoleID)
		s.Require().NoError(roleErr)
		s.Require().Len(roles, 1)
		counts[roles[0].Name]++
	}
	return counts
}

// CreateAccessRole racing SetAccessRoles({admin, member}) on one access:
// both write admin, and every write runs after the previous one, sees its
// rows and adds only what is missing. Whatever the order, the access ends
// holding exactly admin and member, once each.
func (s *MemberManagementTestSuite) TestCreateAccessRole_ConcurrentWithSetAccessRolesNoDuplicates() {
	partition := s.newPartition()
	ownerCtx, _ := s.member(partition, authz.RoleOwner)
	_, _ = s.member(partition, authz.RoleAdmin) // creates the partition's admin role
	adminRoleID := s.partitionRoleID(partition.GetID(), authz.RoleAdmin)
	// Without the unique index only the role-write ordering prevents a
	// duplicate (an old pod writes without it, and the index arrives with
	// the release), so the test runs without it.
	s.withoutAccessRoleIndex()
	for round := range 10 {
		s.Run(fmt.Sprintf("round %d", round), func() {
			_, target := s.member(partition, authz.RoleOwner)
			errs := make([]error, 6)
			var wg sync.WaitGroup
			start := make(chan struct{})
			for i := range errs {
				wg.Add(1)
				go func() {
					defer wg.Done()
					<-start
					if i%2 == 0 {
						_, errs[i] = s.srv().CreateAccessRole(ownerCtx, &tenancyv1.CreateAccessRoleRequest{
							AccessId: target.GetId(), PartitionRoleId: adminRoleID})
						return
					}
					_, errs[i] = s.srv().SetAccessRoles(ownerCtx, &tenancyv1.SetAccessRolesRequest{
						AccessId: target.GetId(), Roles: []string{authz.RoleAdmin, authz.RoleMember}})
				}()
			}
			close(start)
			wg.Wait()
			for i, err := range errs {
				s.Require().NoError(err, "call %d", i)
			}
			s.Equal(map[string]int{authz.RoleAdmin: 1, authz.RoleMember: 1}, s.liveRoleRows(target.GetId()),
				"exactly admin and member, one row each")
		})
	}
}

// RemoveAccess racing SetAccessRoles on one access leaves no live role row
// behind: either the removal runs last and retires every row with the
// access, or it runs first and the replacement finds no access.
func (s *MemberManagementTestSuite) TestRemoveAccess_ConcurrentWithSetAccessRolesLeavesNoOrphans() {
	partition := s.newPartition()
	ownerCtx, _ := s.member(partition, authz.RoleOwner)
	for round := range 10 {
		s.Run(fmt.Sprintf("round %d", round), func() {
			_, target := s.member(partition, authz.RoleMember)
			var removeErr error
			setErrs := make([]error, 4)
			var wg sync.WaitGroup
			start := make(chan struct{})
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				_, removeErr = s.srv().RemoveAccess(ownerCtx, &tenancyv1.RemoveAccessRequest{Id: target.GetId()})
			}()
			for i := range setErrs {
				wg.Add(1)
				go func() {
					defer wg.Done()
					<-start
					_, setErrs[i] = s.srv().SetAccessRoles(ownerCtx, &tenancyv1.SetAccessRolesRequest{
						AccessId: target.GetId(), Roles: []string{authz.RoleAdmin}})
				}()
			}
			close(start)
			wg.Wait()

			s.Require().NoError(removeErr)
			for _, err := range setErrs {
				if err != nil {
					// The access went during the write (NotFound) or before the
					// authority check, which hides a missing access from a
					// caller without platform authority (PermissionDenied).
					s.Contains([]connect.Code{connect.CodeNotFound, connect.CodePermissionDenied},
						connect.CodeOf(err), err.Error())
				}
			}
			s.Empty(s.liveRoleRows(target.GetId()), "no live role row outlives the access")
		})
	}
}

// RemoveAccess retires every role row of the access, including one whose
// partition role was deleted meanwhile.
func (s *MemberManagementTestSuite) TestRemoveAccess_RetiresRowsOfDeletedRoles() {
	partition := s.newPartition()
	ownerCtx, _ := s.member(partition, authz.RoleOwner)
	role := "moderator_" + util.RandomAlphaNumericString(6)
	now := time.Now().UTC()
	_, err := s.SuiteDeps.ServiceNamespaceRepo.RegisterOwned(s.SuiteCtx, &models.ServiceNamespace{
		Namespace:    "service_rm_" + util.RandomAlphaNumericString(6),
		Permissions:  data.JSONMap{"values": []string{"x_view"}},
		RoleBindings: data.JSONMap{role: []string{"x_view"}},
		RegisteredAt: &now,
	}, "test-service-account-"+util.RandomAlphaNumericString(6))
	s.Require().NoError(err)
	_, target := s.member(partition, authz.RoleMember)
	_, err = s.srv().SetAccessRoles(ownerCtx, &tenancyv1.SetAccessRolesRequest{
		AccessId: target.GetId(), Roles: []string{authz.RoleMember, role}})
	s.Require().NoError(err)
	s.Require().NoError(s.SuiteDeps.PartitionRoleRepo.Delete(s.skip(), s.partitionRoleID(partition.GetID(), role)))

	_, err = s.srv().RemoveAccess(ownerCtx, &tenancyv1.RemoveAccessRequest{Id: target.GetId()})
	s.Require().NoError(err)

	rows, err := s.SuiteDeps.AccessRoleRepo.GetByAccessID(s.skip(), target.GetId())
	s.Require().NoError(err)
	s.Empty(rows, "no live role row outlives the access, even for a deleted role")
}

// recordingTupleDeletes records every tuple-delete payload and passes all
// events on.
type recordingTupleDeletes struct {
	fevents.Manager
	mu      sync.Mutex
	deletes []events.TupleData
}

func (m *recordingTupleDeletes) Emit(ctx context.Context, name string, payload any) error {
	if p, ok := payload.(*events.TuplePayload); ok && name == events.EventKeyAuthzTupleDelete {
		m.mu.Lock()
		m.deletes = append(m.deletes, p.Tuples...)
		m.mu.Unlock()
	}
	return m.Manager.Emit(ctx, name, payload)
}

// RemoveAccessRole on a row whose partition role was deleted retires the row
// and emits no tuple delete with an empty relation (a query-style Keto delete
// would treat it as a wildcard over the object's relations), and the
// access's other tuples stay.
func (s *MemberManagementTestSuite) TestRemoveAccessRole_DeletedRoleRowTouchesNoTuples() {
	partition := s.newPartition()
	ownerCtx, _ := s.member(partition, authz.RoleOwner)
	role := "moderator_" + util.RandomAlphaNumericString(6)
	now := time.Now().UTC()
	_, err := s.SuiteDeps.ServiceNamespaceRepo.RegisterOwned(s.SuiteCtx, &models.ServiceNamespace{
		Namespace:    "service_rr_" + util.RandomAlphaNumericString(6),
		Permissions:  data.JSONMap{"values": []string{"x_view"}},
		RoleBindings: data.JSONMap{role: []string{"x_view"}},
		RegisteredAt: &now,
	}, "test-service-account-"+util.RandomAlphaNumericString(6))
	s.Require().NoError(err)
	_, target := s.member(partition, authz.RoleAdmin)
	_, err = s.srv().SetAccessRoles(ownerCtx, &tenancyv1.SetAccessRolesRequest{
		AccessId: target.GetId(), Roles: []string{authz.RoleAdmin, role}})
	s.Require().NoError(err)
	orphan := s.accessRoleID(target.GetId(), role)
	s.Require().NoError(s.SuiteDeps.PartitionRoleRepo.Delete(s.skip(), s.partitionRoleID(partition.GetID(), role)))

	srv := s.srv()
	recorder := &recordingTupleDeletes{Manager: s.SuiteSvc.EventsManager()}
	access := business.NewAccessBusiness(s.SuiteSvc, recorder, srv.AccessRepo, srv.AccessRoleRepo,
		srv.PartitionRepo, srv.PartitionRoleRepo, srv.ServiceNamespaceRepo)
	s.Require().NoError(access.RemoveAccessRole(ownerCtx, &tenancyv1.RemoveAccessRoleRequest{Id: orphan}))

	rows, err := s.SuiteDeps.AccessRoleRepo.GetByAccessID(s.skip(), target.GetId())
	s.Require().NoError(err)
	s.Len(rows, 1, "only the admin row is left")
	for _, tuple := range recorder.deletes {
		s.NotEmpty(tuple.Relation, "no tuple delete with an empty relation: %+v", tuple)
	}
	auth := s.SuiteSvc.SecurityManager().GetAuthorizer(s.SuiteCtx)
	path := partition.TenantID + "/" + partition.GetID()
	for _, relation := range []string{authz.RoleMember, authz.RoleAdmin} {
		result, checkErr := auth.Check(s.SuiteCtx, security.CheckRequest{
			Object:     security.ObjectRef{Namespace: authz.NamespaceTenancyAccess, ID: path},
			Permission: relation,
			Subject:    security.SubjectRef{Namespace: security.NamespaceProfile, ID: target.GetProfileId()},
		})
		s.Require().NoError(checkErr)
		s.True(result.Allowed, "%s tuple stays", relation)
	}
}

// staleFirstRead returns the roles an access held before a role change that
// it commits during the sync's first read (with no events), as a sync that
// read the rows just before another write would see them.
type staleFirstRead struct {
	repository.AccessRoleRepository
	change func()
	reads  int
}

func (r *staleFirstRead) LiveRoleNames(ctx context.Context, accessID string) ([]string, error) {
	names, err := r.AccessRoleRepository.LiveRoleNames(ctx, accessID)
	r.reads++
	if r.reads == 1 {
		r.change()
	}
	return names, err
}

// A sync whose role read raced a role write runs again, so it applies the
// current roles rather than the ones it first read.
func (s *MemberManagementTestSuite) TestAccessSync_RerunsWhenRolesChangedDuringIt() {
	partition := s.newPartition()
	_, target := s.member(partition, authz.RoleMember)
	access, err := s.SuiteDeps.AccessRepo.GetByID(s.skip(), target.GetId())
	s.Require().NoError(err)
	_, _ = s.member(partition, authz.RoleAdmin) // creates the partition's admin role
	srv := s.srv()
	repo := &staleFirstRead{AccessRoleRepository: srv.AccessRoleRepo, change: func() {
		s.Require().NoError(srv.AccessRoleRepo.ReplaceRoles(s.skip(), access, map[string]string{
			authz.RoleAdmin:  s.partitionRoleID(partition.GetID(), authz.RoleAdmin),
			authz.RoleMember: s.partitionRoleID(partition.GetID(), authz.RoleMember),
		}, func([]string) error { return nil }))
	}}
	auth := s.SuiteSvc.SecurityManager().GetAuthorizer(s.SuiteCtx)
	sync := events.NewAuthzAccessSync(srv.AccessRepo, repo, srv.PartitionRoleRepo, srv.ServiceNamespaceRepo, auth)

	s.Require().NoError(sync.SyncAccess(s.SuiteCtx, target.GetId()))

	result, err := auth.Check(s.SuiteCtx, security.CheckRequest{
		Object:     security.ObjectRef{Namespace: authz.NamespaceTenancyAccess, ID: partition.TenantID + "/" + partition.GetID()},
		Permission: authz.RoleAdmin,
		Subject:    security.SubjectRef{Namespace: security.NamespaceProfile, ID: target.GetProfileId()},
	})
	s.Require().NoError(err)
	s.True(result.Allowed, "the admin role added during the sync is written")
}

// noSessions stands in for Hydra session revocation.
type noSessions struct{}

func (noSessions) RevokeSubjectSessions(context.Context, string) error { return nil }

// interleavedSync returns a sync whose first role read happens just before
// change runs: the read is stale by the time the pass writes, as for a sync
// already in flight when change started.
//
// The returned reads count its passes: two means it saw the change and ran
// again.
func (s *MemberManagementTestSuite) interleavedSync(change func()) (*events.AuthzAccessSyncEvent, *staleFirstRead) {
	srv := s.srv()
	repo := &staleFirstRead{AccessRoleRepository: srv.AccessRoleRepo, change: change}
	return events.NewAuthzAccessSync(srv.AccessRepo, repo, srv.PartitionRoleRepo, srv.ServiceNamespaceRepo,
		s.SuiteSvc.SecurityManager().GetAuthorizer(s.SuiteCtx)), repo
}

func (s *MemberManagementTestSuite) holds(partition *models.Partition, profileID, relation string) bool {
	result, err := s.SuiteSvc.SecurityManager().GetAuthorizer(s.SuiteCtx).Check(s.SuiteCtx, security.CheckRequest{
		Object:     security.ObjectRef{Namespace: authz.NamespaceTenancyAccess, ID: partition.TenantID + "/" + partition.GetID()},
		Permission: relation,
		Subject:    security.SubjectRef{Namespace: security.NamespaceProfile, ID: profileID},
	})
	s.Require().NoError(err)
	return result.Allowed
}

// A sync in flight when RemovePartitionRole retires the role from its holders
// does not put the role's tuples back.
func (s *MemberManagementTestSuite) TestRemovePartitionRole_InFlightSyncDoesNotResurrectTuples() {
	partition := s.newPartition()
	_, target := s.member(partition, authz.RoleAdmin, authz.RoleMember)
	s.Require().True(s.holds(partition, target.GetProfileId(), authz.RoleAdmin))
	adminRole := s.partitionRoleID(partition.GetID(), authz.RoleAdmin)

	// No events manager: the removal's own tuple delete and re-sync are left
	// out, so only the in-flight sync's re-run can take the tuple away.
	deps := s.SuiteDeps
	partitions := business.NewPartitionBusiness(*s.SuiteSvc.Config().(*aconfig.TenancyConfig), nil, deps.TenantRepo,
		deps.PartitionRepo, deps.PartitionRoleRepo, deps.AccessRepo, deps.ClientRepo, deps.ServiceAccountRepo)
	sync, _ := s.interleavedSync(func() {
		s.Require().NoError(partitions.RemovePartitionRole(s.platformOperator(),
			&tenancyv1.RemovePartitionRoleRequest{Id: adminRole}))
	})
	s.Require().NoError(sync.SyncAccess(s.SuiteCtx, target.GetId()))

	s.Empty(s.liveRoleRows(target.GetId())[authz.RoleAdmin], "the admin grant is retired")
	s.False(s.holds(partition, target.GetProfileId(), authz.RoleAdmin), "the in-flight sync did not put the tuple back")
	s.True(s.holds(partition, target.GetProfileId(), authz.RoleMember), "member data access stays")
}

// A sync in flight when the reserved-role cleanup retires a role named
// "service" does not put tenancy_access#service back for the holder: a sync
// writes nothing for a reserved name, and the retirement's roles_version bump
// makes the sync in flight run again on the current roles.
func (s *MemberManagementTestSuite) TestReservedRoleCleanup_InFlightSyncDoesNotResurrectTuples() {
	partition := s.newPartition()
	target := s.inlineMember(s.inlineMembers(s.newInlineEvents()), partition, authz.RoleMember)
	access, err := s.SuiteDeps.AccessRepo.GetByID(s.skip(), target.GetId())
	s.Require().NoError(err)
	reserved := &models.PartitionRole{
		Name:      authz.RoleService,
		BaseModel: data.BaseModel{TenantID: partition.TenantID, PartitionID: partition.GetID()},
	}
	s.Require().NoError(s.SuiteDeps.PartitionRoleRepo.Create(s.skip(), reserved))
	_, _, err = s.SuiteDeps.AccessRoleRepo.AddRole(s.skip(), access, reserved.GetID(), reserved.Name, nil)
	s.Require().NoError(err)
	auth := s.SuiteSvc.SecurityManager().GetAuthorizer(s.SuiteCtx)
	path := partition.TenantID + "/" + partition.GetID()
	s.Require().NoError(auth.WriteTuples(s.SuiteCtx, authz.BuildRoleTuples(path, access.ProfileID, authz.RoleService, nil)))
	s.Require().True(s.holds(partition, target.GetProfileId(), authz.RoleService))

	cleanup := business.ReservedRoleCleanupDeps{
		PartitionRoleRepo:    s.SuiteDeps.PartitionRoleRepo,
		AccessRepo:           s.SuiteDeps.AccessRepo,
		AccessRoleRepo:       s.SuiteDeps.AccessRoleRepo,
		ServiceNamespaceRepo: s.SuiteDeps.ServiceNamespaceRepo,
		ServiceAccountRepo:   s.SuiteDeps.ServiceAccountRepo,
		Authorizer:           auth,
		Sessions:             noSessions{},
		Mode:                 business.ReservedRoleCleanupEnforce,
	}
	sync, reads := s.interleavedSync(func() {
		_, cleanupErr := business.CleanupReservedRoles(s.skip(), cleanup)
		s.Require().NoError(cleanupErr)
	})
	s.Require().NoError(sync.SyncAccess(s.SuiteCtx, target.GetId()))

	s.Equal(2, reads.reads, "the cleanup bumped roles_version, so the sync in flight ran again")
	s.False(s.holds(partition, target.GetProfileId(), authz.RoleService), "tenancy_access#service stays gone")
	s.True(s.holds(partition, target.GetProfileId(), authz.RoleMember), "member data access stays")
}

// A sync in flight when the access is removed leaves no tuple of it behind:
// whatever its pass wrote after the removal's delete is deleted again.
func (s *MemberManagementTestSuite) TestRemoveAccess_InFlightSyncLeavesNoTuples() {
	partition := s.newPartition()
	members := s.inlineMembers(s.newInlineEvents())
	target := s.inlineMember(members, partition, authz.RoleAdmin)
	s.Require().True(s.holds(partition, target.GetProfileId(), authz.RoleAdmin))

	// The removal and its tuple delete finish inside the sync's role read, so
	// what the sync then writes only its own undo can take away.
	sync, _ := s.interleavedSync(func() {
		s.Require().NoError(members.RemoveAccess(s.platformOperator(),
			&tenancyv1.RemoveAccessRequest{Id: target.GetId()}, business.MemberAuthority{ManagesOwners: true}))
		s.Require().False(s.holds(partition, target.GetProfileId(), authz.RoleMember), "the removal's delete has run")
	})
	s.Require().NoError(sync.SyncAccess(s.SuiteCtx, target.GetId()))

	s.False(s.holds(partition, target.GetProfileId(), authz.RoleMember), "no member tuple outlives the removal")
	s.False(s.holds(partition, target.GetProfileId(), authz.RoleAdmin), "no role tuple outlives the removal")
}

// Removing a role tenancy_access does not define has no tuple of its own to
// delete: no empty delete is sent (its handler refuses one).
func (s *MemberManagementTestSuite) TestRemovePartitionRole_NamespaceOnlyRoleSendsNoEmptyDelete() {
	partition := s.newPartition()
	eventsMan := s.newInlineEvents()
	target := s.inlineMember(s.inlineMembers(eventsMan), partition, authz.RoleMember)
	access, err := s.SuiteDeps.AccessRepo.GetByID(s.skip(), target.GetId())
	s.Require().NoError(err)
	reviewer := &models.PartitionRole{
		Name:      "reviewer",
		BaseModel: data.BaseModel{TenantID: partition.TenantID, PartitionID: partition.GetID()},
	}
	s.Require().NoError(s.SuiteDeps.PartitionRoleRepo.Create(s.skip(), reviewer))
	_, _, err = s.SuiteDeps.AccessRoleRepo.AddRole(s.skip(), access, reviewer.GetID(), reviewer.Name, nil)
	s.Require().NoError(err)

	deps := s.SuiteDeps
	partitions := business.NewPartitionBusiness(*s.SuiteSvc.Config().(*aconfig.TenancyConfig), eventsMan, deps.TenantRepo,
		deps.PartitionRepo, deps.PartitionRoleRepo, deps.AccessRepo, deps.ClientRepo, deps.ServiceAccountRepo)
	s.Require().NoError(partitions.RemovePartitionRole(s.platformOperator(),
		&tenancyv1.RemovePartitionRoleRequest{Id: reviewer.GetID()}))

	s.Empty(eventsMan.rejected)
	s.Equal(map[string]int{authz.RoleMember: 1}, s.liveRoleRows(target.GetId()), "the reviewer grant is retired")
	s.True(s.holds(partition, target.GetProfileId(), authz.RoleMember), "member data access stays")
}

// grantRole gives the access a partition role created here, whatever its
// name, and writes its tuples.
func (s *MemberManagementTestSuite) grantRole(partition *models.Partition, accessID, name string) {
	access, err := s.SuiteDeps.AccessRepo.GetByID(s.skip(), accessID)
	s.Require().NoError(err)
	role, err := s.SuiteDeps.PartitionRoleRepo.CreateOrGet(s.skip(), &models.PartitionRole{
		Name:      name,
		BaseModel: data.BaseModel{TenantID: partition.TenantID, PartitionID: partition.GetID()},
	})
	s.Require().NoError(err)
	_, _, err = s.SuiteDeps.AccessRoleRepo.AddRole(s.skip(), access, role.GetID(), name, nil)
	s.Require().NoError(err)
	s.Require().NoError(s.SuiteSvc.SecurityManager().GetAuthorizer(s.SuiteCtx).WriteTuples(s.SuiteCtx,
		authz.BuildRoleTuples(partition.TenantID+"/"+partition.GetID(), access.ProfileID, name, nil)))
}

// A person removed and given access again while a sync of the old access runs
// keeps the new access: the old sync undoes its own writes, which share their
// keys with the new access's tuples, and then syncs the new access. A role
// only the old access held does not come back.
func (s *MemberManagementTestSuite) TestRecreatedAccess_OldSyncKeepsItsTuples() {
	partition := s.newPartition()
	members := s.inlineMembers(s.newInlineEvents())
	contact := fmt.Sprintf("again-%s@example.test", util.IDString())
	old := s.inlineInvite(members, partition, contact, authz.RoleMember)
	// No registered namespace needs to bind moderator, so the stale-role
	// delete of the new access's sync may not cover it.
	s.grantRole(partition, old.GetId(), authz.RoleModerator)

	sync, _ := s.interleavedSync(func() {
		s.inlineRemove(members, old.GetId())
		again := s.inlineInvite(members, partition, contact, authz.RoleAdmin)
		s.Require().NotEqual(old.GetId(), again.GetId())
		s.Require().Equal(old.GetProfileId(), again.GetProfileId())
	})
	s.Require().NoError(sync.SyncAccess(s.SuiteCtx, old.GetId()))

	s.True(s.holds(partition, old.GetProfileId(), authz.RoleMember), "the new access keeps its data access")
	s.True(s.holds(partition, old.GetProfileId(), authz.RoleAdmin), "the new access keeps its role")
	s.False(s.holds(partition, old.GetProfileId(), authz.RoleModerator), "the old access's role is gone")
}

// beforeMemberDelete runs hook once, just before the first delete of a
// tenancy_access#member tuple. Only a sync's undo deletes one.
type beforeMemberDelete struct {
	security.Authorizer
	hook func() error
}

func (a *beforeMemberDelete) DeleteTuples(ctx context.Context, tuples []security.RelationTuple) error {
	isMember := func(t security.RelationTuple) bool {
		return t.Object.Namespace == authz.NamespaceTenancyAccess && t.Relation == authz.RoleMember
	}
	if a.hook != nil && slices.ContainsFunc(tuples, isMember) {
		hook := a.hook
		a.hook = nil
		if err := hook(); err != nil {
			return err
		}
	}
	return a.Authorizer.DeleteTuples(ctx, tuples)
}

func (s *MemberManagementTestSuite) syncDeletingThrough(
	repo repository.AccessRoleRepository, hook func() error,
) *events.AuthzAccessSyncEvent {
	srv := s.srv()
	return events.NewAuthzAccessSync(srv.AccessRepo, repo, srv.PartitionRoleRepo, srv.ServiceNamespaceRepo,
		&beforeMemberDelete{Authorizer: s.SuiteSvc.SecurityManager().GetAuthorizer(s.SuiteCtx), hook: hook})
}

// The new access can appear as late as the old sync's undo: the undo deletes
// first and looks for a live access after, so it still finds this one.
func (s *MemberManagementTestSuite) TestRecreatedAccess_CreatedDuringTheUndoKeepsItsTuples() {
	partition := s.newPartition()
	members := s.inlineMembers(s.newInlineEvents())
	contact := fmt.Sprintf("late-%s@example.test", util.IDString())
	old := s.inlineInvite(members, partition, contact, authz.RoleAdmin)

	sync := s.syncDeletingThrough(
		&staleFirstRead{AccessRoleRepository: s.srv().AccessRoleRepo, change: func() { s.inlineRemove(members, old.GetId()) }},
		func() error {
			s.inlineInvite(members, partition, contact, authz.RoleAdmin)
			return nil
		})
	s.Require().NoError(sync.SyncAccess(s.SuiteCtx, old.GetId()))

	s.True(s.holds(partition, old.GetProfileId(), authz.RoleMember), "the new access keeps its data access")
	s.True(s.holds(partition, old.GetProfileId(), authz.RoleAdmin), "the new access keeps its role")
}

// A sync that could not finish its undo is delivered again; the access is
// gone by then, and the retry still takes its tuples away.
func (s *MemberManagementTestSuite) TestRemovedAccess_RetriedSyncFinishesTheUndo() {
	partition := s.newPartition()
	members := s.inlineMembers(s.newInlineEvents())
	target := s.inlineMember(members, partition, authz.RoleAdmin)

	sync := s.syncDeletingThrough(
		&staleFirstRead{AccessRoleRepository: s.srv().AccessRoleRepo, change: func() { s.inlineRemove(members, target.GetId()) }},
		// Not retried inside the sync, unlike an outage.
		func() error { return status.Error(codes.PermissionDenied, "keto refuses the delete") })
	s.Require().Error(sync.SyncAccess(s.SuiteCtx, target.GetId()))
	s.Require().True(s.holds(partition, target.GetProfileId(), authz.RoleMember), "the undo failed")

	s.Require().NoError(sync.SyncAccess(s.SuiteCtx, target.GetId()))

	s.False(s.holds(partition, target.GetProfileId(), authz.RoleMember), "no member tuple outlives the removal")
	s.False(s.holds(partition, target.GetProfileId(), authz.RoleAdmin), "no role tuple outlives the removal")
}

// A tuple delete delivered after the person was given the same thing again
// does not take the new tuples away.
func (s *MemberManagementTestSuite) TestLateTupleDelete_KeepsWhatWasGivenAgain() {
	operator := business.MemberAuthority{ManagesOwners: true}
	for name, takeAndGiveAgain := range map[string]func(
		members business.MemberBusiness, eventsMan *inlineEvents, partition *models.Partition, contact, accessID string,
	){
		"access removed": func(members business.MemberBusiness, _ *inlineEvents, partition *models.Partition, contact, accessID string) {
			s.inlineRemove(members, accessID)
			s.inlineInvite(members, partition, contact, authz.RoleAdmin)
		},
		"role removed from the access": func(members business.MemberBusiness, _ *inlineEvents, partition *models.Partition, _, accessID string) {
			s.Require().NoError(members.RemoveAccessRole(s.platformOperator(),
				&tenancyv1.RemoveAccessRoleRequest{Id: s.accessRoleID(accessID, authz.RoleAdmin)}, operator))
			_, err := members.CreateAccessRole(s.platformOperator(), &tenancyv1.CreateAccessRoleRequest{
				AccessId: accessID, PartitionRoleId: s.partitionRoleID(partition.GetID(), authz.RoleAdmin)}, operator)
			s.Require().NoError(err)
		},
		"role removed from the partition": func(members business.MemberBusiness, eventsMan *inlineEvents, partition *models.Partition, contact, _ string) {
			deps := s.SuiteDeps
			partitions := business.NewPartitionBusiness(*s.SuiteSvc.Config().(*aconfig.TenancyConfig), eventsMan,
				deps.TenantRepo, deps.PartitionRepo, deps.PartitionRoleRepo, deps.AccessRepo, deps.ClientRepo, deps.ServiceAccountRepo)
			s.Require().NoError(partitions.RemovePartitionRole(s.platformOperator(),
				&tenancyv1.RemovePartitionRoleRequest{Id: s.partitionRoleID(partition.GetID(), authz.RoleAdmin)}))
			s.inlineInvite(members, partition, contact, authz.RoleAdmin)
		},
	} {
		s.Run(name, func() {
			partition := s.newPartition()
			eventsMan := s.newInlineEvents()
			members := s.inlineMembers(eventsMan)
			contact := fmt.Sprintf("back-%s@example.test", util.IDString())
			first := s.inlineInvite(members, partition, contact, authz.RoleAdmin)

			eventsMan.hold = func(name string) bool { return name == events.EventKeyAuthzTupleDelete }
			takeAndGiveAgain(members, eventsMan, partition, contact, first.GetId())
			s.Require().Len(eventsMan.held, 1)
			s.Require().NoError(eventsMan.deliver(s.SuiteCtx))

			s.True(s.holds(partition, first.GetProfileId(), authz.RoleMember), "data access stays")
			s.True(s.holds(partition, first.GetProfileId(), authz.RoleAdmin), "the role given again stays")
		})
	}
}

// A tuple delete queued by a release that sent no resync key is still
// handled: it deletes its tuples and syncs nothing.
func (s *MemberManagementTestSuite) TestTupleDelete_QueuedByAnOlderRelease() {
	partition := s.newPartition()
	eventsMan := s.newInlineEvents()
	target := s.inlineMember(s.inlineMembers(eventsMan), partition, authz.RoleAdmin)

	s.Require().NoError(eventsMan.Emit(s.SuiteCtx, events.EventKeyAuthzTupleDelete, json.RawMessage(fmt.Sprintf(
		`{"tuples":[{"object_namespace":"tenancy_access","object_id":"%s/%s","relation":"admin",
		  "subject_namespace":"profile_user","subject_id":"%s"}]}`,
		partition.TenantID, partition.GetID(), target.GetProfileId()))))

	s.False(s.holds(partition, target.GetProfileId(), authz.RoleAdmin))
	s.True(s.holds(partition, target.GetProfileId(), authz.RoleMember))
}

// Keto follows the rows however late the events of CreateAccess and
// CreateAccessRole are delivered: what has been taken away since stays away.
func (s *MemberManagementTestSuite) TestLateAccessEvents_FollowTheRows() {
	type fixture struct {
		partition *models.Partition
		accesses  business.AccessBusiness
		events    *inlineEvents
		profileID string
	}
	create := func(f fixture) string {
		access, err := f.accesses.CreateAccess(s.platformOperator(), &tenancyv1.CreateAccessRequest{
			PartitionId: f.partition.GetID(), ProfileId: f.profileID})
		s.Require().NoError(err)
		return access.GetId()
	}
	remove := func(f fixture, accessID string) {
		s.Require().NoError(f.accesses.RemoveAccess(s.platformOperator(), &tenancyv1.RemoveAccessRequest{Id: accessID}))
	}
	partitionRole := func(f fixture, name string, isDefault bool) string {
		role := &models.PartitionRole{Name: name, IsDefault: isDefault,
			BaseModel: data.BaseModel{TenantID: f.partition.TenantID, PartitionID: f.partition.GetID()}}
		s.Require().NoError(s.SuiteDeps.PartitionRoleRepo.Create(s.skip(), role))
		return role.GetID()
	}
	addRole := func(f fixture, accessID, roleID string) string {
		role, err := f.accesses.CreateAccessRole(s.platformOperator(), &tenancyv1.CreateAccessRoleRequest{
			AccessId: accessID, PartitionRoleId: roleID})
		s.Require().NoError(err)
		return role.GetId()
	}
	late := func(f fixture, write, undo func()) {
		f.events.hold = func(string) bool { return true }
		write()
		s.Require().NotEmpty(f.events.held)
		f.events.hold = nil
		undo()
		s.Require().NoError(f.events.deliver(s.SuiteCtx))
	}

	for name, tc := range map[string]struct {
		run           func(f fixture)
		member, admin bool
	}{
		"access created, then removed": {run: func(f fixture) {
			var accessID string
			late(f, func() { accessID = create(f) }, func() { remove(f, accessID) })
		}},
		"access created with a default role, then removed": {run: func(f fixture) {
			partitionRole(f, authz.RoleAdmin, true)
			var accessID string
			late(f, func() { accessID = create(f) }, func() { remove(f, accessID) })
		}},
		"role added, then the access removed": {run: func(f fixture) {
			accessID, roleID := create(f), partitionRole(f, authz.RoleAdmin, false)
			late(f, func() { addRole(f, accessID, roleID) }, func() { remove(f, accessID) })
		}},
		"role added, then the role removed": {member: true, run: func(f fixture) {
			accessID, roleID := create(f), partitionRole(f, authz.RoleAdmin, false)
			var accessRoleID string
			late(f, func() { accessRoleID = addRole(f, accessID, roleID) }, func() {
				s.Require().NoError(f.accesses.RemoveAccessRole(s.platformOperator(),
					&tenancyv1.RemoveAccessRoleRequest{Id: accessRoleID}))
			})
		}},
		"nothing taken away": {member: true, admin: true, run: func(f fixture) {
			partitionRole(f, authz.RoleAdmin, true)
			late(f, func() { create(f) }, func() {})
		}},
	} {
		s.Run(name, func() {
			eventsMan := s.newInlineEvents()
			f := fixture{partition: s.newPartition(), accesses: s.inlineAccesses(eventsMan), events: eventsMan, profileID: util.IDString()}
			tc.run(f)
			s.Equal(tc.member, s.holds(f.partition, f.profileID, authz.RoleMember), "data access")
			s.Equal(tc.admin, s.holds(f.partition, f.profileID, authz.RoleAdmin), "admin role")
		})
	}
}

// Tuple writes queued by an older release for an access follow the rows too:
// the live access is synced, and with none nothing is written. Direct
// permission grants in the same event are still written as queued.
func (s *MemberManagementTestSuite) TestTupleWrite_QueuedByAnOlderReleaseFollowsTheRows() {
	for name, tc := range map[string]struct {
		roles  []string // the live access's roles; none for no access
		member bool
		admin  bool
	}{
		"access removed since": {},
		"role removed since":   {roles: []string{authz.RoleMember}, member: true},
		"still held":           {roles: []string{authz.RoleAdmin}, member: true, admin: true},
	} {
		s.Run(name, func() {
			partition := s.newPartition()
			eventsMan := s.newInlineEvents()
			members := s.inlineMembers(eventsMan)
			contact := fmt.Sprintf("older-%s@example.test", util.IDString())
			profileID := s.SuiteDeps.Profiles.AddContact(contact)
			if len(tc.roles) > 0 {
				eventsMan.hold = func(string) bool { return true } // not synced yet
				s.inlineInvite(members, partition, contact, tc.roles...)
				eventsMan.hold = nil
			}

			raw, err := json.Marshal(map[string]any{"tuples": []map[string]string{
				{"object_namespace": "tenancy_access", "relation": "member"},
				{"object_namespace": "tenancy_access", "relation": "admin"},
				{"object_namespace": "service_tenancy", "relation": "granted_page_view"},
			}})
			s.Require().NoError(err)
			var payload events.TuplePayload
			s.Require().NoError(json.Unmarshal(raw, &payload))
			for i := range payload.Tuples {
				payload.Tuples[i].ObjectID = partition.TenantID + "/" + partition.GetID()
				payload.Tuples[i].SubjectNamespace = "profile_user"
				payload.Tuples[i].SubjectID = profileID
			}
			s.Require().NoError(eventsMan.Emit(s.SuiteCtx, events.EventKeyAuthzTupleWrite, &payload))

			s.Equal(tc.member, s.holds(partition, profileID, authz.RoleMember), "data access")
			s.Equal(tc.admin, s.holds(partition, profileID, authz.RoleAdmin), "admin role")
			granted, err := s.SuiteSvc.SecurityManager().GetAuthorizer(s.SuiteCtx).Check(s.SuiteCtx, security.CheckRequest{
				Object:     security.ObjectRef{Namespace: authz.NamespaceTenancy, ID: partition.TenantID + "/" + partition.GetID()},
				Permission: "granted_page_view",
				Subject:    security.SubjectRef{Namespace: security.NamespaceProfile, ID: profileID},
			})
			s.Require().NoError(err)
			s.True(granted.Allowed, "the direct grant is written")
		})
	}
}

type unreadableRoles struct {
	repository.AccessRoleRepository
}

func (unreadableRoles) LiveRoleNames(context.Context, string) ([]string, error) {
	return nil, errors.New("roles unavailable")
}

// Grants rely on the sync event alone, so one that could not read the roles
// fails and is delivered again.
func (s *MemberManagementTestSuite) TestAccessSyncEvent_FailsWhenRolesAreUnreadable() {
	target := s.inlineMember(s.inlineMembers(s.newInlineEvents()), s.newPartition(), authz.RoleMember)
	srv := s.srv()
	sync := events.NewAuthzAccessSync(srv.AccessRepo, unreadableRoles{srv.AccessRoleRepo}, srv.PartitionRoleRepo,
		srv.ServiceNamespaceRepo, s.SuiteSvc.SecurityManager().GetAuthorizer(s.SuiteCtx))

	s.Require().ErrorIs(sync.Execute(s.SuiteCtx, &map[string]any{"id": target.GetId()}), events.ErrAccessRolesNotSynced)
}

// A grant whose event is delivered after the access or role was taken away
// gives nothing back (from the review of #1058).
func (s *MemberManagementTestSuite) TestLateGrant_AfterRemovalStaysRemoved() {
	operator := business.MemberAuthority{ManagesOwners: true}
	for _, kind := range []string{"CreateAccess", "CreateAccessRole", "CreateAccessRole then RemoveAccessRole"} {
		s.Run(kind, func() {
			partition := s.newPartition()
			eventsMan := s.newInlineEvents()
			members := s.inlineMembers(eventsMan)
			holdGrants := func(name string) bool { return name != events.EventKeyAuthzTupleDelete }
			var accessID, profileID string
			if kind == "CreateAccess" {
				eventsMan.hold = holdGrants
				profileID = util.IDString()
				access, err := s.inlineAccesses(eventsMan).CreateAccess(s.platformOperator(),
					&tenancyv1.CreateAccessRequest{PartitionId: partition.GetID(), ProfileId: profileID})
				s.Require().NoError(err)
				accessID = access.GetId()
			} else {
				s.inlineMember(members, partition, authz.RoleAdmin) // creates the admin role
				target := s.inlineMember(members, partition, authz.RoleMember)
				accessID, profileID = target.GetId(), target.GetProfileId()
				eventsMan.hold = holdGrants
				_, err := members.CreateAccessRole(s.platformOperator(), &tenancyv1.CreateAccessRoleRequest{
					AccessId: accessID, PartitionRoleId: s.partitionRoleID(partition.GetID(), authz.RoleAdmin)}, operator)
				s.Require().NoError(err)
			}
			if kind == "CreateAccessRole then RemoveAccessRole" {
				s.Require().NoError(members.RemoveAccessRole(s.platformOperator(),
					&tenancyv1.RemoveAccessRoleRequest{Id: s.accessRoleID(accessID, authz.RoleAdmin)}, operator))
			} else {
				s.inlineRemove(members, accessID)
				s.Require().False(s.holds(partition, profileID, authz.RoleMember))
			}
			s.Require().NotEmpty(eventsMan.held)
			s.Require().NoError(eventsMan.deliver(s.SuiteCtx))

			if kind == "CreateAccess" {
				s.False(s.holds(partition, profileID, authz.RoleMember), "data access stays removed")
			} else {
				s.False(s.holds(partition, profileID, authz.RoleAdmin), "the admin role stays removed")
			}
		})
	}
}

// The old access's sync event, delivered again while the person has a new
// access, deletes the old tuples and then fails to read the new access's
// roles: it must fail, to be delivered again, rather than leave the new
// access without its role (from the review of #1058).
func (s *MemberManagementTestSuite) TestAccessSyncEvent_RetriedWhenRolesUnreadableAfterADelete() {
	partition := s.newPartition()
	members := s.inlineMembers(s.newInlineEvents())
	contact := fmt.Sprintf("blip-%s@example.test", util.IDString())
	old := s.inlineInvite(members, partition, contact, authz.RoleAdmin)
	s.inlineRemove(members, old.GetId())
	s.inlineInvite(members, partition, contact, authz.RoleAdmin)
	s.Require().True(s.holds(partition, old.GetProfileId(), authz.RoleAdmin))
	srv := s.srv()
	sync := events.NewAuthzAccessSync(srv.AccessRepo, unreadableRoles{srv.AccessRoleRepo}, srv.PartitionRoleRepo,
		srv.ServiceNamespaceRepo, s.SuiteSvc.SecurityManager().GetAuthorizer(s.SuiteCtx))

	err := sync.Execute(s.SuiteCtx, &map[string]any{"id": old.GetId()})

	s.True(err != nil || s.holds(partition, old.GetProfileId(), authz.RoleAdmin),
		"the event is acknowledged only once the live access has its role")
}

// A root owner or admin demoted to member loses the root service tuple; if the
// delete is delivered after they were made admin again, the tuple stays.
func (s *MemberManagementTestSuite) TestRootServiceTupleDelete_DeliveredAfterPromotionKeepsIt() {
	root, err := s.SuiteDeps.PartitionRepo.GetByID(s.skip(), authz.RootPartitionID)
	s.Require().NoError(err)
	eventsMan := s.newInlineEvents()
	members := s.inlineMembers(eventsMan)
	target := s.inlineMember(members, root, authz.RoleAdmin)
	s.Require().True(s.holds(root, target.GetProfileId(), authz.RoleService))
	setRoles := func(roles ...string) {
		_, setErr := members.SetAccessRoles(s.platformOperator(),
			&tenancyv1.SetAccessRolesRequest{AccessId: target.GetId(), Roles: roles}, business.MemberAuthority{ManagesOwners: true})
		s.Require().NoError(setErr)
	}

	eventsMan.hold = func(name string) bool { return name == events.EventKeyAuthzTupleDelete }
	setRoles(authz.RoleMember)
	s.Require().NotEmpty(eventsMan.held, "the demotion queued the service tuple delete")
	eventsMan.hold = nil
	setRoles(authz.RoleAdmin)
	s.held(eventsMan)

	s.True(s.holds(root, target.GetProfileId(), authz.RoleService), "admin again keeps the service tuple")
	setRoles(authz.RoleMember)
	s.False(s.holds(root, target.GetProfileId(), authz.RoleService), "a member has none")
}

// held delivers the events eventsMan held back.
func (s *MemberManagementTestSuite) held(eventsMan *inlineEvents) {
	s.Require().NoError(eventsMan.deliver(s.SuiteCtx))
}

// sweepDeps runs the removed-access sweep over the suite's stores.
func (s *MemberManagementTestSuite) sweepDeps(mode string, accessRepo repository.AccessRepository) business.RemovedAccessSweepDeps {
	srv := s.srv()
	return business.RemovedAccessSweepDeps{
		AccessRepo: accessRepo, AccessRoleRepo: srv.AccessRoleRepo, PartitionRoleRepo: srv.PartitionRoleRepo,
		ServiceNamespaceRepo: srv.ServiceNamespaceRepo, ServiceAccountRepo: s.SuiteDeps.ServiceAccountRepo,
		Authorizer: s.SuiteSvc.SecurityManager().GetAuthorizer(s.SuiteCtx), Mode: mode, BatchSize: 1,
	}
}

// leaveTuples removes the access's rows the way a lost race did: its Keto
// tuples stay behind.
func (s *MemberManagementTestSuite) leaveTuples(accessID string) {
	access, err := s.SuiteDeps.AccessRepo.GetByID(s.skip(), accessID)
	s.Require().NoError(err)
	_, err = s.SuiteDeps.AccessRoleRepo.RemoveAccess(s.skip(), access, nil)
	s.Require().NoError(err)
}

func (s *MemberManagementTestSuite) grantDirect(partition *models.Partition, profileID string) {
	s.Require().NoError(s.SuiteSvc.SecurityManager().GetAuthorizer(s.SuiteCtx).WriteTuple(s.SuiteCtx,
		authz.BuildPermissionTuple(authz.NamespaceTenancy, partition.TenantID+"/"+partition.GetID(),
			authz.PermissionPagesView, profileID)))
}

func (s *MemberManagementTestSuite) holdsDirect(partition *models.Partition, profileID string) bool {
	result, err := s.SuiteSvc.SecurityManager().GetAuthorizer(s.SuiteCtx).Check(s.SuiteCtx, security.CheckRequest{
		Object:     security.ObjectRef{Namespace: authz.NamespaceTenancy, ID: partition.TenantID + "/" + partition.GetID()},
		Permission: authz.GrantedRelation(authz.PermissionPagesView),
		Subject:    security.SubjectRef{Namespace: security.NamespaceProfile, ID: profileID},
	})
	s.Require().NoError(err)
	return result.Allowed
}

// recreatedWhileListing runs recreate once, right after a listing returns the
// access named watch: between the sweep listing it and syncing it.
type recreatedWhileListing struct {
	repository.AccessRepository
	watch    string
	recreate func()
}

func (r *recreatedWhileListing) ListRemovedWithoutLive(ctx context.Context, afterID string, limit int) ([]*models.Access, error) {
	removed, err := r.AccessRepository.ListRemovedWithoutLive(ctx, afterID, limit)
	if err == nil && r.recreate != nil &&
		slices.ContainsFunc(removed, func(a *models.Access) bool { return a.GetID() == r.watch }) {
		recreate := r.recreate
		r.recreate = nil
		recreate()
	}
	return removed, err
}

// deleteRecorder records every tuple the sweep asks Keto to delete.
type deleteRecorder struct {
	security.Authorizer
	mu      sync.Mutex
	deleted []security.RelationTuple
}

func (r *deleteRecorder) DeleteTuple(ctx context.Context, tuple security.RelationTuple) error {
	return r.DeleteTuples(ctx, []security.RelationTuple{tuple})
}

func (r *deleteRecorder) DeleteTuples(ctx context.Context, tuples []security.RelationTuple) error {
	r.mu.Lock()
	r.deleted = append(r.deleted, tuples...)
	r.mu.Unlock()
	return r.Authorizer.DeleteTuples(ctx, tuples)
}

// deletedFor returns the recorded deletes whose subject is profileID.
func (r *deleteRecorder) deletedFor(profileID string) []security.RelationTuple {
	r.mu.Lock()
	defer r.mu.Unlock()
	var hits []security.RelationTuple
	for _, tuple := range r.deleted {
		if tuple.Subject.ID == profileID {
			hits = append(hits, tuple)
		}
	}
	return hits
}

// The sweep deletes what removed accesses left in Keto, and touches nothing
// else: live accesses, a pair whose person has access again, service
// accounts, tenancy_access#service and direct grants all stay. A report run
// changes nothing; re-running apply is harmless.
func (s *MemberManagementTestSuite) TestRemovedAccessSweep() {
	partition := s.newPartition()
	members := s.inlineMembers(s.newInlineEvents())
	path := partition.TenantID + "/" + partition.GetID()
	auth := s.SuiteSvc.SecurityManager().GetAuthorizer(s.SuiteCtx)

	// Removed, tuples left behind, plus tuples the sweep must keep.
	gone := s.inlineMember(members, partition, authz.RoleAdmin)
	s.Require().NoError(auth.WriteTuple(s.SuiteCtx, authz.BuildServiceAccessTuple(path, gone.GetProfileId())))
	s.grantDirect(partition, gone.GetProfileId())
	s.leaveTuples(gone.GetId())
	// Live, never removed.
	live := s.inlineMember(members, partition, authz.RoleAdmin)
	// Removed and given access again.
	contact := fmt.Sprintf("back-%s@example.test", util.IDString())
	before := s.inlineInvite(members, partition, contact, authz.RoleAdmin)
	s.leaveTuples(before.GetId())
	again := s.inlineInvite(members, partition, contact, authz.RoleAdmin)
	// A service account's profile with a removed access and its tuples left.
	botProfile := s.SuiteDeps.Profiles.Add(profilev1.ProfileType_BOT)
	_, err := s.SuiteDeps.AuthContractBusiness.CreateServiceAccount(
		s.WithAuthClaims(s.SuiteCtx, partition.TenantID, partition.GetID(), util.IDString()),
		serviceAccountRequest(partition.GetID(), botProfile))
	s.Require().NoError(err)
	s.Require().NoError(auth.WriteTuples(s.SuiteCtx, append(
		authz.BuildRoleTuples(path, botProfile, authz.RoleAdmin, nil),
		authz.BuildAccessTuple(path, botProfile), authz.BuildServiceAccessTuple(path, botProfile))))
	s.grantDirect(partition, botProfile)
	botRemoved := &models.Access{ProfileID: botProfile, BaseModel: data.BaseModel{TenantID: partition.TenantID, PartitionID: partition.GetID()}}
	s.Require().NoError(s.SuiteDeps.AccessRepo.Create(s.skip(), botRemoved))
	s.leaveTuples(botRemoved.GetID())
	// Removed, then given access again while the sweep runs.
	lateContact := fmt.Sprintf("late-%s@example.test", util.IDString())
	late := s.inlineInvite(members, partition, lateContact, authz.RoleAdmin)
	s.leaveTuples(late.GetId())

	unchanged := func(stage string) {
		s.True(s.holds(partition, live.GetProfileId(), authz.RoleAdmin), "%s: the live access keeps its role", stage)
		s.True(s.holds(partition, again.GetProfileId(), authz.RoleMember), "%s: access given again stays", stage)
		s.True(s.holds(partition, again.GetProfileId(), authz.RoleAdmin), "%s: its role stays", stage)
		for _, relation := range []string{authz.RoleMember, authz.RoleAdmin, authz.RoleService} {
			s.True(s.holds(partition, botProfile, relation), "%s: the service account keeps tenancy_access#%s", stage, relation)
		}
		s.True(s.holdsDirect(partition, botProfile), "%s: the service account keeps its direct grant", stage)
		s.True(s.holds(partition, gone.GetProfileId(), authz.RoleService), "%s: tenancy_access#service is never swept", stage)
		s.True(s.holdsDirect(partition, gone.GetProfileId()), "%s: direct grants are never swept", stage)
	}

	// Every sweep run goes through the recorder: no delete may ever name a
	// person who has a live access, or a service account. The outcome checks
	// alone cannot see this, because a sync of a listed live pair would delete
	// its tuples and write them straight back.
	recorder := &deleteRecorder{Authorizer: auth}
	sweep := func(mode string, accessRepo repository.AccessRepository) business.RemovedAccessSweepResult {
		deps := s.sweepDeps(mode, accessRepo)
		deps.Authorizer = recorder
		result, sweepErr := business.SweepRemovedAccesses(s.SuiteCtx, deps)
		s.Require().NoError(sweepErr)
		return result
	}
	neverDeleted := func(stage string) {
		for who, profileID := range map[string]string{
			"the live access": live.GetProfileId(), "the access given again": again.GetProfileId(),
			"the service account": botProfile,
		} {
			s.Empty(recorder.deletedFor(profileID), "%s: no delete targets %s", stage, who)
		}
	}

	report := sweep(business.RemovedAccessSweepReport, s.SuiteDeps.AccessRepo)
	s.Empty(recorder.deleted, "a report run sends no delete")
	s.GreaterOrEqual(report.Pairs, 3, "gone, the service account's and late")
	s.GreaterOrEqual(report.ServiceAccounts, 1)
	s.GreaterOrEqual(report.GrantedTuples, 1, "gone's direct grant is reported")
	s.Zero(report.Swept)
	s.True(s.holds(partition, gone.GetProfileId(), authz.RoleAdmin), "a report run deletes nothing")
	unchanged("report")
	neverDeleted("report")

	listing := &recreatedWhileListing{AccessRepository: s.SuiteDeps.AccessRepo, watch: late.GetId(), recreate: func() {
		s.inlineInvite(members, partition, lateContact, authz.RoleAdmin)
	}}
	applied := sweep(business.RemovedAccessSweepApply, listing)
	s.Zero(applied.Failures)
	s.Nil(listing.recreate, "the access was given again during the sweep")
	s.GreaterOrEqual(applied.Swept, 2)
	s.False(s.holds(partition, gone.GetProfileId(), authz.RoleMember), "the removed access's data access is swept")
	s.False(s.holds(partition, gone.GetProfileId(), authz.RoleAdmin), "its role is swept")
	s.True(s.holds(partition, late.GetProfileId(), authz.RoleMember), "access given again during the sweep keeps its data access")
	s.True(s.holds(partition, late.GetProfileId(), authz.RoleAdmin), "and its role")
	s.NotEmpty(recorder.deletedFor(gone.GetProfileId()), "the recorder sees the sweep's deletes")
	unchanged("apply")
	neverDeleted("apply")

	again2 := sweep(business.RemovedAccessSweepApply, s.SuiteDeps.AccessRepo)
	s.Zero(again2.Failures)
	unchanged("re-run")
	neverDeleted("re-run")

	for _, mode := range []string{business.RemovedAccessSweepOff, "", "Apply", "enforce"} {
		recorder.deleted = nil
		off := sweep(mode, s.SuiteDeps.AccessRepo)
		s.Zero(off.Pairs, "%q skips the sweep", mode)
		s.Empty(recorder.deleted, "%q sends no delete", mode)
	}
}

// Removed root owners and admins who still hold the root service tuple are
// reported and never touched.
func (s *MemberManagementTestSuite) TestRemovedAccessSweep_ReportsRootServiceTuples() {
	root, err := s.SuiteDeps.PartitionRepo.GetByID(s.skip(), authz.RootPartitionID)
	s.Require().NoError(err)
	target := s.inlineMember(s.inlineMembers(s.newInlineEvents()), root, authz.RoleAdmin)
	s.Require().True(s.holds(root, target.GetProfileId(), authz.RoleService))
	s.leaveTuples(target.GetId())

	report, err := business.SweepRemovedAccesses(s.SuiteCtx, s.sweepDeps(business.RemovedAccessSweepReport, s.SuiteDeps.AccessRepo))
	s.Require().NoError(err)
	s.GreaterOrEqual(report.RootServiceTuples, 1)

	_, err = business.SweepRemovedAccesses(s.SuiteCtx, s.sweepDeps(business.RemovedAccessSweepApply, s.SuiteDeps.AccessRepo))
	s.Require().NoError(err)
	s.False(s.holds(root, target.GetProfileId(), authz.RoleAdmin), "the role is swept")
	s.True(s.holds(root, target.GetProfileId(), authz.RoleService), "the service tuple is only reported")
}

func (s *MemberManagementTestSuite) partitionRoleID(partitionID, name string) string {
	roles, err := s.SuiteDeps.PartitionRoleRepo.GetByPartitionAndNames(s.skip(), partitionID, []string{name})
	s.Require().NoError(err)
	s.Require().Len(roles, 1)
	return roles[0].GetID()
}

func (s *MemberManagementTestSuite) accessRoleID(accessID, roleName string) string {
	accessRoles, err := s.SuiteDeps.AccessRoleRepo.GetByAccessID(s.skip(), accessID)
	s.Require().NoError(err)
	for _, accessRole := range accessRoles {
		roles, roleErr := s.SuiteDeps.PartitionRoleRepo.GetRolesByID(s.skip(), accessRole.PartitionRoleID)
		s.Require().NoError(roleErr)
		if len(roles) == 1 && roles[0].Name == roleName {
			return accessRole.GetID()
		}
	}
	s.FailNow("access role not found", "%s on %s", roleName, accessID)
	return ""
}
