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
	"fmt"
	"time"

	"github.com/antinvestor/service-authentication/apps/tenancy/service/authz"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/events"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/models"
	"github.com/pitabwire/frame/v3/data"
	"github.com/pitabwire/frame/v3/security"
	"github.com/pitabwire/util"
)

const (
	reviewTestNamespace = "service_reviewtest"
	reviewerRole        = "reviewer"
)

// registerReviewNamespace registers service_reviewtest (defined in the test
// Keto schema) binding the service-declared reviewer role and moderator. It
// is removed when the test ends.
func (s *MemberManagementTestSuite) registerReviewNamespace() {
	now := time.Now().UTC()
	registration, err := s.SuiteDeps.ServiceNamespaceRepo.RegisterOwned(s.SuiteCtx, &models.ServiceNamespace{
		Namespace:   reviewTestNamespace,
		Permissions: data.JSONMap{"values": []string{"moderator_view", "review_manage"}},
		RoleBindings: data.JSONMap{
			authz.RoleOwner:     []string{"review_manage"},
			authz.RoleModerator: []string{"moderator_view"},
			reviewerRole:        []string{"review_manage"},
		},
		RegisteredAt: &now,
	}, "test-service-account-"+util.RandomAlphaNumericString(6))
	s.Require().NoError(err)
	// Hard-deleted: a soft-deleted row still holds the unique namespace, so
	// the next test could not register it again.
	s.T().Cleanup(func() {
		s.Require().NoError(s.SuiteDeps.ServiceNamespaceRepo.Pool().DB(s.skip(), false).Unscoped().
			Delete(&models.ServiceNamespace{}, "id = ?", registration.Namespace.GetID()).Error)
	})
}

func (s *MemberManagementTestSuite) permits(namespace, path, permission, profileID string) bool {
	result, err := s.SuiteSvc.SecurityManager().GetAuthorizer(s.SuiteCtx).Check(s.SuiteCtx, security.CheckRequest{
		Object:     security.ObjectRef{Namespace: namespace, ID: path},
		Permission: permission,
		Subject:    security.SubjectRef{Namespace: security.NamespaceProfile, ID: profileID},
	})
	s.Require().NoError(err)
	return result.Allowed
}

// A role only a service declares (reviewer) is assignable once a namespace
// binds it; its access syncs without error, writes the namespace's reviewer
// tuple, and never a tenancy_access#reviewer tuple (that class does not
// define it, and a refusal there is redelivered).
func (s *MemberManagementTestSuite) TestAccessSync_ServiceDeclaredRoleWritesOnlyItsNamespace() {
	s.registerReviewNamespace()
	partition := s.newPartition()
	path := partition.TenantID + "/" + partition.GetID()

	resp, err := s.srv().InviteMember(s.platformOperator(),
		inviteRequest(partition.GetID(), "r-"+util.IDString()+"@example.test", authz.RoleMember, reviewerRole))
	s.Require().NoError(err)
	access := resp.GetAccess()
	s.Equal(sorted([]string{authz.RoleMember, reviewerRole}), sorted(access.GetRoles()))

	srv := s.srv()
	counting := newCountingAuthorizer(s.SuiteSvc.SecurityManager().GetAuthorizer(s.SuiteCtx))
	sync := events.NewAuthzAccessSync(srv.AccessRepo, srv.AccessRoleRepo, srv.PartitionRoleRepo,
		srv.ServiceNamespaceRepo, counting)
	s.Require().NoError(sync.SyncAccess(s.SuiteCtx, access.GetId()))

	s.True(s.permits(reviewTestNamespace, path, "review_manage", access.GetProfileId()),
		"the reviewer tuple grants the namespace's reviewer permissions")
	s.True(s.holdsAccessRelation(path, authz.RoleMember, access.GetProfileId()))
	counting.mu.Lock()
	defer counting.mu.Unlock()
	s.Positive(counting.calls[reviewTestNamespace+"#"+reviewerRole], "the namespace tuple was written")
	s.Zero(counting.calls[authz.NamespaceTenancyAccess+"#"+reviewerRole], "no tenancy_access#reviewer tuple")
}

// The partition sync bridges every human role tenancy_access defines
// (moderator included) into the namespaces that bind it, and no
// service-declared role: those are written directly by the access sync.
func (s *MemberManagementTestSuite) TestPartitionSync_BridgesModeratorNotServiceDeclaredRoles() {
	s.registerReviewNamespace()
	parent := s.newPartition()
	childID := util.IDString()
	child := &models.Partition{
		Name: "Child " + childID, ParentID: parent.GetID(),
		BaseModel: data.BaseModel{ID: childID, TenantID: parent.TenantID, PartitionID: childID},
	}
	s.Require().NoError(s.SuiteDeps.PartitionRepo.Create(s.skip(), child))
	childPath := fmt.Sprintf("%s/%s", child.TenantID, childID)
	moderator := util.IDString()
	auth := s.SuiteSvc.SecurityManager().GetAuthorizer(s.SuiteCtx)
	s.Require().NoError(auth.WriteTuple(s.SuiteCtx, security.RelationTuple{
		Object:   security.ObjectRef{Namespace: authz.NamespaceTenancyAccess, ID: childPath},
		Relation: authz.RoleModerator,
		Subject:  security.SubjectRef{Namespace: security.NamespaceProfile, ID: moderator},
	}))

	srv := s.srv()
	counting := newCountingAuthorizer(auth)
	handler := events.NewAuthzPartitionSyncEventHandler(srv.PartitionRepo, srv.ServiceNamespaceRepo,
		srv.AuthorizationPolicyRepo, s.SuiteSvc.EventsManager(), counting)
	payload := map[string]any{"id": childID, "reason": "partition_updated"}
	s.Require().NoError(handler.Execute(s.SuiteCtx, &payload))

	s.True(s.permits(reviewTestNamespace, childPath, "moderator_view", moderator),
		"tenancy_access moderators are moderators in the namespace")
	counting.mu.Lock()
	defer counting.mu.Unlock()
	s.Zero(counting.calls[reviewTestNamespace+"#"+reviewerRole], "no bridge for a role tenancy_access lacks")
}
