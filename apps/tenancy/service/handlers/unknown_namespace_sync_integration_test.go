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
	"fmt"
	"sync"
	"time"

	"github.com/antinvestor/service-authentication/apps/tenancy/service/authz"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/events"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/models"
	"github.com/pitabwire/frame/v3/data"
	"github.com/pitabwire/frame/v3/security"
	"github.com/pitabwire/util"
)

// countingAuthorizer counts, per tuple, the write and delete calls that
// carried it, and passes every call to Keto.
type countingAuthorizer struct {
	security.Authorizer
	mu    sync.Mutex
	calls map[string]int
}

func newCountingAuthorizer(inner security.Authorizer) *countingAuthorizer {
	return &countingAuthorizer{Authorizer: inner, calls: map[string]int{}}
}

func (c *countingAuthorizer) count(tuples []security.RelationTuple) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, tuple := range tuples {
		c.calls[tuple.Object.Namespace+"#"+tuple.Relation]++
	}
}

func (c *countingAuthorizer) WriteTuples(ctx context.Context, tuples []security.RelationTuple) error {
	c.count(tuples)
	return c.Authorizer.WriteTuples(ctx, tuples)
}

func (c *countingAuthorizer) DeleteTuples(ctx context.Context, tuples []security.RelationTuple) error {
	c.count(tuples)
	return c.Authorizer.DeleteTuples(ctx, tuples)
}

// maxCallsIn is the most calls any one tuple of namespace was carried in.
func (c *countingAuthorizer) maxCallsIn(namespace string) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	highest := 0
	for key, n := range c.calls {
		if len(key) > len(namespace) && key[:len(namespace)+1] == namespace+"#" {
			highest = max(highest, n)
		}
	}
	return highest
}

// registerUnknownNamespace registers a namespace that binds the standard
// roles but that the test Keto schema does not define, as when a service
// registers before the production OPL defines its namespace. It is
// unregistered when the test ends.
func (s *MemberManagementTestSuite) registerUnknownNamespace() string {
	now := time.Now().UTC()
	perms := []string{"unknown_view"}
	registration, err := s.SuiteDeps.ServiceNamespaceRepo.RegisterOwned(s.SuiteCtx, &models.ServiceNamespace{
		Namespace:   "service_unknown_" + util.RandomAlphaNumericString(6),
		Permissions: data.JSONMap{"values": perms},
		RoleBindings: data.JSONMap{
			authz.RoleOwner: perms, authz.RoleAdmin: perms, authz.RoleMember: perms, authz.RoleService: perms,
		},
		RegisteredAt: &now,
	}, "test-service-account-"+util.RandomAlphaNumericString(6))
	s.Require().NoError(err)
	s.T().Cleanup(func() {
		s.Require().NoError(s.SuiteDeps.ServiceNamespaceRepo.Delete(s.skip(), registration.Namespace.GetID()))
	})
	return registration.Namespace.Namespace
}

// holdsAccessRelation reports whether profileID holds relation on path in tenancy_access.
func (s *MemberManagementTestSuite) holdsAccessRelation(path, relation, profileID string) bool {
	result, err := s.SuiteSvc.SecurityManager().GetAuthorizer(s.SuiteCtx).Check(s.SuiteCtx, security.CheckRequest{
		Object:     security.ObjectRef{Namespace: authz.NamespaceTenancyAccess, ID: path},
		Permission: relation,
		Subject:    security.SubjectRef{Namespace: security.NamespaceProfile, ID: profileID},
	})
	return err == nil && result.Allowed
}

// A registered namespace that Keto's schema does not define is skipped: the
// access's other tuples are written, the sync succeeds (so its event is
// acknowledged), and no tuple of the unknown namespace is sent more than
// twice (its chunk, then itself once).
func (s *MemberManagementTestSuite) TestAccessSync_UnknownNamespaceIsSkipped() {
	operator := s.platformOperator() // seeded before the namespace exists
	unknown := s.registerUnknownNamespace()
	partition := s.newPartition()
	path := partition.TenantID + "/" + partition.GetID()

	resp, err := s.srv().InviteMember(operator,
		inviteRequest(partition.GetID(), "u-"+util.IDString()+"@example.test", authz.RoleAdmin))
	s.Require().NoError(err)
	access := resp.GetAccess()

	// The queued sync the invite emitted converges despite the unknown namespace.
	s.Require().Eventually(func() bool {
		return s.holdsAccessRelation(path, authz.RoleAdmin, access.GetProfileId())
	}, 30*time.Second, 200*time.Millisecond, "admin tuple written through the queued sync")

	srv := s.srv()
	counting := newCountingAuthorizer(s.SuiteSvc.SecurityManager().GetAuthorizer(s.SuiteCtx))
	sync := events.NewAuthzAccessSync(srv.AccessRepo, srv.AccessRoleRepo, srv.PartitionRoleRepo,
		srv.ServiceNamespaceRepo, counting)
	s.Require().NoError(sync.SyncAccess(s.SuiteCtx, access.GetId()), "the access sync succeeds, so its event is acked")

	s.True(s.holdsAccessRelation(path, authz.RoleMember, access.GetProfileId()))
	s.True(s.holdsAccessRelation(path, authz.RoleAdmin, access.GetProfileId()))
	s.Positive(counting.maxCallsIn(unknown), "the unknown namespace's tuples were attempted")
	s.LessOrEqual(counting.maxCallsIn(unknown), 2, "each unknown tuple is tried at most once more")
}

// The partition sync writes the inheritance tuple and the other namespaces'
// role inheritance when one registered namespace is unknown to Keto.
func (s *MemberManagementTestSuite) TestPartitionSync_UnknownNamespaceIsSkipped() {
	s.registerUnknownNamespace()
	parent := s.newPartition()
	childID := util.IDString()
	child := &models.Partition{
		Name: "Child " + childID, ParentID: parent.GetID(),
		BaseModel: data.BaseModel{ID: childID, TenantID: parent.TenantID, PartitionID: childID},
	}
	s.Require().NoError(s.SuiteDeps.PartitionRepo.Create(s.skip(), child))
	inheritor := util.IDString()
	auth := s.SuiteSvc.SecurityManager().GetAuthorizer(s.SuiteCtx)
	s.Require().NoError(auth.WriteTuple(s.SuiteCtx,
		authz.BuildAccessTuple(parent.TenantID+"/"+parent.GetID(), inheritor)))

	srv := s.srv()
	handler := events.NewAuthzPartitionSyncEventHandler(srv.PartitionRepo, srv.ServiceNamespaceRepo,
		srv.AuthorizationPolicyRepo, s.SuiteSvc.EventsManager(), auth)
	payload := map[string]any{"id": childID, "reason": "partition_updated"}
	s.Require().NoError(handler.Execute(s.SuiteCtx, &payload), "the partition sync succeeds, so its event is acked")

	childPath := fmt.Sprintf("%s/%s", child.TenantID, childID)
	s.True(s.holdsAccessRelation(childPath, authz.RoleMember, inheritor), "parent members inherit the child")
	// The role inheritance of a namespace Keto knows is written too: the
	// child's members are members in service_tenancy there.
	result, err := auth.Check(s.SuiteCtx, security.CheckRequest{
		Object:     security.ObjectRef{Namespace: authz.NamespaceTenancy, ID: childPath},
		Permission: authz.RoleMember,
		Subject:    security.SubjectRef{Namespace: security.NamespaceProfile, ID: inheritor},
	})
	s.Require().NoError(err)
	s.True(result.Allowed, "service_tenancy role inheritance written despite the unknown namespace")
}
