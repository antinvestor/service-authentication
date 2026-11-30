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
	"time"

	tenancyv1 "buf.build/gen/go/antinvestor/tenancy/protocolbuffers/go/tenancy/v1"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/models"
	"github.com/pitabwire/frame/v3/data"
	"github.com/pitabwire/frame/v3/security"
	"github.com/pitabwire/util"
)

const (
	opportunitiesNamespace = "service_opportunities"
	crawlOperate           = "crawl_operate"
	tupleSettleTimeout     = 15 * time.Second
	tupleSettleTick        = 100 * time.Millisecond
)

// The migration registers service_opportunities with crawl_operate bound to
// the owner and admin roles only.
func (s *BusinessTestSuite) TestServiceOpportunitiesNamespaceRegistered() {
	ns, err := s.SuiteDeps.ServiceNamespaceRepo.GetByNamespace(s.SuiteCtx, opportunitiesNamespace)
	s.Require().NoError(err)
	s.Equal("d86tt34pf2tddudk9q00", ns.OwnerServiceAccountID, "owned by the opportunities api service account")
	s.Equal([]any{crawlOperate}, ns.Permissions["values"])
	s.ElementsMatch([]string{"owner", "admin"}, mapKeys(ns.RoleBindings))
	s.Equal([]any{crawlOperate}, ns.RoleBindings["owner"])
	s.Equal([]any{crawlOperate}, ns.RoleBindings["admin"])
}

// crawl_operate follows the partition role: owners and admins hold it,
// members and profiles with no access do not, and removing the admin role
// takes it away.
func (s *BusinessTestSuite) TestCrawlOperateFollowsPartitionRole() {
	deps := s.SuiteDeps
	tenant := s.createTestTenant("CrawlOps")
	partition := s.createTestPartition(tenant.GetID())
	ctx := s.WithAuthClaims(s.SuiteCtx, tenant.GetID(), partition.GetID(), util.IDString())

	roles := map[string]*models.PartitionRole{}
	for _, name := range []string{"owner", "admin", "member"} {
		role := &models.PartitionRole{
			Name:      name,
			BaseModel: data.BaseModel{TenantID: tenant.GetID(), PartitionID: partition.GetID()},
		}
		s.Require().NoError(deps.PartitionRoleRepo.Create(ctx, role))
		roles[name] = role
	}

	grantRole := func(profileID, roleName string) string {
		access, err := deps.AccessBusiness.CreateAccess(ctx, s.newCreateAccessReq(partition.GetID(), profileID))
		s.Require().NoError(err)
		req := &tenancyv1.CreateAccessRoleRequest{}
		req.SetAccessId(access.GetId())
		req.SetPartitionRoleId(roles[roleName].GetID())
		accessRole, err := deps.AccessBusiness.CreateAccessRole(ctx, req)
		s.Require().NoError(err)
		return accessRole.GetId()
	}

	owner, admin, member, outsider := util.IDString(), util.IDString(), util.IDString(), util.IDString()
	grantRole(owner, "owner")
	adminRoleID := grantRole(admin, "admin")
	grantRole(member, "member")

	path := tenant.GetID() + "/" + partition.GetID()
	s.awaitCrawlOperate(ctx, path, owner, true, "a partition owner may operate the crawl")
	s.awaitCrawlOperate(ctx, path, admin, true, "a partition admin may operate the crawl")

	// The member's role tuples were written in the same way; once the
	// tenancy_access membership is visible, crawl_operate must still be denied.
	s.awaitMembership(ctx, path, member)
	s.Equal(false, s.crawlOperateAllowed(ctx, path, member), "a partition member may not operate the crawl")
	s.Equal(false, s.crawlOperateAllowed(ctx, path, outsider), "a profile with no access may not operate the crawl")

	// The permission is per partition: the admin holds nothing on another one.
	other := s.createTestPartition(tenant.GetID())
	s.Equal(false, s.crawlOperateAllowed(ctx, tenant.GetID()+"/"+other.GetID(), admin),
		"an admin of one partition holds nothing on another")

	removeReq := &tenancyv1.RemoveAccessRoleRequest{}
	removeReq.SetId(adminRoleID)
	s.Require().NoError(deps.AccessBusiness.RemoveAccessRole(ctx, removeReq))
	s.awaitCrawlOperate(ctx, path, admin, false, "removing the admin role removes crawl_operate")
	s.Equal(true, s.crawlOperateAllowed(ctx, path, owner), "the owner keeps crawl_operate")
}

func (s *BusinessTestSuite) crawlOperateAllowed(ctx context.Context, path, profileID string) bool {
	auth := s.SuiteSvc.SecurityManager().GetAuthorizer(ctx)
	result, err := auth.Check(ctx, security.CheckRequest{
		Object:     security.ObjectRef{Namespace: opportunitiesNamespace, ID: path},
		Permission: crawlOperate,
		Subject:    security.SubjectRef{Namespace: security.NamespaceProfile, ID: profileID},
	})
	s.Require().NoError(err)
	return result.Allowed
}

func (s *BusinessTestSuite) awaitCrawlOperate(ctx context.Context, path, profileID string, want bool, msg string) {
	s.Eventually(func() bool {
		return s.crawlOperateAllowed(ctx, path, profileID) == want
	}, tupleSettleTimeout, tupleSettleTick, msg)
}

// awaitMembership waits for the profile's tenancy_access member tuple, which
// the same access flow writes, so a later denial is not a write still in flight.
func (s *BusinessTestSuite) awaitMembership(ctx context.Context, path, profileID string) {
	auth := s.SuiteSvc.SecurityManager().GetAuthorizer(ctx)
	s.Eventually(func() bool {
		result, err := auth.Check(ctx, security.CheckRequest{
			Object:     security.ObjectRef{Namespace: "tenancy_access", ID: path},
			Permission: "member",
			Subject:    security.SubjectRef{Namespace: security.NamespaceProfile, ID: profileID},
		})
		return err == nil && result.Allowed
	}, tupleSettleTimeout, tupleSettleTick, "member access tuple is written")
}

func mapKeys(m data.JSONMap) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	return keys
}
