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
	"fmt"

	"github.com/antinvestor/service-authentication/apps/tenancy/service/authz"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/business"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/models"
	"github.com/pitabwire/frame/v3/data"
	"github.com/pitabwire/frame/v3/security"
	"github.com/pitabwire/frame/v3/security/authorizer"
	"github.com/pitabwire/util"
)

const (
	adminTestNamespace = "service_admintest"
	adminTestView      = "/admintest.v1.AdminTestService/GetSettings"
	adminTestSave      = "/admintest.v1.AdminTestService/SaveSettings"
	adminTestSend      = "/admintest.v1.AdminTestService/SendTest"
	adminTestModerate  = "/admintest.v1.AdminTestService/Moderate"
)

func adminTestRPC(procedure string) map[string]any { return map[string]any{"procedure": procedure} }

// seedAdminTestManifest stores a manifest with a partition wizard (view to
// check and load, manage to save and act), a moderation wizard and a platform
// wizard.
func (s *BusinessTestSuite) seedAdminTestManifest(ctx context.Context) {
	_, _, err := s.SuiteDeps.Server.AdminManifestRepo.Upsert(ctx, &models.ServiceAdminManifest{
		Service: adminTestNamespace,
		Manifest: data.JSONMap{
			"schemaVersion": 1.0, "service": adminTestNamespace, "audiencePath": "/admintest",
			"wizards": []any{
				map[string]any{
					"id": "settings", "scope": "PARTITION", "check": adminTestRPC(adminTestView),
					"steps": []any{
						map[string]any{
							"id": "basics", "load": adminTestRPC(adminTestView), "save": adminTestRPC(adminTestSave),
							"actions": []any{adminTestRPC(adminTestSend)},
							"fields":  []any{map[string]any{"path": "name", "type": "TEXT"}},
						},
						map[string]any{
							"id": "review", "load": adminTestRPC(adminTestView), "save": adminTestRPC(adminTestModerate),
						},
					},
				},
				map[string]any{
					"id": "moderation", "scope": "PARTITION", "check": adminTestRPC(adminTestModerate),
					"steps": []any{map[string]any{
						"id": "queue", "load": adminTestRPC(adminTestModerate), "save": adminTestRPC(adminTestModerate),
						"actions": []any{adminTestRPC(adminTestSend)},
					}},
				},
				map[string]any{
					"id": "platform", "scope": "PLATFORM", "check": adminTestRPC(adminTestView),
					"steps": []any{map[string]any{"id": "global", "save": adminTestRPC(adminTestSave)}},
				},
			},
		},
		Procedures: data.JSONMap{
			adminTestView:     []any{"settings_view"},
			adminTestSave:     []any{"settings_manage"},
			adminTestSend:     []any{"settings_manage"},
			adminTestModerate: []any{"moderation_manage"},
		},
		SchemaVersion: 1,
		ContentHash:   util.RandomAlphaNumericString(64),
	})
	s.Require().NoError(err)
}

func (s *BusinessTestSuite) adminManifestDeps() business.AdminManifestListDeps {
	return business.AdminManifestListDeps{
		AdminManifestRepo: s.SuiteDeps.Server.AdminManifestRepo,
		PartitionRepo:     s.SuiteDeps.PartitionRepo,
		Authorizer:        s.SuiteSvc.SecurityManager().GetAuthorizer(s.SuiteCtx),
	}
}

func (s *BusinessTestSuite) grantAdminTestRole(ctx context.Context, tenantID, partitionID, profileID, role string) {
	auth := s.SuiteSvc.SecurityManager().GetAuthorizer(ctx)
	s.Require().NoError(auth.WriteTuple(ctx, security.RelationTuple{
		Object:   security.ObjectRef{Namespace: adminTestNamespace, ID: fmt.Sprintf("%s/%s", tenantID, partitionID)},
		Relation: role,
		Subject:  security.SubjectRef{Namespace: security.NamespaceProfile, ID: profileID},
	}))
}

// adminView summarises a filtered manifest list as wizard -> steps -> actions.
func adminView(manifests []map[string]any) map[string]map[string]int {
	out := map[string]map[string]int{}
	for _, manifest := range manifests {
		for _, rawWizard := range manifest["wizards"].([]any) {
			wizard := rawWizard.(map[string]any)
			steps := map[string]int{}
			for _, rawStep := range wizard["steps"].([]any) {
				step := rawStep.(map[string]any)
				actions, _ := step["actions"].([]any)
				steps[step["id"].(string)] = len(actions)
			}
			out[wizard["id"].(string)] = steps
		}
	}
	return out
}

func (s *BusinessTestSuite) TestListAdminManifests_FiltersByCallerPermissions() {
	ctx := security.SkipTenancyChecksOnClaims(s.SuiteCtx)
	s.seedAdminTestManifest(ctx)
	tenant := s.createTestTenant("Admin manifests")
	partition := s.createTestPartition(tenant.GetID())

	cases := []struct {
		role string
		want map[string]map[string]int
	}{
		{role: "owner", want: map[string]map[string]int{
			"settings": {"basics": 1, "review": 0}, "moderation": {"queue": 1},
		}},
		{role: "admin", want: map[string]map[string]int{
			"settings": {"basics": 1, "review": 0}, "moderation": {"queue": 1},
		}},
		// A step whose save the caller may not call is dropped, and so is a
		// wizard left without steps; an action it may not call is removed.
		{role: "moderator", want: map[string]map[string]int{
			"settings": {"review": 0}, "moderation": {"queue": 0},
		}},
		{role: "member", want: map[string]map[string]int{}},
	}
	for _, tc := range cases {
		profileID := util.IDString()
		s.grantAdminTestRole(ctx, tenant.GetID(), partition.GetID(), profileID, tc.role)
		callerCtx := s.WithAuthClaims(s.SuiteCtx, tenant.GetID(), partition.GetID(), profileID)

		manifests, err := business.ListAdminManifests(callerCtx, s.adminManifestDeps(), "")
		s.Require().NoError(err, tc.role)
		s.Equal(tc.want, adminView(manifests), tc.role)
		for _, manifest := range manifests {
			s.Equal("/admintest", manifest["audiencePath"], "manifest fields pass through")
		}
	}
}

func (s *BusinessTestSuite) TestListAdminManifests_OtherPartitionNeedsOperator() {
	ctx := security.SkipTenancyChecksOnClaims(s.SuiteCtx)
	s.seedAdminTestManifest(ctx)
	tenant := s.createTestTenant("Admin manifests other")
	own := s.createTestPartition(tenant.GetID())
	other := s.createTestPartition(tenant.GetID())

	ownerID := util.IDString()
	s.grantAdminTestRole(ctx, tenant.GetID(), own.GetID(), ownerID, "owner")
	s.grantAdminTestRole(ctx, tenant.GetID(), other.GetID(), ownerID, "owner")
	ownerCtx := s.WithAuthClaims(s.SuiteCtx, tenant.GetID(), own.GetID(), ownerID)

	_, err := business.ListAdminManifests(ownerCtx, s.adminManifestDeps(), other.GetID())
	var denied *authorizer.PermissionDeniedError
	s.Require().ErrorAs(err, &denied, "a non-operator may only ask about its own partition")

	// A platform operator (internal role) holding the role on the platform
	// root sees every wizard, platform ones included, on any partition.
	operatorID := util.IDString()
	s.grantAdminTestRole(ctx, authz.RootTenantID, authz.RootPartitionID, operatorID, "owner")
	operatorCtx := s.WithAuthClaimsAndRoles(s.SuiteCtx, authz.RootTenantID, authz.RootPartitionID, operatorID,
		[]string{security.ConstantSystemInternalRole})

	manifests, err := business.ListAdminManifests(operatorCtx, s.adminManifestDeps(), other.GetID())
	s.Require().NoError(err)
	s.Equal(map[string]map[string]int{
		"settings": {"basics": 1, "review": 0}, "moderation": {"queue": 1}, "platform": {"global": 0},
	}, adminView(manifests))

	// The partition owner does not see platform wizards.
	manifests, err = business.ListAdminManifests(ownerCtx, s.adminManifestDeps(), own.GetID())
	s.Require().NoError(err)
	s.NotContains(adminView(manifests), "platform")

	_, err = business.ListAdminManifests(operatorCtx, s.adminManifestDeps(), util.IDString())
	s.Require().Error(err, "an unknown partition is an error")
}
