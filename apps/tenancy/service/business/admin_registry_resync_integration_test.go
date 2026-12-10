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
	"encoding/json"
	"slices"
	"strings"

	"github.com/antinvestor/service-authentication/apps/tenancy/service/authz"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/business"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/events"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/models"
	"github.com/pitabwire/frame/v3/data"
	"github.com/pitabwire/frame/v3/security"
	"github.com/pitabwire/util"
)

// A changed admin manifest re-syncs the admin console clients, so their
// Hydra audiences follow the registered services.
func (s *BusinessTestSuite) TestRegisterAdminManifest_ChangeResyncsAdminConsoleClients() {
	ctx := security.SkipTenancyChecksOnClaims(s.SuiteCtx)
	deps := s.SuiteDeps
	service := "service_resync_" + strings.ToLower(util.RandomAlphaNumericString(6))
	ownerID := util.IDString()
	s.Require().NoError(deps.ServiceAccountRepo.Create(ctx, &models.ServiceAccount{
		Name: service, ProfileID: util.IDString(), ClientID: util.IDString(), Type: "internal",
		BaseModel: data.BaseModel{ID: ownerID, TenantID: authz.RootTenantID, PartitionID: authz.RootPartitionID},
	}))
	_, err := deps.ServiceNamespaceRepo.RegisterOwned(ctx, &models.ServiceNamespace{
		Namespace: service, Permissions: data.JSONMap{"values": []any{"thing_view"}},
	}, ownerID)
	s.Require().NoError(err)

	rootCtx := s.WithAuthClaims(s.SuiteCtx, authz.RootTenantID, authz.RootPartitionID, util.IDString())
	newClient := func(properties data.JSONMap) *models.Client {
		cl := &models.Client{
			Name: "c", ClientID: util.IDString(), Type: "public", Properties: properties,
			BaseModel: data.BaseModel{TenantID: authz.RootTenantID, PartitionID: authz.RootPartitionID},
		}
		s.Require().NoError(deps.ClientRepo.Create(rootCtx, cl))
		return cl
	}
	console := newClient(data.JSONMap{"admin_console": true})
	plain := newClient(data.JSONMap{})

	recorder := &recordedEvents{}
	registryDeps := business.AdminManifestRegistryDeps{
		ServiceNamespaceRepo: deps.ServiceNamespaceRepo,
		ServiceAccountRepo:   deps.ServiceAccountRepo,
		AdminManifestRepo:    deps.Server.AdminManifestRepo,
		ClientRepo:           deps.ClientRepo,
		EventsManager:        recorder,
	}
	register := func(title string) {
		manifest, marshalErr := json.Marshal(map[string]any{
			"schemaVersion": 1, "service": service, "audiencePath": "/resync",
			"wizards": []any{map[string]any{
				"id": "w", "title": title, "scope": "PARTITION",
				"check": map[string]any{"procedure": "/x.v1.S/Check"},
				"steps": []any{map[string]any{"id": "s", "save": map[string]any{"procedure": "/x.v1.S/Check"}}},
			}},
		})
		s.Require().NoError(marshalErr)
		_, regErr := business.RegisterAdminManifest(ctx, registryDeps, ownerID, business.AdminManifestRegistration{
			Service: service, Manifest: manifest, Procedures: map[string][]string{"/x.v1.S/Check": {"thing_view"}},
		})
		s.Require().NoError(regErr)
	}
	synced := func() []string {
		var ids []string
		for _, event := range recorder.all() {
			if event.name == events.EventKeyClientSynchronization {
				ids = append(ids, event.payload.(data.JSONMap)["id"].(string))
			}
		}
		return ids
	}

	register("First")
	s.True(slices.Contains(synced(), console.GetID()), "a new manifest re-syncs admin console clients")
	s.False(slices.Contains(synced(), plain.GetID()), "other clients are left alone")

	before := len(synced())
	register("First")
	s.Len(synced(), before, "an unchanged manifest re-syncs nothing")

	register("Second")
	s.Greater(len(synced()), before, "a changed manifest re-syncs again")
}
