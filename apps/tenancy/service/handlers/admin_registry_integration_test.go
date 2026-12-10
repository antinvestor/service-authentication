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
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/antinvestor/service-authentication/apps/tenancy/service/authz"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/models"
	"github.com/antinvestor/service-authentication/apps/tenancy/tests"
	"github.com/pitabwire/frame/v3/data"
	"github.com/pitabwire/frame/v3/frametests/definition"
	"github.com/pitabwire/util"
	"github.com/stretchr/testify/suite"
)

type AdminRegistryTestSuite struct {
	tests.BaseTestSuite
}

func TestAdminRegistryTestSuite(t *testing.T) {
	suite.Run(t, new(AdminRegistryTestSuite))
}

const (
	adminTestCheck = "/admintest.v1.AdminTestService/CheckSetup"
	adminTestLoad  = "/admintest.v1.AdminTestService/GetSettings"
	adminTestSave  = "/admintest.v1.AdminTestService/SaveSettings"
)

func adminTestManifest(service, title string) map[string]any {
	return map[string]any{
		"schemaVersion": 1,
		"service":       service,
		"audiencePath":  "/admintest",
		"wizards": []any{map[string]any{
			"id": "settings", "title": title, "scope": "PARTITION",
			"check": map[string]any{"procedure": adminTestCheck},
			"steps": []any{map[string]any{
				"id":   "basics",
				"load": map[string]any{"procedure": adminTestLoad},
				"save": map[string]any{"procedure": adminTestSave},
			}},
		}},
	}
}

func adminTestProcedures() map[string][]string {
	return map[string][]string{
		adminTestCheck: {"settings_view"},
		adminTestLoad:  {"settings_view"},
		adminTestSave:  {"settings_manage"},
	}
}

// registerAdminTestNamespace creates an internal root service account for
// namespace and registers its permission namespace, returning the account id.
func (s *AdminRegistryTestSuite) registerAdminTestNamespace(
	ctx context.Context, deps *tests.DepsBuilder, namespace string,
) string {
	ownerID := util.IDString()
	s.Require().NoError(deps.ServiceAccountRepo.Create(ctx, &models.ServiceAccount{
		Name: namespace, ProfileID: util.IDString(), ClientID: util.IDString(), Type: "internal",
		BaseModel: data.BaseModel{ID: ownerID, TenantID: authz.RootTenantID, PartitionID: authz.RootPartitionID},
	}))
	response := invokePermissionRegistration(serviceAccountContext(ctx, ownerID),
		deps.Server.NewPermissionRegistrationHandler(), map[string]any{
			"namespace":     namespace,
			"permissions":   []string{"settings_manage", "settings_view"},
			"role_bindings": map[string][]string{},
		})
	s.Require().Equal(http.StatusOK, response.Code, response.Body.String())
	return ownerID
}

func invokeAdminRegistration(ctx context.Context, handler http.Handler, body any) *httptest.ResponseRecorder {
	raw, err := json.Marshal(body)
	if err != nil {
		panic(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/_internal/register/admin", bytes.NewReader(raw)).WithContext(ctx)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	return response
}

func (s *AdminRegistryTestSuite) TestRegistration_StoresManifestAndIsIdempotent() {
	s.WithTestDependancies(s.T(), func(t *testing.T, depOpts *definition.DependencyOption) {
		ctx, _, deps := s.CreateService(t, depOpts)
		namespace := "service_admin_store"
		ownerID := s.registerAdminTestNamespace(ctx, deps, namespace)
		handler := deps.Server.NewAdminRegistrationHandler()
		saCtx := serviceAccountContext(ctx, ownerID)
		body := map[string]any{
			"service": namespace, "manifest": adminTestManifest(namespace, "Settings"),
			"procedures": adminTestProcedures(),
		}

		response := invokeAdminRegistration(saCtx, handler, body)
		s.Require().Equal(http.StatusOK, response.Code, response.Body.String())
		s.JSONEq(`{"registered":true,"created":true,"changed":true}`, response.Body.String())

		stored, err := deps.Server.AdminManifestRepo.GetByService(ctx, namespace)
		s.Require().NoError(err)
		s.Equal(uint32(1), stored.SchemaVersion)
		s.Len(stored.ContentHash, 64)
		s.Equal("/admintest", stored.Manifest["audiencePath"])
		firstVersion := stored.Version

		response = invokeAdminRegistration(saCtx, handler, body)
		s.Require().Equal(http.StatusOK, response.Code, response.Body.String())
		s.JSONEq(`{"registered":true,"created":false,"changed":false}`, response.Body.String())
		stored, err = deps.Server.AdminManifestRepo.GetByService(ctx, namespace)
		s.Require().NoError(err)
		s.Equal(firstVersion, stored.Version, "an unchanged manifest must not be rewritten")

		body["manifest"] = adminTestManifest(namespace, "Settings v2")
		response = invokeAdminRegistration(saCtx, handler, body)
		s.Require().Equal(http.StatusOK, response.Code, response.Body.String())
		s.JSONEq(`{"registered":true,"created":false,"changed":true}`, response.Body.String())
		stored, err = deps.Server.AdminManifestRepo.GetByService(ctx, namespace)
		s.Require().NoError(err)
		wizards, ok := stored.Manifest["wizards"].([]any)
		s.Require().True(ok)
		s.Equal("Settings v2", wizards[0].(map[string]any)["title"])
	})
}

func (s *AdminRegistryTestSuite) TestRegistration_RejectsCallersThatDoNotOwnTheService() {
	s.WithTestDependancies(s.T(), func(t *testing.T, depOpts *definition.DependencyOption) {
		ctx, _, deps := s.CreateService(t, depOpts)
		namespace := "service_admin_owned"
		s.registerAdminTestNamespace(ctx, deps, namespace)
		otherOwnerID := s.registerAdminTestNamespace(ctx, deps, "service_admin_other")
		handler := deps.Server.NewAdminRegistrationHandler()
		body := map[string]any{
			"service": namespace, "manifest": adminTestManifest(namespace, "Settings"),
			"procedures": adminTestProcedures(),
		}

		cases := []struct {
			name   string
			ctx    context.Context
			status int
		}{
			{name: "no claims", ctx: ctx, status: http.StatusForbidden},
			{name: "owner of another namespace", ctx: serviceAccountContext(ctx, otherOwnerID), status: http.StatusForbidden},
			{name: "unknown service account", ctx: serviceAccountContext(ctx, util.IDString()), status: http.StatusForbidden},
		}
		for _, tc := range cases {
			response := invokeAdminRegistration(tc.ctx, handler, body)
			s.Equal(tc.status, response.Code, "%s: %s", tc.name, response.Body.String())
		}
		_, err := deps.Server.AdminManifestRepo.GetByService(ctx, namespace)
		s.Require().Error(err, "a rejected registration must not store a manifest")
	})
}

func (s *AdminRegistryTestSuite) TestRegistration_RejectsInvalidManifests() {
	s.WithTestDependancies(s.T(), func(t *testing.T, depOpts *definition.DependencyOption) {
		ctx, _, deps := s.CreateService(t, depOpts)
		namespace := "service_admin_invalid"
		ownerID := s.registerAdminTestNamespace(ctx, deps, namespace)
		handler := deps.Server.NewAdminRegistrationHandler()
		saCtx := serviceAccountContext(ctx, ownerID)

		missingSave := adminTestProcedures()
		delete(missingSave, adminTestSave)
		unregisteredPermission := adminTestProcedures()
		unregisteredPermission[adminTestSave] = []string{"settings_delete"}

		cases := []struct {
			name   string
			body   any
			status int
		}{
			{name: "procedure missing from procedures", status: http.StatusBadRequest, body: map[string]any{
				"service": namespace, "manifest": adminTestManifest(namespace, "S"), "procedures": missingSave,
			}},
			{name: "permission not registered", status: http.StatusBadRequest, body: map[string]any{
				"service": namespace, "manifest": adminTestManifest(namespace, "S"), "procedures": unregisteredPermission,
			}},
			{name: "manifest service differs", status: http.StatusBadRequest, body: map[string]any{
				"service": namespace, "manifest": adminTestManifest("service_admin_other", "S"),
				"procedures": adminTestProcedures(),
			}},
			{name: "unknown body field", status: http.StatusBadRequest, body: map[string]any{
				"service": namespace, "manifest": adminTestManifest(namespace, "S"),
				"procedures": adminTestProcedures(), "extra": true,
			}},
		}
		for _, tc := range cases {
			response := invokeAdminRegistration(saCtx, handler, tc.body)
			s.Equal(tc.status, response.Code, "%s: %s", tc.name, response.Body.String())
		}

		// The service's own account, before its permission namespace exists.
		unregistered := "service_admin_unregistered"
		unregisteredOwnerID := util.IDString()
		s.Require().NoError(deps.ServiceAccountRepo.Create(ctx, &models.ServiceAccount{
			Name: unregistered, ProfileID: util.IDString(), ClientID: util.IDString(), Type: "internal",
			BaseModel: data.BaseModel{ID: unregisteredOwnerID, TenantID: authz.RootTenantID, PartitionID: authz.RootPartitionID},
		}))
		response := invokeAdminRegistration(serviceAccountContext(ctx, unregisteredOwnerID), handler, map[string]any{
			"service": unregistered, "manifest": adminTestManifest(unregistered, "S"), "procedures": adminTestProcedures(),
		})
		s.Equal(http.StatusConflict, response.Code, response.Body.String())
		_, err := deps.Server.AdminManifestRepo.GetByService(ctx, namespace)
		s.Require().Error(err, "a rejected registration must not store a manifest")
	})
}
