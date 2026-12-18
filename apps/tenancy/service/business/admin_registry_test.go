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

package business

import (
	"encoding/json"
	"strings"
	"testing"

	commonv1 "buf.build/gen/go/antinvestor/common/protocolbuffers/go/common/v1"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/models"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/encoding/protojson"
)

const (
	testAdminCheck = "/checkout.v1.CheckoutService/CheckSetup"
	testAdminLoad  = "/checkout.v1.CheckoutService/GetMethods"
	testAdminSave  = "/checkout.v1.CheckoutService/UpdateMethods"
	testAdminTest  = "/checkout.v1.CheckoutService/CreateTestSession"
)

// testAdminManifestJSON is a manifest in the camelCase protojson form Frame
// publishes.
func testAdminManifestJSON(service string) string {
	return `{
	  "schemaVersion": 1,
	  "service": "` + service + `",
	  "audiencePath": "/checkout",
	  "wizards": [{
	    "id": "payments",
	    "title": "Payments",
	    "scope": "PARTITION",
	    "check": {"procedure": "` + testAdminCheck + `"},
	    "steps": [{
	      "id": "methods",
	      "title": "Methods",
	      "load": {"procedure": "` + testAdminLoad + `"},
	      "save": {"procedure": "` + testAdminSave + `"},
	      "actions": [{"procedure": "` + testAdminTest + `", "label": "Test charge"}],
	      "fields": [{"path": "methods", "type": "ORDERED_LIST", "options": ["card", "mpesa"]}]
	    }]
	  }]
	}`
}

func testAdminProcedures() map[string][]string {
	return map[string][]string{
		testAdminCheck: {"checkout_view"},
		testAdminLoad:  {"checkout_view"},
		testAdminSave:  {"checkout_methods_manage"},
		testAdminTest:  {"checkout_methods_manage"},
	}
}

func TestParseAdminManifest_AcceptsValidRegistration(t *testing.T) {
	t.Parallel()

	parsed, err := parseAdminManifest(AdminManifestRegistration{
		Service:    "service_checkout",
		Manifest:   json.RawMessage(testAdminManifestJSON("service_checkout")),
		Procedures: testAdminProcedures(),
	}, []string{"checkout_view", "checkout_methods_manage"})

	require.NoError(t, err)
	require.Equal(t, "service_checkout", parsed.Service)
	require.Equal(t, uint32(1), parsed.SchemaVersion)
	require.Len(t, parsed.ContentHash, 64)
}

func TestParseAdminManifest_HashIgnoresKeyOrderAndWhitespace(t *testing.T) {
	t.Parallel()

	perms := []string{"checkout_view", "checkout_methods_manage"}
	first, err := parseAdminManifest(AdminManifestRegistration{
		Service:    "service_checkout",
		Manifest:   json.RawMessage(testAdminManifestJSON("service_checkout")),
		Procedures: testAdminProcedures(),
	}, perms)
	require.NoError(t, err)

	var generic map[string]any
	require.NoError(t, json.Unmarshal([]byte(testAdminManifestJSON("service_checkout")), &generic))
	compact, err := json.Marshal(generic)
	require.NoError(t, err)
	second, err := parseAdminManifest(AdminManifestRegistration{
		Service:    "service_checkout",
		Manifest:   compact,
		Procedures: testAdminProcedures(),
	}, perms)
	require.NoError(t, err)

	require.Equal(t, first.ContentHash, second.ContentHash)
}

func TestParseAdminManifest_RejectsInvalidRegistrations(t *testing.T) {
	t.Parallel()

	perms := []string{"checkout_view", "checkout_methods_manage"}
	valid := testAdminManifestJSON("service_checkout")
	withoutProcedure := func(procedure string) map[string][]string {
		procedures := testAdminProcedures()
		delete(procedures, procedure)
		return procedures
	}

	cases := []struct {
		name       string
		service    string
		manifest   string
		procedures map[string][]string
		wantErr    string
	}{
		{name: "service mismatch", service: "service_other", manifest: valid,
			procedures: testAdminProcedures(), wantErr: "does not match"},
		{name: "invalid service", service: "Bad Service", manifest: testAdminManifestJSON("Bad Service"),
			procedures: testAdminProcedures(), wantErr: "invalid service"},
		{name: "schema version zero", service: "service_checkout",
			manifest:   strings.Replace(valid, `"schemaVersion": 1`, `"schemaVersion": 0`, 1),
			procedures: testAdminProcedures(), wantErr: "schemaVersion"},
		{name: "not json", service: "service_checkout", manifest: "{",
			procedures: testAdminProcedures(), wantErr: "manifest"},
		{name: "check procedure unknown", service: "service_checkout", manifest: valid,
			procedures: withoutProcedure(testAdminCheck), wantErr: testAdminCheck},
		{name: "load procedure unknown", service: "service_checkout", manifest: valid,
			procedures: withoutProcedure(testAdminLoad), wantErr: testAdminLoad},
		{name: "save procedure unknown", service: "service_checkout", manifest: valid,
			procedures: withoutProcedure(testAdminSave), wantErr: testAdminSave},
		{name: "action procedure unknown", service: "service_checkout", manifest: valid,
			procedures: withoutProcedure(testAdminTest), wantErr: testAdminTest},
		{name: "procedure permission not registered", service: "service_checkout", manifest: valid,
			procedures: map[string][]string{
				testAdminCheck: {"checkout_view"}, testAdminLoad: {"checkout_view"},
				testAdminSave: {"checkout_live_manage"}, testAdminTest: {"checkout_methods_manage"},
			}, wantErr: "checkout_live_manage"},
		{name: "procedure without permissions", service: "service_checkout", manifest: valid,
			procedures: map[string][]string{
				testAdminCheck: {"checkout_view"}, testAdminLoad: {"checkout_view"},
				testAdminSave: {}, testAdminTest: {"checkout_methods_manage"},
			}, wantErr: testAdminSave},
		{name: "wizard scope missing", service: "service_checkout",
			manifest:   strings.Replace(valid, `"scope": "PARTITION",`, ``, 1),
			procedures: testAdminProcedures(), wantErr: "scope"},
		{name: "step without save", service: "service_checkout",
			manifest: strings.Replace(valid,
				`"save": {"procedure": "`+testAdminSave+`"},`, ``, 1),
			procedures: testAdminProcedures(), wantErr: "save"},
		{name: "wizard without check", service: "service_checkout",
			manifest: strings.Replace(valid,
				`"check": {"procedure": "`+testAdminCheck+`"},`, ``, 1),
			procedures: testAdminProcedures(), wantErr: "check"},
		{name: "duplicate wizard id", service: "service_checkout",
			manifest: strings.Replace(valid, `"wizards": [{`,
				`"wizards": [{"id": "payments", "title": "Dup", "scope": "PARTITION",
				  "check": {"procedure": "`+testAdminCheck+`"},
				  "steps": [{"id": "s", "save": {"procedure": "`+testAdminSave+`"}}]}, {`, 1),
			procedures: testAdminProcedures(), wantErr: "duplicate wizard"},
		{name: "audience path missing", service: "service_checkout",
			manifest:   strings.Replace(valid, `"audiencePath": "/checkout",`, ``, 1),
			procedures: testAdminProcedures(), wantErr: "audiencePath"},
		{name: "audience path relative", service: "service_checkout",
			manifest:   strings.Replace(valid, `"audiencePath": "/checkout"`, `"audiencePath": "checkout"`, 1),
			procedures: testAdminProcedures(), wantErr: "audiencePath"},
		{name: "audience path upper case", service: "service_checkout",
			manifest:   strings.Replace(valid, `"audiencePath": "/checkout"`, `"audiencePath": "/Checkout"`, 1),
			procedures: testAdminProcedures(), wantErr: "audiencePath"},
		{name: "audience path with a host", service: "service_checkout",
			manifest:   strings.Replace(valid, `"audiencePath": "/checkout"`, `"audiencePath": "/checkout?x=https://evil"`, 1),
			procedures: testAdminProcedures(), wantErr: "audiencePath"},
		// Keys are matched exactly, as the stored manifest is served: a
		// differently cased key is not the field it resembles.
		{name: "wizards key differently cased", service: "service_checkout",
			manifest:   strings.Replace(valid, `"wizards":`, `"Wizards":`, 1),
			procedures: testAdminProcedures(), wantErr: "wizard"},
		{name: "save key differently cased", service: "service_checkout",
			manifest:   strings.Replace(valid, `"save":`, `"Save":`, 1),
			procedures: testAdminProcedures(), wantErr: "save"},
		{name: "no wizards", service: "service_checkout",
			manifest:   `{"schemaVersion": 1, "service": "service_checkout", "audiencePath": "/checkout", "wizards": []}`,
			procedures: testAdminProcedures(), wantErr: "wizard"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, err := parseAdminManifest(AdminManifestRegistration{
				Service:    tc.service,
				Manifest:   json.RawMessage(tc.manifest),
				Procedures: tc.procedures,
			}, perms)
			require.ErrorIs(t, err, ErrInvalidAdminManifest)
			require.ErrorContains(t, err, tc.wantErr)
		})
	}
}

// A wizard's section (common.v1.Wizard field 6) survives Frame's protojson
// encoding, registration and serving: tenancy matches keys exactly and
// copies each wizard whole, so the field needs no tenancy schema.
func TestAdminManifest_WizardSectionIsServed(t *testing.T) {
	t.Parallel()

	rpc := func(procedure string) *commonv1.Rpc { return &commonv1.Rpc{Procedure: procedure} }
	raw, err := protojson.Marshal(&commonv1.AdminManifest{
		SchemaVersion: 1,
		Service:       "service_checkout",
		AudiencePath:  "/checkout",
		Wizards: []*commonv1.Wizard{{
			Id: "payments", Title: "Payments", Section: "Payments",
			Scope: commonv1.Scope_PARTITION, Check: rpc(testAdminCheck),
			Steps: []*commonv1.Step{{Id: "methods", Load: rpc(testAdminLoad), Save: rpc(testAdminSave)}},
		}},
	})
	require.NoError(t, err)

	parsed, err := parseAdminManifest(AdminManifestRegistration{
		Service: "service_checkout", Manifest: raw, Procedures: testAdminProcedures(),
	}, []string{"checkout_view", "checkout_methods_manage"})
	require.NoError(t, err)

	allowed := map[adminPermission]bool{
		{namespace: "service_checkout", permission: "checkout_view"}:           true,
		{namespace: "service_checkout", permission: "checkout_methods_manage"}: true,
	}
	served := filterAdminManifest(&models.ServiceAdminManifest{
		Service: parsed.Service, Manifest: parsed.Manifest, Procedures: parsed.Procedures,
	}, allowed, false)
	require.NotNil(t, served)
	wizards, ok := served["wizards"].([]any)
	require.True(t, ok)
	require.Len(t, wizards, 1)
	wizard, ok := wizards[0].(map[string]any)
	require.True(t, ok)
	require.Equal(t, "Payments", wizard["section"])
}
