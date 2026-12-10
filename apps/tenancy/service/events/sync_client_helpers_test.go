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

package events

import (
	"context"
	"testing"

	"github.com/antinvestor/service-authentication/apps/tenancy/service/authz"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/models"
	"github.com/pitabwire/frame/v3/data"
	"github.com/stretchr/testify/suite"
)

type SyncClientHelpersTestSuite struct {
	suite.Suite
}

// --- getStringSlice ---

func (s *SyncClientHelpersTestSuite) TestGetStringSlice_AnySlice() {
	m := data.JSONMap{"types": []any{"a", "b"}}
	s.Equal([]string{"a", "b"}, getStringSlice(m, "types"))
}

func (s *SyncClientHelpersTestSuite) TestGetStringSlice_StringSlice() {
	m := data.JSONMap{"types": []string{"x"}}
	s.Equal([]string{"x"}, getStringSlice(m, "types"))
}

func (s *SyncClientHelpersTestSuite) TestGetStringSlice_CommaSeparated() {
	m := data.JSONMap{"types": "a,b,c"}
	s.Equal([]string{"a", "b", "c"}, getStringSlice(m, "types"))
}

func (s *SyncClientHelpersTestSuite) TestGetStringSlice_SingleString() {
	m := data.JSONMap{"types": "single"}
	s.Equal([]string{"single"}, getStringSlice(m, "types"))
}

func (s *SyncClientHelpersTestSuite) TestEnsureTenancyAudience_AppendsWhenMissing() {
	got := ensureTenancyAudience(
		[]string{"https://api.example.test/profile"},
		"https://api.example.test",
	)
	s.Equal([]string{
		"https://api.example.test/profile",
		"https://api.example.test/tenancy",
	}, got)
}

func (s *SyncClientHelpersTestSuite) TestEnsureTenancyAudience_Idempotent() {
	in := []string{
		"https://api.example.test/tenancy",
		"https://api.example.test/profile",
	}
	s.Equal(in, ensureTenancyAudience(in, "https://api.example.test/"))
}

func (s *SyncClientHelpersTestSuite) TestEnsureTenancyAudience_EmptyBase() {
	in := []string{"https://api.example.test/profile"}
	s.Equal(in, ensureTenancyAudience(in, "  "))
}

func (s *SyncClientHelpersTestSuite) TestEnsurePublicPlatformAudiences_AddsBaseline() {
	got := ensurePublicPlatformAudiences(
		[]string{"https://api.example.test/matching"},
		"https://api.example.test",
	)
	s.Contains(got, "https://api.example.test/matching")
	for _, path := range publicPlatformAudiencePaths {
		s.Contains(got, "https://api.example.test"+path)
	}
}

func (s *SyncClientHelpersTestSuite) TestEnsurePublicPlatformAudiences_Idempotent() {
	base := "https://api.example.test"
	first := ensurePublicPlatformAudiences(nil, base)
	second := ensurePublicPlatformAudiences(first, base)
	s.Equal(first, second)
}

func (s *SyncClientHelpersTestSuite) TestEnsurePublicPlatformAudiences_EmptyBase() {
	in := []string{"https://api.example.test/profile"}
	s.Equal(in, ensurePublicPlatformAudiences(in, ""))
}

func (s *SyncClientHelpersTestSuite) TestEnsureAdminConsoleAudiences() {
	base := "https://api.example.test"
	paths := []string{"/checkout", "notification", "/checkout"}
	cases := []struct {
		name       string
		properties data.JSONMap
		want       []string
	}{
		{name: "flag true", properties: data.JSONMap{"admin_console": true}, want: []string{
			base + "/matching", base + "/tenancy", base + "/checkout", base + "/notification",
		}},
		{name: "flag string true", properties: data.JSONMap{"admin_console": "true"}, want: []string{
			base + "/matching", base + "/tenancy", base + "/checkout", base + "/notification",
		}},
		{name: "flag false", properties: data.JSONMap{"admin_console": false}, want: []string{base + "/matching"}},
		{name: "no flag", properties: data.JSONMap{}, want: []string{base + "/matching"}},
		{name: "no properties", want: []string{base + "/matching"}},
	}
	for _, tc := range cases {
		cl := &models.Client{Properties: tc.properties}
		cl.PartitionID = authz.RootPartitionID
		got := ensureAdminConsoleAudiences([]string{base + "/matching"}, cl, base, paths)
		s.Equal(tc.want, got, tc.name)
	}

	// Only platform (root partition) clients may be admin consoles: a flag
	// on a tenant's client is ignored.
	tenantClient := &models.Client{Properties: data.JSONMap{"admin_console": true}}
	tenantClient.PartitionID = "tenant-partition"
	s.Equal([]string{base + "/matching"},
		ensureAdminConsoleAudiences([]string{base + "/matching"}, tenantClient, base, paths))
}

func (s *SyncClientHelpersTestSuite) TestGetStringSlice_EmptyString() {
	m := data.JSONMap{"types": ""}
	s.Nil(getStringSlice(m, "types"))
}

func (s *SyncClientHelpersTestSuite) TestGetStringSlice_Nil() {
	s.Nil(getStringSlice(nil, "types"))
}

func (s *SyncClientHelpersTestSuite) TestGetStringSlice_MissingKey() {
	s.Nil(getStringSlice(data.JSONMap{}, "types"))
}

// --- buildClientHydraPayload ---

func (s *SyncClientHelpersTestSuite) TestBuildClientHydraPayload_Basic() {
	cl := &models.Client{
		Name:     "Test Client",
		ClientID: "test-client-id",
		Type:     "public",
		Scopes:   "openid offline",
	}

	payload := buildClientHydraPayload(cl, "", "", []string{"https://api.example.test/profile"})
	s.Equal("Test Client", payload["client_name"])
	s.Equal("test-client-id", payload["client_id"])
	s.Equal("openid offline", payload["scope"])
	s.Equal([]string{"https://api.example.test/profile"}, payload["audience"])
	s.Equal("none", payload["token_endpoint_auth_method"])
	s.NotContains(payload, "subject")
}

func (s *SyncClientHelpersTestSuite) TestBuildClientHydraPayload_WithProfile() {
	cl := &models.Client{
		Name:             "SA Client",
		ClientID:         "sa-id",
		ServiceAccountID: "service-account-1",
		Type:             "internal",
	}

	payload := buildClientHydraPayload(cl, "profile-1", "", nil)
	s.Equal("profile-1", payload["subject"])
	// Internal clients use private_key_jwt with Hydra's default JWKS
	s.Equal("private_key_jwt", payload["token_endpoint_auth_method"])
	s.Equal(DefaultHydraPublicJWKSURI, payload["jwks_uri"])
	metadata, ok := payload["metadata"].(map[string]any)
	s.Require().True(ok)
	s.Equal("service-account-1", metadata["service_account_id"])
}

func (s *SyncClientHelpersTestSuite) TestBuildClientHydraPayload_WithSecret() {
	cl := &models.Client{
		Name:         "Confidential Client",
		ClientID:     "conf-id",
		ClientSecret: "secret-val",
		Type:         "confidential",
	}

	payload := buildClientHydraPayload(cl, "", "", nil)
	s.Equal("secret-val", payload["client_secret"])
	s.Equal("client_secret_post", payload["token_endpoint_auth_method"])
}

func (s *SyncClientHelpersTestSuite) TestBuildClientHydraPayload_DefaultGrantTypes() {
	cl := &models.Client{
		Name:     "Defaults",
		ClientID: "defaults",
		Type:     "public",
	}

	payload := buildClientHydraPayload(cl, "", "", nil)
	grantTypes := payload["grant_types"].([]string)
	s.Contains(grantTypes, "authorization_code")
	s.Contains(grantTypes, "refresh_token")
}

func (s *SyncClientHelpersTestSuite) TestBuildClientHydraPayload_CustomGrantTypes() {
	cl := &models.Client{
		Name:       "Custom",
		ClientID:   "custom",
		Type:       "internal",
		GrantTypes: data.JSONMap{"types": []any{"client_credentials"}},
	}

	payload := buildClientHydraPayload(cl, "", "", nil)
	grantTypes := payload["grant_types"].([]string)
	s.Equal([]string{"client_credentials"}, grantTypes)
}

func (s *SyncClientHelpersTestSuite) TestBuildClientHydraPayload_WithDisplayFields() {
	cl := &models.Client{
		Name:                   "Props",
		ClientID:               "props",
		Type:                   "public",
		LogoURI:                "https://example.com/logo.png",
		PostLogoutRedirectURIs: data.JSONMap{"uris": []any{"https://example.com/logout"}},
	}

	payload := buildClientHydraPayload(cl, "", "", nil)
	s.Equal("https://example.com/logo.png", payload["logo_uri"])
	s.Equal([]string{"https://example.com/logout"}, payload["post_logout_redirect_uris"])
}

func (s *SyncClientHelpersTestSuite) TestBuildClientHydraPayload_ExplicitAuthMethod() {
	cl := &models.Client{
		Name:                    "PKJ Client",
		ClientID:                "pkj-id",
		ClientSecret:            "secret-val",
		Type:                    "confidential",
		TokenEndpointAuthMethod: "private_key_jwt",
	}

	payload := buildClientHydraPayload(cl, "", "", nil)
	s.Equal("private_key_jwt", payload["token_endpoint_auth_method"])
	_, hasSecret := payload["client_secret"]
	s.False(hasSecret)
}

func (s *SyncClientHelpersTestSuite) TestBuildClientHydraPayload_JWKSURIInfersPrivateKeyJWT() {
	cl := &models.Client{
		Name:         "JWKS Client",
		ClientID:     "jwks-id",
		ClientSecret: "secret-val",
		Type:         "confidential",
		Properties: data.JSONMap{
			"jwks_uri": "http://service-profile.profile.svc.cluster.local/.well-known/oauth2-client-jwks.json",
		},
	}

	payload := buildClientHydraPayload(cl, "", "", nil)
	s.Equal("private_key_jwt", payload["token_endpoint_auth_method"])
	s.Equal(
		"http://service-profile.profile.svc.cluster.local/.well-known/oauth2-client-jwks.json",
		payload["jwks_uri"],
	)
	_, hasSecret := payload["client_secret"]
	s.False(hasSecret)
}

func (s *SyncClientHelpersTestSuite) TestBuildClientHydraPayload_DefaultScopes() {
	cl := &models.Client{
		Name:     "No Scopes",
		ClientID: "no-scopes",
		Type:     "public",
	}

	payload := buildClientHydraPayload(cl, "", "", nil)
	s.Equal("openid offline_access profile", payload["scope"])
}

// --- ClientSyncEvent validation ---

func (s *SyncClientHelpersTestSuite) TestClientSyncEvent_Name() {
	e := &ClientSyncEvent{}
	s.Equal(EventKeyClientSynchronization, e.Name())
}

func (s *SyncClientHelpersTestSuite) TestClientSyncEvent_PayloadType() {
	e := &ClientSyncEvent{}
	s.IsType(&map[string]any{}, e.PayloadType())
}

func (s *SyncClientHelpersTestSuite) TestClientSyncEvent_Validate_Valid() {
	e := &ClientSyncEvent{}
	m := map[string]any{"id": "client-1"}
	s.NoError(e.Validate(context.Background(), &m))
}

func (s *SyncClientHelpersTestSuite) TestClientSyncEvent_Validate_MissingID() {
	e := &ClientSyncEvent{}
	m := map[string]any{}
	s.Error(e.Validate(context.Background(), &m))
}

func (s *SyncClientHelpersTestSuite) TestClientSyncEvent_Validate_WrongType() {
	e := &ClientSyncEvent{}
	s.Error(e.Validate(context.Background(), "wrong"))
}

func TestSyncClientHelpers(t *testing.T) {
	suite.Run(t, new(SyncClientHelpersTestSuite))
}

// The token hook reads service_name from Hydra client metadata and emits it
// as the service_name claim; audit binds producer entries to that claim.
func (s *SyncClientHelpersTestSuite) TestBuildClientHydraPayload_CarriesServiceName() {
	cl := &models.Client{ClientID: "service-identity", ServiceAccountID: "sa-1", Type: "internal"}

	payload := buildClientHydraPayload(cl, "profile-1", "service_identity", nil)
	metadata, ok := payload["metadata"].(map[string]any)
	s.Require().True(ok)
	s.Equal("service_identity", metadata["service_name"])
}

func (s *SyncClientHelpersTestSuite) TestBuildClientHydraPayload_OmitsEmptyServiceName() {
	cl := &models.Client{ClientID: "spa", Type: "public"}

	payload := buildClientHydraPayload(cl, "", "", nil)
	metadata, ok := payload["metadata"].(map[string]any)
	s.Require().True(ok)
	_, has := metadata["service_name"]
	s.False(has, "non-service clients carry no service_name")
}
