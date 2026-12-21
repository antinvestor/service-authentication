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
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/antinvestor/service-authentication/apps/default/service/branding"
	"github.com/antinvestor/service-authentication/apps/default/tests"
	"github.com/pitabwire/frame/v3/data"
	"github.com/pitabwire/frame/v3/frametests/definition"
	"github.com/pitabwire/util"
	"github.com/stretchr/testify/require"
	"github.com/stretchr/testify/suite"
)

// LoginBrandingTestSuite renders the real login page for an OAuth client
// whose partition carries branding in tenancy.
type LoginBrandingTestSuite struct {
	tests.BaseTestSuite
}

func TestLoginBrandingTestSuite(t *testing.T) {
	suite.Run(t, new(LoginBrandingTestSuite))
}

// loginPageFor opens a login challenge for a client of a partition with
// props and returns the login page HTML.
func (s *LoginBrandingTestSuite) loginPageFor(t *testing.T, dep *definition.DependencyOption, props data.JSONMap) string {
	ctx, authServer, _ := s.CreateService(t, dep)
	srv := httptest.NewServer(authServer.SetupRouterV1(ctx))
	t.Cleanup(srv.Close)

	oc := tests.NewOAuth2TestClient(authServer)
	oc.SetTestingT(t)
	oc.SetAuthServiceURL(s.ServerUrl())
	opCtx, cancel := context.WithTimeout(ctx, HandlerOperationTimeout)
	defer cancel()
	client, err := oc.CreateOAuth2ClientWithProperties(opCtx, "brand-"+util.RandomAlphaNumericString(6), props)
	require.NoError(t, err)
	oc.SetAuthServiceURL(srv.URL)
	loginRedirect, err := oc.InitiateLoginFlow(opCtx, client)
	require.NoError(t, err)
	u, err := url.Parse(loginRedirect)
	require.NoError(t, err)

	req, err := http.NewRequestWithContext(opCtx, http.MethodGet, srv.URL+u.RequestURI(), nil)
	require.NoError(t, err)
	resp, err := oc.Client.Do(req)
	require.NoError(t, err)
	defer util.CloseAndLogOnError(opCtx, resp.Body)
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(body))
	return string(body)
}

func (s *LoginBrandingTestSuite) TestLoginPageShowsThePartitionsBranding() {
	s.WithTestDependancies(s.T(), func(t *testing.T, dep *definition.DependencyOption) {
		html := s.loginPageFor(t, dep, data.JSONMap{
			branding.PropName:       "Stawi CV",
			branding.PropLogoURL:    "https://stawicv.com/images/leaf-mark.svg",
			branding.PropPrimary:    "#0f8534",
			branding.PropWebsiteURL: "https://stawicv.com/",
			branding.PropPrivacyURL: "https://stawicv.com/privacy/",
			branding.PropTermsURL:   "https://stawicv.com/terms/",
		})
		require.Contains(t, html, "<title>Sign In | Stawi CV</title>")
		require.Contains(t, html, `src="https://stawicv.com/images/leaf-mark.svg"`)
		require.Contains(t, html, "Back to Stawi CV")
		require.Contains(t, html, `href="https://stawicv.com/terms/"`)
		require.Contains(t, html, `href="https://stawicv.com/privacy/"`)
		require.Contains(t, html, "--auth-primary: #0f8534")
	})
}

func (s *LoginBrandingTestSuite) TestLoginPageWithoutPartitionBrandingUsesStawiDefaults() {
	s.WithTestDependancies(s.T(), func(t *testing.T, dep *definition.DependencyOption) {
		html := s.loginPageFor(t, dep, nil)
		require.Contains(t, html, "You are signing in to <strong>brand-")
		require.Contains(t, html, `src="https://stawi.org/images/logo.png"`)
		require.Contains(t, html, "Back to brand-")
		require.Contains(t, html, "--auth-primary: #0f8534")
		require.Contains(t, html, `href="https://stawi.org/legal/terms/"`)
		require.Contains(t, html, `href="https://stawi.org/legal/privacy/"`)
		require.Contains(t, html, "mailto:info@stawi.org")
	})
}
