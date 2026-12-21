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

package handlers

import (
	"context"
	"errors"
	"testing"

	tenancyv1 "buf.build/gen/go/antinvestor/tenancy/protocolbuffers/go/tenancy/v1"
	hydraclientgo "github.com/ory/hydra-client-go/v25"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/structpb"

	"github.com/antinvestor/service-authentication/apps/default/config"
	"github.com/antinvestor/service-authentication/apps/default/service/branding"
)

func stawiBrand() branding.Branding {
	return branding.Branding{
		Name: "Stawi CV", LogoURL: "https://stawicv.com/images/leaf-mark.svg", Primary: "#0f8534",
		WebsiteURL: "https://stawicv.com/", PrivacyURL: "https://stawicv.com/privacy/",
		TermsURL: "https://stawicv.com/terms/", SupportEmail: "hello@stawicv.com",
	}
}

func TestLoginPageShowsPartitionBranding(t *testing.T) {
	payload := baseLoginPayload()
	addBrandPayload(payload, stawiBrand())
	html := renderLoginPage(t, payload)

	require.Contains(t, html, `<title>Sign In | Stawi CV</title>`)
	require.Contains(t, html, `src="https://stawicv.com/images/leaf-mark.svg" alt=""`, "the name follows the logo; it is not read twice")
	require.Contains(t, html, `data-brand-name>Stawi CV</p>`)
	require.Contains(t, html, `href="https://stawicv.com/" rel="noopener" data-brand-back`)
	require.Contains(t, html, "Back to Stawi CV")
	require.Contains(t, html, `href="https://stawicv.com/terms/"`)
	require.Contains(t, html, `href="https://stawicv.com/privacy/"`)
	require.Contains(t, html, `mailto:hello@stawicv.com`)
	require.Contains(t, html, "You are signing in to <strong>Stawi CV</strong>")
	require.Contains(t, html, "--auth-primary: #0f8534")
	require.NotContains(t, html, "-mix(", "plain colours for older phone browsers")
	require.Contains(t, html, "--auth-focus-ring: 0 0 0 3px rgba(15, 133, 52, 0.35)")
	require.NotContains(t, html, "ZgotmplZ", "every theme value survives the template's CSS filter")
	require.Contains(t, html, "opens in a new tab")
}

func TestLoginPageWithoutBrandingFallsBackToStawi(t *testing.T) {
	html := renderLoginPage(t, baseLoginPayload())

	require.Contains(t, html, `<title>Sign In | Stawi</title>`)
	require.Contains(t, html, `class="auth-brand-icon"`)
	require.Contains(t, html, `src="/static/favicon.svg?v=2.1.0"`)
	require.NotContains(t, html, "data-brand-back")
	require.NotContains(t, html, "data-brand-logo")
	require.NotContains(t, html, "data-brand-terms")
	require.NotContains(t, html, "--auth-primary: #")
	require.Contains(t, html, "mailto:info@stawi.org")
}

func TestLoginPageBrandingIsEscaped(t *testing.T) {
	payload := baseLoginPayload()
	addBrandPayload(payload, branding.Branding{Name: `<script>alert(1)</script>`, Primary: `red;}</style><script>x</script>`})
	html := renderLoginPage(t, payload)
	require.NotContains(t, html, "<script>alert(1)</script>")
	require.NotContains(t, html, "</style><script>x</script>")
}

type stubPartitions struct {
	p   *tenancyv1.PartitionObject
	err error
}

func (s stubPartitions) GetPartition(context.Context, string) (*tenancyv1.PartitionObject, error) {
	return s.p, s.err
}

func TestSignInBrandingOrder(t *testing.T) {
	props, err := structpb.NewStruct(map[string]any{
		branding.PropName: "Stawi CV", branding.PropWebsiteURL: "https://stawicv.com/",
	})
	require.NoError(t, err)
	cfg := &config.AuthenticationConfig{
		AuthBrandName: "Stawi", FedCMDefaultToSURL: "https://stawi.org/terms/", FedCMDefaultIconURL: "https://stawi.org/icon.png",
	}
	client := &hydraclientgo.OAuth2Client{}
	client.SetClientName("Stawi Opportunities Web")
	client.SetPolicyUri("https://stawi.org/privacy/")
	client.SetLogoUri("http://insecure.example/logo.png")

	t.Run("partition, then client, then platform", func(t *testing.T) {
		h := &AuthServer{config: cfg, brandResolver: branding.NewResolver(
			stubPartitions{p: &tenancyv1.PartitionObject{Name: "Stawi Opportunities", Properties: props}}, nil, 0)}
		got := h.signInBranding(t.Context(), "p1", client)
		require.Equal(t, "Stawi CV", got.Name)
		require.Equal(t, "https://stawicv.com/", got.WebsiteURL)
		require.Equal(t, "https://stawi.org/privacy/", got.PrivacyURL, "from the OAuth client")
		require.Equal(t, "https://stawi.org/terms/", got.TermsURL, "platform default")
		require.Equal(t, "https://stawi.org/icon.png", got.LogoURL, "the client's http logo is dropped")
	})
	t.Run("tenancy fails: the client's name, never an error", func(t *testing.T) {
		h := &AuthServer{config: cfg, brandResolver: branding.NewResolver(stubPartitions{err: errors.New("down")}, nil, 0)}
		got := h.signInBranding(t.Context(), "p1", client)
		require.Equal(t, "Stawi Opportunities Web", got.Name)
	})
	t.Run("no partition, no client: platform", func(t *testing.T) {
		h := &AuthServer{config: cfg}
		require.Equal(t, "Stawi", h.signInBranding(t.Context(), "", nil).Name)
	})
}
