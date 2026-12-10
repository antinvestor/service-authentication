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
	"time"

	tenancyv1 "buf.build/gen/go/antinvestor/tenancy/protocolbuffers/go/tenancy/v1"
	hydraclientgo "github.com/ory/hydra-client-go/v25"

	aconfig "github.com/antinvestor/service-authentication/apps/default/config"
	"github.com/antinvestor/service-authentication/apps/default/service/branding"
)

// payloadBrand is the template key of the sign-in page branding.
const payloadBrand = "brand"

// partitionGetterFunc adapts AuthServer.getPartition to branding.PartitionGetter.
type partitionGetterFunc func(ctx context.Context, partitionID string) (*tenancyv1.PartitionObject, error)

func (f partitionGetterFunc) GetPartition(ctx context.Context, partitionID string) (*tenancyv1.PartitionObject, error) {
	return f(ctx, partitionID)
}

// setupBranding wires the partition branding resolver (tenancy, cached in
// the shared cache).
func (h *AuthServer) setupBranding(cfg *aconfig.AuthenticationConfig) {
	var getter branding.PartitionGetter
	if h.partitionCli != nil {
		getter = partitionGetterFunc(h.getPartition)
	}
	h.brandResolver = branding.NewResolver(getter, h.rawSharedCache(),
		time.Duration(cfg.AuthBrandCacheSeconds)*time.Second)
}

// defaultBranding is the platform's branding from configuration.
func defaultBranding(cfg *aconfig.AuthenticationConfig) branding.Branding {
	if cfg == nil {
		return branding.Branding{}
	}
	return branding.Branding{
		Name: cfg.AuthBrandName, LogoURL: cfg.FedCMDefaultIconURL, Primary: cfg.AuthBrandPrimary,
		WebsiteURL: cfg.AuthBrandWebsiteURL, PrivacyURL: cfg.FedCMDefaultPrivacyURL,
		TermsURL: cfg.FedCMDefaultToSURL, SupportEmail: cfg.AuthBrandSupportEmail,
	}.Clean()
}

// clientBranding is what the OAuth client itself says about the product.
func clientBranding(cli *hydraclientgo.OAuth2Client) branding.Branding {
	if cli == nil {
		return branding.Branding{}
	}
	return branding.Branding{
		Name: cli.GetClientName(), LogoURL: cli.GetLogoUri(), WebsiteURL: cli.GetClientUri(),
		PrivacyURL: cli.GetPolicyUri(), TermsURL: cli.GetTosUri(),
	}.Clean()
}

// signInBranding is the branding of a sign-in page for partitionID: the
// partition's own, then the OAuth client's (cli may be nil), then the
// platform defaults. It never fails the page.
func (h *AuthServer) signInBranding(ctx context.Context, partitionID string, cli *hydraclientgo.OAuth2Client) branding.Branding {
	return h.brandResolver.Partition(ctx, partitionID).
		Merge(clientBranding(cli)).
		Merge(defaultBranding(h.config))
}
