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

	"buf.build/gen/go/antinvestor/profile/connectrpc/go/v2/profile/v1/profilev1connect"
	profilev1 "buf.build/gen/go/antinvestor/profile/protocolbuffers/go/profile/v1"
	"connectrpc.com/connect/v2"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/authz"
	"github.com/stretchr/testify/require"
)

// profileByID stands in for the profile service at the token-hook boundary.
type profileByID struct {
	profilev1connect.ProfileServiceClient
	profiles map[string]profilev1.ProfileType
	err      error
	calls    int
}

func (p *profileByID) GetById(_ context.Context, req *profilev1.GetByIdRequest) (*profilev1.GetByIdResponse, error) {
	p.calls++
	if p.err != nil {
		return nil, p.err
	}
	profileType, ok := p.profiles[req.GetId()]
	if !ok {
		return nil, connect.NewError(connect.CodeNotFound, "no profile")
	}
	return &profilev1.GetByIdResponse{Data: &profilev1.ProfileObject{Id: req.GetId(), Type: profileType}}, nil
}

func TestVerifyServiceAccountProfile(t *testing.T) {
	const tenantID = "d0tenant000000000000"
	platformBot := authz.PlatformBotProfileIDs()[0]
	directory := map[string]profilev1.ProfileType{
		platformBot:           profilev1.ProfileType_BOT,
		"bot-profile":         profilev1.ProfileType_BOT,
		"person-profile":      profilev1.ProfileType_PERSON,
		"institution-profile": profilev1.ProfileType_INSTITUTION,
	}

	testCases := []struct {
		name           string
		tenantID       string
		profileID      string
		lookupErr      error
		nilClient      bool
		accountType    string
		wantErr        bool
		wantDefinitive bool
		wantLookups    int
	}{
		{name: "tenant bot profile is accepted", tenantID: tenantID, profileID: "bot-profile", wantLookups: 1},
		{
			name: "person profile is rejected", tenantID: tenantID, profileID: "person-profile",
			wantErr: true, wantDefinitive: true, wantLookups: 1,
		},
		{
			name: "institution profile is rejected", tenantID: tenantID, profileID: "institution-profile",
			wantErr: true, wantDefinitive: true, wantLookups: 1,
		},
		{
			name: "missing profile is rejected", tenantID: tenantID, profileID: "ghost-profile",
			wantErr: true, wantDefinitive: true, wantLookups: 1,
		},
		{
			name: "profile service outage is retryable", tenantID: tenantID, profileID: "bot-profile",
			lookupErr: connect.NewError(connect.CodeUnavailable, "down"),
			wantErr:   true, wantLookups: 1,
		},
		{
			name: "proxy 404 from the profile service is retryable", tenantID: tenantID, profileID: "bot-profile",
			lookupErr: connect.NewError(connect.CodeUnimplemented, "404 Not Found"),
			wantErr:   true, wantLookups: 1,
		},
		{
			name: "outage for a profile id containing 404 is retryable", tenantID: tenantID, profileID: "bot404profile",
			lookupErr: connect.NewError(connect.CodeUnavailable, "does not exist upstream"),
			wantErr:   true, wantLookups: 1,
		},
		{
			name: "missing profile client fails closed", tenantID: tenantID, profileID: "bot-profile",
			nilClient: true, wantErr: true,
		},
		{
			name: "root tenant platform account skips the lookup", tenantID: authz.RootTenantID,
			profileID: "person-profile", nilClient: true, accountType: SATypeInternal,
		},
		{
			name: "platform bot bound outside the root tenant is refused", tenantID: tenantID,
			profileID: platformBot, wantErr: true, wantDefinitive: true,
		},
		{
			name: "root tenant binds its platform bot", tenantID: authz.RootTenantID,
			profileID: platformBot, accountType: SATypeInternal,
		},
		{
			name: "internal account outside the root tenant is refused", tenantID: tenantID,
			profileID: "bot-profile", accountType: SATypeInternal, wantErr: true, wantDefinitive: true,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			fake := &profileByID{profiles: directory, err: tc.lookupErr}
			var cli profilev1connect.ProfileServiceClient = fake
			if tc.nilClient {
				cli = nil
			}
			accountType := tc.accountType
			if accountType == "" {
				accountType = SATypeExternal
			}
			sa := &serviceAccountAuthContext{
				ClientID: "client", TenantID: tc.tenantID, PartitionID: "partition",
				ProfileID: tc.profileID, Type: accountType,
			}

			err := verifyServiceAccountProfile(context.Background(), cli, sa)

			require.Equal(t, tc.wantLookups, fake.calls)
			if !tc.wantErr {
				require.NoError(t, err)
				return
			}
			require.Error(t, err)
			require.Equal(t, tc.wantDefinitive, isDefinitiveServiceAccountMiss(err),
				"definitive misses are denied with 403; others are retryable 503s")
			require.Equal(t, tc.wantDefinitive,
				errors.Is(err, errServiceAccountProfileRejected) || errors.Is(err, errServiceAccountTypeRejected))
		})
	}
}

// Root platform accounts skip the profile lookup and keep the long cache
// lifetime; a tenant account's cached verdict expires sooner, so a profile
// that is deleted or retyped stops minting within that window.
func TestServiceAccountClaimsCacheTTL(t *testing.T) {
	root := &serviceAccountAuthContext{TenantID: authz.RootTenantID}
	tenant := &serviceAccountAuthContext{TenantID: "d0tenant000000000000"}
	require.Equal(t, saClaimsCacheTTL, serviceAccountClaimsCacheTTL(root))
	require.Equal(t, saVerifiedClaimsCacheTTL, serviceAccountClaimsCacheTTL(tenant))
	require.Less(t, saVerifiedClaimsCacheTTL, saClaimsCacheTTL)
}
