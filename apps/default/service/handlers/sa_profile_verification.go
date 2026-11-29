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
	"fmt"
	"time"

	"buf.build/gen/go/antinvestor/profile/connectrpc/go/v2/profile/v1/profilev1connect"
	profilev1 "buf.build/gen/go/antinvestor/profile/protocolbuffers/go/profile/v1"
	"connectrpc.com/connect/v2"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/authz"
)

// errServiceAccountProfileRejected marks a service account whose profile is
// not a BOT profile. It is a definitive miss: the account must be rebound
// before it can mint tokens again.
var errServiceAccountProfileRejected = errors.New("service account profile is not a bot profile")

// errServiceAccountTypeRejected marks an internal service account outside the
// platform root tenant. The internal role skips tenancy filters and lets the
// caller switch tenant/partition through request headers, so a tenant-held
// internal account could act in any tenant. Such tokens are refused rather
// than downgraded to external: a silent downgrade would hide the
// misconfiguration and mint a token the account's grants were not designed
// for. Tenancy refuses to create or update such accounts.
var errServiceAccountTypeRejected = errors.New("internal service accounts are reserved for the platform root tenant")

// errServiceAccountProfileUnverified marks a lookup that could not answer.
// It is always retryable, whatever the wrapped transport error says.
var errServiceAccountProfileUnverified = errors.New("service account profile could not be verified")

// verifyServiceAccountProfile is the token-time guard behind tenancy's
// creation-time checks. Outside the root tenant it refuses internal accounts
// (errServiceAccountTypeRejected) and platform bootstrap bots, then verifies
// the profile. A service-account token carries profile_id as its
// subject, so a binding to a person profile would let the account act as
// that person in every service that authorises by subject.
//
// Root-tenant accounts are platform-managed (seeded service bots and
// accounts only root owners can create) and skip the lookup: the
// authentication service's own profile client mints its token through this
// hook, and platform bots mint tokens while the profile service itself may
// still be starting.
//
// The result is cached with the service account context, so the profile
// service is consulted at most once per account per cache lifetime.
func verifyServiceAccountProfile(
	ctx context.Context,
	profileCli profilev1connect.ProfileServiceClient,
	sa *serviceAccountAuthContext,
) error {
	if sa == nil {
		return errors.New("service account context is required")
	}
	if sa.TenantID == authz.RootTenantID {
		return nil
	}
	if sa.Type == SATypeInternal {
		return fmt.Errorf("%w: tenant %s", errServiceAccountTypeRejected, sa.TenantID)
	}
	// Platform bootstrap bots belong to the root tenant. A tenant account
	// bound to one (claimed before tenancy reserved them) would mint tokens
	// whose subject carries the platform bot's grants.
	if authz.IsPlatformBotProfile(sa.ProfileID) {
		return fmt.Errorf("%w: profile %s is a platform bot owned by the root tenant",
			errServiceAccountProfileRejected, sa.ProfileID)
	}
	if profileCli == nil {
		return fmt.Errorf("%w: profile service client not configured", errServiceAccountProfileUnverified)
	}

	resp, err := profileCli.GetById(ctx, &profilev1.GetByIdRequest{Id: sa.ProfileID})
	if err != nil {
		if connect.CodeOf(err) == connect.CodeNotFound {
			return fmt.Errorf("%w: profile %s does not exist", errServiceAccountProfileRejected, sa.ProfileID)
		}
		return fmt.Errorf("%w: profile %s: %w", errServiceAccountProfileUnverified, sa.ProfileID, err)
	}
	profile := resp.GetData()
	if profile == nil || profile.GetId() == "" {
		return fmt.Errorf("%w: profile %s does not exist", errServiceAccountProfileRejected, sa.ProfileID)
	}
	if profile.GetType() != profilev1.ProfileType_BOT {
		return fmt.Errorf("%w: profile %s is %s", errServiceAccountProfileRejected, sa.ProfileID, profile.GetType())
	}
	return nil
}

// serviceAccountClaimsCacheTTL is how long a verified service account stays
// cached. A tenant account's verdict rests on a profile lookup, so it
// expires sooner: a profile deleted or retyped after verification stops
// minting within saVerifiedClaimsCacheTTL. Root platform accounts skip the
// lookup and keep the longer lifetime.
func serviceAccountClaimsCacheTTL(sa *serviceAccountAuthContext) time.Duration {
	if sa != nil && sa.TenantID == authz.RootTenantID {
		return saClaimsCacheTTL
	}
	return saVerifiedClaimsCacheTTL
}
