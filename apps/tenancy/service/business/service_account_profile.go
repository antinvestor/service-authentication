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
	"context"
	"errors"
	"fmt"
	"strings"

	"buf.build/gen/go/antinvestor/profile/connectrpc/go/v2/profile/v1/profilev1connect"
	profilev1 "buf.build/gen/go/antinvestor/profile/protocolbuffers/go/profile/v1"
	"connectrpc.com/connect/v2"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/authz"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/models"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/repository"
	"github.com/pitabwire/frame/v3/security"
	"github.com/pitabwire/util"
)

// ErrProfileNotFound reports that the profile service has no such profile.
var ErrProfileNotFound = errors.New("profile not found")

// Service-account profile binding failures. A service account's profile_id
// becomes the JWT subject and the Keto subject of every token it mints, so a
// binding to anything other than the tenant's own bot profile lets the
// account act as that profile.
//
// The caller only ever sees ErrServiceAccountProfileRefused: telling a tenant
// that a profile does not exist, is not a bot, or belongs to another tenant
// would let it probe profiles across tenants. The specific reason is logged
// and kept as the error's cause for server-side callers.
var (
	ErrServiceAccountProfileRefused = errors.New(
		"profile_id must be a bot profile that this tenant may bind to a service account")
	ErrServiceAccountProfileNotBot           = errors.New("service account profile must be a bot profile")
	ErrServiceAccountProfileMissing          = errors.New("service account profile does not exist")
	ErrServiceAccountProfileForeignTenant    = errors.New("service account profile belongs to another tenant")
	ErrServiceAccountProfileCheckUnavailable = errors.New("service account profile verification unavailable")
)

// refuseServiceAccountProfile logs why a binding was refused and returns the
// one error a caller sees, whatever the reason.
func refuseServiceAccountProfile(ctx context.Context, tenantID, profileID string, reason error) error {
	util.Log(ctx).WithError(reason).WithFields(map[string]any{
		"tenant_id":  tenantID,
		"profile_id": profileID,
	}).Warn("service account profile binding refused")
	return connect.NewError(connect.CodeInvalidArgument, ErrServiceAccountProfileRefused.Error()).
		WithCause(fmt.Errorf("%w: %w", ErrServiceAccountProfileRefused, reason))
}

// ErrInternalServiceAccountOutsideRoot rejects an internal service account
// outside the platform root tenant. The internal role skips tenancy filters
// and lets the caller switch tenant/partition through request headers
// (Frame EnrichTenancyClaims), so only platform accounts may hold it.
var ErrInternalServiceAccountOutsideRoot = errors.New(
	"internal service accounts are reserved for the platform root tenant; use type external")

// ServiceAccountTypeInternal is the service-account type that maps to the
// internal role at token issuance.
const ServiceAccountTypeInternal = "internal"

func verifyServiceAccountType(tenantID, serviceAccountType string) error {
	if serviceAccountType == ServiceAccountTypeInternal && tenantID != authz.RootTenantID {
		return connectError(connect.CodePermissionDenied, ErrInternalServiceAccountOutsideRoot)
	}
	return nil
}

// PlatformServiceProfiles maps service account client_id values (as used in
// the tenancy migrations) to the static profile IDs created by the profile
// service's bootstrap migration (20260331_bootstrap_profiles.sql).
//
// This eliminates the need to call the profile service API at sync time.
// When adding a new service, add its mapping here and in both migrations.
// Every value must also be in authz.PlatformBotProfileIDs, the list that
// reserves platform bots for the root tenant (a test enforces this).
var PlatformServiceProfiles = map[string]string{
	"service-authentication": "d75qclkpf2t1uum8ij40",
	"service-profile":        "d75qclkpf2t1uum8ij4g",
	"service-tenancy":        "d75qclkpf2t1uum8ij50",
	"service-notification":   "d75qclkpf2t1uum8ij5g",
	"service-device":         "d75qclkpf2t1uum8ij60",
	"service-settings":       "d75qclkpf2t1uum8ij6g",
	"service-payment":        "d75qclkpf2t1uum8ij70",
	"service-payment-jenga":  "d75qclkpf2t1uum8ij7g",
	"service-ledger":         "d75qclkpf2t1uum8ij80",
	"service-billing":        "d75qclkpf2t1uum8ij8g",
	"service-files":          "d75qclkpf2t1uum8ij90",
	"service-chat-drone":     "d75qclkpf2t1uum8ij9g",
	"service-chat-gateway":   "d75qclkpf2t1uum8ija0",
	"trustage":               "d75qclkpf2t1uum8ijbg",
	"service-notification-integration-africastalking": "d75qclkpf2t1uum8ijc0",
	"service-notification-integration-emailsmtp":      "d75qclkpf2t1uum8ijcg",
	"service-notification-integration-whatsapp":       "daenc7kpf2t8pa1q04hg",
}

// ProfileTypeLookup resolves a profile's type from the profile service.
// It returns ErrProfileNotFound when the profile does not exist.
type ProfileTypeLookup interface {
	ProfileType(ctx context.Context, profileID string) (profilev1.ProfileType, error)
}

type profileServiceTypeLookup struct {
	cli profilev1connect.ProfileServiceClient
}

// NewProfileServiceTypeLookup adapts the profile service client. A nil client
// yields a nil lookup, which makes service-account creation fail closed.
func NewProfileServiceTypeLookup(cli profilev1connect.ProfileServiceClient) ProfileTypeLookup {
	if cli == nil {
		return nil
	}
	return &profileServiceTypeLookup{cli: cli}
}

func (l *profileServiceTypeLookup) ProfileType(ctx context.Context, profileID string) (profilev1.ProfileType, error) {
	resp, err := l.cli.GetById(ctx, &profilev1.GetByIdRequest{Id: profileID})
	if err != nil {
		if connect.CodeOf(err) == connect.CodeNotFound {
			return 0, ErrProfileNotFound
		}
		return 0, fmt.Errorf("get profile %s: %w", profileID, err)
	}
	profile := resp.GetData()
	if profile == nil || profile.GetId() == "" {
		return 0, ErrProfileNotFound
	}
	return profile.GetType(), nil
}

// serviceAccountProfileBinding verifies that profileID may be bound to a
// service account in tenantID: the profile must exist, be a BOT profile, and
// not already be bound (as a service account or an access record) in any
// other tenant. The profile service does not expose a profile's tenancy, so
// tenancy's own bindings are the ownership record.
type serviceAccountProfileBinding struct {
	profiles           ProfileTypeLookup
	serviceAccountRepo repository.ServiceAccountRepository
	accessRepo         repository.AccessRepository
}

func (v serviceAccountProfileBinding) verify(ctx context.Context, tenantID, profileID string) error {
	profileID = strings.TrimSpace(profileID)
	if v.profiles == nil {
		return connectError(connect.CodeUnavailable, ErrServiceAccountProfileCheckUnavailable)
	}

	profileType, err := v.profiles.ProfileType(ctx, profileID)
	if err != nil {
		if errors.Is(err, ErrProfileNotFound) {
			return refuseServiceAccountProfile(ctx, tenantID, profileID, ErrServiceAccountProfileMissing)
		}
		return connectError(connect.CodeUnavailable, fmt.Errorf("%w: %w", ErrServiceAccountProfileCheckUnavailable, err))
	}
	if profileType != profilev1.ProfileType_BOT {
		return refuseServiceAccountProfile(ctx, tenantID, profileID, ErrServiceAccountProfileNotBot)
	}

	owner, err := v.foreignOwner(ctx, tenantID, profileID)
	if err != nil {
		return err
	}
	if owner != "" {
		return refuseServiceAccountProfile(ctx, tenantID, profileID,
			fmt.Errorf("%w: %s", ErrServiceAccountProfileForeignTenant, owner))
	}
	return nil
}

// foreignOwner names what makes profileID belong to a tenant other than
// tenantID, or returns "" when tenantID may bind it. Platform bootstrap bots
// belong to the root tenant: no other tenant may bind them, and root binds
// them whatever another tenant holds (it reclaims the binding; the audit
// reports the squatting account and the token hook refuses it).
func (v serviceAccountProfileBinding) foreignOwner(ctx context.Context, tenantID, profileID string) (string, error) {
	if authz.IsPlatformBotProfile(profileID) {
		if tenantID == authz.RootTenantID {
			return "", nil
		}
		return "platform bot", nil
	}

	// Bindings in other tenants are invisible under the caller's tenancy
	// scope; the ownership check must see all of them.
	unscoped := security.SkipTenancyChecksOnClaims(ctx)

	accounts, err := v.serviceAccountRepo.ListByProfileID(unscoped, profileID)
	if err != nil {
		return "", fmt.Errorf("list service accounts for profile: %w", err)
	}
	if foreignServiceAccountTenant(accounts, tenantID) {
		return "service account in another tenant", nil
	}

	if v.accessRepo == nil {
		return "", nil
	}
	accesses, err := v.accessRepo.ListByProfileID(unscoped, profileID)
	if err != nil {
		return "", fmt.Errorf("list accesses for profile: %w", err)
	}
	for _, access := range accesses {
		if access.TenantID != tenantID {
			return "access in another tenant", nil
		}
	}
	return "", nil
}

func connectError(code connect.Code, err error) error {
	return connect.NewError(code, err.Error()).WithCause(err)
}

func foreignServiceAccountTenant(accounts []*models.ServiceAccount, tenantID string) bool {
	for _, account := range accounts {
		if account.TenantID != tenantID {
			return true
		}
	}
	return false
}
