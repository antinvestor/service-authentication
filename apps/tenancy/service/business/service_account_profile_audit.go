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
	"sort"
	"strings"

	profilev1 "buf.build/gen/go/antinvestor/profile/protocolbuffers/go/profile/v1"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/models"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/repository"
	"github.com/pitabwire/frame/v3/security"
	"github.com/pitabwire/util"
)

// Reasons a service account's profile binding is unsafe or unverifiable.
const (
	ProfileFindingNotBot              = "profile_not_bot"
	ProfileFindingNotFound            = "profile_not_found"
	ProfileFindingSharedAcrossTenants = "profile_shared_across_tenants"
	ProfileFindingLookupFailed        = "profile_lookup_failed"
	// The account is type internal outside the root tenant, so its tokens
	// carry the internal role and may switch tenancy via request headers.
	ProfileFindingInternalOutsideRoot = "internal_type_outside_root_tenant"
)

// ServiceAccountProfileFinding is one service account whose token subject is
// not a bot profile owned by its tenant, or whose type grants the internal
// role outside the platform root tenant.
type ServiceAccountProfileFinding struct {
	ServiceAccountID string `json:"service_account_id"`
	Name             string `json:"name"`
	ClientID         string `json:"client_id"`
	TenantID         string `json:"tenant_id"`
	PartitionID      string `json:"partition_id"`
	ProfileID        string `json:"profile_id"`
	ProfileType      string `json:"profile_type,omitempty"`
	Reason           string `json:"reason"`
	Detail           string `json:"detail,omitempty"`
}

// ServiceAccountProfileAudit summarises an audit run.
type ServiceAccountProfileAudit struct {
	Scanned  int                            `json:"scanned"`
	Findings []ServiceAccountProfileFinding `json:"findings"`
}

// AuditServiceAccountProfiles reports every service account whose profile is
// not a BOT profile, does not exist, or is shared with another tenant's
// service accounts. It only reads; operators fix findings by rebinding the
// account to a bot profile of its own tenant (or removing it).
func AuditServiceAccountProfiles(
	ctx context.Context,
	serviceAccountRepo repository.ServiceAccountRepository,
	profiles ProfileTypeLookup,
) (*ServiceAccountProfileAudit, error) {
	if profiles == nil {
		return nil, ErrServiceAccountProfileCheckUnavailable
	}
	ctx = security.SkipTenancyChecksOnClaims(ctx)

	accounts, err := serviceAccountRepo.ListAll(ctx)
	if err != nil {
		return nil, fmt.Errorf("list service accounts: %w", err)
	}

	tenantsByProfile := map[string]map[string]struct{}{}
	for _, account := range accounts {
		profileID := strings.TrimSpace(account.ProfileID)
		if tenantsByProfile[profileID] == nil {
			tenantsByProfile[profileID] = map[string]struct{}{}
		}
		tenantsByProfile[profileID][account.TenantID] = struct{}{}
	}

	audit := &ServiceAccountProfileAudit{Scanned: len(accounts), Findings: []ServiceAccountProfileFinding{}}
	typeCache := map[string]profileTypeResult{}
	for _, account := range accounts {
		if verifyServiceAccountType(account.TenantID, account.Type) != nil {
			audit.Findings = append(audit.Findings,
				newProfileFinding(account, ProfileFindingInternalOutsideRoot, "", ""))
		}
		profileID := strings.TrimSpace(account.ProfileID)
		if len(tenantsByProfile[profileID]) > 1 {
			audit.Findings = append(audit.Findings,
				newProfileFinding(account, ProfileFindingSharedAcrossTenants, "", sortedKeys(tenantsByProfile[profileID])))
		}

		result, cached := typeCache[profileID]
		if !cached {
			result.profileType, result.err = profiles.ProfileType(ctx, profileID)
			typeCache[profileID] = result
		}
		switch {
		case errors.Is(result.err, ErrProfileNotFound):
			audit.Findings = append(audit.Findings, newProfileFinding(account, ProfileFindingNotFound, "", ""))
		case result.err != nil:
			audit.Findings = append(audit.Findings,
				newProfileFinding(account, ProfileFindingLookupFailed, "", result.err.Error()))
		case result.profileType != profilev1.ProfileType_BOT:
			audit.Findings = append(audit.Findings,
				newProfileFinding(account, ProfileFindingNotBot, result.profileType.String(), ""))
		}
	}

	log := util.Log(ctx)
	for _, finding := range audit.Findings {
		log.WithFields(map[string]any{
			"service_account_id": finding.ServiceAccountID,
			"client_id":          finding.ClientID,
			"tenant_id":          finding.TenantID,
			"partition_id":       finding.PartitionID,
			"profile_id":         finding.ProfileID,
			"profile_type":       finding.ProfileType,
			"reason":             finding.Reason,
			"detail":             finding.Detail,
		}).Error("service account is not bound to a bot profile of its tenant")
	}
	log.WithFields(map[string]any{
		"scanned":  audit.Scanned,
		"findings": len(audit.Findings),
	}).Info("service account profile audit completed")
	return audit, nil
}

type profileTypeResult struct {
	profileType profilev1.ProfileType
	err         error
}

func newProfileFinding(account *models.ServiceAccount, reason, profileType, detail string) ServiceAccountProfileFinding {
	return ServiceAccountProfileFinding{
		ServiceAccountID: account.GetID(),
		Name:             account.Name,
		ClientID:         account.ClientID,
		TenantID:         account.TenantID,
		PartitionID:      account.PartitionID,
		ProfileID:        account.ProfileID,
		ProfileType:      profileType,
		Reason:           reason,
		Detail:           detail,
	}
}

func sortedKeys(set map[string]struct{}) string {
	keys := make([]string, 0, len(set))
	for key := range set {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return "tenants=" + strings.Join(keys, ",")
}
