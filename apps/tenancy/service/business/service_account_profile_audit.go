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
	"math"
	"slices"
	"sort"
	"strings"

	profilev1 "buf.build/gen/go/antinvestor/profile/protocolbuffers/go/profile/v1"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/authz"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/models"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/repository"
	"github.com/pitabwire/frame/v3/data"
	fevents "github.com/pitabwire/frame/v3/events"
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
	// The account is outside the root tenant but bound to a platform
	// bootstrap bot, which belongs to root. The token hook refuses it.
	ProfileFindingPlatformBotOutsideRoot = "platform_bot_outside_root_tenant"
	// An OAuth client outside the root tenant can mint client_credentials
	// tokens but has no service account. Its token subject falls back to the
	// client id, which is no bot profile, so the token hook refuses it.
	ProfileFindingClientWithoutServiceAccount = "client_credentials_without_service_account"
)

// ServiceAccountProfileFinding is one service account (or client_credentials
// client) whose token subject is not a bot profile owned by its tenant, or
// whose type grants the internal role outside the platform root tenant.
type ServiceAccountProfileFinding struct {
	ServiceAccountID string `json:"service_account_id,omitempty"`
	Name             string `json:"name"`
	ClientID         string `json:"client_id"`
	TenantID         string `json:"tenant_id"`
	PartitionID      string `json:"partition_id"`
	ProfileID        string `json:"profile_id"`
	ProfileType      string `json:"profile_type,omitempty"`
	// State is the service account's state (common.v1.STATE).
	State  int32  `json:"state,omitempty"`
	Reason string `json:"reason"`
	Detail string `json:"detail,omitempty"`
}

// ServiceAccountProfileAudit summarises an audit run.
type ServiceAccountProfileAudit struct {
	Scanned        int                            `json:"scanned"`
	ScannedClients int                            `json:"scanned_clients"`
	Findings       []ServiceAccountProfileFinding `json:"findings"`
	// Ensured counts the missing bot profiles the run created or found
	// created; their profile_not_found findings are dropped.
	Ensured int `json:"ensured,omitempty"`
}

// LookupFailures counts findings whose profile could not be verified.
func (a *ServiceAccountProfileAudit) LookupFailures() int {
	count := 0
	for _, finding := range a.Findings {
		if finding.Reason == ProfileFindingLookupFailed {
			count++
		}
	}
	return count
}

// AuditServiceAccountProfiles reports every service account whose profile is
// not a BOT profile, does not exist, is shared with another tenant's service
// accounts, or is a platform bot held outside the root tenant; and every
// client_credentials client outside the root tenant that has no service
// account (the token hook refuses all of these). It only reads; operators fix
// findings by rebinding the account to a bot profile of its own tenant, or by
// giving the client a service account (or removing it).
//
// Each distinct profile is looked up once; the profile client's own timeout
// bounds every lookup. A cancelled ctx stops the lookups, and the ones not
// made are reported as profile_lookup_failed.
func AuditServiceAccountProfiles(
	ctx context.Context,
	serviceAccountRepo repository.ServiceAccountRepository,
	clientRepo repository.ClientRepository,
	profiles ProfileTypeLookup,
) (*ServiceAccountProfileAudit, error) {
	audit, err := auditServiceAccountProfiles(ctx, serviceAccountRepo, clientRepo, profiles)
	if err != nil {
		return nil, err
	}
	logServiceAccountProfileAudit(ctx, audit)
	return audit, nil
}

func auditServiceAccountProfiles(
	ctx context.Context,
	serviceAccountRepo repository.ServiceAccountRepository,
	clientRepo repository.ClientRepository,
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
	// Read every record before the profile lookups, which may run until the
	// caller's deadline.
	var clientFindings []ServiceAccountProfileFinding
	scannedClients := 0
	if clientRepo != nil {
		clientFindings, scannedClients, err = auditClientCredentialsClients(ctx, clientRepo, accounts)
		if err != nil {
			return nil, err
		}
	}
	profileTypes := lookupProfileTypes(ctx, profiles, tenantsByProfile)

	audit := &ServiceAccountProfileAudit{
		Scanned:        len(accounts),
		ScannedClients: scannedClients,
		Findings:       []ServiceAccountProfileFinding{},
	}
	for _, account := range accounts {
		if verifyServiceAccountType(account.TenantID, account.Type) != nil {
			audit.Findings = append(audit.Findings,
				newProfileFinding(account, ProfileFindingInternalOutsideRoot, "", ""))
		}
		profileID := strings.TrimSpace(account.ProfileID)
		if account.TenantID != authz.RootTenantID && authz.IsPlatformBotProfile(profileID) {
			audit.Findings = append(audit.Findings,
				newProfileFinding(account, ProfileFindingPlatformBotOutsideRoot, "", ""))
		}
		if len(tenantsByProfile[profileID]) > 1 {
			audit.Findings = append(audit.Findings,
				newProfileFinding(account, ProfileFindingSharedAcrossTenants, "", sortedKeys(tenantsByProfile[profileID])))
		}

		result := profileTypes[profileID]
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
	audit.Findings = append(audit.Findings, clientFindings...)
	return audit, nil
}

// logServiceAccountProfileAudit logs every finding at error level and the
// run's totals.
func logServiceAccountProfileAudit(ctx context.Context, audit *ServiceAccountProfileAudit) {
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
		"scanned":         audit.Scanned,
		"scanned_clients": audit.ScannedClients,
		"findings":        len(audit.Findings),
		"ensured":         audit.Ensured,
	}).Info("service account profile audit completed")
}

// auditClientCredentialsClients reports clients outside the root tenant that
// can use the client_credentials grant but have no service account. Hydra
// metadata for such a client carries no profile_id, so the token hook falls
// back to the client id as subject and refuses the token.
func auditClientCredentialsClients(
	ctx context.Context,
	clientRepo repository.ClientRepository,
	accounts []*models.ServiceAccount,
) ([]ServiceAccountProfileFinding, int, error) {
	linked := map[string]struct{}{}
	for _, account := range accounts {
		if account.ClientRef != "" {
			linked["ref:"+account.ClientRef] = struct{}{}
		}
		if account.ClientID != "" {
			linked["id:"+account.ClientID] = struct{}{}
		}
	}

	jobResult, err := clientRepo.Search(ctx, data.NewSearchQuery(data.WithSearchLimit(math.MaxInt32)))
	if err != nil {
		return nil, 0, fmt.Errorf("list clients: %w", err)
	}
	var findings []ServiceAccountProfileFinding
	scanned := 0
	for {
		result, ok := jobResult.ReadResult(ctx)
		if !ok {
			return findings, scanned, nil
		}
		if result.IsError() {
			return nil, scanned, fmt.Errorf("list clients: %w", result.Error())
		}
		for _, client := range result.Item() {
			scanned++
			if client.TenantID == authz.RootTenantID ||
				!slices.Contains(getStringSliceV2(client.GrantTypes, "types"), "client_credentials") {
				continue
			}
			_, byRef := linked["ref:"+client.GetID()]
			_, byID := linked["id:"+client.ClientID]
			if byRef || byID {
				continue
			}
			findings = append(findings, ServiceAccountProfileFinding{
				Name:        client.Name,
				ClientID:    client.ClientID,
				TenantID:    client.TenantID,
				PartitionID: client.PartitionID,
				ProfileID:   client.ClientID,
				Reason:      ProfileFindingClientWithoutServiceAccount,
				Detail:      "client_type=" + client.Type,
			})
		}
	}
}

// lookupProfileTypes resolves each distinct profile once.
func lookupProfileTypes(
	ctx context.Context,
	profiles ProfileTypeLookup,
	profileIDs map[string]map[string]struct{},
) map[string]profileTypeResult {
	results := make(map[string]profileTypeResult, len(profileIDs))
	for profileID := range profileIDs {
		var result profileTypeResult
		if err := ctx.Err(); err != nil {
			result.err = fmt.Errorf("audit cancelled: %w", err)
		} else {
			result.profileType, result.err = profiles.ProfileType(ctx, profileID)
		}
		results[profileID] = result
	}
	return results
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
		State:            account.State,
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

// EventKeyServiceAccountProfileAudit queues a service-account profile audit.
const EventKeyServiceAccountProfileAudit = "service_account.profile_audit.event"

// ServiceAccountProfileAuditEvent runs the audit off the request path: the
// client sync queues it after its re-queues, so a slow profile service never
// holds up Hydra/Keto reconciliation. It creates the bot profiles the audit
// finds missing (EnsureMissingBotProfiles), logs the remaining findings at
// error level and records them in tenancy.sa_profile_audit.findings.
type ServiceAccountProfileAuditEvent struct {
	serviceAccountRepo repository.ServiceAccountRepository
	clientRepo         repository.ClientRepository
	profiles           ProfileTypeLookup
	botProfiles        BotProfileEnsurer
}

// QueueServiceAccountProfileAudit queues one audit run on the events queue.
func QueueServiceAccountProfileAudit(ctx context.Context, eventsMan fevents.Manager) error {
	if err := eventsMan.Emit(ctx, EventKeyServiceAccountProfileAudit, data.JSONMap{}); err != nil {
		return fmt.Errorf("queue service account profile audit: %w", err)
	}
	return nil
}

// NewServiceAccountProfileAuditEventHandler builds the audit event. A nil
// botProfiles only reports missing bot profiles.
func NewServiceAccountProfileAuditEventHandler(
	serviceAccountRepo repository.ServiceAccountRepository,
	clientRepo repository.ClientRepository,
	profiles ProfileTypeLookup,
	botProfiles BotProfileEnsurer,
) *ServiceAccountProfileAuditEvent {
	return &ServiceAccountProfileAuditEvent{
		serviceAccountRepo: serviceAccountRepo,
		clientRepo:         clientRepo,
		profiles:           profiles,
		botProfiles:        botProfiles,
	}
}

func (e *ServiceAccountProfileAuditEvent) Name() string { return EventKeyServiceAccountProfileAudit }

func (e *ServiceAccountProfileAuditEvent) PayloadType() any {
	var payload map[string]any
	return &payload
}

func (e *ServiceAccountProfileAuditEvent) Validate(_ context.Context, payload any) error {
	if _, ok := payload.(*map[string]any); !ok {
		return fmt.Errorf("invalid payload type, expected *map[string]any got %T", payload)
	}
	return nil
}

// Execute runs one audit, ensures the missing bot profiles it finds, and
// records what remains. Without a profile client there is nothing to verify
// against, so the run is logged and dropped rather than retried.
func (e *ServiceAccountProfileAuditEvent) Execute(ctx context.Context, _ any) error {
	audit, err := auditServiceAccountProfiles(ctx, e.serviceAccountRepo, e.clientRepo, e.profiles)
	if errors.Is(err, ErrServiceAccountProfileCheckUnavailable) {
		util.Log(ctx).WithError(err).Warn("service account profile audit skipped")
		return nil
	}
	if err != nil {
		return fmt.Errorf("service account profile audit: %w", err)
	}
	EnsureMissingBotProfiles(ctx, audit, e.botProfiles)
	logServiceAccountProfileAudit(ctx, audit)
	recordServiceAccountProfileAuditFindings(ctx, audit)
	return nil
}
