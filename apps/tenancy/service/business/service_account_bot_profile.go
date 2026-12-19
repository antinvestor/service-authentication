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
	"regexp"
	"strings"

	commonv1 "buf.build/gen/go/antinvestor/common/protocolbuffers/go/common/v1"
	"buf.build/gen/go/antinvestor/profile/connectrpc/go/v2/profile/v1/profilev1connect"
	profilev1 "buf.build/gen/go/antinvestor/profile/protocolbuffers/go/profile/v1"
	"connectrpc.com/connect/v2"

	"github.com/antinvestor/service-authentication/apps/tenancy/service/authz"
	"github.com/pitabwire/frame/v3/telemetry"
	"github.com/pitabwire/util"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
)

// BotProfileEnsurer creates a service account's bot profile in the profile
// service (EnsureBotProfile, permission bot_profile_ensure) under the
// profile id tenancy holds for the account. An existing bot profile is left
// alone; an id held by a profile that is not a bot is refused.
type BotProfileEnsurer interface {
	EnsureBotProfile(ctx context.Context, profileID, clientID, name string) (created bool, err error)
}

// botProfileIDPattern admits the generated ids service accounts are bound
// to (xids, and the longer ids some seeds use) and refuses placeholders such
// as "service_authentication".
var botProfileIDPattern = regexp.MustCompile(`^[0-9a-z]{20,40}$`)

// legacySynchronisePartitionsBotProfileID is the profile id the
// synchronise-partitions service account has been bound to since before
// tenancy generated ids. About 200 grants name it, and rebinding the account
// to a generated id would churn every one of them, so the id is kept and its
// bot profile is ensured like a generated id's.
//
// It is accepted by exact match only. Add an id here only for an existing
// service account binding, never to admit a new id format.
const legacySynchronisePartitionsBotProfileID = "synchronise_partitions"

// IsLegacyBotProfileID reports whether id is one of the known legacy bot
// profile ids (exact match). Such an id is a kept binding, not a placeholder
// to be replaced.
func IsLegacyBotProfileID(id string) bool {
	return id == legacySynchronisePartitionsBotProfileID
}

// isEnsurableBotProfileID reports whether the audit may ask the profile
// service to ensure a bot profile under id: a generated id, or one of the
// known legacy ids. The profile service's EnsureBotProfile applies the same
// rule (service-profile isValidBotProfileID and the
// EnsureBotProfileRequest.id pattern).
func isEnsurableBotProfileID(id string) bool {
	return IsLegacyBotProfileID(id) || botProfileIDPattern.MatchString(id)
}

type profileServiceBotProfileEnsurer struct {
	cli profilev1connect.ProfileServiceClient
}

// NewProfileServiceBotProfileEnsurer adapts the profile service client. A nil
// client yields a nil ensurer, so the audit only reports missing profiles.
func NewProfileServiceBotProfileEnsurer(cli profilev1connect.ProfileServiceClient) BotProfileEnsurer {
	if cli == nil {
		return nil
	}
	return &profileServiceBotProfileEnsurer{cli: cli}
}

func (e *profileServiceBotProfileEnsurer) EnsureBotProfile(
	ctx context.Context, profileID, clientID, name string,
) (bool, error) {
	resp, err := e.cli.EnsureBotProfile(ctx, &profilev1.EnsureBotProfileRequest{
		Id: profileID, ClientId: clientID, Name: name,
	})
	if err != nil {
		return false, fmt.Errorf("ensure bot profile %s: %w", profileID, err)
	}
	return resp.GetCreated(), nil
}

// profileAuditFindingReasons lists every finding reason, so each run records
// all of them and a reason that cleared reads 0 rather than its last count.
var profileAuditFindingReasons = []string{ //nolint:gochecknoglobals // fixed reason list
	ProfileFindingNotBot,
	ProfileFindingNotFound,
	ProfileFindingSharedAcrossTenants,
	ProfileFindingLookupFailed,
	ProfileFindingInternalOutsideRoot,
	ProfileFindingPlatformBotOutsideRoot,
	ProfileFindingClientWithoutServiceAccount,
}

const (
	profileAuditFindingsMeter = "github.com/antinvestor/service-authentication/apps/tenancy/service/business"
	profileAuditFindingsName  = "tenancy.sa_profile_audit.findings"
	// profileAuditFindingsUnit is an annotation (curly braces), so OTLP to
	// Prometheus naming adds no suffix and the series is stored as
	// tenancy_sa_profile_audit_findings. Frame's default unit "1" would add
	// "_ratio".
	profileAuditFindingsUnit = "{finding}"
)

var serviceAccountProfileAuditFindings = newProfileAuditFindingsGauge() //nolint:gochecknoglobals // OTel instruments are process-wide

func newProfileAuditFindingsGauge() telemetry.Gauge {
	return telemetry.NewBusinessMetrics(profileAuditFindingsMeter).Gauge(profileAuditFindingsName,
		"Service account profile findings left by the latest audit run in this process, by reason",
		metric.WithUnit(profileAuditFindingsUnit))
}

// EnsureMissingBotProfiles creates the bot profile of every service account
// the audit found without one, and drops the profile_not_found findings it
// resolves. A profile id is ensured only for an account that is not retired
// (state deleted), when it is a generated id or a known legacy id
// (placeholders are left to be retired) and no other finding marks it as shared across tenants
// or as a platform bot outside the root tenant: those bindings are refused
// at token issuance whatever the profile service holds. Each distinct id is
// ensured once: only the outcome of a profile service call is reused for
// the id, never a skip. A failed or skipped id keeps its finding.
//
// A nil ensurer leaves the audit unchanged. A cancelled ctx stops the calls,
// and so does an answer that would repeat for every id (see
// isBotProfileEnsureUnavailable): the rest keep their findings and the next
// audit run tries again.
func EnsureMissingBotProfiles(ctx context.Context, audit *ServiceAccountProfileAudit, ensurer BotProfileEnsurer) {
	if ensurer == nil || audit == nil {
		return
	}

	refused := map[string]struct{}{}
	for _, finding := range audit.Findings {
		if finding.Reason == ProfileFindingSharedAcrossTenants ||
			finding.Reason == ProfileFindingPlatformBotOutsideRoot {
			refused[strings.TrimSpace(finding.ProfileID)] = struct{}{}
		}
	}

	log := util.Log(ctx)
	ensured := map[string]bool{}
	halted := false
	kept := audit.Findings[:0]
	for _, finding := range audit.Findings {
		profileID := strings.TrimSpace(finding.ProfileID)
		if finding.Reason != ProfileFindingNotFound || finding.ServiceAccountID == "" {
			kept = append(kept, finding)
			continue
		}
		// A retired account is skipped before the per-id result is read, so
		// it neither takes a live account's result nor blocks the live
		// account sharing its profile id.
		if finding.State == int32(commonv1.STATE_DELETED) {
			log.WithField("service_account_id", finding.ServiceAccountID).
				Debug("bot profile not ensured: the service account is retired")
			kept = append(kept, finding)
			continue
		}
		ok, seen := ensured[profileID]
		if !seen && !halted {
			var called bool
			ok, called, halted = ensureBotProfile(ctx, ensurer, finding, refused)
			if called {
				ensured[profileID] = ok
			}
		}
		if ok {
			audit.Ensured++
			continue
		}
		kept = append(kept, finding)
	}
	audit.Findings = kept

	if audit.Ensured > 0 {
		log.WithField("ensured", audit.Ensured).Info("service account bot profiles ensured")
	}
}

func ensureBotProfile(
	ctx context.Context,
	ensurer BotProfileEnsurer,
	finding ServiceAccountProfileFinding,
	refused map[string]struct{},
) (ok, called, halt bool) {
	profileID := strings.TrimSpace(finding.ProfileID)
	log := util.Log(ctx).WithFields(map[string]any{
		"service_account_id": finding.ServiceAccountID,
		"client_id":          finding.ClientID,
		"tenant_id":          finding.TenantID,
		"profile_id":         profileID,
	})

	if _, isRefused := refused[profileID]; isRefused {
		log.Warn("bot profile not ensured: the profile id is bound in a way the token hook refuses")
		return false, false, false
	}
	if !isEnsurableBotProfileID(profileID) {
		log.Warn("bot profile not ensured: the profile id is a placeholder, not a generated or known legacy id")
		return false, false, false
	}
	if ctx.Err() != nil {
		return false, false, true
	}

	created, err := ensurer.EnsureBotProfile(ctx, profileID, finding.ClientID, finding.Name)
	if err != nil {
		if isBotProfileEnsureUnavailable(err) {
			log.WithError(err).Warn("bot profiles not ensured this run: the profile service is unavailable, refuses or lacks EnsureBotProfile")
			return false, true, true
		}
		log.WithError(err).Warn("could not ensure the service account bot profile")
		return false, true, false
	}
	log.WithField("created", created).Info("service account bot profile ensured")
	return true, true, false
}

// isBotProfileEnsureUnavailable reports an answer the profile service would
// give for every id: it predates EnsureBotProfile, tenancy does not hold
// bot_profile_ensure (yet), or the profile service is unreachable. Calling on
// for the remaining ids would only repeat it (an outage would cost a client
// timeout per id), so the run ends and the next one tries again.
func isBotProfileEnsureUnavailable(err error) bool {
	var connectErr *connect.Error
	if !errors.As(err, &connectErr) {
		return false
	}
	switch connectErr.Code() {
	case connect.CodeUnimplemented, connect.CodePermissionDenied, connect.CodeUnauthenticated,
		connect.CodeUnavailable:
		return true
	default:
		return false
	}
}

// recordServiceAccountProfileAuditFindings records the audit's findings of
// live (not retired) accounts by reason, every reason included. The audit covers every tenant, so the
// series carry the platform root tenancy rather than the caller's.
func recordServiceAccountProfileAuditFindings(ctx context.Context, audit *ServiceAccountProfileAudit) {
	recordProfileAuditFindings(ctx, serviceAccountProfileAuditFindings, audit)
}

// int64Recorder is the part of a gauge the findings are recorded on.
type int64Recorder interface {
	Record(ctx context.Context, value int64, attrs ...attribute.KeyValue)
}

func recordProfileAuditFindings(ctx context.Context, gauge int64Recorder, audit *ServiceAccountProfileAudit) {
	counts := make(map[string]int64, len(profileAuditFindingReasons))
	for _, finding := range audit.Findings {
		// A retired account mints no tokens; it stays in the logged report
		// but needs no attention.
		if finding.State == int32(commonv1.STATE_DELETED) {
			continue
		}
		counts[finding.Reason]++
	}
	for _, reason := range profileAuditFindingReasons {
		gauge.Record(ctx, counts[reason],
			telemetry.AttrTenantKey.String(authz.RootTenantID),
			telemetry.AttrPartitionKey.String(authz.RootPartitionID),
			attribute.String("reason", reason),
		)
	}
}
