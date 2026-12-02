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
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"buf.build/gen/go/antinvestor/profile/connectrpc/go/v2/profile/v1/profilev1connect"
	profilev1 "buf.build/gen/go/antinvestor/profile/protocolbuffers/go/profile/v1"
	tenancyv1 "buf.build/gen/go/antinvestor/tenancy/protocolbuffers/go/tenancy/v1"
	"connectrpc.com/connect/v2"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/authz"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/events"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/models"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/repository"
	"github.com/pitabwire/frame/v3/data"
	"github.com/pitabwire/frame/v3/security"
	"github.com/pitabwire/frame/v3/telemetry"
	"github.com/pitabwire/util"
	"go.opentelemetry.io/otel/attribute"
)

// AccessBootstrapActor is recorded as created_by on the access and access-role
// rows the setup Job creates, so they are attributable to this step.
const AccessBootstrapActor = "service_tenancy:setup:access_bootstrap"

// ErrInvalidAccessGrants reports a malformed ACCESS_BOOTSTRAP_GRANTS document.
var ErrInvalidAccessGrants = errors.New("invalid access bootstrap grants")

// AccessGrant is one declarative grant: the profile (named directly or by one
// of its contacts) gets Role on PartitionID through the normal access flow.
type AccessGrant struct {
	PartitionID string `json:"partition_id"`
	// Contact is an email address or phone number held by the profile
	// service. It is resolved in-cluster and never logged, in any form:
	// logs identify a grant by its index in the document.
	Contact   string `json:"contact,omitempty"`
	ProfileID string `json:"profile_id,omitempty"`
	// Role is the name of one of the partition's PartitionRoles.
	Role string `json:"role"`
}

func (g AccessGrant) validate() error {
	switch {
	case strings.TrimSpace(g.PartitionID) == "":
		return errors.New("partition_id is required")
	case strings.TrimSpace(g.Role) == "":
		return errors.New("role is required")
	case (strings.TrimSpace(g.Contact) == "") == (strings.TrimSpace(g.ProfileID) == ""):
		return errors.New("exactly one of contact or profile_id is required")
	}
	return nil
}

// ParseAccessGrants decodes the ACCESS_BOOTSTRAP_GRANTS JSON array. An empty
// document means no grants. Unknown fields are refused so a typo cannot
// silently drop a grant; per-entry content is validated when applied.
func ParseAccessGrants(raw string) ([]AccessGrant, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	decoder := json.NewDecoder(bytes.NewBufferString(raw))
	decoder.DisallowUnknownFields()
	var grants []AccessGrant
	if err := decoder.Decode(&grants); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidAccessGrants, err)
	}
	if decoder.More() {
		return nil, fmt.Errorf("%w: trailing data after the grants array", ErrInvalidAccessGrants)
	}
	return grants, nil
}

// AccessGrantsNeedContactLookup reports whether any grant names a contact,
// i.e. whether the profile service must be reachable.
func AccessGrantsNeedContactLookup(grants []AccessGrant) bool {
	for _, grant := range grants {
		if strings.TrimSpace(grant.Contact) != "" {
			return true
		}
	}
	return false
}

// ProfileContactLookup resolves a contact (email or phone) to a profile id.
// It returns ErrProfileNotFound when no profile holds the contact.
type ProfileContactLookup interface {
	ProfileIDByContact(ctx context.Context, contact string) (string, error)
}

type profileServiceContactLookup struct {
	cli profilev1connect.ProfileServiceClient
}

// NewProfileServiceContactLookup adapts the profile service client. A nil
// client yields a nil lookup: contact grants are then reported unresolved.
func NewProfileServiceContactLookup(cli profilev1connect.ProfileServiceClient) ProfileContactLookup {
	if cli == nil {
		return nil
	}
	return &profileServiceContactLookup{cli: cli}
}

func (l *profileServiceContactLookup) ProfileIDByContact(ctx context.Context, contact string) (string, error) {
	resp, err := l.cli.GetByContact(ctx, &profilev1.GetByContactRequest{Contact: contact})
	if err != nil {
		if connect.CodeOf(err) == connect.CodeNotFound {
			return "", ErrProfileNotFound
		}
		// The error text may echo the contact; callers log only the code.
		return "", fmt.Errorf("get profile by contact: %s", connect.CodeOf(err))
	}
	// A contact not yet linked to a profile comes back as a profile without id.
	if id := resp.GetData().GetId(); id != "" {
		return id, nil
	}
	return "", ErrProfileNotFound
}

// AccessTupleSync writes every Keto tuple an access record and its roles
// imply (events.AuthzAccessSyncEvent). It returns an error wrapping
// events.ErrAccessRolesNotSynced when only the member tuple was written.
type AccessTupleSync interface {
	SyncAccess(ctx context.Context, accessID string) error
}

// AccessBootstrapDeps bundles what EnsureAccessGrants needs.
type AccessBootstrapDeps struct {
	// Access must be built without an events manager in the setup Job (its
	// queue is not running); AccessSync writes the tuples synchronously.
	Access            AccessBusiness
	AccessRepo        repository.AccessRepository
	AccessRoleRepo    repository.AccessRoleRepository
	PartitionRepo     repository.PartitionRepository
	PartitionRoleRepo repository.PartitionRoleRepository
	AccessSync        AccessTupleSync
	// Profiles resolves contact grants; nil leaves them unresolved.
	Profiles ProfileContactLookup
	// AllowRoot must be set (ACCESS_BOOTSTRAP_ALLOW_ROOT) for a grant on the
	// root partition to be honoured: a root owner or admin is a platform
	// super-user. Without it such grants are refused.
	AllowRoot bool
}

// AccessBootstrapResult counts the outcome of each configured grant.
type AccessBootstrapResult struct {
	Granted        int
	AlreadyGranted int
	// Partial grants have their rows but only the member tuple: the access's
	// roles could not be loaded for the tuple sync. A re-run completes them.
	Partial    int
	Unresolved int
	Invalid    int
}

// Incomplete is the number of grants that were not fully applied.
func (r AccessBootstrapResult) Incomplete() int { return r.Partial + r.Unresolved + r.Invalid }

type grantOutcome string

const (
	outcomeGranted        grantOutcome = "granted"
	outcomeAlreadyGranted grantOutcome = "already_granted"
	outcomePartial        grantOutcome = "partial"
	outcomeUnresolved     grantOutcome = "unresolved"
	outcomeInvalid        grantOutcome = "invalid"
)

var accessBootstrapGrants = telemetry.NewBusinessMetrics( //nolint:gochecknoglobals // OTel instruments are process-wide
	"github.com/antinvestor/service-authentication/apps/tenancy/service/business",
).Counter("tenancy.access_bootstrap.grants", "Declarative access grants processed by the setup Job, by outcome")

// EnsureAccessGrants applies declarative access grants in the tenancy setup
// Job. For each grant it resolves the profile, creates the access through
// AccessBusiness.CreateAccess when missing, adds the role through
// AccessBusiness.CreateAccessRole when missing, then syncs the access's Keto
// tuples.
//
// Idempotent: an existing access or role is left alone, and the tuple sync
// is a set write, so re-running the Job heals a sync that failed earlier.
//
// The grants are re-applied by every setup run, i.e. every tenancy release:
// a role or access removed through the access screens comes back at the next
// release unless the grant is also removed from ACCESS_BOOTSTRAP_GRANTS.
// A root-partition grant is refused unless AllowRoot is set.
// A grant that cannot be applied (unknown contact or profile, unknown
// partition, a role the partition does not define, an incomplete entry) is
// logged and counted, not fatal, so one bad entry cannot block a release.
// Storage and Keto errors are returned: re-running the Job is the recovery.
func EnsureAccessGrants(ctx context.Context, deps AccessBootstrapDeps, grants []AccessGrant) (AccessBootstrapResult, error) {
	var result AccessBootstrapResult
	logger := util.Log(ctx).WithField("component", "access_bootstrap")
	for i, grant := range grants {
		outcome, err := ensureAccessGrant(ctx, deps, i, grant)
		if err != nil {
			return result, fmt.Errorf("access bootstrap: grant %d: %w", i, err)
		}
		accessBootstrapGrants.Add(ctx, 1, attribute.String("outcome", string(outcome)))
		switch outcome {
		case outcomeGranted:
			result.Granted++
		case outcomeAlreadyGranted:
			result.AlreadyGranted++
		case outcomePartial:
			result.Partial++
		case outcomeUnresolved:
			result.Unresolved++
		case outcomeInvalid:
			result.Invalid++
		}
	}

	summary := logger.WithFields(map[string]any{
		"configured":      len(grants),
		"granted":         result.Granted,
		"already_granted": result.AlreadyGranted,
		"partial":         result.Partial,
		"unresolved":      result.Unresolved,
		"invalid":         result.Invalid,
	})
	if result.Incomplete() > 0 {
		summary.Warn("access bootstrap complete with incomplete grants")
	} else if len(grants) > 0 {
		summary.Info("access bootstrap complete")
	}
	return result, nil
}

func ensureAccessGrant(ctx context.Context, deps AccessBootstrapDeps, index int, grant AccessGrant) (grantOutcome, error) {
	logger := util.Log(ctx).WithField("component", "access_bootstrap").WithFields(map[string]any{
		"grant":        index,
		"partition_id": strings.TrimSpace(grant.PartitionID),
		"role":         strings.TrimSpace(grant.Role),
	})

	if err := grant.validate(); err != nil {
		logger.WithError(err).Warn("access bootstrap grant skipped: incomplete entry")
		return outcomeInvalid, nil
	}

	if authz.IsRootPartition(strings.TrimSpace(grant.PartitionID)) && !deps.AllowRoot {
		logger.Warn("access bootstrap grant refused: root partition grants need ACCESS_BOOTSTRAP_ALLOW_ROOT=true")
		return outcomeInvalid, nil
	}

	readCtx := security.SkipTenancyChecksOnClaims(ctx)
	partition, err := deps.PartitionRepo.GetByID(readCtx, strings.TrimSpace(grant.PartitionID))
	if err != nil {
		if data.ErrorIsNoRows(err) {
			logger.Warn("access bootstrap grant skipped: partition not found")
			return outcomeInvalid, nil
		}
		return "", fmt.Errorf("load partition: %w", err)
	}
	role, err := partitionRoleByName(readCtx, deps.PartitionRoleRepo, partition.GetID(), strings.TrimSpace(grant.Role))
	if err != nil {
		return "", err
	}
	if role == nil {
		logger.Warn("access bootstrap grant skipped: role is not one of the partition's roles")
		return outcomeInvalid, nil
	}

	profileID, outcome := resolveGrantProfile(ctx, deps.Profiles, grant, logger)
	if profileID == "" {
		return outcome, nil
	}
	logger = logger.WithField("profile_id", profileID)

	// Rows are stamped with the partition's tenancy and the bootstrap actor;
	// reads stay unscoped like every other setup step.
	claims := &security.AuthenticationClaims{TenantID: partition.TenantID, PartitionID: partition.GetID()}
	claims.Subject = AccessBootstrapActor
	writeCtx := security.SkipTenancyChecksOnClaims(claims.ClaimsToContext(ctx))

	access, err := deps.Access.CreateAccess(writeCtx, &tenancyv1.CreateAccessRequest{
		PartitionId: partition.GetID(),
		ProfileId:   profileID,
	})
	if err != nil {
		return "", fmt.Errorf("create access: %w", err)
	}

	held, err := accessHoldsRole(readCtx, deps.AccessRoleRepo, access.GetId(), role.GetID())
	if err != nil {
		return "", err
	}
	outcome = outcomeAlreadyGranted
	if !held {
		if _, err = deps.Access.CreateAccessRole(writeCtx, &tenancyv1.CreateAccessRoleRequest{
			AccessId:        access.GetId(),
			PartitionRoleId: role.GetID(),
		}); err != nil {
			return "", fmt.Errorf("create access role: %w", err)
		}
		outcome = outcomeGranted
	}

	if err = deps.AccessSync.SyncAccess(readCtx, access.GetId()); err != nil {
		if !errors.Is(err, events.ErrAccessRolesNotSynced) {
			return "", fmt.Errorf("sync access %s tuples: %w", access.GetId(), err)
		}
		logger.WithError(err).WithField("access_id", access.GetId()).
			Warn("access bootstrap grant partial: role tuples not written, a re-run completes it")
		return outcomePartial, nil
	}

	logger.WithFields(map[string]any{
		"access_id": access.GetId(),
		"tenant_id": partition.TenantID,
		"actor":     AccessBootstrapActor,
		"outcome":   string(outcome),
	}).Info("access bootstrap grant applied")
	return outcome, nil
}

// resolveGrantProfile returns the grant's profile id, or "" and the outcome
// to record when it cannot be resolved.
func resolveGrantProfile(
	ctx context.Context,
	profiles ProfileContactLookup,
	grant AccessGrant,
	logger *util.LogEntry,
) (string, grantOutcome) {
	if id := strings.TrimSpace(grant.ProfileID); id != "" {
		return id, ""
	}
	if profiles == nil {
		logger.Warn("access bootstrap grant skipped: profile service unavailable to resolve the contact")
		return "", outcomeUnresolved
	}
	id, err := profiles.ProfileIDByContact(ctx, strings.TrimSpace(grant.Contact))
	switch {
	case errors.Is(err, ErrProfileNotFound):
		logger.Warn("access bootstrap grant skipped: no profile holds the contact")
		return "", outcomeUnresolved
	case err != nil:
		logger.WithError(err).Warn("access bootstrap grant skipped: contact lookup failed")
		return "", outcomeUnresolved
	}
	return id, ""
}

func partitionRoleByName(
	ctx context.Context,
	repo repository.PartitionRoleRepository,
	partitionID, name string,
) (*models.PartitionRole, error) {
	roles, err := repo.GetByPartitionAndNames(ctx, partitionID, []string{name})
	if err != nil {
		if data.ErrorIsNoRows(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("load partition roles: %w", err)
	}
	for _, role := range roles {
		if role.Name == name && role.PartitionID == partitionID {
			return role, nil
		}
	}
	return nil, nil
}

func accessHoldsRole(ctx context.Context, repo repository.AccessRoleRepository, accessID, roleID string) (bool, error) {
	held, err := repo.GetByAccessID(ctx, accessID)
	if err != nil && !data.ErrorIsNoRows(err) {
		return false, fmt.Errorf("load access roles: %w", err)
	}
	for _, accessRole := range held {
		if accessRole.PartitionRoleID == roleID {
			return true, nil
		}
	}
	return false, nil
}
