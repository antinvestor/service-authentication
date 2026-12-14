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
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"regexp"
	"slices"
	"strings"

	"github.com/antinvestor/service-authentication/apps/tenancy/service/authz"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/events"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/models"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/repository"
	"github.com/pitabwire/frame/v3/data"
	fevents "github.com/pitabwire/frame/v3/events"
	"github.com/pitabwire/frame/v3/security"
	"github.com/pitabwire/util"
	"gorm.io/gorm"
)

var (
	ErrInvalidAdminManifest = errors.New("invalid admin manifest")
	ErrAdminManifestOwner   = errors.New("admin manifest identity is not authorized for service")
	// ErrAdminManifestNamespaceUnregistered: the service has not registered its
	// permission namespace yet (Frame runs the permissions step first).
	ErrAdminManifestNamespaceUnregistered = errors.New("admin manifest service has no registered permission namespace")

	adminProcedureRegexp    = regexp.MustCompile(`^/[A-Za-z_][A-Za-z0-9_.]*/[A-Za-z_][A-Za-z0-9_]*$`) //nolint:gochecknoglobals
	adminAudiencePathRegexp = regexp.MustCompile(`^/[a-z0-9_/-]+$`)                                   //nolint:gochecknoglobals
	adminIDRegexp           = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,63}$`)                           //nolint:gochecknoglobals
)

// Admin manifest scopes as protojson writes them (enum names).
const (
	AdminScopePlatform  = "PLATFORM"
	AdminScopePartition = "PARTITION"
)

// AdminManifestRegistration is the body Frame's WithAdminRegistration posts to
// /_internal/register/admin.
type AdminManifestRegistration struct {
	Service    string              `json:"service"`
	Manifest   json.RawMessage     `json:"manifest"`
	Procedures map[string][]string `json:"procedures"`
}

// AdminManifestRegistryDeps are the stores admin registration needs.
type AdminManifestRegistryDeps struct {
	ServiceNamespaceRepo repository.ServiceNamespaceRepository
	ServiceAccountRepo   repository.ServiceAccountRepository
	AdminManifestRepo    repository.ServiceAdminManifestRepository
	// ClientRepo and EventsManager re-sync the admin console clients when a
	// manifest changes; either nil skips it (the setup Job, whose queue is
	// not running, relies on the periodic client sync).
	ClientRepo    repository.ClientRepository
	EventsManager fevents.Manager
}

// adminRPC, adminStep, adminWizard and adminManifest are the parts of
// common.v1.AdminManifest the registry checks. Validation reads these; the
// stored and served manifest is the generic JSON, so fields added to the
// schema later pass through untouched.
type adminRPC struct {
	Procedure string
}

type adminStep struct {
	ID      string
	Load    *adminRPC
	Save    *adminRPC
	Actions []adminRPC
}

type adminWizard struct {
	ID    string
	Scope any
	Check *adminRPC
	Steps []adminStep
}

type adminManifest struct {
	SchemaVersion uint32
	Service       string
	AudiencePath  string
	Wizards       []adminWizard
}

// adminManifestView reads the parts the registry checks from the decoded
// manifest, by exact key.
func adminManifestView(m map[string]any) adminManifest {
	view := adminManifest{Service: jsonString(m, "service"), AudiencePath: jsonString(m, "audiencePath")}
	if version, ok := m["schemaVersion"].(float64); ok && version >= 1 && version <= math.MaxUint32 &&
		version == math.Trunc(version) {
		view.SchemaVersion = uint32(version)
	}
	for _, rawWizard := range jsonObjects(m["wizards"]) {
		wizard := adminWizard{
			ID: jsonString(rawWizard, "id"), Scope: rawWizard["scope"], Check: adminRPCView(rawWizard["check"]),
		}
		for _, rawStep := range jsonObjects(rawWizard["steps"]) {
			step := adminStep{
				ID: jsonString(rawStep, "id"), Load: adminRPCView(rawStep["load"]), Save: adminRPCView(rawStep["save"]),
			}
			for _, rawAction := range jsonObjects(rawStep["actions"]) {
				step.Actions = append(step.Actions, adminRPC{Procedure: jsonString(rawAction, "procedure")})
			}
			wizard.Steps = append(wizard.Steps, step)
		}
		view.Wizards = append(view.Wizards, wizard)
	}
	return view
}

func adminRPCView(raw any) *adminRPC {
	m, ok := raw.(map[string]any)
	if !ok {
		return nil
	}
	return &adminRPC{Procedure: jsonString(m, "procedure")}
}

func jsonString(m map[string]any, key string) string {
	value, _ := m[key].(string)
	return value
}

func jsonObjects(raw any) []map[string]any {
	list, _ := raw.([]any)
	out := make([]map[string]any, 0, len(list))
	for _, item := range list {
		if m, ok := item.(map[string]any); ok {
			out = append(out, m)
		}
	}
	return out
}

// parsedAdminManifest is a validated registration ready to store.
type parsedAdminManifest struct {
	Service       string
	SchemaVersion uint32
	Manifest      data.JSONMap
	Procedures    data.JSONMap
	ContentHash   string
}

// AdminManifestRegistrationResult reports what a registration changed.
type AdminManifestRegistrationResult struct {
	Created bool
	Changed bool
}

// RegisterAdminManifest stores the admin manifest of the service whose
// permission namespace ownerServiceAccountID owns. Every procedure the
// manifest calls must be listed in the registration's procedures, with
// permissions registered in that namespace. An unchanged manifest is a no-op.
func RegisterAdminManifest(
	ctx context.Context,
	deps AdminManifestRegistryDeps,
	ownerServiceAccountID string,
	registration AdminManifestRegistration,
) (*AdminManifestRegistrationResult, error) {
	if strings.TrimSpace(ownerServiceAccountID) == "" {
		return nil, fmt.Errorf("%w: service account identity is required", ErrAdminManifestOwner)
	}
	if deps.ServiceNamespaceRepo == nil || deps.ServiceAccountRepo == nil || deps.AdminManifestRepo == nil {
		return nil, errors.New("admin manifest registry dependencies are incomplete")
	}
	service := strings.TrimSpace(registration.Service)
	if !permissionNamespaceRegexp.MatchString(service) {
		return nil, fmt.Errorf("%w: invalid service %q", ErrInvalidAdminManifest, registration.Service)
	}

	// The caller must still be an active internal root account named for the
	// service (or its namespace's recorded owner), and the one that registered
	// the service's namespace.
	if err := validatePermissionManifestOwner(
		ctx, deps.ServiceAccountRepo, deps.ServiceNamespaceRepo, ownerServiceAccountID, service,
	); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrAdminManifestOwner, err)
	}
	namespace, err := deps.ServiceNamespaceRepo.GetByNamespace(ctx, service)
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, fmt.Errorf("%w: %s", ErrAdminManifestNamespaceUnregistered, service)
		}
		return nil, fmt.Errorf("load permission namespace %s: %w", service, err)
	}
	if namespace.OwnerServiceAccountID != ownerServiceAccountID {
		return nil, fmt.Errorf("%w: %s", ErrAdminManifestOwner, service)
	}

	parsed, err := parseAdminManifest(registration, jsonMapStringValues(namespace.Permissions, "values"))
	if err != nil {
		return nil, err
	}
	created, changed, err := deps.AdminManifestRepo.Upsert(ctx, &models.ServiceAdminManifest{
		Service:       parsed.Service,
		Manifest:      parsed.Manifest,
		Procedures:    parsed.Procedures,
		SchemaVersion: parsed.SchemaVersion,
		ContentHash:   parsed.ContentHash,
	})
	if err != nil {
		return nil, err
	}
	if changed {
		resyncAdminConsoleClients(ctx, deps)
	}
	return &AdminManifestRegistrationResult{Created: created, Changed: changed}, nil
}

// resyncAdminConsoleClients queues a Hydra sync of every admin console
// client so it picks up the audiences of the registered manifests. The
// manifest is already stored, so failures are logged, not returned.
func resyncAdminConsoleClients(ctx context.Context, deps AdminManifestRegistryDeps) {
	if deps.ClientRepo == nil || deps.EventsManager == nil {
		return
	}
	log := util.Log(ctx)
	clients, err := deps.ClientRepo.ListByPartition(security.SkipTenancyChecksOnClaims(ctx), authz.RootPartitionID)
	if err != nil {
		log.WithError(err).Error("admin manifest: list admin console clients for re-sync")
		return
	}
	for _, client := range clients {
		if client.Type != "public" || !events.IsAdminConsoleClient(client) {
			continue
		}
		if err = deps.EventsManager.Emit(ctx, events.EventKeyClientSynchronization,
			data.JSONMap{"id": client.GetID()}); err != nil {
			log.WithError(err).WithField("client_id", client.GetID()).
				Error("admin manifest: queue admin console client re-sync")
		}
	}
}

// parseAdminManifest validates a registration against the permissions
// registered for its service and computes its content hash.
func parseAdminManifest(
	registration AdminManifestRegistration,
	namespacePermissions []string,
) (*parsedAdminManifest, error) {
	service := strings.TrimSpace(registration.Service)
	if !permissionNamespaceRegexp.MatchString(service) {
		return nil, fmt.Errorf("%w: invalid service %q", ErrInvalidAdminManifest, registration.Service)
	}

	// One decode, used both to validate and to store, so keys are matched
	// exactly as the manifest will be served (encoding/json's struct decoding
	// would accept "Wizards" for "wizards").
	var stored map[string]any
	if err := json.Unmarshal(registration.Manifest, &stored); err != nil || stored == nil {
		return nil, fmt.Errorf("%w: manifest must be a JSON object", ErrInvalidAdminManifest)
	}
	typed := adminManifestView(stored)
	if typed.Service != "" && typed.Service != service {
		return nil, fmt.Errorf("%w: manifest service %q does not match %q", ErrInvalidAdminManifest, typed.Service, service)
	}
	if typed.SchemaVersion == 0 {
		return nil, fmt.Errorf("%w: schemaVersion must be at least 1", ErrInvalidAdminManifest)
	}
	if !adminAudiencePathRegexp.MatchString(typed.AudiencePath) {
		return nil, fmt.Errorf("%w: audiencePath %q must match %s",
			ErrInvalidAdminManifest, typed.AudiencePath, adminAudiencePathRegexp.String())
	}

	procedures, err := validateAdminProcedures(registration.Procedures, namespacePermissions)
	if err != nil {
		return nil, err
	}
	if err = validateAdminWizards(typed.Wizards, procedures); err != nil {
		return nil, err
	}

	proceduresJSON := make(data.JSONMap, len(procedures))
	for procedure, permissions := range procedures {
		values := make([]any, 0, len(permissions))
		for _, permission := range permissions {
			values = append(values, permission)
		}
		proceduresJSON[procedure] = values
	}
	// encoding/json writes map keys sorted, so this is canonical whatever
	// order and whitespace the publisher used.
	canonical, err := json.Marshal(map[string]any{"manifest": stored, "procedures": proceduresJSON})
	if err != nil {
		return nil, fmt.Errorf("encode admin manifest: %w", err)
	}
	sum := sha256.Sum256(canonical)

	return &parsedAdminManifest{
		Service:       service,
		SchemaVersion: typed.SchemaVersion,
		Manifest:      stored,
		Procedures:    proceduresJSON,
		ContentHash:   hex.EncodeToString(sum[:]),
	}, nil
}

func validateAdminProcedures(
	procedures map[string][]string,
	namespacePermissions []string,
) (map[string][]string, error) {
	out := make(map[string][]string, len(procedures))
	for procedure, permissions := range procedures {
		if !adminProcedureRegexp.MatchString(procedure) {
			return nil, fmt.Errorf("%w: invalid procedure %q", ErrInvalidAdminManifest, procedure)
		}
		normalised := normalizeStrings(permissions)
		if len(normalised) == 0 {
			return nil, fmt.Errorf("%w: procedure %s has no permissions", ErrInvalidAdminManifest, procedure)
		}
		for _, permission := range normalised {
			if !slices.Contains(namespacePermissions, permission) {
				return nil, fmt.Errorf("%w: procedure %s needs permission %q, which the service has not registered",
					ErrInvalidAdminManifest, procedure, permission)
			}
		}
		out[procedure] = normalised
	}
	return out, nil
}

func validateAdminWizards(wizards []adminWizard, procedures map[string][]string) error {
	if len(wizards) == 0 {
		return fmt.Errorf("%w: at least one wizard is required", ErrInvalidAdminManifest)
	}
	known := func(where string, rpc *adminRPC) error {
		if rpc == nil || strings.TrimSpace(rpc.Procedure) == "" {
			return fmt.Errorf("%w: %s has no procedure", ErrInvalidAdminManifest, where)
		}
		if _, ok := procedures[rpc.Procedure]; !ok {
			return fmt.Errorf("%w: %s calls %s, which has no registered permissions",
				ErrInvalidAdminManifest, where, rpc.Procedure)
		}
		return nil
	}

	wizardIDs := map[string]bool{}
	for _, wizard := range wizards {
		if !adminIDRegexp.MatchString(wizard.ID) {
			return fmt.Errorf("%w: invalid wizard id %q", ErrInvalidAdminManifest, wizard.ID)
		}
		if wizardIDs[wizard.ID] {
			return fmt.Errorf("%w: duplicate wizard id %q", ErrInvalidAdminManifest, wizard.ID)
		}
		wizardIDs[wizard.ID] = true
		if scope := adminScope(wizard.Scope); scope != AdminScopePlatform && scope != AdminScopePartition {
			return fmt.Errorf("%w: wizard %s scope must be PLATFORM or PARTITION", ErrInvalidAdminManifest, wizard.ID)
		}
		if err := known("wizard "+wizard.ID+" check", wizard.Check); err != nil {
			return err
		}
		if len(wizard.Steps) == 0 {
			return fmt.Errorf("%w: wizard %s has no steps", ErrInvalidAdminManifest, wizard.ID)
		}
		stepIDs := map[string]bool{}
		for _, step := range wizard.Steps {
			where := "wizard " + wizard.ID + " step " + step.ID
			if !adminIDRegexp.MatchString(step.ID) {
				return fmt.Errorf("%w: wizard %s has invalid step id %q", ErrInvalidAdminManifest, wizard.ID, step.ID)
			}
			if stepIDs[step.ID] {
				return fmt.Errorf("%w: wizard %s has duplicate step id %q", ErrInvalidAdminManifest, wizard.ID, step.ID)
			}
			stepIDs[step.ID] = true
			if step.Save == nil {
				return fmt.Errorf("%w: %s has no save", ErrInvalidAdminManifest, where)
			}
			if err := known(where+" save", step.Save); err != nil {
				return err
			}
			if step.Load != nil {
				if err := known(where+" load", step.Load); err != nil {
					return err
				}
			}
			for _, action := range step.Actions {
				if err := known(where+" action", &action); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

// adminScope reads a protojson enum, written as its name or its number.
func adminScope(raw any) string {
	switch v := raw.(type) {
	case string:
		return v
	case float64:
		switch v {
		case 1:
			return AdminScopePlatform
		case 2: //nolint:mnd // common.v1.Scope.PARTITION
			return AdminScopePartition
		}
	}
	return ""
}

func jsonMapStringValues(m data.JSONMap, key string) []string {
	raw, ok := m[key]
	if !ok {
		return nil
	}
	switch typed := raw.(type) {
	case []string:
		return typed
	case []any:
		out := make([]string, 0, len(typed))
		for _, v := range typed {
			if s, isString := v.(string); isString {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}
