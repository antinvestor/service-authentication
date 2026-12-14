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
	"slices"
	"strings"
	"time"

	commonv1 "buf.build/gen/go/antinvestor/common/protocolbuffers/go/common/v1"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/authz"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/events"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/models"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/repository"
	"github.com/pitabwire/frame/v3/data"
	fevents "github.com/pitabwire/frame/v3/events"
	"github.com/pitabwire/frame/v3/security"
	"gorm.io/gorm"
)

var (
	ErrInvalidPermissionManifest = errors.New("invalid permission manifest")
	ErrPermissionManifestOwner   = errors.New("permission manifest identity is not authorized for namespace")
	permissionNamespaceRegexp    = regexp.MustCompile(permissionNamespacePattern) //nolint:gochecknoglobals
	permissionNameRegexp         = regexp.MustCompile(permissionNamePattern)      //nolint:gochecknoglobals
	permissionDomainRegexp       = regexp.MustCompile(permissionDomainPattern)    //nolint:gochecknoglobals
	permissionRoleRegexp         = regexp.MustCompile(permissionRolePattern)      //nolint:gochecknoglobals
)

const (
	permissionNamespacePattern = "^[a-z][a-z0-9_]{2,99}$"
	permissionNamePattern      = "^[a-z][a-z0-9_]{1,99}$"
	permissionDomainPattern    = "^[a-z][a-z0-9_-]{1,49}$"
	permissionRolePattern      = "^[a-z][a-z0-9_]{1,62}$"
)

type PermissionManifest struct {
	Namespace    string
	Domain       string
	Permissions  []string
	RoleBindings map[string][]string
}

type PermissionRegistryDeps struct {
	ServiceNamespaceRepo repository.ServiceNamespaceRepository
	ServiceAccountRepo   repository.ServiceAccountRepository
	PolicyRepo           repository.ServiceAccountAuthorizationPolicyRepository
	PartitionRepo        repository.PartitionRepository
	AccessRepo           repository.AccessRepository
	AccessRoleRepo       repository.AccessRoleRepository
	PartitionRoleRepo    repository.PartitionRoleRepository
	EventsManager        fevents.Manager
	Authorizer           security.Authorizer
	// DeferPolicyReconciliation skips re-queueing the namespace's SA policies
	// as events. The tenancy setup Job sets it: its queue publishers are never
	// initialised (Run is not called) and it reconciles every pending policy
	// synchronously right after registering. EventsManager may then be nil.
	DeferPolicyReconciliation bool
}

func RegisterPermissionManifest(
	ctx context.Context,
	deps PermissionRegistryDeps,
	ownerServiceAccountID string,
	manifest PermissionManifest,
) (*repository.ServiceNamespaceRegistration, error) {
	if strings.TrimSpace(ownerServiceAccountID) == "" {
		return nil, errors.New("permission manifest owner service account is required")
	}
	if deps.ServiceNamespaceRepo == nil || deps.ServiceAccountRepo == nil || deps.PolicyRepo == nil ||
		deps.AccessRepo == nil || deps.AccessRoleRepo == nil || deps.PartitionRoleRepo == nil ||
		(deps.EventsManager == nil && !deps.DeferPolicyReconciliation) || deps.Authorizer == nil {
		return nil, errors.New("permission registry dependencies are incomplete")
	}

	normalised, err := normalizePermissionManifest(manifest)
	if err != nil {
		return nil, err
	}
	if err = validatePermissionManifestOwner(
		ctx, deps.ServiceAccountRepo, deps.ServiceNamespaceRepo, ownerServiceAccountID, normalised.Namespace,
	); err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	registration, err := deps.ServiceNamespaceRepo.RegisterOwned(ctx, &models.ServiceNamespace{
		Namespace:    normalised.Namespace,
		Domain:       normalised.Domain,
		Permissions:  data.JSONMap{"values": normalised.Permissions},
		RoleBindings: roleBindingsJSON(normalised.RoleBindings),
		RegisteredAt: &now,
	}, ownerServiceAccountID)
	if err != nil {
		return nil, err
	}
	if !registration.NeedsReconciliation {
		return registration, nil
	}

	// Hot path stays lightweight and config-driven:
	// 1) re-queue only SA policies that grant this namespace
	// 2) extend root super-user tuples for the new namespace
	// 3) mark the manifest reconciled
	//
	// Do not re-queue every partition here — that O(partitions) fan-out
	// saturates the DB/event queue and blocks other services from registering.
	// Partition inheritance and bulk repair belong on the periodic
	// /_internal/sync/clients job, not on every service startup.
	if !deps.DeferPolicyReconciliation {
		if err = requeueNamespacePolicies(ctx, deps, normalised.Namespace); err != nil {
			return nil, err
		}
	}

	if err = EnsureRootAuthorization(ctx, RootAuthorizationDeps{
		AccessRepo:           deps.AccessRepo,
		AccessRoleRepo:       deps.AccessRoleRepo,
		PartitionRoleRepo:    deps.PartitionRoleRepo,
		ServiceNamespaceRepo: deps.ServiceNamespaceRepo,
		Authorizer:           deps.Authorizer,
	}); err != nil {
		// Root super-user extension is best-effort relative to SA grants.
		// Surface the error but only after SA policies are already re-queued so
		// service-to-service grants are not blocked by a Keto blip.
		return nil, fmt.Errorf("ensure root authorization after namespace registration: %w", err)
	}

	if err = deps.ServiceNamespaceRepo.MarkReconciled(
		ctx,
		normalised.Namespace,
		ownerServiceAccountID,
		registration.Namespace.Generation,
	); err != nil {
		return nil, err
	}
	registration.NeedsReconciliation = false
	registration.Namespace.ReconciledGeneration = registration.Namespace.Generation
	return registration, nil
}

func requeueNamespacePolicies(ctx context.Context, deps PermissionRegistryDeps, namespace string) error {
	policies, err := deps.PolicyRepo.ListByNamespace(ctx, namespace)
	if err != nil {
		return err
	}
	for _, policy := range policies {
		if err = deps.EventsManager.Emit(ctx, events.EventKeyAuthzServiceAccountSync, data.JSONMap{
			"id":         policy.ServiceAccountID,
			"generation": policy.Generation,
			"reason":     "permission_manifest_registered",
		}); err != nil {
			return fmt.Errorf("requeue service-account policy for namespace %s: %w", namespace, err)
		}
	}
	return nil
}

func validatePermissionManifestOwner(
	ctx context.Context,
	repo repository.ServiceAccountRepository,
	namespaceRepo repository.ServiceNamespaceRepository,
	ownerServiceAccountID string,
	namespace string,
) error {
	owner, err := repo.GetByIDPrimary(ctx, ownerServiceAccountID)
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return fmt.Errorf("%w: service account does not exist", ErrPermissionManifestOwner)
		}
		return fmt.Errorf("load permission manifest owner: %w", err)
	}
	if owner.Type != "internal" || owner.State == int32(commonv1.STATE_DELETED) ||
		owner.PartitionID != authz.RootPartitionID {
		return fmt.Errorf("%w: service account %q cannot own %q", ErrPermissionManifestOwner, owner.Name, namespace)
	}
	// Ownership is name-or-client identity for the namespace. SA.Name is the
	// canonical namespace id (e.g. service_profile). ClientID uses hyphens
	// (service-profile); both must resolve to the same permission namespace.
	if serviceAccountOwnsNamespace(owner, namespace) {
		return nil
	}
	// A namespace a migration registered names its owner explicitly
	// (owner_service_account_id), e.g. service_opportunities owned by
	// opportunities_api (20261130_02): that recorded owner may update it.
	// RegisterOwned enforces the same owner on the upsert.
	recorded, err := namespaceRepo.GetByNamespace(ctx, namespace)
	switch {
	case err == nil && recorded.OwnerServiceAccountID == owner.GetID():
		return nil
	case err != nil && !errors.Is(err, gorm.ErrRecordNotFound):
		return fmt.Errorf("load permission namespace %q: %w", namespace, err)
	}
	return fmt.Errorf("%w: service account %q cannot own %q", ErrPermissionManifestOwner, owner.Name, namespace)
}

// serviceAccountOwnsNamespace reports whether the SA is the declared owner of
// the permission namespace. Matching is by SA.Name (preferred) or by normalising
// OAuth client_id hyphens to underscores (service-profile → service_profile).
func serviceAccountOwnsNamespace(owner *models.ServiceAccount, namespace string) bool {
	if owner == nil {
		return false
	}
	namespace = strings.TrimSpace(namespace)
	if namespace == "" {
		return false
	}
	if strings.TrimSpace(owner.Name) == namespace {
		return true
	}
	clientAsNS := strings.ReplaceAll(strings.TrimSpace(owner.ClientID), "-", "_")
	return clientAsNS == namespace
}

func normalizePermissionManifest(manifest PermissionManifest) (PermissionManifest, error) {
	manifest.Namespace = strings.TrimSpace(manifest.Namespace)
	if !permissionNamespaceRegexp.MatchString(manifest.Namespace) {
		return PermissionManifest{}, fmt.Errorf("%w: invalid namespace %q", ErrInvalidPermissionManifest, manifest.Namespace)
	}
	manifest.Domain = strings.TrimSpace(manifest.Domain)
	if manifest.Domain == "" {
		manifest.Domain = models.DomainDefault
	}
	if !permissionDomainRegexp.MatchString(manifest.Domain) {
		return PermissionManifest{}, fmt.Errorf("%w: invalid domain %q", ErrInvalidPermissionManifest, manifest.Domain)
	}

	manifest.Permissions = normalizeStrings(manifest.Permissions)
	if len(manifest.Permissions) == 0 {
		return PermissionManifest{}, fmt.Errorf("%w: at least one permission is required", ErrInvalidPermissionManifest)
	}
	for _, permission := range manifest.Permissions {
		if !permissionNameRegexp.MatchString(permission) {
			return PermissionManifest{}, fmt.Errorf("%w: invalid permission %q", ErrInvalidPermissionManifest, permission)
		}
	}

	bindings := make(map[string][]string, len(manifest.RoleBindings))
	for role, permissions := range manifest.RoleBindings {
		role = strings.TrimSpace(role)
		if !isPermissionManifestRole(role) {
			return PermissionManifest{}, fmt.Errorf("%w: invalid role %q", ErrInvalidPermissionManifest, role)
		}
		permissions = normalizeStrings(permissions)
		for _, permission := range permissions {
			if !slices.Contains(manifest.Permissions, permission) {
				return PermissionManifest{}, fmt.Errorf(
					"%w: role %q references undeclared permission %q",
					ErrInvalidPermissionManifest,
					role,
					permission,
				)
			}
		}
		bindings[role] = permissions
	}
	manifest.RoleBindings = bindings
	return manifest, nil
}

// isPermissionManifestRole accepts any well-formed role a service declares,
// so onboarding a service and its roles needs no tenancy release. The
// reserved platform names (authz.IsReservedRoleName: internal, external,
// system, system_*) are refused in any case, except service: a manifest's
// service binding is what its service accounts' grants resolve from. Only
// user role writes refuse service.
func isPermissionManifestRole(role string) bool {
	if !permissionRoleRegexp.MatchString(role) {
		return false
	}
	return role == authz.RoleService || !authz.IsReservedRoleName(role)
}

func normalizeStrings(values []string) []string {
	result := make([]string, 0, len(values))
	for _, value := range values {
		if value = strings.TrimSpace(value); value != "" {
			result = append(result, value)
		}
	}
	slices.Sort(result)
	return slices.Compact(result)
}

func roleBindingsJSON(bindings map[string][]string) data.JSONMap {
	result := make(data.JSONMap, len(bindings))
	for role, permissions := range bindings {
		result[role] = permissions
	}
	return result
}
