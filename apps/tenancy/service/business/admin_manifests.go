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
	"slices"
	"strings"

	"github.com/antinvestor/service-authentication/apps/tenancy/service/authz"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/models"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/repository"
	"github.com/pitabwire/frame/v3/security"
	"github.com/pitabwire/frame/v3/security/authorizer"
)

// maxAdminKetoBatch is Keto's batch-check size limit.
const maxAdminKetoBatch = 10

// AdminManifestListDeps are what ListAdminManifests reads.
type AdminManifestListDeps struct {
	AdminManifestRepo repository.ServiceAdminManifestRepository
	PartitionRepo     repository.PartitionRepository
	Authorizer        security.Authorizer
}

// adminPermission is one (namespace, permission) pair a manifest needs.
type adminPermission struct {
	namespace  string
	permission string
}

// ListAdminManifests returns the registered admin manifests reduced to what
// the caller may use on partitionID (empty: the caller's own partition):
//   - a non-operator may only ask about its own partition; a platform
//     operator (internal role) may ask about any, and only operators see
//     PLATFORM wizards;
//   - a procedure is usable when the caller holds all of its permissions on
//     the partition (operators: on the partition or the platform root);
//   - an action that is not usable is removed, a step whose load or save is
//     not usable is dropped, and so is a wizard whose check is not usable or
//     that has no steps left; a manifest with no wizards left is omitted.
//
// All permissions are checked in one Keto batch (split at Keto's batch limit).
func ListAdminManifests(
	ctx context.Context, deps AdminManifestListDeps, partitionID string,
) ([]map[string]any, error) {
	claims := security.ClaimsFromContext(ctx)
	if claims == nil {
		return nil, authorizer.ErrInvalidSubject
	}
	profileID := claims.GetProfileID()
	if profileID == "" {
		return nil, authorizer.ErrInvalidSubject
	}
	operator := claims.IsInternalSystem()

	partitionID = strings.TrimSpace(partitionID)
	if partitionID == "" {
		partitionID = claims.GetPartitionID()
	}
	if !operator && partitionID != claims.GetPartitionID() {
		return nil, authorizer.NewPermissionDeniedError(
			security.ObjectRef{Namespace: authz.NamespaceTenancy, ID: claims.GetTenantID() + "/" + partitionID},
			authz.PermissionPartitionView,
			security.SubjectRef{Namespace: security.NamespaceProfile, ID: profileID},
			"only platform operators may list admin manifests for another partition",
		)
	}
	target, err := deps.PartitionRepo.GetByID(security.SkipTenancyChecksOnClaims(ctx), partitionID)
	if err != nil {
		return nil, err
	}

	manifests, err := deps.AdminManifestRepo.ListAll(ctx)
	if err != nil {
		return nil, fmt.Errorf("list admin manifests: %w", err)
	}

	needed := neededAdminPermissions(manifests)
	allowed, err := checkAdminPermissions(ctx, deps.Authorizer, needed, profileID, target, operator)
	if err != nil {
		return nil, err
	}

	out := make([]map[string]any, 0, len(manifests))
	for _, manifest := range manifests {
		if filtered := filterAdminManifest(manifest, allowed, operator); filtered != nil {
			out = append(out, filtered)
		}
	}
	return out, nil
}

func procedurePermissions(manifest *models.ServiceAdminManifest, procedure string) []string {
	perms, _ := stringList(manifest.Procedures[procedure])
	return perms
}

func neededAdminPermissions(manifests []*models.ServiceAdminManifest) []adminPermission {
	seen := map[adminPermission]bool{}
	var needed []adminPermission
	for _, manifest := range manifests {
		for procedure := range manifest.Procedures {
			for _, permission := range procedurePermissions(manifest, procedure) {
				pair := adminPermission{namespace: manifest.Service, permission: permission}
				if !seen[pair] {
					seen[pair] = true
					needed = append(needed, pair)
				}
			}
		}
	}
	slices.SortFunc(needed, func(a, b adminPermission) int {
		return strings.Compare(a.namespace+"#"+a.permission, b.namespace+"#"+b.permission)
	})
	return needed
}

func checkAdminPermissions(
	ctx context.Context,
	auth security.Authorizer,
	needed []adminPermission,
	profileID string,
	target *models.Partition,
	operator bool,
) (map[adminPermission]bool, error) {
	paths := []string{target.TenantID + "/" + target.GetID()}
	// Intended: a platform operator's grants on the platform root count for
	// every wizard, PARTITION ones included, on any partition. Operators act
	// on any partition from their root claims (X-Partition-Id), so what they
	// may use there is what they hold at the root.
	if operator {
		paths = append(paths, authz.RootTenantID+"/"+authz.RootPartitionID)
	}
	requests := make([]security.CheckRequest, 0, len(needed)*len(paths))
	owners := make([]adminPermission, 0, cap(requests))
	for _, pair := range needed {
		for _, path := range paths {
			requests = append(requests, security.CheckRequest{
				Object:     security.ObjectRef{Namespace: pair.namespace, ID: path},
				Permission: pair.permission,
				Subject:    security.SubjectRef{Namespace: security.NamespaceProfile, ID: profileID},
			})
			owners = append(owners, pair)
		}
	}

	allowed := make(map[adminPermission]bool, len(needed))
	for start := 0; start < len(requests); start += maxAdminKetoBatch {
		end := min(start+maxAdminKetoBatch, len(requests))
		results, err := auth.BatchCheck(ctx, requests[start:end])
		if err != nil {
			return nil, fmt.Errorf("check admin manifest permissions: %w", err)
		}
		if len(results) != end-start {
			return nil, errors.New("check admin manifest permissions: keto returned a short batch")
		}
		for i, result := range results {
			if result.Allowed {
				allowed[owners[start+i]] = true
			}
		}
	}
	return allowed, nil
}

// filterAdminManifest returns a copy of manifest's JSON reduced to what the
// caller may use, or nil when nothing is left. Fields the registry does not
// interpret pass through unchanged.
func filterAdminManifest(
	manifest *models.ServiceAdminManifest, allowed map[adminPermission]bool, operator bool,
) map[string]any {
	usable := func(rpc any) bool {
		m, ok := rpc.(map[string]any)
		if !ok {
			return false
		}
		procedure, _ := m["procedure"].(string)
		perms := procedurePermissions(manifest, procedure)
		if len(perms) == 0 {
			return false
		}
		for _, permission := range perms {
			if !allowed[adminPermission{namespace: manifest.Service, permission: permission}] {
				return false
			}
		}
		return true
	}

	rawWizards, _ := manifest.Manifest["wizards"].([]any)
	wizards := make([]any, 0, len(rawWizards))
	for _, rawWizard := range rawWizards {
		wizard, ok := rawWizard.(map[string]any)
		if !ok {
			continue
		}
		if adminScope(wizard["scope"]) == AdminScopePlatform && !operator {
			continue
		}
		if !usable(wizard["check"]) {
			continue
		}
		rawSteps, _ := wizard["steps"].([]any)
		steps := make([]any, 0, len(rawSteps))
		for _, rawStep := range rawSteps {
			step, isMap := rawStep.(map[string]any)
			if !isMap || !usable(step["save"]) {
				continue
			}
			if load, hasLoad := step["load"]; hasLoad && !usable(load) {
				continue
			}
			kept := copyJSONObject(step)
			if rawActions, hasActions := step["actions"].([]any); hasActions {
				actions := make([]any, 0, len(rawActions))
				for _, action := range rawActions {
					if usable(action) {
						actions = append(actions, action)
					}
				}
				kept["actions"] = actions
			}
			steps = append(steps, kept)
		}
		if len(steps) == 0 {
			continue
		}
		keptWizard := copyJSONObject(wizard)
		keptWizard["steps"] = steps
		wizards = append(wizards, keptWizard)
	}
	if len(wizards) == 0 {
		return nil
	}
	out := copyJSONObject(manifest.Manifest)
	out["wizards"] = wizards
	return out
}

func copyJSONObject(in map[string]any) map[string]any {
	out := make(map[string]any, len(in))
	for key, value := range in {
		out[key] = value
	}
	return out
}
