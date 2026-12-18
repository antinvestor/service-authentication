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
	"fmt"
	"slices"
	"strings"

	"github.com/antinvestor/service-authentication/apps/tenancy/service/authz"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/events"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/models"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/repository"
	"github.com/pitabwire/frame/v3/security"
	"github.com/pitabwire/util"
)

// Removed-access sweep modes (REMOVED_ACCESS_SWEEP).
const (
	// RemovedAccessSweepReport counts what the sweep would do and changes
	// nothing.
	RemovedAccessSweepReport = "report"
	// RemovedAccessSweepApply deletes the tuples of removed accesses.
	RemovedAccessSweepApply = "apply"
	// RemovedAccessSweepOff skips the sweep. Any value other than exactly
	// report or apply is off.
	RemovedAccessSweepOff = "off"
)

// ParseRemovedAccessSweepMode returns the sweep mode a REMOVED_ACCESS_SWEEP
// value selects. Only the exact values report and apply act; anything else,
// including an empty value or a different case, is off.
func ParseRemovedAccessSweepMode(value string) string {
	switch value {
	case RemovedAccessSweepReport, RemovedAccessSweepApply:
		return value
	default:
		return RemovedAccessSweepOff
	}
}

// ketoDefaultPageSize is the page size Keto uses when a listing names none.
// Frame's listings read one page, so a listing this long may be cut short.
const ketoDefaultPageSize = 100

// defaultSweepBatchSize is how many removed accesses one listing reads.
const defaultSweepBatchSize = 200

// RemovedAccessSweepDeps are the stores the removed-access sweep reads and,
// in apply mode, changes.
type RemovedAccessSweepDeps struct {
	AccessRepo           repository.AccessRepository
	AccessRoleRepo       repository.AccessRoleRepository
	PartitionRoleRepo    repository.PartitionRoleRepository
	ServiceNamespaceRepo repository.ServiceNamespaceRepository
	ServiceAccountRepo   repository.ServiceAccountRepository
	Authorizer           security.Authorizer
	Mode                 string
	// BatchSize is the listing page size; 0 means the default.
	BatchSize int
}

// RemovedAccessSweepResult counts one sweep. It holds no personal details.
type RemovedAccessSweepResult struct {
	// Pairs is the number of profile and partition pairs with a removed
	// access and no live one.
	Pairs int
	// ServiceAccounts is how many of them belong to a service account and
	// were left alone.
	ServiceAccounts int
	// Swept is how many were synced (apply mode).
	Swept int
	// Failures is how many could not be synced; the next run retries them.
	Failures int
	// RootServiceTuples counts tenancy_access#service tuples still held by
	// removed root owners or admins who are not service accounts (report
	// only: the sweep never deletes them).
	RootServiceTuples int
	// GrantedTuples counts direct permission grants (granted_*) still held
	// by removed people on the partition they were removed from (report
	// only: the sweep never deletes them).
	GrantedTuples int
	// CappedListings counts Keto listings that returned a full page, so
	// GrantedTuples may be low for those people.
	CappedListings int
}

// SweepRemovedAccesses heals Keto for people who no longer belong to a
// partition. Races fixed since could leave their tuples behind after their
// access was removed, and the bulk re-sync only covers live accesses.
//
// It lists, in batches, the latest removed access of every profile and
// partition pair that has no live access. In apply mode it runs the access
// sync on each, exactly what an authorization.access.sync event for that id
// does (the setup Job's queue is not consumed, so it is not queued): the sync
// deletes the member tuple and the tuples of every assignable role, never
// tenancy_access#service or granted_*, then syncs the pair's live access if
// one has appeared. Accesses of service accounts are skipped. In report mode
// it only counts. Either way it also counts, without touching them,
// RootServiceTuples and GrantedTuples. Re-running it is safe: a swept pair
// has nothing left to delete. It logs counts only. Failures are counted and
// logged, never returned; only listing can fail the sweep. Setup path only.
func SweepRemovedAccesses(ictx context.Context, deps RemovedAccessSweepDeps) (RemovedAccessSweepResult, error) {
	ctx := repository.PlatformScope(ictx)
	var result RemovedAccessSweepResult
	mode := ParseRemovedAccessSweepMode(deps.Mode)
	if mode == RemovedAccessSweepOff {
		return result, nil
	}
	apply := mode == RemovedAccessSweepApply
	batch := deps.BatchSize
	if batch <= 0 {
		batch = defaultSweepBatchSize
	}
	namespaces, err := deps.ServiceNamespaceRepo.ListAll(ctx)
	if err != nil {
		return result, fmt.Errorf("list service namespaces: %w", err)
	}
	sync := events.NewAuthzAccessSync(deps.AccessRepo, deps.AccessRoleRepo, deps.PartitionRoleRepo,
		deps.ServiceNamespaceRepo, deps.Authorizer)
	log := util.Log(ctx).WithField("component", "removed_access_sweep")

	after := ""
	for {
		removed, listErr := deps.AccessRepo.ListRemovedWithoutLive(ctx, after, batch)
		if listErr != nil {
			return result, fmt.Errorf("list removed accesses: %w", listErr)
		}
		if len(removed) == 0 {
			return result, nil
		}
		after = removed[len(removed)-1].GetID()
		for _, access := range removed {
			result.Pairs++
			serviceAccounts, saErr := deps.ServiceAccountRepo.ListByProfileID(ctx, access.ProfileID)
			if saErr != nil {
				result.Failures++
				log.WithError(saErr).Error("removed access sweep: could not check for a service account")
				continue
			}
			if len(serviceAccounts) > 0 {
				result.ServiceAccounts++
				continue
			}
			if countErr := countLeftovers(ctx, deps, namespaces, access, &result); countErr != nil {
				result.Failures++
				log.WithError(countErr).Error("removed access sweep: could not count leftover tuples")
				continue
			}
			if !apply {
				continue
			}
			if syncErr := sync.SyncAccess(ctx, access.GetID()); syncErr != nil {
				result.Failures++
				log.WithError(syncErr).Error("removed access sweep: could not sync a removed access; the next run retries")
				continue
			}
			result.Swept++
		}
	}
}

// countLeftovers adds the tuples the sweep never deletes to the report: a
// removed root owner or admin's tenancy_access#service, and the direct grants
// held on the partition.
func countLeftovers(
	ctx context.Context,
	deps RemovedAccessSweepDeps,
	namespaces []*models.ServiceNamespace,
	access *models.Access,
	result *RemovedAccessSweepResult,
) error {
	path := fmt.Sprintf("%s/%s", access.TenantID, access.PartitionID)
	subject := security.SubjectRef{Namespace: authz.NamespaceProfile, ID: access.ProfileID}
	if authz.IsRootPartition(access.PartitionID) {
		roles, err := deps.AccessRoleRepo.RoleNamesIncludingRemoved(ctx, access.GetID())
		if err != nil {
			return fmt.Errorf("load the removed access's roles: %w", err)
		}
		if slices.Contains(roles, authz.RoleOwner) || slices.Contains(roles, authz.RoleAdmin) {
			held, err := deps.Authorizer.Check(ctx, security.CheckRequest{
				Object:     security.ObjectRef{Namespace: authz.NamespaceTenancyAccess, ID: path},
				Permission: authz.RoleService,
				Subject:    subject,
			})
			if err != nil {
				return fmt.Errorf("check the service tuple: %w", err)
			}
			if held.Allowed {
				result.RootServiceTuples++
			}
		}
	}
	// Read only this person's tuples, one namespace at a time, rather than
	// every tuple on the partition.
	names := []string{authz.NamespaceTenancy}
	for _, ns := range namespaces {
		if !slices.Contains(names, ns.Namespace) {
			names = append(names, ns.Namespace)
		}
	}
	granted := authz.GrantedRelation("")
	for _, name := range names {
		tuples, err := deps.Authorizer.ListSubjectRelations(ctx, subject, name)
		if err != nil {
			if events.IsUndefinedInKeto(err) {
				continue // a registered namespace the schema does not define yet
			}
			return fmt.Errorf("list %s tuples: %w", name, err)
		}
		if len(tuples) >= ketoDefaultPageSize {
			result.CappedListings++
		}
		for _, tuple := range tuples {
			if tuple.Object.Namespace == name && tuple.Object.ID == path &&
				strings.HasPrefix(tuple.Relation, granted) {
				result.GrantedTuples++
			}
		}
	}
	return nil
}
