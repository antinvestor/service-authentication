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

package events

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	commonv1 "buf.build/gen/go/antinvestor/common/protocolbuffers/go/common/v1"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/authz"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/models"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/repository"
	"github.com/pitabwire/frame/v3/data"
	fevents "github.com/pitabwire/frame/v3/events"
	"github.com/pitabwire/frame/v3/security"
	"github.com/pitabwire/frame/v3/security/authorizer"
	"github.com/pitabwire/util"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

const EventKeyAuthzServiceAccountSync = "authorization.service_account.sync"

// maxConcurrentAuthorizationReconciliations bounds parallel Keto policy
// materialisations. Keep this modest: each SA with partition_tree grants
// writes hundreds of tuples, and high concurrency saturates Keto + locks
// service_account_authorization_policies, which then times out interactive
// tenancy RPCs (GetPartition) used by login/consent.
const maxConcurrentAuthorizationReconciliations = 4

// AuthzServiceAccountSyncEvent reconciles exact Keto state from the normalised
// authorization policy. Events carry a generation and are only a latency
// mechanism; the policy and applied-tuple rows remain authoritative.
type AuthzServiceAccountSyncEvent struct {
	serviceAccountRepo   repository.ServiceAccountRepository
	partitionRepo        repository.PartitionRepository
	policyRepo           repository.ServiceAccountAuthorizationPolicyRepository
	serviceNamespaceRepo repository.ServiceNamespaceRepository
	authContractRepo     repository.AuthContractRepository
	eventsMan            fevents.Manager
	authorizer           security.Authorizer
	concurrency          chan struct{}
	// deferClientSync is set in the setup process, which never runs the
	// events queue: removing a finalised account's Hydra client is left to
	// client sync (/_internal/sync/clients re-queues pending removals).
	deferClientSync bool
}

func NewAuthzServiceAccountSyncEventHandler(
	serviceAccountRepo repository.ServiceAccountRepository,
	partitionRepo repository.PartitionRepository,
	policyRepo repository.ServiceAccountAuthorizationPolicyRepository,
	serviceNamespaceRepo repository.ServiceNamespaceRepository,
	authContractRepo repository.AuthContractRepository,
	eventsMan fevents.Manager,
	auth security.Authorizer,
) *AuthzServiceAccountSyncEvent {
	return &AuthzServiceAccountSyncEvent{
		serviceAccountRepo:   serviceAccountRepo,
		partitionRepo:        partitionRepo,
		policyRepo:           policyRepo,
		serviceNamespaceRepo: serviceNamespaceRepo,
		authContractRepo:     authContractRepo,
		eventsMan:            eventsMan,
		authorizer:           auth,
		concurrency:          make(chan struct{}, maxConcurrentAuthorizationReconciliations),
	}
}

// ReconcilePending synchronously materialises every policy whose desired
// generation has not been applied. Setup Jobs call this after migrate.
//
// Policies stay pending (and setup continues) when:
//   - a granted namespace is not yet registered in tenancy's catalog, or
//   - Keto OPL does not yet define that namespace (schema_not_ready / NotFound).
//
// Hard failures (DB, invalid grants, non-schema authz errors) still fail setup.
func (e *AuthzServiceAccountSyncEvent) ReconcilePending(ctx context.Context) error {
	namespaces, err := e.serviceNamespaceRepo.ListAll(ctx)
	if err != nil {
		return fmt.Errorf("list registered permission namespaces: %w", err)
	}
	registered := make(map[string]struct{}, len(namespaces))
	for _, namespace := range namespaces {
		registered[namespace.Namespace] = struct{}{}
	}

	policies, err := e.policyRepo.ListPending(ctx)
	if err != nil {
		return fmt.Errorf("list pending authorization policies: %w", err)
	}
	var failures []error
	for _, policy := range policies {
		state, stateErr := e.policyRepo.GetByServiceAccountID(ctx, policy.ServiceAccountID)
		if stateErr != nil {
			failures = append(failures, fmt.Errorf("load service account %s policy: %w", policy.ServiceAccountID, stateErr))
			continue
		}
		// Grants in namespaces not registered yet are left as they are; the
		// rest of the policy is applied now.
		if missing := missingPolicyNamespaces(state.Grants, registered); len(missing) > 0 {
			util.Log(ctx).WithFields(map[string]any{
				"service_account_id": policy.ServiceAccountID,
				"namespaces":         missing,
			}).Info("authorization grants remain pending until service manifests register")
		}
		payload := map[string]any{
			"id":         policy.ServiceAccountID,
			"generation": policy.Generation,
			"reason":     "startup_reconciliation",
		}
		if err = e.Execute(ctx, &payload); err != nil {
			if errors.Is(err, errUnresolvedGrants) {
				continue
			}
			if isAuthorizationSchemaNotReady(err) {
				util.Log(ctx).WithError(err).WithFields(map[string]any{
					"service_account_id": policy.ServiceAccountID,
					"generation":         policy.Generation,
				}).Warn("authorization policy remains pending until Keto OPL defines the namespace")
				continue
			}
			failures = append(failures, fmt.Errorf("reconcile service account %s policy: %w", policy.ServiceAccountID, err))
		}
	}
	return errors.Join(failures...)
}

// isAuthorizationSchemaNotReady reports Keto/OPL schema gaps that should leave
// SA policies pending rather than fail the whole tenancy setup Job.
func isAuthorizationSchemaNotReady(err error) bool {
	var serviceErr *authorizer.AuthzServiceError
	if errors.As(err, &serviceErr) {
		if serviceErr.SchemaReadiness {
			return true
		}
		// ListRelationTuples on an unknown OPL class surfaces as NotFound on
		// read_exact_tuple before write_tuples can mark SchemaReadiness.
		if serviceErr.Operation == "read_exact_tuple" && serviceErr.Code == codes.NotFound {
			return true
		}
		if serviceErr.Operation == "write_tuples" &&
			(serviceErr.Code == codes.NotFound || serviceErr.Code == codes.FailedPrecondition) {
			return true
		}
	}
	return false
}

func missingPolicyNamespaces(
	grants []repository.AuthorizationGrant,
	registered map[string]struct{},
) []string {
	missing := make([]string, 0)
	for _, grant := range grants {
		if _, ok := registered[grant.Namespace]; !ok {
			missing = append(missing, grant.Namespace)
		}
	}
	slices.Sort(missing)
	return slices.Compact(missing)
}

func (e *AuthzServiceAccountSyncEvent) Name() string {
	return EventKeyAuthzServiceAccountSync
}

func (e *AuthzServiceAccountSyncEvent) PayloadType() any {
	var payloadT map[string]any
	return &payloadT
}

func (e *AuthzServiceAccountSyncEvent) Validate(_ context.Context, payload any) error {
	d, ok := payload.(*map[string]any)
	if !ok {
		return fmt.Errorf("invalid payload type, expected *map[string]any got %T", payload)
	}
	m := data.JSONMap(*d)
	if m.GetString("id") == "" {
		return errors.New("service account id is required")
	}
	if authorizationPolicyGeneration(m) < 1 {
		return errors.New("authorization policy generation is required")
	}
	return nil
}

func (e *AuthzServiceAccountSyncEvent) Execute(ictx context.Context, payload any) error {
	d, ok := payload.(*map[string]any)
	if !ok {
		return fmt.Errorf("invalid payload type, expected *map[string]any got %T", payload)
	}

	jsonPayload := data.JSONMap(*d)
	// Acquire capacity so a temporary backlog only waits for a slot. Frame sets
	// no handler deadline, but a Pub/Sub push delivery ends at the subscription
	// ack deadline (tenancy: 300s, Cloud Run's request timeout). A delivery that
	// ends first returns the cancellation, which Frame answers with a retryable
	// status so Pub/Sub redelivers it — it is never acked and lost.
	if err := e.acquire(ictx); err != nil {
		return err
	}
	defer e.release()

	// The queue binds the emitting request's tenancy; the sync reads rows
	// outside it (other partitions, the namespace registry).
	ctx := repository.PlatformScope(ictx)
	serviceAccountID := jsonPayload.GetString("id")
	eventGeneration := authorizationPolicyGeneration(jsonPayload)
	reason := jsonPayload.GetString("reason")
	logger := util.Log(ctx).WithFields(map[string]any{
		"service_account_id": serviceAccountID,
		"type":               e.Name(),
	})

	sa, err := e.serviceAccountRepo.GetByID(ctx, serviceAccountID)
	if err != nil {
		if isPermanentError(err) {
			logger.WithError(err).Warn("service account not found — skipping sync")
			return nil
		}
		return fmt.Errorf("failed to get service account %s: %w", serviceAccountID, err)
	}

	policyState, err := e.policyRepo.GetByServiceAccountID(ctx, serviceAccountID)
	if err != nil {
		return fmt.Errorf("load service account %s authorization policy: %w", serviceAccountID, err)
	}
	if eventGeneration < policyState.Policy.Generation {
		logger.WithFields(map[string]any{
			"event_generation":  eventGeneration,
			"policy_generation": policyState.Policy.Generation,
		}).Debug("stale authorization policy event ignored")
		return nil
	}
	if eventGeneration != policyState.Policy.Generation {
		return fmt.Errorf(
			"authorization policy generation %d does not exist for service account %s (current %d)",
			eventGeneration,
			serviceAccountID,
			policyState.Policy.Generation,
		)
	}

	desired, unresolved, err := e.desiredTuples(ctx, sa, policyState.Grants)
	if err != nil {
		return e.handleFailure(ctx, policyState.Policy, reason, err)
	}
	applied, err := e.policyRepo.ListAppliedTuples(ctx, policyState.Policy.ID)
	if err != nil {
		return e.handleFailure(
			ctx,
			policyState.Policy,
			reason,
			fmt.Errorf("load applied authorization tuples: %w", err),
		)
	}
	// A grant that cannot be resolved yet (its namespace or permission is not
	// registered) must not hold back the account's other grants, nor take
	// away what it already applied: its tuples stay exactly as they are until
	// the owning service registers and the policy is re-queued.
	desired = append(desired, keptTuples(applied, desired, unresolved)...)

	deletes, writes := diffAuthorizationTuples(applied, desired)
	if len(deletes) > 0 {
		if err = writeTupleChunks(ctx, e.Name()+".delete", deletes, e.authorizer.DeleteTuples); err != nil {
			return e.handleFailure(ctx, policyState.Policy, reason, err)
		}
	}
	if len(writes) > 0 {
		if err = writeTupleChunks(ctx, e.Name()+".write", writes, e.authorizer.WriteTuples); err != nil {
			return e.handleFailure(ctx, policyState.Policy, reason, err)
		}
	}

	if err = e.policyRepo.ReplaceAppliedState(ctx, policyState.Policy, desired); err != nil {
		return e.handleFailure(
			ctx,
			policyState.Policy,
			reason,
			fmt.Errorf("persist applied authorization state: %w", err),
		)
	}
	if len(unresolved) > 0 {
		// Applied as far as it can be; the unresolved grants stay visible on
		// the policy and are retried.
		return e.handleFailure(ctx, policyState.Policy, reason, unresolvedGrantsError(unresolved))
	}
	if sa.State == int32(commonv1.STATE_DELETED) {
		if err = e.withdrawServiceAccess(ctx, sa); err != nil {
			return e.handleFailure(ctx, policyState.Policy, reason, err)
		}
		clientID, finalizeErr := e.authContractRepo.FinalizeServiceAccountRemoval(ctx, sa.ID)
		if finalizeErr != nil {
			return finalizeErr
		}
		e.queueHydraClientRemoval(ctx, clientID)
	}
	return nil
}

// DeferClientSync makes the handler leave Hydra client removal to client
// sync. The setup process calls it: it never runs the events queue, so an
// Emit there fails ("publisher ... not found").
func (e *AuthzServiceAccountSyncEvent) DeferClientSync() *AuthzServiceAccountSyncEvent {
	e.deferClientSync = true
	return e
}

// queueHydraClientRemoval asks client sync to delete the removed account's
// Hydra client. The removal is already committed, so a failure here only
// delays the Hydra side: the soft-deleted client stays pending removal and
// /_internal/sync/clients re-queues it. Retrying the policy could not help,
// since the account no longer exists.
func (e *AuthzServiceAccountSyncEvent) queueHydraClientRemoval(ctx context.Context, clientID string) {
	logger := util.Log(ctx).WithField("client_db_id", clientID)
	if e.deferClientSync || e.eventsMan == nil {
		logger.Info("Hydra client removal left to client sync")
		return
	}
	if err := e.eventsMan.Emit(ctx, EventKeyClientSynchronization, data.JSONMap{"id": clientID}); err != nil {
		logger.WithError(err).Warn("could not queue Hydra client removal; client sync will retry it")
	}
}

func authorizationPolicyGeneration(payload data.JSONMap) int64 {
	switch value := payload["generation"].(type) {
	case int:
		return int64(value)
	case int32:
		return int64(value)
	case int64:
		return value
	case uint:
		return int64(value)
	case uint32:
		return int64(value)
	case uint64:
		if value <= uint64(^uint64(0)>>1) {
			return int64(value)
		}
	case float32:
		generation := int64(value)
		if float32(generation) == value {
			return generation
		}
	case float64:
		generation := int64(value)
		if float64(generation) == value {
			return generation
		}
	}
	return 0
}

func (e *AuthzServiceAccountSyncEvent) handleFailure(
	ctx context.Context,
	policy *models.ServiceAccountAuthorizationPolicy,
	reason string,
	cause error,
) error {
	code := status.Code(cause).String()
	var serviceErr *authorizer.AuthzServiceError
	if errors.As(cause, &serviceErr) {
		code = serviceErr.Code.String()
		if serviceErr.SchemaReadiness {
			code = "schema_not_ready"
		}
	}
	message := cause.Error()
	if len(message) > 4096 {
		message = message[:4096]
	}
	// Honour the event/delivery context — never WithoutCancel after a budget.
	recordErr := e.policyRepo.RecordFailure(
		ctx,
		policy.ID,
		policy.Generation,
		code,
		message,
		time.Now().Add(time.Minute),
	)
	if recordErr != nil {
		return errors.Join(cause, fmt.Errorf("record authorization policy failure: %w", recordErr))
	}
	if reason != "startup_reconciliation" {
		logger := util.Log(ctx).WithError(cause).WithFields(map[string]any{
			"service_account_id": policy.ServiceAccountID,
			"generation":         policy.Generation,
		})
		if isPermanentError(cause) {
			logger.Error("permanent authorization reconciliation failure recorded; awaiting explicit reconciliation")
		} else {
			logger.Warn("transient authorization reconciliation failure recorded; awaiting explicit reconciliation")
		}
		return nil
	}
	return cause
}

func (e *AuthzServiceAccountSyncEvent) acquire(ctx context.Context) error {
	select {
	case e.concurrency <- struct{}{}:
		return nil
	case <-ctx.Done():
		return fmt.Errorf("wait for authorization reconciliation capacity: %w", ctx.Err())
	}
}

func (e *AuthzServiceAccountSyncEvent) release() {
	<-e.concurrency
}

// withdrawServiceAccess deletes the removed account's Plane-1
// tenancy_access#service tuples on every partition. The service bot bootstrap
// writes them for every account on every partition outside the applied-tuple
// ledger, so the policy diff alone cannot withdraw them. A bot profile still
// bound to another live account keeps its access.
func (e *AuthzServiceAccountSyncEvent) withdrawServiceAccess(ctx context.Context, sa *models.ServiceAccount) error {
	profileID := strings.TrimSpace(sa.ProfileID)
	if profileID == "" {
		return nil
	}
	bound, err := e.serviceAccountRepo.ListByProfileID(ctx, profileID)
	if err != nil {
		return fmt.Errorf("list service accounts of profile %s: %w", profileID, err)
	}
	for _, other := range bound {
		if other.ID != sa.ID && other.State != int32(commonv1.STATE_DELETED) {
			return nil
		}
	}
	partitions, err := e.partitionRepo.ListAll(ctx)
	if err != nil {
		return fmt.Errorf("list partitions: %w", err)
	}
	paths := map[string]struct{}{fmt.Sprintf("%s/%s", authz.RootTenantID, authz.RootPartitionID): {}}
	if sa.TenantID != "" && sa.PartitionID != "" {
		paths[fmt.Sprintf("%s/%s", sa.TenantID, sa.PartitionID)] = struct{}{}
	}
	for _, partition := range partitions {
		if partition != nil && partition.ID != "" && partition.TenantID != "" {
			paths[fmt.Sprintf("%s/%s", partition.TenantID, partition.ID)] = struct{}{}
		}
	}
	tuples := make([]security.RelationTuple, 0, len(paths))
	for path := range paths {
		tuples = append(tuples, authz.BuildServiceAccessTuple(path, profileID))
	}
	authz.SortRelationTuples(tuples)
	return writeTupleChunks(ctx, e.Name()+".withdraw_access", tuples, e.authorizer.DeleteTuples)
}

func (e *AuthzServiceAccountSyncEvent) desiredTuples(
	ctx context.Context,
	sa *models.ServiceAccount,
	grants []repository.AuthorizationGrant,
) ([]*models.ServiceAccountAppliedTuple, map[string]error, error) {
	if sa.State == int32(commonv1.STATE_DELETED) {
		return nil, nil, nil
	}
	namespaces, err := e.serviceNamespaceRepo.ListAll(ctx)
	if err != nil {
		return nil, nil, fmt.Errorf("load registered permission namespaces: %w", err)
	}
	basePartition, err := e.partitionRepo.GetByID(ctx, sa.PartitionID)
	if err != nil {
		return nil, nil, fmt.Errorf("load service account partition %s: %w", sa.PartitionID, err)
	}

	targets := newGrantTargetResolver(e.partitionRepo, basePartition)
	partitionsByID := map[string]*models.Partition{basePartition.ID: basePartition}

	// Actor for all Keto grants is the service account's bot profile.
	// client_id identifies the OAuth client / partition at token issuance only.
	// See docs/IDENTITY_AND_AUTHORIZATION.md.
	profileID := strings.TrimSpace(sa.ProfileID)
	if profileID == "" {
		return nil, nil, fmt.Errorf("service account %s has empty profile_id", sa.ID)
	}

	desiredRelations := make([]security.RelationTuple, 0)
	unresolved := map[string]error{}
	for _, grant := range grants {
		resolved, resolveErr := authz.ResolveServiceGrants(
			map[string][]string{grant.Namespace: grant.Permissions},
			namespaces,
		)
		if resolveErr != nil {
			unresolved[grant.Namespace] = resolveErr
			continue
		}

		grantPartitions, targetErr := targets.resolve(ctx, grant)
		if targetErr != nil {
			return nil, nil, targetErr
		}

		for _, partition := range grantPartitions {
			partitionsByID[partition.ID] = partition
			tenancyPath := fmt.Sprintf("%s/%s", partition.TenantID, partition.ID)
			desiredRelations = append(desiredRelations, authz.BuildServicePermissionTuples(
				tenancyPath,
				profileID,
				grant.Namespace,
				resolved[grant.Namespace],
			)...)
		}
	}

	for _, partition := range partitionsByID {
		tenancyPath := fmt.Sprintf("%s/%s", partition.TenantID, partition.ID)
		desiredRelations = append(desiredRelations, authz.BuildServiceAccessTuple(tenancyPath, profileID))
	}
	authz.SortRelationTuples(desiredRelations)
	// Two grants in one namespace can cover the same partition with the same
	// permission (a tree grant and a partition_only grant inside it): the
	// applied state records each tuple once.
	desiredRelations = slices.CompactFunc(desiredRelations, sameRelationTuple)

	desired := make([]*models.ServiceAccountAppliedTuple, 0, len(desiredRelations))
	for _, relation := range desiredRelations {
		desired = append(desired, appliedTupleModel(sa, relation))
	}
	return desired, unresolved, nil
}

// keptTuples returns fresh copies of the applied tuples in the namespaces of
// unresolved grants, so the reconciliation neither deletes them nor drops
// them from the recorded state. A tuple already desired is not kept again:
// a namespace can hold a grant that resolves next to one that does not
// (a permission its service has not registered yet), and the recorded state
// holds each tuple once.
func keptTuples(
	applied []*models.ServiceAccountAppliedTuple,
	desired []*models.ServiceAccountAppliedTuple,
	unresolved map[string]error,
) []*models.ServiceAccountAppliedTuple {
	if len(unresolved) == 0 {
		return nil
	}
	desiredKeys := make(map[string]struct{}, len(desired))
	for _, tuple := range desired {
		desiredKeys[appliedTupleKey(tuple)] = struct{}{}
	}
	kept := make([]*models.ServiceAccountAppliedTuple, 0)
	for _, tuple := range applied {
		if _, ok := unresolved[tuple.Namespace]; !ok {
			continue
		}
		if _, ok := desiredKeys[appliedTupleKey(tuple)]; ok {
			continue
		}
		kept = append(kept, &models.ServiceAccountAppliedTuple{
			Namespace:        tuple.Namespace,
			Object:           tuple.Object,
			Relation:         tuple.Relation,
			SubjectNamespace: tuple.SubjectNamespace,
			SubjectObject:    tuple.SubjectObject,
			SubjectRelation:  tuple.SubjectRelation,
			BaseModel: data.BaseModel{
				TenantID:    tuple.TenantID,
				PartitionID: tuple.PartitionID,
			},
		})
	}
	return kept
}

// unresolvedGrantsError names every grant that could not be applied yet, in a
// stable order.
func unresolvedGrantsError(unresolved map[string]error) error {
	namespaces := make([]string, 0, len(unresolved))
	for namespace := range unresolved {
		namespaces = append(namespaces, namespace)
	}
	slices.Sort(namespaces)
	errs := make([]error, 0, len(namespaces))
	for _, namespace := range namespaces {
		errs = append(errs, unresolved[namespace])
	}
	return fmt.Errorf("%w (other grants applied): %w", errUnresolvedGrants, errors.Join(errs...))
}

// errUnresolvedGrants marks a policy applied except for grants whose
// namespace or permission is not registered yet.
var errUnresolvedGrants = errors.New("invalid authorization policy grant")

// grantTargetResolver selects the partitions a grant applies to. A grant is
// anchored on the service account's home partition unless it names a target
// partition; its scope then selects the anchor alone (partition_only), the
// anchor and its descendants (partition_tree), or the descendants alone
// (partition_descendants). Lookups are cached per reconciliation.
type grantTargetResolver struct {
	partitionRepo repository.PartitionRepository
	home          *models.Partition
	anchors       map[string]*models.Partition
	trees         map[string][]*models.Partition
}

func newGrantTargetResolver(partitionRepo repository.PartitionRepository, home *models.Partition) *grantTargetResolver {
	return &grantTargetResolver{
		partitionRepo: partitionRepo,
		home:          home,
		anchors:       map[string]*models.Partition{home.ID: home},
		trees:         map[string][]*models.Partition{},
	}
}

func (r *grantTargetResolver) resolve(
	ctx context.Context,
	grant repository.AuthorizationGrant,
) ([]*models.Partition, error) {
	anchor, err := r.anchor(ctx, grant.TargetPartitionID)
	if err != nil {
		return nil, err
	}
	if anchor == nil {
		// The anchor partition is gone (removed, or never seeded here): the
		// grant covers nothing. Skip it rather than fail the account's other
		// grants; its previously applied tuples are withdrawn.
		util.Log(ctx).WithFields(map[string]any{
			"namespace":           grant.Namespace,
			"scope":               grant.Scope,
			"target_partition_id": grant.TargetPartitionID,
		}).Error("authorization grant anchor partition not found; grant skipped")
		return nil, nil
	}
	switch grant.Scope {
	case models.AuthorizationScopePartitionOnly:
		return []*models.Partition{anchor}, nil
	case models.AuthorizationScopePartitionTree:
		if tree, ok := r.trees[anchor.ID]; ok {
			return tree, nil
		}
		tree, treeErr := buildPartitionTree(ctx, anchor, r.partitionRepo.GetChildren)
		if treeErr != nil {
			return nil, treeErr
		}
		r.trees[anchor.ID] = tree
		return tree, nil
	case models.AuthorizationScopePartitionDescendants:
		tree, treeErr := r.resolve(ctx, repository.AuthorizationGrant{
			Scope: models.AuthorizationScopePartitionTree, TargetPartitionID: grant.TargetPartitionID,
		})
		if treeErr != nil {
			return nil, treeErr
		}
		descendants := make([]*models.Partition, 0, len(tree))
		for _, partition := range tree {
			if partition.ID != anchor.ID {
				descendants = append(descendants, partition)
			}
		}
		return descendants, nil
	default:
		return nil, fmt.Errorf("unsupported authorization scope %q", grant.Scope)
	}
}

func (r *grantTargetResolver) anchor(ctx context.Context, targetPartitionID string) (*models.Partition, error) {
	if targetPartitionID == "" {
		return r.home, nil
	}
	if anchor, ok := r.anchors[targetPartitionID]; ok {
		return anchor, nil
	}
	anchor, err := r.partitionRepo.GetByID(ctx, targetPartitionID)
	if err != nil {
		if data.ErrorIsNoRows(err) {
			r.anchors[targetPartitionID] = nil
			return nil, nil
		}
		return nil, fmt.Errorf("load grant target partition %s: %w", targetPartitionID, err)
	}
	r.anchors[targetPartitionID] = anchor
	return anchor, nil
}

func buildPartitionTree(
	ctx context.Context,
	root *models.Partition,
	getChildren func(context.Context, string) ([]*models.Partition, error),
) ([]*models.Partition, error) {
	result := []*models.Partition{root}
	queue := []*models.Partition{root}
	seen := map[string]struct{}{root.ID: {}}
	for len(queue) > 0 {
		current := queue[0]
		queue = queue[1:]
		children, err := getChildren(ctx, current.ID)
		if err != nil {
			return nil, fmt.Errorf("load children for partition %s: %w", current.ID, err)
		}
		for _, child := range children {
			if _, exists := seen[child.ID]; exists {
				continue
			}
			seen[child.ID] = struct{}{}
			result = append(result, child)
			queue = append(queue, child)
		}
	}
	slices.SortFunc(result, func(left, right *models.Partition) int {
		return compareTupleKey(left.ID, right.ID)
	})
	return result, nil
}

// sameRelationTuple reports whether left and right are the same Keto tuple.
func sameRelationTuple(left, right security.RelationTuple) bool {
	return left.Object.Namespace == right.Object.Namespace && left.Object.ID == right.Object.ID &&
		left.Relation == right.Relation && left.Subject.Namespace == right.Subject.Namespace &&
		left.Subject.ID == right.Subject.ID && left.Subject.Relation == right.Subject.Relation
}

func appliedTupleModel(
	sa *models.ServiceAccount,
	tuple security.RelationTuple,
) *models.ServiceAccountAppliedTuple {
	return &models.ServiceAccountAppliedTuple{
		Namespace:        tuple.Object.Namespace,
		Object:           tuple.Object.ID,
		Relation:         tuple.Relation,
		SubjectNamespace: tuple.Subject.Namespace,
		SubjectObject:    tuple.Subject.ID,
		SubjectRelation:  tuple.Subject.Relation,
		BaseModel: data.BaseModel{
			TenantID:    sa.TenantID,
			PartitionID: sa.PartitionID,
		},
	}
}

func diffAuthorizationTuples(
	applied []*models.ServiceAccountAppliedTuple,
	desired []*models.ServiceAccountAppliedTuple,
) ([]security.RelationTuple, []security.RelationTuple) {
	appliedByKey := make(map[string]*models.ServiceAccountAppliedTuple, len(applied))
	desiredByKey := make(map[string]*models.ServiceAccountAppliedTuple, len(desired))
	for _, tuple := range applied {
		appliedByKey[appliedTupleKey(tuple)] = tuple
	}
	for _, tuple := range desired {
		desiredByKey[appliedTupleKey(tuple)] = tuple
	}

	deletes := make([]security.RelationTuple, 0)
	for key, tuple := range appliedByKey {
		if _, exists := desiredByKey[key]; !exists {
			deletes = append(deletes, relationTuple(tuple))
		}
	}
	writes := make([]security.RelationTuple, 0)
	for key, tuple := range desiredByKey {
		if _, exists := appliedByKey[key]; !exists {
			writes = append(writes, relationTuple(tuple))
		}
	}
	authz.SortRelationTuples(deletes)
	authz.SortRelationTuples(writes)
	return deletes, writes
}

func relationTuple(tuple *models.ServiceAccountAppliedTuple) security.RelationTuple {
	return security.RelationTuple{
		Object:   security.ObjectRef{Namespace: tuple.Namespace, ID: tuple.Object},
		Relation: tuple.Relation,
		Subject: security.SubjectRef{
			Namespace: tuple.SubjectNamespace,
			ID:        tuple.SubjectObject,
			Relation:  tuple.SubjectRelation,
		},
	}
}

func appliedTupleKey(tuple *models.ServiceAccountAppliedTuple) string {
	return tuple.Namespace + "\x00" + tuple.Object + "\x00" + tuple.Relation + "\x00" +
		tuple.SubjectNamespace + "\x00" + tuple.SubjectObject + "\x00" + tuple.SubjectRelation
}

func compareTupleKey(left, right string) int {
	if left < right {
		return -1
	}
	if left > right {
		return 1
	}
	return 0
}
