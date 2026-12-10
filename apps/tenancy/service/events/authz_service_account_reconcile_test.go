package events

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"testing"

	"github.com/antinvestor/service-authentication/apps/tenancy/service/authz"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/models"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/repository"
	"github.com/pitabwire/frame/v3/data"
	"github.com/pitabwire/frame/v3/queue/push"
	"github.com/pitabwire/frame/v3/security"
	"github.com/stretchr/testify/require"
)

func TestDiffAuthorizationTuplesDeletesRevokedAndWritesNew(t *testing.T) {
	t.Parallel()

	applied := []*models.ServiceAccountAppliedTuple{
		{
			Namespace: "service_profile", Object: "tenant/partition", Relation: "granted_profile_view",
			SubjectNamespace: "profile_user", SubjectObject: "bot-profile",
		},
		{
			Namespace: "service_profile", Object: "tenant/partition", Relation: "granted_profile_update",
			SubjectNamespace: "profile_user", SubjectObject: "bot-profile",
		},
	}
	desired := []*models.ServiceAccountAppliedTuple{
		{
			Namespace: "service_profile", Object: "tenant/partition", Relation: "granted_profile_view",
			SubjectNamespace: "profile_user", SubjectObject: "bot-profile",
		},
		{
			Namespace: "service_tenancy", Object: "tenant/partition", Relation: "granted_partition_view",
			SubjectNamespace: "profile_user", SubjectObject: "bot-profile",
		},
	}

	deletes, writes := diffAuthorizationTuples(applied, desired)
	require.Len(t, deletes, 1)
	require.Equal(t, "granted_profile_update", deletes[0].Relation)
	require.Len(t, writes, 1)
	require.Equal(t, "service_tenancy", writes[0].Object.Namespace)
	require.Equal(t, "granted_partition_view", writes[0].Relation)
}

func TestAuthorizationReconciliationConcurrencyIsBounded(t *testing.T) {
	t.Parallel()

	reconciler := NewAuthzServiceAccountSyncEventHandler(nil, nil, nil, nil, nil, nil, nil)
	for range maxConcurrentAuthorizationReconciliations {
		require.NoError(t, reconciler.acquire(t.Context()))
	}

	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	err := reconciler.acquire(ctx)
	require.Error(t, err)
	require.True(t, errors.Is(err, context.Canceled))

	for range maxConcurrentAuthorizationReconciliations {
		reconciler.release()
	}
}

// A reconcile whose push delivery ends while it waits for capacity must fail
// with a retryable error so Pub/Sub redelivers it (service-authentication#855):
// an ack here would silently drop the policy until the hourly re-queue.
func TestCancelledDeliveryWaitingForCapacityIsRedelivered(t *testing.T) {
	t.Parallel()

	reconciler := NewAuthzServiceAccountSyncEventHandler(nil, nil, nil, nil, nil, nil, nil)
	for range maxConcurrentAuthorizationReconciliations {
		require.NoError(t, reconciler.acquire(t.Context()))
	}
	t.Cleanup(func() {
		for range maxConcurrentAuthorizationReconciliations {
			reconciler.release()
		}
	})

	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	payload := &map[string]any{"id": "sa-id", "generation": int64(1)}
	err := reconciler.Execute(ctx, payload)

	require.ErrorIs(t, err, context.Canceled)
	require.Equal(t, http.StatusServiceUnavailable, push.HTTPStatusFor(err))
}

func TestMissingPolicyNamespacesAreDeferredUntilRegistration(t *testing.T) {
	t.Parallel()

	missing := missingPolicyNamespaces([]repository.AuthorizationGrant{
		{Namespace: "service_records"},
		{Namespace: "service_profile"},
		{Namespace: "service_records"},
	}, map[string]struct{}{"service_profile": {}})

	require.Equal(t, []string{"service_records"}, missing)
}

func TestBuildPartitionTreeUsesStructuralAncestryAcrossTenantBoundaries(t *testing.T) {
	t.Parallel()

	partition := func(id, tenantID string) *models.Partition {
		return &models.Partition{BaseModel: data.BaseModel{ID: id, TenantID: tenantID}}
	}
	root := partition("platform", "platform-tenant")
	product := partition("product", "product-tenant")
	environment := partition("environment", "product-tenant")
	unrelated := partition("unrelated", "unrelated-tenant")
	children := map[string][]*models.Partition{
		root.ID:    {product},
		product.ID: {environment},
		unrelated.ID: {
			partition("unrelated-child", "unrelated-tenant"),
		},
	}

	tree, err := buildPartitionTree(t.Context(), root, func(_ context.Context, id string) ([]*models.Partition, error) {
		return children[id], nil
	})
	require.NoError(t, err)
	require.Equal(t, []string{"environment", "platform", "product"}, []string{tree[0].ID, tree[1].ID, tree[2].ID})
	require.NotContains(t, tree, unrelated)
}

// A grant whose namespace is not registered yet must neither block the
// account's other grants nor revoke what it already applied.
func TestUnresolvedGrantKeepsItsAppliedTuplesAndOnlyThose(t *testing.T) {
	t.Parallel()

	applied := []*models.ServiceAccountAppliedTuple{
		{Namespace: "service_finance", Object: "t/p", Relation: "granted_workflow_execute",
			SubjectNamespace: "profile_user", SubjectObject: "bot"},
		{Namespace: "service_loans", Object: "t/p", Relation: "granted_loan_view",
			SubjectNamespace: "profile_user", SubjectObject: "bot"},
	}
	unresolved := map[string]error{"service_finance": errors.New(`authorization namespace "service_finance" is not registered`)}

	kept := keptTuples(applied, nil, unresolved)
	require.Len(t, kept, 1)
	require.Equal(t, "service_finance", kept[0].Namespace)
	require.Empty(t, kept[0].GetID(), "kept tuples are fresh rows for the new applied state")

	desired := append([]*models.ServiceAccountAppliedTuple{
		{Namespace: "service_loans", Object: "t/p", Relation: "granted_loan_job_run",
			SubjectNamespace: "profile_user", SubjectObject: "bot"},
	}, kept...)
	deletes, writes := diffAuthorizationTuples(applied, desired)
	require.Len(t, deletes, 1, "only the dropped loans permission is revoked")
	require.Equal(t, "granted_loan_view", deletes[0].Relation)
	require.Len(t, writes, 1)
	require.Equal(t, "granted_loan_job_run", writes[0].Relation)

	require.Nil(t, keptTuples(applied, nil, nil))
	require.ErrorContains(t, unresolvedGrantsError(unresolved), "service_finance")
}

// A namespace can hold a grant that resolves next to one that does not yet
// (a permission its service has not registered). The tuple the resolved
// grant still wants is desired already; keeping it again would record it
// twice, and the applied state's unique index refuses the whole
// reconciliation.
func TestUnresolvedGrantDoesNotKeepATupleAlreadyDesired(t *testing.T) {
	t.Parallel()

	stawiCV := &models.ServiceAccountAppliedTuple{Namespace: "service_profile", Object: "t/cv", Relation: "granted_profile_view",
		SubjectNamespace: "profile_user", SubjectObject: "bot"}
	root := &models.ServiceAccountAppliedTuple{Namespace: "service_profile", Object: "t/root", Relation: "granted_profile_view",
		SubjectNamespace: "profile_user", SubjectObject: "bot"}
	applied := []*models.ServiceAccountAppliedTuple{stawiCV, root}
	desired := []*models.ServiceAccountAppliedTuple{{Namespace: "service_profile", Object: "t/cv", Relation: "granted_profile_view",
		SubjectNamespace: "profile_user", SubjectObject: "bot"}}
	unresolved := map[string]error{"service_profile": errors.New(`permission "contact_manage" is not registered`)}

	kept := keptTuples(applied, desired, unresolved)
	require.Len(t, kept, 1, "only the tuple no resolved grant wants is kept")
	require.Equal(t, "t/root", kept[0].Object)

	all := append(desired, kept...)
	keys := map[string]int{}
	for _, tuple := range all {
		keys[appliedTupleKey(tuple)]++
	}
	for key, n := range keys {
		require.Equal(t, 1, n, "recorded once: %q", key)
	}
	deletes, writes := diffAuthorizationTuples(applied, all)
	require.Empty(t, deletes)
	require.Empty(t, writes)
}

// Sorted desired tuples are compacted by sameRelationTuple: a tuple two
// grants both want is recorded once.
func TestSameRelationTupleCompactsDuplicateGrants(t *testing.T) {
	t.Parallel()

	tuple := func(object, relation string) security.RelationTuple {
		return security.RelationTuple{
			Object:   security.ObjectRef{Namespace: "service_profile", ID: object},
			Relation: relation,
			Subject:  security.SubjectRef{Namespace: "profile_user", ID: "bot"},
		}
	}
	relations := []security.RelationTuple{
		tuple("t/cv", "granted_profile_view"),
		tuple("t/root", "granted_profile_view"),
		tuple("t/cv", "granted_profile_view"),
		tuple("t/cv", "granted_contact_manage"),
	}
	authz.SortRelationTuples(relations)
	got := slices.CompactFunc(relations, sameRelationTuple)
	require.Len(t, got, 3)
	require.False(t, sameRelationTuple(tuple("t/cv", "granted_profile_view"), tuple("t/root", "granted_profile_view")))
}
