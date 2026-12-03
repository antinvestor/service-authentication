-- Copyright 2023-2026 Ant Investor Ltd
-- opportunities-matching manages the billing catalog of the Stawi CV
-- partition only.
--
-- 20261204_01 granted opportunities-matching (SA opportunities_matching) its
-- service_billing permissions partition_tree at the platform root. Four of
-- them write the plan catalog: catalog_manage (CreateCatalogVersion,
-- PublishCatalogVersion), plan_manage (CreatePlan), component_manage
-- (CreateComponent) and tier_manage (CreateTier). At the root they would let
-- matching rewrite every tenant's catalog.
--
-- The plan catalog sync runs every catalog call in the product partition
-- (opportunities pkg/billing/billing_clients.go: partitionCatalog sets the context tenancy
-- to the Stawi CV partition, which the partition interceptor sends as
-- X-Tenant-Id / X-Partition-Id; service-billing adopts them for an internal
-- service account and checks the permission there). So the four move to
-- partition_only grants anchored on that partition: d7gi6lkpf2t67dlsqreg
-- (tenant d7gi6lkpf2t67dlsqre0) in production and d7gi6lkpf2t67dlsqrhg
-- (tenant d7gi6lkpf2t67dlsqrh0, Stawi Opportunities Development), the same
-- pair 20261129_04 anchors service_ats on. partition_only, not
-- partition_descendants: the calls are checked on the partition itself, which
-- partition_descendants excludes, and no call reaches a partition below it.
--
-- subscription_manage, subscription_view, payment_collect and catalog_view
-- stay on the root grant: they read the catalog or act for one subscriber
-- and cannot change what any tenant sells.
--
-- A policy that changes moves to a new pending generation; tenancy's setup
-- Job (ReconcilePending) then withdraws the root-tree tuples of the four
-- permissions (diffing against service_account_applied_tuples) and writes
-- the anchored ones. Run together with 20261204_01 before any reconciliation
-- (it is not deployed yet), the policy moves only one generation.
-- Idempotent: inserts are ON CONFLICT DO NOTHING, and the policy is bumped
-- only when a statement inserted or deleted a permission, so a re-run
-- changes nothing.

-- 1. The anchored grants.
INSERT INTO service_account_authorization_grants (id, tenant_id, partition_id, policy_id, namespace, scope, target_partition_id, version)
SELECT v.id, p.tenant_id, p.partition_id, p.id, 'service_billing', 'partition_only', v.target, 1
FROM service_account_authorization_policies p
JOIN service_accounts sa ON sa.id = p.service_account_id
JOIN (VALUES
    ('dc8pq23fukku1jhpisk0', 'd7gi6lkpf2t67dlsqreg'),
    ('dc8pq23fukku1jhpiskg', 'd7gi6lkpf2t67dlsqrhg')
) AS v(id, target) ON TRUE
WHERE sa.client_id = 'opportunities-matching'
  AND sa.deleted_at IS NULL
ON CONFLICT DO NOTHING;

-- 2. The four permissions move from the root grant to the anchored grants;
-- the policy moves to a new pending generation if anything changed.
WITH added AS (
    INSERT INTO service_account_authorization_permissions (id, tenant_id, partition_id, grant_id, permission, version)
    SELECT v.id, g.tenant_id, g.partition_id, g.id, v.perm, 1
    FROM service_account_authorization_grants g
    JOIN service_account_authorization_policies p ON p.id = g.policy_id
    JOIN service_accounts sa ON sa.id = p.service_account_id
    JOIN (VALUES
        ('dc8pq23fukku1jhpisl0', 'd7gi6lkpf2t67dlsqreg', 'catalog_manage'),
        ('dc8pq23fukku1jhpislg', 'd7gi6lkpf2t67dlsqreg', 'plan_manage'),
        ('dc8pq23fukku1jhpism0', 'd7gi6lkpf2t67dlsqreg', 'component_manage'),
        ('dc8pq23fukku1jhpismg', 'd7gi6lkpf2t67dlsqreg', 'tier_manage'),
        ('dc8pq23fukku1jhpisn0', 'd7gi6lkpf2t67dlsqrhg', 'catalog_manage'),
        ('dc8pq23fukku1jhpisng', 'd7gi6lkpf2t67dlsqrhg', 'plan_manage'),
        ('dc8pq23fukku1jhpiso0', 'd7gi6lkpf2t67dlsqrhg', 'component_manage'),
        ('dc8pq23fukku1jhpisog', 'd7gi6lkpf2t67dlsqrhg', 'tier_manage')
    ) AS v(id, target, perm) ON v.target = g.target_partition_id
    WHERE sa.client_id = 'opportunities-matching'
      AND sa.deleted_at IS NULL
      AND g.namespace = 'service_billing'
      AND g.scope = 'partition_only'
    ON CONFLICT DO NOTHING
    RETURNING grant_id
),
removed AS (
    DELETE FROM service_account_authorization_permissions perm
    USING service_account_authorization_grants g,
          service_account_authorization_policies p,
          service_accounts sa
    WHERE perm.grant_id = g.id
      AND g.policy_id = p.id
      AND p.service_account_id = sa.id
      AND sa.client_id = 'opportunities-matching'
      AND sa.deleted_at IS NULL
      AND g.namespace = 'service_billing'
      AND g.scope = 'partition_tree'
      AND g.target_partition_id = ''
      AND perm.permission IN ('catalog_manage', 'plan_manage', 'component_manage', 'tier_manage')
    RETURNING perm.grant_id
)
UPDATE service_account_authorization_policies p
SET generation = CASE WHEN p.applied_generation >= p.generation THEN p.generation + 1 ELSE p.generation END,
    status = 'pending',
    retry_count = 0,
    last_error_code = '',
    last_error = '',
    next_attempt_at = NULL,
    modified_at = NOW()
WHERE p.id IN (
    SELECT g.policy_id
    FROM service_account_authorization_grants g
    WHERE g.id IN (SELECT grant_id FROM added UNION SELECT grant_id FROM removed));
