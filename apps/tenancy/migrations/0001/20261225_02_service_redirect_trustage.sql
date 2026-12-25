-- Copyright 2023-2026 Ant Investor Ltd
-- Service account: service_redirect (service-redirect, Hydra client
-- service-redirect).
--
-- The redirect migration Job runs `setup migrate workflows`, which registers
-- redirect_click_retention and redirect_click_rollup with Trustage
-- (workflows.SyncFromFS: CreateWorkflow, ActivateWorkflow, ListWorkflows).
-- service_redirect is refused workflow_manage on service_trustage until it has
-- workflow_manage + workflow_view there. The /trustage audience is already
-- granted by domains/identity/bootstrap/redirect-trustage-audiences.yaml.
--
-- Trustage runs those schedules by calling
-- redirect.v1.RedirectService/RunMaintenance with its own token; the redirect
-- proto declares no service_permissions, so no grant on service_redirect is
-- needed.
--
-- Only additions: ON CONFLICT DO NOTHING. The policy moves to a new pending
-- generation; tenancy's setup Job (ReconcilePending) materialises the tuples.
-- Re-running changes nothing.

INSERT INTO service_account_authorization_grants (
    id, created_at, modified_at, version, tenant_id, partition_id, policy_id, namespace, scope, target_partition_id
)
SELECT 'dcn90c3fukkm4f5ct1cg', NOW(), NOW(), 1, p.tenant_id, p.partition_id, p.id, 'service_trustage', 'partition_tree', ''
FROM service_account_authorization_policies p
JOIN service_accounts sa ON sa.id = p.service_account_id
WHERE sa.client_id = 'service-redirect'
  AND sa.deleted_at IS NULL
  AND p.deleted_at IS NULL
ON CONFLICT DO NOTHING;

WITH added AS (
    INSERT INTO service_account_authorization_permissions (
        id, created_at, modified_at, version, tenant_id, partition_id, grant_id, permission
    )
    SELECT v.id, NOW(), NOW(), 1, g.tenant_id, g.partition_id, g.id, v.perm
    FROM service_account_authorization_grants g
    JOIN service_account_authorization_policies p ON p.id = g.policy_id
    JOIN service_accounts sa ON sa.id = p.service_account_id
    JOIN (VALUES
        ('dcn90c3fukkm4f5ct1d0', 'workflow_manage'),
        ('dcn90c3fukkm4f5ct1dg', 'workflow_view')
    ) AS v(id, perm) ON TRUE
    WHERE sa.client_id = 'service-redirect'
      AND sa.deleted_at IS NULL
      AND g.deleted_at IS NULL
      AND g.namespace = 'service_trustage'
      AND g.scope = 'partition_tree'
      AND g.target_partition_id = ''
    ON CONFLICT DO NOTHING
    RETURNING grant_id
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
    JOIN added a ON a.grant_id = g.id
);
