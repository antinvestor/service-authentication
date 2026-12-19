-- Copyright 2023-2026 Ant Investor Ltd
-- Checkout reads the partition's payment-method setting from service-settings.
--
-- service-payment-checkout (service-payment apps/checkout, SA service_checkout)
--   settings Get -> service_setting setting_view
--     (service/business/partition_methods.go: the partition's payment-methods
--     setting, read on every page render through pkg/settingsclient
--     ResolvingSecrets, which falls back to Get when ResolveSecret is refused)
--   Production logs "partition payment methods unreadable; using the
--   configured fallback" on every render: Hydra refuses the token request
--   because the client lacks https://api.stawi.org/settings, and the account
--   holds no service_setting grant. Both are added.
--
-- Checkout serves every tenant's sessions with the session's partition
-- forwarded, so the grant is partition_tree at the platform root, the scope
-- of its existing grants (20261130_05, 20261204_06).
--
-- Not granted: setting_secret_read (the payment-methods setting is not a
-- secret; ResolveSecret stays refused and checkout falls back to Get),
-- setting_secret_manage, and every settings write. Checkout only reads.
--
-- The checkout client is a service-account client with no development twin:
-- one client serves both zones, so one recipient row covers it.
--
-- 20261130_05's allow-list cannot strip setting_view: the migration runner
-- applies each file once, by name, and this file sorts after it.
--
-- Only additions. The client is marked unsynced only when it gained the
-- audience, so tenancy's client sync rewrites its Hydra audiences; the policy
-- moves to a new pending generation only when the permission was inserted,
-- so tenancy's setup Job (ReconcilePending) writes the new Keto tuple. Rows
-- are inserted with ON CONFLICT DO NOTHING, so a re-run changes nothing.

-- 1. Audience.
WITH added AS (
    INSERT INTO oauth_client_recipients (id, tenant_id, partition_id, client_ref, resource_audience, version)
    SELECT v.id, c.tenant_id, c.partition_id, c.id, v.aud, 1
    FROM clients c
    JOIN (VALUES
        ('dcj1ikjfukkjc9323q4g', 'service-payment-checkout', 'https://api.stawi.org/settings')
    ) AS v(id, client_id, aud) ON v.client_id = c.client_id
    WHERE c.deleted_at IS NULL
    ON CONFLICT DO NOTHING
    RETURNING client_ref
)
UPDATE clients c
SET synced_at = NULL,
    modified_at = NOW()
FROM (SELECT DISTINCT client_ref FROM added) a
WHERE c.id = a.client_ref;

-- 2. Grant, partition_tree on the policy's home partition (the root).
INSERT INTO service_account_authorization_grants (id, tenant_id, partition_id, policy_id, namespace, scope, target_partition_id, version)
SELECT v.id, p.tenant_id, p.partition_id, p.id, v.ns, 'partition_tree', '', 1
FROM service_account_authorization_policies p
JOIN service_accounts sa ON sa.id = p.service_account_id
JOIN (VALUES
    ('dcj1ikjfukkjc9323q50', 'service-payment-checkout', 'service_setting')
) AS v(id, client_id, ns) ON v.client_id = sa.client_id
WHERE sa.deleted_at IS NULL
  AND p.deleted_at IS NULL
ON CONFLICT DO NOTHING;

-- 3. Permission on the root partition_tree grant; the policy that gained it
-- moves to a new pending generation.
WITH added AS (
    INSERT INTO service_account_authorization_permissions (id, tenant_id, partition_id, grant_id, permission, version)
    SELECT v.id, g.tenant_id, g.partition_id, g.id, v.perm, 1
    FROM service_account_authorization_grants g
    JOIN service_account_authorization_policies p ON p.id = g.policy_id
    JOIN service_accounts sa ON sa.id = p.service_account_id
    JOIN (VALUES
        ('dcj1ikjfukkjc9323q5g', 'service-payment-checkout', 'service_setting', 'setting_view')
    ) AS v(id, client_id, ns, perm)
      ON v.client_id = sa.client_id
     AND v.ns = g.namespace
    WHERE sa.deleted_at IS NULL
      AND p.deleted_at IS NULL
      AND g.deleted_at IS NULL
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
    JOIN added a ON a.grant_id = g.id);
