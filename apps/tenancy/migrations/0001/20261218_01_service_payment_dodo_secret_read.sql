-- Copyright 2023-2026 Ant Investor Ltd
-- service-payment-dodo (SA service_payment_dodo, 20261214_01) reads a tenant's
-- Dodo connection from service-settings with ResolveSecret:
--   settings ResolveSecret -> service_setting setting_secret_read
-- as the other credential-reading integrations do (20261210_03).
--
-- The account already holds setting_view on a service_setting partition_tree
-- grant at the platform root and the https://api.stawi.org/settings audience,
-- so the permission joins that grant and no client needs re-syncing.
-- setting_secret_manage is not granted: the integration writes no credential.
--
-- Only an addition. The policy moves to a new pending generation and
-- tenancy's setup Job (ReconcilePending) writes the new Keto tuple.
-- Idempotent: the row is inserted with ON CONFLICT DO NOTHING and the policy
-- is bumped only when it was actually inserted.

WITH added AS (
    INSERT INTO service_account_authorization_permissions (id, tenant_id, partition_id, grant_id, permission, version)
    SELECT 'dcij4krfukko3hia17fg', g.tenant_id, g.partition_id, g.id, 'setting_secret_read', 1
    FROM service_account_authorization_grants g
    JOIN service_account_authorization_policies p ON p.id = g.policy_id
    JOIN service_accounts sa ON sa.id = p.service_account_id
    WHERE sa.client_id = 'service-payment-dodo'
      AND g.namespace = 'service_setting'
      AND g.scope = 'partition_tree'
      AND COALESCE(g.target_partition_id, '') = ''
      AND sa.deleted_at IS NULL
      AND p.deleted_at IS NULL
      AND g.deleted_at IS NULL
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
