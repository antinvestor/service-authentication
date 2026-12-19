-- Copyright 2023-2026 Ant Investor Ltd
-- The Dodo integration reads a payment's status before it refunds a duplicate.
--
-- service-payment-dodo (service-payment apps/integrations/dodo, SA
-- service_payment_dodo, 20261214_01)
--   payment Status -> service_payment payment_status_view
--     The duplicate-purchase paths (handlers/duplicates.go, queue/duplicates.go,
--     queue/prompts.go) and the reconciliation pass (reconcile/reconcile.go)
--     look the payment up first. Without the permission the read is refused,
--     the webhook fails and Dodo redelivers it, and the refund never happens.
--
-- The permission joins the account's existing service_payment grant,
-- partition_tree at the platform root, next to payment_status_update. The
-- client already holds the payment audience; no grant or audience is added.
--
-- Not granted: payment_refund. The integration refunds at Dodo itself.
--
-- Only additions. The policy moves to a new pending generation only when the
-- permission was inserted, so tenancy's setup Job (ReconcilePending) writes
-- the new Keto tuple. The row is inserted with ON CONFLICT DO NOTHING, so a
-- re-run changes nothing.

WITH added AS (
    INSERT INTO service_account_authorization_permissions (id, tenant_id, partition_id, grant_id, permission, version)
    SELECT v.id, g.tenant_id, g.partition_id, g.id, v.perm, 1
    FROM service_account_authorization_grants g
    JOIN service_account_authorization_policies p ON p.id = g.policy_id
    JOIN service_accounts sa ON sa.id = p.service_account_id
    JOIN (VALUES
        ('dcjarsjfukkq83md2umg', 'service-payment-dodo', 'service_payment', 'payment_status_view')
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
