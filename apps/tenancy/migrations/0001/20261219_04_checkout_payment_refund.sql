-- Copyright 2023-2026 Ant Investor Ltd
-- Checkout refunds the second payment of a purchase that was paid twice.
--
-- service-payment-checkout (service-payment apps/checkout, SA service_checkout)
--   payment Refund -> service_payment payment_refund
--     (service/business/duplicates.go duplicatePaid: a purchase settles
--     once; a later payment that collected money of its own, on a second
--     rail or a second session of the same billing order, is refunded with
--     reference checkout-duplicate:<prompt id>). Without the permission
--     every such refund is refused and the case waits for support
--     (refund_failed). The refund's Status reads use payment_status_view,
--     held already.
--
-- The permission joins checkout's existing service_payment grant,
-- partition_tree at the platform root, next to prompt_initiate and
-- payment_status_view (20261130_05): checkout serves every tenant's sessions
-- with the session's partition forwarded, and refunds in that partition the
-- same way it collects. The client already holds the payment audience; no
-- grant or audience is added.
--
-- Not granted: payment_status_update, or any billing permission. Checkout
-- only asks for the refund; billing owns credit notes.
--
-- 20261130_05's allow-list cannot strip payment_refund: the migration runner
-- applies each file once, by name, and this file sorts after it.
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
        ('dcj4hsrfukkgckdo4ci0', 'service-payment-checkout', 'service_payment', 'payment_refund')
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
