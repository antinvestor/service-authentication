-- Copyright 2023-2026 Ant Investor Ltd
-- service-billing may close the hosted checkout page of an invoice it voids.
--
-- service-payment #400 (apps/billing, SA service_billing, Hydra client
-- service-billing): before billing voids an invoice it cancels the invoice's
-- open hosted checkout session, so the customer can no longer pay a voided
-- invoice. Permission from checkout's method_permissions annotation
-- (proto/payment/checkout/v1/checkout.proto):
--
--   checkout CancelCheckoutSession -> service_checkout checkout_session_cancel
--     (business/refund_due.go and the void path; a refused cancel is logged and
--     the void proceeds, and a payment that still lands after the void is
--     recorded as refund-due, so the grant closes the page, it does not gate
--     the void)
--
-- The permission joins service-billing's existing service_checkout grant,
-- partition_tree at the platform root (20261204_01), next to
-- checkout_session_create and checkout_session_view: billing opens and reads
-- sessions for every tenant with the tenant's partition forwarded, so it
-- cancels them with the same scope.
--
-- checkout registers checkout_session_cancel in its setup Job from the
-- release that carries #400; until then the new tuple stays pending and
-- tenancy's ReconcilePending retries it.
--
-- Only additions. Idempotent: the row is inserted with ON CONFLICT DO NOTHING
-- and the policy moves to a new pending generation only when the permission
-- was actually inserted, so a re-run changes nothing.

WITH added AS (
    INSERT INTO service_account_authorization_permissions (id, tenant_id, partition_id, grant_id, permission, version)
    SELECT v.id, g.tenant_id, g.partition_id, g.id, v.perm, 1
    FROM service_account_authorization_grants g
    JOIN service_account_authorization_policies p ON p.id = g.policy_id
    JOIN service_accounts sa ON sa.id = p.service_account_id
    JOIN (VALUES
        ('dc95m2jfukkhtaunfp9g', 'service-billing', 'service_checkout', 'partition_tree', '', 'checkout_session_cancel')
    ) AS v(id, client_id, ns, scope, target, perm)
      ON v.client_id = sa.client_id
     AND v.ns = g.namespace
     AND v.scope = g.scope
     AND v.target = g.target_partition_id
    WHERE sa.deleted_at IS NULL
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
