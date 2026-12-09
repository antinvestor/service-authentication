-- Copyright 2023-2026 Ant Investor Ltd
-- Refunds and layaway: the grants service-payment v0.14.3 (billing) and
-- service-commerce v0.6.4 call with and have never held. Permission per RPC
-- from the callees' method_permissions annotations (service-payment
-- proto/payment/v1/payment.proto and proto/billing/v1/billing.proto, the
-- billing module commerce v0.6.4 builds against).
--
-- service-billing (service-payment apps/billing, SA service_billing)
--   payment Refund -> service_payment payment_refund
--     (business/invoice_refund.go: a paid invoice, or a layaway plan that
--     ended early, refunded through the provider that collected it;
--     business/subscription_refund.go RetryRefund: a queued subscription
--     refund retried). The refund's Status reads use payment_status_view,
--     held already.
--   The permission joins billing's existing service_payment grant,
--   partition_tree at the platform root, next to prompt_initiate and
--   payment_status_view (20261130_05): billing refunds for every tenant with
--   the invoice's partition forwarded, the same as it collects.
--
-- service-commerce (service-commerce apps/default, SA service_commerce)
--   billing CreateInvoice   -> service_billing invoice_manage
--     (business/billing.go syncInvoice: each order's invoice;
--     business/layaway.go CreateLayawayInvoice: the layaway plan's invoice)
--   billing RecordPayment   -> service_billing payment_record
--     (business/billing.go syncInvoice: a receipt per order payment)
--   billing IssueCreditNote -> service_billing credit_note_issue
--     (business/billing.go syncRefunds, syncCancellation)
--   billing CancelLayaway   -> service_billing credit_note_issue
--     (business/layaway.go CancelLayaway, MERCHANT or CUSTOMER initiator;
--     billing trusts the initiator only from a caller holding
--     credit_note_issue)
--   billing GetInvoice, QuoteLayaway, GetLayawayPolicy
--                           -> service_billing invoice_view
--     (business/layaway.go LayawayInvoice, QuoteLayaway, LayawayPolicy)
--   Commerce has held no service_billing grant since its billing documents
--   landed in v0.6.2, so every one of these calls is refused today; layaway
--   cannot open a plan without CreateInvoice. Every call runs in the shop's
--   own tenant and partition (business/billing.go tenancyOf), any shop, so
--   the new grant is partition_tree at the platform root, the scope of all
--   of commerce's peer grants (20260906_01, 20261019_02, 20261029_01). The
--   client lacks https://api.stawi.org/billing; it is added.
--
-- The billing permissions are coarse: invoice_manage also allows IssueInvoice
-- and VoidInvoice, invoice_view the invoice, receipt and credit note reads,
-- in any partition commerce calls in. That is the proto's granularity;
-- invoice_refund (RefundInvoicePayment) and the catalog, plan, subscription
-- and layaway policy permissions stay withheld.
--
-- Not granted: service-billing service_tenancy partition_manage
-- (UpdateLayawayPolicy writing a partition's layaway policy). No partition
-- has layaway enabled, and 20261130_05 removed service_tenancy from the
-- payment bots; granting it is left to an owner decision.
--
-- 20261130_05's allow-list cannot strip payment_refund: the migration runner
-- applies each file once, by name, and this file sorts after it.
--
-- Only additions. A policy that gains a permission moves to a new pending
-- generation; tenancy's setup Job (ReconcilePending) then writes the new Keto
-- tuples (a permission whose namespace has not registered it yet stays
-- pending and is retried). Idempotent: rows are inserted with ON CONFLICT DO
-- NOTHING, the client is marked unsynced only when it gained a recipient, and
-- a policy is bumped only when a permission was actually inserted, so a
-- re-run changes nothing.

-- 1. Audience. The client is marked unsynced so client sync rewrites its
-- Hydra audiences.
WITH added AS (
    INSERT INTO oauth_client_recipients (id, tenant_id, partition_id, client_ref, resource_audience, version)
    SELECT v.id, c.tenant_id, c.partition_id, c.id, v.aud, 1
    FROM clients c
    JOIN (VALUES
        ('dccsrgjfukkhc4qe87h0', 'service-commerce', 'https://api.stawi.org/billing')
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

-- 2. Commerce's service_billing grant, partition_tree on the policy's home
-- partition (the root).
INSERT INTO service_account_authorization_grants (id, tenant_id, partition_id, policy_id, namespace, scope, version)
SELECT v.id, p.tenant_id, p.partition_id, p.id, v.ns, 'partition_tree', 1
FROM service_account_authorization_policies p
JOIN service_accounts sa ON sa.id = p.service_account_id
JOIN (VALUES
    ('dccsrgjfukkhc4qe87hg', 'service-commerce', 'service_billing')
) AS v(id, client_id, ns) ON v.client_id = sa.client_id
WHERE sa.deleted_at IS NULL
  AND p.deleted_at IS NULL
ON CONFLICT DO NOTHING;

-- 3. Permissions, each on the account's root partition_tree grant in its
-- namespace; every policy that gained one moves to a new pending generation.
WITH added AS (
    INSERT INTO service_account_authorization_permissions (id, tenant_id, partition_id, grant_id, permission, version)
    SELECT v.id, g.tenant_id, g.partition_id, g.id, v.perm, 1
    FROM service_account_authorization_grants g
    JOIN service_account_authorization_policies p ON p.id = g.policy_id
    JOIN service_accounts sa ON sa.id = p.service_account_id
    JOIN (VALUES
        ('dccsrgjfukkhc4qe87i0', 'service-commerce', 'service_billing', 'invoice_view'),
        ('dccsrgjfukkhc4qe87ig', 'service-commerce', 'service_billing', 'invoice_manage'),
        ('dccsrgjfukkhc4qe87j0', 'service-commerce', 'service_billing', 'payment_record'),
        ('dccsrgjfukkhc4qe87jg', 'service-commerce', 'service_billing', 'credit_note_issue'),
        ('dccsrgjfukkhc4qe87k0', 'service-billing', 'service_payment', 'payment_refund')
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
