-- Copyright 2023-2026 Ant Investor Ltd
-- Billing invoices and documents: the grants their callers need.
--
-- Stawi CV one-time purchases are invoiced and receipted in service-billing
-- (stawi-opportunities/opportunities #353), billing renders and delivers its
-- invoices, receipts and credit notes with the issuing partition's branding
-- (service-payment #379-#387), and the hosted checkout pays only from profile
-- contacts and resolves one-off numbers to contacts (service-payment #382,
-- #384) with the partition's presentation read from tenancy. Permission per
-- RPC from the callees' method_permissions annotations.
--
-- service-ats (opportunities ATS, SA service_ats)
--   billing    CreateInvoice, VoidInvoice   -> service_billing invoice_manage
--   collection CollectPayment, ConfirmPayment -> service_billing payment_collect
--   (apps/ats/cmd/main.go: BILLING_INVOICES_URI builds pkg/billing
--   ConnectBilling; every call runs in Partition.ctx, the Stawi CV billing
--   partition BILLING_TENANT_ID / BILLING_PARTITION_ID, which the partition
--   interceptor sends as X-Tenant-Id / X-Partition-Id.) So partition_only on
--   the Stawi CV partition, d7gi6lkpf2t67dlsqreg (tenant d7gi6lkpf2t67dlsqre0)
--   in production and d7gi6lkpf2t67dlsqrhg (tenant d7gi6lkpf2t67dlsqrh0) in
--   development, the pair 20261129_04 and 20261204_02 anchor on. The client
--   lacks https://api.stawi.org/billing; it is added.
--
-- opportunities-matching (Stawi CV matching, SA opportunities_matching)
--   billing CreateInvoice, VoidInvoice       -> service_billing invoice_manage
--   billing SearchInvoices, SearchReceipts   -> service_billing invoice_view
--     (pkg/billing/invoices.go, through the same ConnectBilling and
--     Partition.ctx: one-time purchases and the GET /billing/invoices history)
--   CollectPayment / ConfirmPayment (payment_collect) are already held at the
--   root by 20261204_01 and are not repeated. invoice_manage and invoice_view
--   join the partition_only grants 20261204_02 anchored on the Stawi CV
--   partition: at the root they would let matching invoice, void or read any
--   tenant's customers.
--
-- service-payment-checkout (apps/checkout, SA service_checkout)
--   profile CreateContact                    -> service_profile contact_manage
--     (business/checkout.go oneOffContactID). GetById (profile_view) and
--     Update (profile_update, payer_name.go) are held already.
--   tenancy GetPartition                     -> service_tenancy partition_view
--     (pkg/presentation TenancyPartitions: per-partition checkout branding)
--   Checkout serves every tenant's sessions, so both stay partition_tree at
--   the platform root, the scope of its existing grants (20261130_05). The
--   client already carries /profile and /tenancy.
--
-- service-billing (apps/billing, SA service_billing)
--   notification Send                        -> service_notification notification_send
--     (business/document_service.go Deliver: documentContext puts the call in
--     the invoice's own tenant and partition, any tenant)
--   tenancy GetPartition                     -> service_tenancy partition_view
--     (business/issuer.go TenancyIssuerSource: the issuing partition's legal
--     details and branding, any tenant)
--   Both partition_tree at the platform root, like billing's other grants.
--   notification TemplateSave                -> service_notification template_manage
--     (cmd/main.go notification.RegisterTemplateSync: the setup Job upserts
--     billing's document templates with no tenancy on the context, so the
--     check is on the account's home partition). partition_only on the home
--     partition (the root): it may save templates there and in no tenant.
--   20261130_05 dropped https://api.stawi.org/notification from billing when
--   it called no notification RPC; it is added back. /tenancy is present.
--
-- Only additions. A policy that gains a permission moves to a new pending
-- generation; tenancy's setup Job (ReconcilePending) then writes the new Keto
-- tuples. Idempotent: rows are inserted with ON CONFLICT DO NOTHING, a client
-- is marked unsynced only when it gained a recipient, and a policy is bumped
-- only when a statement inserted a permission, so a re-run changes nothing.

-- 1. Audiences. A client that gains one is marked unsynced so client sync
-- rewrites its Hydra audiences.
WITH added AS (
    INSERT INTO oauth_client_recipients (id, tenant_id, partition_id, client_ref, resource_audience, version)
    SELECT v.id, c.tenant_id, c.partition_id, c.id, v.aud, 1
    FROM clients c
    JOIN (VALUES
        ('dc8vobrfukktjf3deq30', 'service-ats', 'https://api.stawi.org/billing'),
        ('dc8vobrfukktjf3deq3g', 'service-billing', 'https://api.stawi.org/notification')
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

-- 2. Grants. An empty target anchors on the policy's home partition (the
-- root).
INSERT INTO service_account_authorization_grants (id, tenant_id, partition_id, policy_id, namespace, scope, target_partition_id, version)
SELECT v.id, p.tenant_id, p.partition_id, p.id, v.ns, v.scope, v.target, 1
FROM service_account_authorization_policies p
JOIN service_accounts sa ON sa.id = p.service_account_id
JOIN (VALUES
    ('dc8vobrfukktjf3deq40', 'service-ats', 'service_billing', 'partition_only', 'd7gi6lkpf2t67dlsqreg'),
    ('dc8vobrfukktjf3deq4g', 'service-ats', 'service_billing', 'partition_only', 'd7gi6lkpf2t67dlsqrhg'),
    ('dc8vobrfukktjf3deq50', 'service-payment-checkout', 'service_tenancy', 'partition_tree', ''),
    ('dc8vobrfukktjf3deq5g', 'service-billing', 'service_notification', 'partition_tree', ''),
    ('dc8vobrfukktjf3deq60', 'service-billing', 'service_notification', 'partition_only', ''),
    ('dc8vobrfukktjf3deq6g', 'service-billing', 'service_tenancy', 'partition_tree', '')
) AS v(id, client_id, ns, scope, target) ON v.client_id = sa.client_id
WHERE sa.deleted_at IS NULL
ON CONFLICT DO NOTHING;

-- 3. Permissions; every policy that gained one moves to a new pending
-- generation.
WITH added AS (
    INSERT INTO service_account_authorization_permissions (id, tenant_id, partition_id, grant_id, permission, version)
    SELECT v.id, g.tenant_id, g.partition_id, g.id, v.perm, 1
    FROM service_account_authorization_grants g
    JOIN service_account_authorization_policies p ON p.id = g.policy_id
    JOIN service_accounts sa ON sa.id = p.service_account_id
    JOIN (VALUES
        ('dc8vobrfukktjf3deq70', 'service-ats', 'service_billing', 'partition_only', 'd7gi6lkpf2t67dlsqreg', 'invoice_manage'),
        ('dc8vobrfukktjf3deq7g', 'service-ats', 'service_billing', 'partition_only', 'd7gi6lkpf2t67dlsqreg', 'payment_collect'),
        ('dc8vobrfukktjf3deq80', 'service-ats', 'service_billing', 'partition_only', 'd7gi6lkpf2t67dlsqrhg', 'invoice_manage'),
        ('dc8vobrfukktjf3deq8g', 'service-ats', 'service_billing', 'partition_only', 'd7gi6lkpf2t67dlsqrhg', 'payment_collect'),
        ('dc8vobrfukktjf3deq90', 'opportunities-matching', 'service_billing', 'partition_only', 'd7gi6lkpf2t67dlsqreg', 'invoice_manage'),
        ('dc8vobrfukktjf3deq9g', 'opportunities-matching', 'service_billing', 'partition_only', 'd7gi6lkpf2t67dlsqreg', 'invoice_view'),
        ('dc8vobrfukktjf3deqa0', 'opportunities-matching', 'service_billing', 'partition_only', 'd7gi6lkpf2t67dlsqrhg', 'invoice_manage'),
        ('dc8vobrfukktjf3deqag', 'opportunities-matching', 'service_billing', 'partition_only', 'd7gi6lkpf2t67dlsqrhg', 'invoice_view'),
        ('dc8vobrfukktjf3deqb0', 'service-payment-checkout', 'service_profile', 'partition_tree', '', 'contact_manage'),
        ('dc8vobrfukktjf3deqbg', 'service-payment-checkout', 'service_tenancy', 'partition_tree', '', 'partition_view'),
        ('dc8vobrfukktjf3deqc0', 'service-billing', 'service_notification', 'partition_tree', '', 'notification_send'),
        ('dc8vobrfukktjf3deqcg', 'service-billing', 'service_notification', 'partition_only', '', 'template_manage'),
        ('dc8vobrfukktjf3deqd0', 'service-billing', 'service_tenancy', 'partition_tree', '', 'partition_view')
    ) AS v(id, client_id, ns, scope, target, perm)
      ON v.client_id = sa.client_id
     AND v.ns = g.namespace
     AND v.scope = g.scope
     AND v.target = g.target_partition_id
    WHERE sa.deleted_at IS NULL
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
