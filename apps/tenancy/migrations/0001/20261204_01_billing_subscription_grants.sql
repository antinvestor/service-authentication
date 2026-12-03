-- Copyright 2023-2026 Ant Investor Ltd
-- Subscriptions through service-payment billing: the grants its two callers
-- need and have never held.
--
-- service-billing (apps/billing in service-payment, SA service_billing)
--   checkout CreateCheckoutSession -> service_checkout checkout_session_create
--   checkout GetCheckoutSession    -> service_checkout checkout_session_view
--     (business/checkout_integration.go: signup and renewal invoices open a
--     hosted checkout session; settlement reads it back)
--   trustage CreateWorkflow, ActivateWorkflow, ArchiveWorkflow
--                                  -> service_trustage workflow_manage
--   trustage ListWorkflows         -> service_trustage workflow_view
--     (business/renewal_scheduler.go, settlement_scheduler.go: one Trustage
--     one-shot per subscription renewal and per invoice settlement)
--   20261130_05 listed both as refused calls left for a follow-up. The client
--   already carries https://api.stawi.org/checkout; https://api.stawi.org/trustage
--   is added. Trustage calls back into billing's /_internal/billing routes with
--   BILLING_INTERNAL_ADMIN_TOKEN, not a token of its own, so trustage needs no
--   billing audience or grant.
--
-- opportunities-matching (Stawi CV matching, SA opportunities_matching)
--   collection StartSubscription, CancelSubscription
--                                  -> service_billing subscription_manage
--   collection CollectPayment, ConfirmPayment
--                                  -> service_billing payment_collect
--   billing GetSubscription, ListSubscriptions
--                                  -> service_billing subscription_view
--   plan catalog sync: GetCatalogVersion / SearchCatalogVersions
--                                  -> service_billing catalog_view
--     CreateCatalogVersion / PublishCatalogVersion -> catalog_manage
--     CreatePlan -> plan_manage, CreateComponent -> component_manage,
--     CreateTier (the plan's flat monthly price tier) -> tier_manage
--   (CollectionService is checked against BillingService's service_billing
--   namespace: apps/billing/cmd/main.go setupConnectServer.) Matching dials
--   billing with servicecatalog.ServiceBilling, audience
--   https://api.stawi.org/billing, which its client lacks; it is added.
--
-- Scope: partition_tree at the platform root, the same as both accounts'
-- existing peer grants (service-billing on service_payment / service_profile,
-- opportunities-matching on service_payment). The callers forward the
-- tenant's partition and the callee checks the permission there.
--
-- Only additions. A policy that gains a permission moves to a new pending
-- generation; tenancy's setup Job (ReconcilePending) then writes the new Keto
-- tuples. Grants in a namespace not registered yet (service_billing until
-- billing's setup Job runs) stay pending while the rest of the policy is
-- applied. Idempotent: rows are inserted with ON CONFLICT DO NOTHING and only
-- a statement that inserted a permission bumps a generation, so a re-run
-- changes nothing.

-- 1. Audiences. The client is marked unsynced so client sync rewrites its
-- Hydra audiences.
WITH added AS (
    INSERT INTO oauth_client_recipients (id, tenant_id, partition_id, client_ref, resource_audience, version)
    SELECT v.id, c.tenant_id, c.partition_id, c.id, v.aud, 1
    FROM clients c
    JOIN (VALUES
        ('dc8or5jfukku0goj51c0', 'service-billing', 'https://api.stawi.org/trustage'),
        ('dc8or5jfukku0goj51fg', 'opportunities-matching', 'https://api.stawi.org/billing')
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

-- 2. Grants, partition_tree on the policy's home partition (the root).
INSERT INTO service_account_authorization_grants (id, tenant_id, partition_id, policy_id, namespace, scope, version)
SELECT v.id, p.tenant_id, p.partition_id, p.id, v.ns, 'partition_tree', 1
FROM service_account_authorization_policies p
JOIN service_accounts sa ON sa.id = p.service_account_id
JOIN (VALUES
    ('dc8or5jfukku0goj51cg', 'service-billing', 'service_checkout'),
    ('dc8or5jfukku0goj51e0', 'service-billing', 'service_trustage'),
    ('dc8or5jfukku0goj51g0', 'opportunities-matching', 'service_billing')
) AS v(id, client_id, ns) ON v.client_id = sa.client_id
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
        ('dc8or5jfukku0goj51d0', 'service-billing', 'service_checkout', 'checkout_session_create'),
        ('dc8or5jfukku0goj51dg', 'service-billing', 'service_checkout', 'checkout_session_view'),
        ('dc8or5jfukku0goj51eg', 'service-billing', 'service_trustage', 'workflow_manage'),
        ('dc8or5jfukku0goj51f0', 'service-billing', 'service_trustage', 'workflow_view'),
        ('dc8or5jfukku0goj51gg', 'opportunities-matching', 'service_billing', 'subscription_manage'),
        ('dc8or5jfukku0goj51h0', 'opportunities-matching', 'service_billing', 'subscription_view'),
        ('dc8or5jfukku0goj51hg', 'opportunities-matching', 'service_billing', 'payment_collect'),
        ('dc8or5jfukku0goj51i0', 'opportunities-matching', 'service_billing', 'catalog_view'),
        ('dc8or5jfukku0goj51ig', 'opportunities-matching', 'service_billing', 'catalog_manage'),
        ('dc8or5jfukku0goj51j0', 'opportunities-matching', 'service_billing', 'plan_manage'),
        ('dc8or5jfukku0goj51jg', 'opportunities-matching', 'service_billing', 'component_manage'),
        ('dc8or5jfukku0goj51k0', 'opportunities-matching', 'service_billing', 'tier_manage')
    ) AS v(id, client_id, ns, perm) ON v.client_id = sa.client_id AND v.ns = g.namespace
    WHERE sa.deleted_at IS NULL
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
