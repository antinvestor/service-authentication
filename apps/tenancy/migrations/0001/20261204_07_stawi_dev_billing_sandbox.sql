-- Copyright 2023-2026 Ant Investor Ltd
-- Service account: stawi_dev_billing_sandbox (TEST ONLY)
-- Hydra client_id stawi-dev-billing-sandbox.
--
-- Purpose: end-to-end tests of service-payment billing on stawi.dev against
-- the sandbox payment rails: catalog and plan setup, subscriptions, renewals,
-- invoices, payment collection and the refunds/credits that follow a sandbox
-- payment. Owner-approved on 2026-12-04. The sandbox rails are offered to the
-- stawi.dev partitions only, so the tests run there, under an account of
-- their own instead of borrowing a product service account of another
-- tenant (opportunities-matching, service-ats) whose grants and audit trail
-- belong to that product.
--
-- Least privilege: only the calls a billing end-to-end run makes.
--   service_billing
--     CreateCatalogVersion, PublishCatalogVersion  -> catalog_manage
--     GetCatalogVersion, SearchCatalogVersions     -> catalog_view
--     CreatePlan -> plan_manage, CreateComponent -> component_manage,
--     CreateTier -> tier_manage
--     CreateSubscription, CancelSubscription,
--     collection StartSubscription, CancelSubscription
--                                                  -> subscription_manage
--     GetSubscription, ListSubscriptions           -> subscription_view
--     collection CollectPayment, ConfirmPayment    -> payment_collect
--     CreateInvoice, IssueInvoice, VoidInvoice     -> invoice_manage
--     GetInvoice, SearchInvoices, GetReceipt, SearchReceipts,
--     GetCreditNote, SearchCreditNotes             -> invoice_view
--     (CollectionService is checked against service_billing:
--     apps/billing/cmd/main.go setupConnectServer, as in 20261204_01.)
--   service_checkout
--     CreateCheckoutSession                        -> checkout_session_create
--     GetCheckoutSession, ListPaymentMethods       -> checkout_session_view
-- No usage, billing-run, credit, discount, credit-note or payment-record
-- permission, no checkout links, and no namespace outside billing/checkout.
-- Audiences: https://api.stawi.org/billing and https://api.stawi.org/checkout
-- only.
--
-- Anchoring: every grant is partition_only with target_partition_id on the
-- stawi.dev partitions, the pattern of 20261204_02:
--   d7j42dspf2tfev9jfh40  stawi.dev            (tenant 9bsv0s0hijjg02z5lr4g)
--   9bsv0s0hijjb83qksr20  dev.stawi.dev        (tenant 9bsv0s0hijjghdbz96dg)
-- The account calls with X-Tenant-Id / X-Partition-Id of one of them; billing
-- and checkout adopt them for an internal service account and check the
-- permission on that partition. partition_only, not partition_tree: no
-- partition below them is tested. Never the platform root tree (that would
-- reach every tenant's billing) and never the Stawi CV partitions
-- (d7gi6lkpf2t67dlsqreg, d7gi6lkpf2t67dlsqrhg), whose catalog and
-- subscribers belong to opportunities.
--
-- Home tenant/partition is the platform root, like every other service
-- account; the home partition carries no grant. The root owns the bot profile
-- binding, so no other tenant can claim it.
--
-- Tokens: private_key_jwt (jwks_uri https://oauth2.stawi.org/.well-known/jwks.json),
-- the client assertion is issued by the accounts signer and exchanged at Hydra
-- with grant_type client_credentials and the billing or checkout audience,
-- the same flow the deployment smoke tests use (95-identity-e2e.sh). No
-- client secret exists.
--
-- Retire this account (a migration soft-deleting the client and service
-- account and withdrawing the policy, as 20261203_03 did for
-- service-payment-paddle) when sandbox billing testing on stawi.dev ends.
--
-- Rows are resolved by client_id and inserted with ON CONFLICT DO NOTHING, as
-- in 20261204_05_service_payment_paysafe.sql, so the migration is also safe
-- where the client or service account was created by hand first (unique
-- client_id). The repair statements only touch such rows and are no-ops on a
-- greenfield database.

INSERT INTO clients (
    id, tenant_id, partition_id, name, client_id, client_secret,
    type, grant_types, scopes,
    token_endpoint_auth_method, service_account_id, properties, version
) VALUES (
    'dc90q2bfukkn4jaqk0pg',
    'c2f4j7au6s7f91uqnojg',
    'c2f4j7au6s7f91uqnokg',
    'sa-stawi_dev_billing_sandbox',
    'stawi-dev-billing-sandbox',
    '',
    'internal',
    '{"types": ["client_credentials"]}',
    'system_int openid',
    'private_key_jwt',
    'dc90q2bfukkn4jaqk0qg',
    '{"jwks_uri": "https://oauth2.stawi.org/.well-known/jwks.json"}',
    1
) ON CONFLICT DO NOTHING;

INSERT INTO service_accounts (
    id, tenant_id, partition_id, name, profile_id,
    client_id, client_ref, type, properties, version
)
SELECT 'dc90q2bfukkn4jaqk0qg', 'c2f4j7au6s7f91uqnojg', 'c2f4j7au6s7f91uqnokg', 'stawi_dev_billing_sandbox', 'dc90q2bfukkn3np2h1s0',
       c.client_id, c.id, 'internal', '{}', 1
FROM clients c
WHERE c.client_id = 'stawi-dev-billing-sandbox'
ON CONFLICT DO NOTHING;

-- Root owns the bot profile; creation-time checks then refuse it to every
-- other tenant.
INSERT INTO service_account_profile_bindings (
    id, created_at, modified_at, version, tenant_id, partition_id
) VALUES (
    'dc90q2bfukkn3np2h1s0', NOW(), NOW(), 1, 'c2f4j7au6s7f91uqnojg', 'c2f4j7au6s7f91uqnokg'
) ON CONFLICT (id) DO NOTHING;

-- Repair: bind a hand-created service account to its bot profile, name and
-- client row.
UPDATE service_accounts sa
SET name = 'stawi_dev_billing_sandbox',
    profile_id = 'dc90q2bfukkn3np2h1s0',
    client_ref = c.id,
    type = 'internal',
    modified_at = NOW()
FROM clients c
WHERE c.client_id = 'stawi-dev-billing-sandbox'
  AND sa.client_id = c.client_id
  AND (sa.name IS DISTINCT FROM 'stawi_dev_billing_sandbox'
       OR sa.profile_id IS DISTINCT FROM 'dc90q2bfukkn3np2h1s0'
       OR sa.client_ref IS DISTINCT FROM c.id
       OR sa.type IS DISTINCT FROM 'internal');

-- Repair: point a hand-created client row at its service account; the Hydra
-- client metadata is rebuilt from it on client sync.
UPDATE clients c
SET service_account_id = sa.id,
    token_endpoint_auth_method = 'private_key_jwt',
    modified_at = NOW()
FROM service_accounts sa
WHERE c.client_id = 'stawi-dev-billing-sandbox'
  AND sa.client_id = c.client_id
  AND (c.service_account_id IS DISTINCT FROM sa.id
       OR c.token_endpoint_auth_method IS DISTINCT FROM 'private_key_jwt');

INSERT INTO oauth_client_recipients (id, tenant_id, partition_id, client_ref, resource_audience, version)
SELECT v.id, c.tenant_id, c.partition_id, c.id, v.aud, 1
FROM clients c
CROSS JOIN (VALUES
    ('dc90q2jfukkn5upksfm0', 'https://api.stawi.org/billing'),
    ('dc90q2jfukkn5upksfmg', 'https://api.stawi.org/checkout')
) AS v(id, aud)
WHERE c.client_id = 'stawi-dev-billing-sandbox'
ON CONFLICT DO NOTHING;

INSERT INTO service_account_authorization_policies (id, tenant_id, partition_id, service_account_id, schema_version, generation, applied_generation, status, retry_count, version)
SELECT 'dc90q2bfukkn4jaqk0r0', sa.tenant_id, sa.partition_id, sa.id, 1, 1, 0, 'pending', 0, 1
FROM service_accounts sa
WHERE sa.client_id = 'stawi-dev-billing-sandbox'
ON CONFLICT DO NOTHING;

-- Grants anchored on the stawi.dev partitions only.
INSERT INTO service_account_authorization_grants (id, tenant_id, partition_id, policy_id, namespace, scope, target_partition_id, version)
SELECT v.id, p.tenant_id, p.partition_id, p.id, v.ns, 'partition_only', v.target, 1
FROM service_account_authorization_policies p
JOIN service_accounts sa ON sa.id = p.service_account_id
CROSS JOIN (VALUES
    ('dc90q2jfukkn5upksfn0', 'service_billing',  'd7j42dspf2tfev9jfh40'),
    ('dc90q2jfukkn5upksfsg', 'service_checkout', 'd7j42dspf2tfev9jfh40'),
    ('dc90q2jfukkn6bq8vum0', 'service_billing',  '9bsv0s0hijjb83qksr20'),
    ('dc90q2jfukkn6bq8vurg', 'service_checkout', '9bsv0s0hijjb83qksr20')
) AS v(id, ns, target)
WHERE sa.client_id = 'stawi-dev-billing-sandbox'
  AND sa.deleted_at IS NULL
ON CONFLICT DO NOTHING;

INSERT INTO service_account_authorization_permissions (id, tenant_id, partition_id, grant_id, permission, version)
SELECT v.id, g.tenant_id, g.partition_id, g.id, v.perm, 1
FROM service_account_authorization_grants g
JOIN service_account_authorization_policies p ON p.id = g.policy_id
JOIN service_accounts sa ON sa.id = p.service_account_id
JOIN (VALUES
    ('dc90q2jfukkn5upksfng', 'd7j42dspf2tfev9jfh40', 'service_billing',  'catalog_manage'),
    ('dc90q2jfukkn5upksfo0', 'd7j42dspf2tfev9jfh40', 'service_billing',  'catalog_view'),
    ('dc90q2jfukkn5upksfog', 'd7j42dspf2tfev9jfh40', 'service_billing',  'component_manage'),
    ('dc90q2jfukkn5upksfp0', 'd7j42dspf2tfev9jfh40', 'service_billing',  'invoice_manage'),
    ('dc90q2jfukkn5upksfpg', 'd7j42dspf2tfev9jfh40', 'service_billing',  'invoice_view'),
    ('dc90q2jfukkn5upksfq0', 'd7j42dspf2tfev9jfh40', 'service_billing',  'payment_collect'),
    ('dc90q2jfukkn5upksfqg', 'd7j42dspf2tfev9jfh40', 'service_billing',  'plan_manage'),
    ('dc90q2jfukkn5upksfr0', 'd7j42dspf2tfev9jfh40', 'service_billing',  'subscription_manage'),
    ('dc90q2jfukkn5upksfrg', 'd7j42dspf2tfev9jfh40', 'service_billing',  'subscription_view'),
    ('dc90q2jfukkn5upksfs0', 'd7j42dspf2tfev9jfh40', 'service_billing',  'tier_manage'),
    ('dc90q2jfukkn5upksft0', 'd7j42dspf2tfev9jfh40', 'service_checkout', 'checkout_session_create'),
    ('dc90q2jfukkn5upksftg', 'd7j42dspf2tfev9jfh40', 'service_checkout', 'checkout_session_view'),
    ('dc90q2jfukkn6bq8vumg', '9bsv0s0hijjb83qksr20', 'service_billing',  'catalog_manage'),
    ('dc90q2jfukkn6bq8vun0', '9bsv0s0hijjb83qksr20', 'service_billing',  'catalog_view'),
    ('dc90q2jfukkn6bq8vung', '9bsv0s0hijjb83qksr20', 'service_billing',  'component_manage'),
    ('dc90q2jfukkn6bq8vuo0', '9bsv0s0hijjb83qksr20', 'service_billing',  'invoice_manage'),
    ('dc90q2jfukkn6bq8vuog', '9bsv0s0hijjb83qksr20', 'service_billing',  'invoice_view'),
    ('dc90q2jfukkn6bq8vup0', '9bsv0s0hijjb83qksr20', 'service_billing',  'payment_collect'),
    ('dc90q2jfukkn6bq8vupg', '9bsv0s0hijjb83qksr20', 'service_billing',  'plan_manage'),
    ('dc90q2jfukkn6bq8vuq0', '9bsv0s0hijjb83qksr20', 'service_billing',  'subscription_manage'),
    ('dc90q2jfukkn6bq8vuqg', '9bsv0s0hijjb83qksr20', 'service_billing',  'subscription_view'),
    ('dc90q2jfukkn6bq8vur0', '9bsv0s0hijjb83qksr20', 'service_billing',  'tier_manage'),
    ('dc90q2jfukkn6bq8vus0', '9bsv0s0hijjb83qksr20', 'service_checkout', 'checkout_session_create'),
    ('dc90q2jfukkn6bq8vusg', '9bsv0s0hijjb83qksr20', 'service_checkout', 'checkout_session_view')
) AS v(id, target, ns, perm) ON v.target = g.target_partition_id AND v.ns = g.namespace
WHERE sa.client_id = 'stawi-dev-billing-sandbox'
  AND sa.deleted_at IS NULL
  AND g.scope = 'partition_only'
ON CONFLICT DO NOTHING;

-- Repair: a policy already applied must be re-materialised so the permissions
-- reach Keto. A freshly inserted policy is already pending.
UPDATE service_account_authorization_policies p
SET generation = p.generation + 1,
    status = 'pending',
    modified_at = NOW()
FROM service_accounts sa
WHERE p.service_account_id = sa.id
  AND sa.client_id = 'stawi-dev-billing-sandbox'
  AND p.applied_generation = p.generation
  AND p.applied_generation > 0;
