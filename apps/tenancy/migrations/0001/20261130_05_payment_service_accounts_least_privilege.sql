-- Copyright 2023-2026 Ant Investor Ltd
-- Payment service accounts keep only the permissions their code calls.
--
-- Every payment account was seeded with partition_tree grants at the platform
-- root on service_notification, service_profile, service_tenancy (and some on
-- service_payment / service_ledger) carrying every permission of each
-- namespace: tenant_manage, client_manage, service_account_manage,
-- access_manage, role_manage, permission_grant, notification and template
-- management and so on. A compromised payment bot could make anyone an admin
-- of any partition.
--
-- What the code calls (service-payment, outbound Connect clients; permission
-- per RPC from the method_permissions annotations):
--
--   service-payment (apps/default)
--     ledger  CreateAccount      -> service_ledger  account_manage
--     ledger  SearchAccounts     -> service_ledger  account_view
--     ledger  CreateTransaction  -> service_ledger  transaction_manage
--     profile GetById            -> service_profile profile_view
--     (the tenancy client is constructed but never called)
--   service-payment-checkout (apps/checkout, SA name service_checkout)
--     payment InitiatePrompt     -> service_payment prompt_initiate
--     payment Status             -> service_payment payment_status_view
--     profile GetById / Update   -> service_profile profile_view, profile_update
--   service-billing (apps/billing; ledger is used in-process, not over RPC)
--     payment InitiatePrompt     -> service_payment prompt_initiate
--     payment Status             -> service_payment payment_status_view
--     profile GetById            -> service_profile profile_view
--   service-payment-{airtel,jenga,mpesa,mtn,polar}
--     payment Status, StatusUpdate -> service_payment payment_status_view, payment_status_update
--   service-payment-pawapay
--     payment StatusUpdate       -> service_payment payment_status_update
--   service-payment-fincra (seeded by its own migration with exactly these)
--     payment StatusUpdate       -> service_payment payment_status_update
--     profile GetById            -> service_profile profile_view
--     settings Get               -> service_setting setting_view
--   service-ledger (apps/ledger): calls no peer; it keeps no grants.
--
-- Calls the code makes that were never granted, before or after this file,
-- and so are refused today (left for a deliberate follow-up, not widened
-- here): settings Get by airtel/jenga/mpesa/mtn/pawapay/polar
-- (service_setting setting_view; they fall back to header/env credentials);
-- polar -> billing SyncProviderSubscription (service_billing
-- provider_subscription_sync); billing -> checkout Create/GetCheckoutSession
-- (service_checkout) and -> Trustage workflows (service_trustage).
--
-- No payment code calls the notification service or any tenancy RPC, so the
-- unused https://api.stawi.org/notification audience is dropped from these
-- clients too (step 4; /tenancy stays: tenancy adds it to every internal
-- client for permission registration). The one tenancy call every payment
-- setup Job makes, POST
-- /_internal/register/permissions, is authorised by namespace ownership, not
-- by Keto. So service_notification and service_tenancy go entirely and
-- access_manage / role_manage / permission_grant are held by no payment bot.
--
-- The kept grants stay partition_tree at the platform root: these bots act for
-- every tenant (callers forward the tenant's X-Tenant-Id / X-Partition-Id and
-- the callee checks the permission on that partition), so a narrower anchor
-- would refuse real payments.
--
-- Only removals: every kept permission already exists on these accounts. A
-- policy that is about to lose anything first moves to a new pending
-- generation; tenancy's setup Job (ReconcilePending) then diffs it against
-- service_account_applied_tuples and deletes the withdrawn Keto tuples.
-- Idempotent: a re-run finds nothing to remove, so it bumps and deletes
-- nothing. Each statement carries the allow-list itself (no temporary tables),
-- so the file is correct whether or not the runner wraps it in a transaction.

-- 1. A policy with anything to remove moves to a new pending generation.
WITH allowed (client_id, namespace, permission) AS (VALUES
    ('service-payment', 'service_ledger', 'account_manage'),
    ('service-payment', 'service_ledger', 'account_view'),
    ('service-payment', 'service_ledger', 'transaction_manage'),
    ('service-payment', 'service_profile', 'profile_view'),
    ('service-payment-checkout', 'service_payment', 'prompt_initiate'),
    ('service-payment-checkout', 'service_payment', 'payment_status_view'),
    ('service-payment-checkout', 'service_profile', 'profile_view'),
    ('service-payment-checkout', 'service_profile', 'profile_update'),
    ('service-billing', 'service_payment', 'prompt_initiate'),
    ('service-billing', 'service_payment', 'payment_status_view'),
    ('service-billing', 'service_profile', 'profile_view'),
    ('service-payment-airtel', 'service_payment', 'payment_status_update'),
    ('service-payment-airtel', 'service_payment', 'payment_status_view'),
    ('service-payment-jenga', 'service_payment', 'payment_status_update'),
    ('service-payment-jenga', 'service_payment', 'payment_status_view'),
    ('service-payment-mpesa', 'service_payment', 'payment_status_update'),
    ('service-payment-mpesa', 'service_payment', 'payment_status_view'),
    ('service-payment-mtn', 'service_payment', 'payment_status_update'),
    ('service-payment-mtn', 'service_payment', 'payment_status_view'),
    ('service-payment-polar', 'service_payment', 'payment_status_update'),
    ('service-payment-polar', 'service_payment', 'payment_status_view'),
    ('service-payment-pawapay', 'service_payment', 'payment_status_update'),
    ('service-payment-fincra', 'service_payment', 'payment_status_update'),
    ('service-payment-fincra', 'service_profile', 'profile_view'),
    ('service-payment-fincra', 'service_setting', 'setting_view')
)
UPDATE service_account_authorization_policies p
SET generation = CASE WHEN p.applied_generation >= p.generation THEN p.generation + 1 ELSE p.generation END,
    status = 'pending',
    retry_count = 0,
    last_error_code = '',
    last_error = '',
    next_attempt_at = NULL,
    modified_at = NOW()
FROM service_accounts sa
WHERE p.service_account_id = sa.id
  AND sa.deleted_at IS NULL
  AND sa.client_id IN (
    'service-payment', 'service-payment-checkout', 'service-billing', 'service-ledger',
    'service-payment-airtel', 'service-payment-jenga', 'service-payment-mpesa',
    'service-payment-mtn', 'service-payment-polar', 'service-payment-pawapay',
    'service-payment-fincra')
  AND (EXISTS (
          SELECT 1
          FROM service_account_authorization_grants g
          JOIN service_account_authorization_permissions perm ON perm.grant_id = g.id
          WHERE g.policy_id = p.id
            AND NOT EXISTS (
          SELECT 1 FROM allowed a
          WHERE a.client_id = sa.client_id
            AND a.namespace = g.namespace
            AND a.permission = perm.permission))
       OR EXISTS (
          SELECT 1
          FROM service_account_authorization_grants g
          WHERE g.policy_id = p.id
            AND NOT EXISTS (
                SELECT 1 FROM allowed a
                WHERE a.client_id = sa.client_id AND a.namespace = g.namespace)));

-- 2. Permissions the code does not call.
WITH allowed (client_id, namespace, permission) AS (VALUES
    ('service-payment', 'service_ledger', 'account_manage'),
    ('service-payment', 'service_ledger', 'account_view'),
    ('service-payment', 'service_ledger', 'transaction_manage'),
    ('service-payment', 'service_profile', 'profile_view'),
    ('service-payment-checkout', 'service_payment', 'prompt_initiate'),
    ('service-payment-checkout', 'service_payment', 'payment_status_view'),
    ('service-payment-checkout', 'service_profile', 'profile_view'),
    ('service-payment-checkout', 'service_profile', 'profile_update'),
    ('service-billing', 'service_payment', 'prompt_initiate'),
    ('service-billing', 'service_payment', 'payment_status_view'),
    ('service-billing', 'service_profile', 'profile_view'),
    ('service-payment-airtel', 'service_payment', 'payment_status_update'),
    ('service-payment-airtel', 'service_payment', 'payment_status_view'),
    ('service-payment-jenga', 'service_payment', 'payment_status_update'),
    ('service-payment-jenga', 'service_payment', 'payment_status_view'),
    ('service-payment-mpesa', 'service_payment', 'payment_status_update'),
    ('service-payment-mpesa', 'service_payment', 'payment_status_view'),
    ('service-payment-mtn', 'service_payment', 'payment_status_update'),
    ('service-payment-mtn', 'service_payment', 'payment_status_view'),
    ('service-payment-polar', 'service_payment', 'payment_status_update'),
    ('service-payment-polar', 'service_payment', 'payment_status_view'),
    ('service-payment-pawapay', 'service_payment', 'payment_status_update'),
    ('service-payment-fincra', 'service_payment', 'payment_status_update'),
    ('service-payment-fincra', 'service_profile', 'profile_view'),
    ('service-payment-fincra', 'service_setting', 'setting_view')
)
DELETE FROM service_account_authorization_permissions perm
USING service_account_authorization_grants g,
      service_account_authorization_policies p,
      service_accounts sa
WHERE perm.grant_id = g.id
  AND g.policy_id = p.id
  AND p.service_account_id = sa.id
  AND sa.deleted_at IS NULL
  AND sa.client_id IN (
    'service-payment', 'service-payment-checkout', 'service-billing', 'service-ledger',
    'service-payment-airtel', 'service-payment-jenga', 'service-payment-mpesa',
    'service-payment-mtn', 'service-payment-polar', 'service-payment-pawapay',
    'service-payment-fincra')
  AND NOT EXISTS (
          SELECT 1 FROM allowed a
          WHERE a.client_id = sa.client_id
            AND a.namespace = g.namespace
            AND a.permission = perm.permission);

-- 3. Grants in namespaces the account no longer uses (now without
-- permissions; a grant with no permission cannot be reconciled).
WITH allowed (client_id, namespace, permission) AS (VALUES
    ('service-payment', 'service_ledger', 'account_manage'),
    ('service-payment', 'service_ledger', 'account_view'),
    ('service-payment', 'service_ledger', 'transaction_manage'),
    ('service-payment', 'service_profile', 'profile_view'),
    ('service-payment-checkout', 'service_payment', 'prompt_initiate'),
    ('service-payment-checkout', 'service_payment', 'payment_status_view'),
    ('service-payment-checkout', 'service_profile', 'profile_view'),
    ('service-payment-checkout', 'service_profile', 'profile_update'),
    ('service-billing', 'service_payment', 'prompt_initiate'),
    ('service-billing', 'service_payment', 'payment_status_view'),
    ('service-billing', 'service_profile', 'profile_view'),
    ('service-payment-airtel', 'service_payment', 'payment_status_update'),
    ('service-payment-airtel', 'service_payment', 'payment_status_view'),
    ('service-payment-jenga', 'service_payment', 'payment_status_update'),
    ('service-payment-jenga', 'service_payment', 'payment_status_view'),
    ('service-payment-mpesa', 'service_payment', 'payment_status_update'),
    ('service-payment-mpesa', 'service_payment', 'payment_status_view'),
    ('service-payment-mtn', 'service_payment', 'payment_status_update'),
    ('service-payment-mtn', 'service_payment', 'payment_status_view'),
    ('service-payment-polar', 'service_payment', 'payment_status_update'),
    ('service-payment-polar', 'service_payment', 'payment_status_view'),
    ('service-payment-pawapay', 'service_payment', 'payment_status_update'),
    ('service-payment-fincra', 'service_payment', 'payment_status_update'),
    ('service-payment-fincra', 'service_profile', 'profile_view'),
    ('service-payment-fincra', 'service_setting', 'setting_view')
)
DELETE FROM service_account_authorization_grants g
USING service_account_authorization_policies p,
      service_accounts sa
WHERE g.policy_id = p.id
  AND p.service_account_id = sa.id
  AND sa.deleted_at IS NULL
  AND sa.client_id IN (
    'service-payment', 'service-payment-checkout', 'service-billing', 'service-ledger',
    'service-payment-airtel', 'service-payment-jenga', 'service-payment-mpesa',
    'service-payment-mtn', 'service-payment-polar', 'service-payment-pawapay',
    'service-payment-fincra')
  AND NOT EXISTS (
      SELECT 1 FROM allowed a
      WHERE a.client_id = sa.client_id AND a.namespace = g.namespace)
  AND NOT EXISTS (
      SELECT 1 FROM service_account_authorization_permissions perm
      WHERE perm.grant_id = g.id);

-- 4. The notification audience: no payment client calls notification. The
-- client is marked unsynced so client sync rewrites its Hydra audiences.
WITH dropped AS (
    DELETE FROM oauth_client_recipients r
    USING clients c
    WHERE r.client_ref = c.id
      AND c.deleted_at IS NULL
      AND c.client_id IN (
        'service-payment', 'service-payment-checkout', 'service-billing', 'service-ledger',
        'service-payment-airtel', 'service-payment-jenga', 'service-payment-mpesa',
        'service-payment-mtn', 'service-payment-polar', 'service-payment-pawapay',
        'service-payment-fincra')
      AND r.resource_audience = 'https://api.stawi.org/notification'
    RETURNING r.client_ref
)
UPDATE clients c
SET synced_at = NULL,
    modified_at = NOW()
FROM (SELECT DISTINCT client_ref FROM dropped) d
WHERE c.id = d.client_ref;
