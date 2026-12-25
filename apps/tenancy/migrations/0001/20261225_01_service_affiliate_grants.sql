-- Copyright 2023-2026 Ant Investor Ltd
-- Service account: service_affiliate (service-affiliate, Hydra client
-- service-affiliate).
--
-- Seeded here (same ids as domains/identity/bootstrap/affiliate-client.yaml)
-- so a fresh cluster has the client and service account even though tenancy's
-- setup Job runs before the identity bootstrap Kustomization. The bootstrap Job
-- keeps the audience recipients (/ledger, /payment, /profile, /notification,
-- /trustage and trustage's /affiliate) and the Hydra client sync. On an
-- existing cluster the rows are already there and the inserts do nothing.
--
-- The policy and permissions are what the affiliate setup Job (`setup
-- permissions notification-templates workflows programs`) and runtime call:
--
--   service_trustage      workflow_manage, workflow_view
--       `setup workflows` registers the ten affiliate_* schedules
--       (pkg/trustage/sync.go -> workflows.SyncFromFS: CreateWorkflow,
--       ActivateWorkflow, ListWorkflows).
--   service_notification  template_manage
--       `setup notification-templates` saves the payout and dispute templates
--       (common/notification RegisterTemplateSync -> TemplateSave).
--   service_ledger        transaction_manage
--       commission and payout postings (LedgerService.CreateTransaction).
--   service_payment       payment_send, payment_status_view
--       payout Send and Status (PaymentService).
--   service_profile       profile_view
--       KYC verification_status lookup (ProfileService.GetById).
--
-- Trustage runs the affiliate schedules: each workflow calls
-- affiliate.v1.AffiliateJobService/JobRun on service-affiliate with Trustage's
-- own token (client trustage, audience https://api.stawi.org/affiliate), which
-- needs job_run in namespace service_affiliate on the trustage policy.
--
-- Only additions: ON CONFLICT DO NOTHING. The policy is created only when the
-- account has none. A policy that gained a permission moves to a new pending
-- generation; tenancy's setup Job (ReconcilePending) materialises the tuples.
-- Re-running changes nothing.

-- 1. Bot profile binding, client and service account if absent.
INSERT INTO service_account_profile_bindings (
    id, created_at, modified_at, version, tenant_id, partition_id
) VALUES (
    '01kaffiliateprofile0000001', NOW(), NOW(), 1,
    'c2f4j7au6s7f91uqnojg', 'c2f4j7au6s7f91uqnokg'
) ON CONFLICT DO NOTHING;

INSERT INTO clients (
    id, created_at, modified_at, version, tenant_id, partition_id, name, client_id, client_secret,
    type, grant_types, scopes, token_endpoint_auth_method, service_account_id, properties
) VALUES (
    '01kaffiliateclient00000001', NOW(), NOW(), 1,
    'c2f4j7au6s7f91uqnojg', 'c2f4j7au6s7f91uqnokg',
    'sa-service_affiliate', 'service-affiliate', '',
    'internal', '{"types": ["client_credentials"]}', 'system_int openid',
    'private_key_jwt', '01kaffiliatesa000000000001',
    '{"jwks_uri": "https://oauth2.stawi.org/.well-known/jwks.json"}'
) ON CONFLICT DO NOTHING;

INSERT INTO service_accounts (
    id, created_at, modified_at, version, tenant_id, partition_id, name, profile_id,
    client_id, client_ref, type, properties
)
SELECT '01kaffiliatesa000000000001', NOW(), NOW(), 1, c.tenant_id, c.partition_id,
       'service_affiliate', '01kaffiliateprofile0000001',
       c.client_id, c.id, 'internal', '{}'
FROM clients c
WHERE c.client_id = 'service-affiliate' AND c.deleted_at IS NULL
ON CONFLICT DO NOTHING;

-- 2. Policy of service_affiliate, pending until applied to Keto.
INSERT INTO service_account_authorization_policies (
    id, created_at, modified_at, version, tenant_id, partition_id,
    service_account_id, schema_version, generation, applied_generation, status, retry_count
)
SELECT 'dcn90c3fukkm4f5ct150', NOW(), NOW(), 1, sa.tenant_id, sa.partition_id,
       sa.id, 1, 1, 0, 'pending', 0
FROM service_accounts sa
WHERE sa.client_id = 'service-affiliate'
  AND sa.deleted_at IS NULL
  AND NOT EXISTS (
      SELECT 1 FROM service_account_authorization_policies p
      WHERE p.service_account_id = sa.id AND p.deleted_at IS NULL
  )
ON CONFLICT DO NOTHING;

-- 3. Grants, partition_tree at the account's own (root) partition.
INSERT INTO service_account_authorization_grants (
    id, created_at, modified_at, version, tenant_id, partition_id, policy_id, namespace, scope, target_partition_id
)
SELECT v.id, NOW(), NOW(), 1, p.tenant_id, p.partition_id, p.id, v.ns, 'partition_tree', ''
FROM service_account_authorization_policies p
JOIN service_accounts sa ON sa.id = p.service_account_id
JOIN (VALUES
    ('dcn90c3fukkm4f5ct15g', 'service-affiliate', 'service_trustage'),
    ('dcn90c3fukkm4f5ct160', 'service-affiliate', 'service_notification'),
    ('dcn90c3fukkm4f5ct16g', 'service-affiliate', 'service_ledger'),
    ('dcn90c3fukkm4f5ct170', 'service-affiliate', 'service_payment'),
    ('dcn90c3fukkm4f5ct17g', 'service-affiliate', 'service_profile'),
    ('dcn90c3fukkm4f5ct180', 'trustage', 'service_affiliate')
) AS v(id, client_id, ns) ON v.client_id = sa.client_id
WHERE sa.deleted_at IS NULL
  AND p.deleted_at IS NULL
ON CONFLICT DO NOTHING;

-- 4. Permissions; every policy that gained one moves to a new pending
-- generation.
WITH added AS (
    INSERT INTO service_account_authorization_permissions (
        id, created_at, modified_at, version, tenant_id, partition_id, grant_id, permission
    )
    SELECT v.id, NOW(), NOW(), 1, g.tenant_id, g.partition_id, g.id, v.perm
    FROM service_account_authorization_grants g
    JOIN service_account_authorization_policies p ON p.id = g.policy_id
    JOIN service_accounts sa ON sa.id = p.service_account_id
    JOIN (VALUES
        ('dcn90c3fukkm4f5ct18g', 'service-affiliate', 'service_trustage', 'workflow_manage'),
        ('dcn90c3fukkm4f5ct190', 'service-affiliate', 'service_trustage', 'workflow_view'),
        ('dcn90c3fukkm4f5ct19g', 'service-affiliate', 'service_notification', 'template_manage'),
        ('dcn90c3fukkm4f5ct1a0', 'service-affiliate', 'service_ledger', 'transaction_manage'),
        ('dcn90c3fukkm4f5ct1ag', 'service-affiliate', 'service_payment', 'payment_send'),
        ('dcn90c3fukkm4f5ct1b0', 'service-affiliate', 'service_payment', 'payment_status_view'),
        ('dcn90c3fukkm4f5ct1bg', 'service-affiliate', 'service_profile', 'profile_view'),
        ('dcn90c3fukkm4f5ct1c0', 'trustage', 'service_affiliate', 'job_run')
    ) AS v(id, client_id, ns, perm)
      ON v.client_id = sa.client_id AND v.ns = g.namespace
    WHERE sa.deleted_at IS NULL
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
    JOIN added a ON a.grant_id = g.id
);
