-- Copyright 2023-2026 Ant Investor Ltd
-- Service account: service_payment_paysafe
-- Paysafe card payments of service-payment (apps/integrations/paysafe), Hydra
-- client_id service-payment-paysafe. Records card payment, settlement and
-- refund outcomes (payment StatusUpdate), reads a prompt's recorded status
-- (payment Status: a redelivered prompt finds its transaction, a refund waits
-- until the payment has settled) and per-tenant Paysafe connections
-- (settings). It reads no profiles. Least privilege: payment_status_update,
-- payment_status_view, setting_view.
--
-- Unrelated to the retired service-payment-paddle account
-- (20261203_03_retire_payment_paddle.sql): different client_id and ids.
--
-- Rows are resolved by client_id and inserted with ON CONFLICT DO NOTHING, as
-- in 20261130_03_service_payment_fincra.sql, so the migration is also
-- safe where the client or service account was created by hand first (unique
-- client_id). The repair statements only touch such rows and are no-ops on a
-- greenfield database.

INSERT INTO clients (
    id, tenant_id, partition_id, name, client_id, client_secret,
    type, grant_types, scopes,
    token_endpoint_auth_method, service_account_id, properties, version
) VALUES (
    'dc8pksrfukkkrchk8kh0',
    'c2f4j7au6s7f91uqnojg',
    'c2f4j7au6s7f91uqnokg',
    'sa-service_payment_paysafe',
    'service-payment-paysafe',
    '',
    'internal',
    '{"types": ["client_credentials"]}',
    'system_int openid',
    'private_key_jwt',
    'dc8pksrfukkkrchk8khg',
    '{"jwks_uri": "https://oauth2.stawi.org/.well-known/jwks.json"}',
    1
) ON CONFLICT DO NOTHING;

INSERT INTO service_accounts (
    id, tenant_id, partition_id, name, profile_id,
    client_id, client_ref, type, properties, version
)
SELECT 'dc8pksrfukkkrchk8khg', 'c2f4j7au6s7f91uqnojg', 'c2f4j7au6s7f91uqnokg', 'service_payment_paysafe', 'dc8pksrfukkkrchk8ki0',
       c.client_id, c.id, 'internal', '{}', 1
FROM clients c
WHERE c.client_id = 'service-payment-paysafe'
ON CONFLICT DO NOTHING;

-- Root owns the bot profile (20261129_01 backfilled bindings only for the
-- service accounts that existed then); creation-time checks then refuse it to
-- every other tenant.
INSERT INTO service_account_profile_bindings (
    id, created_at, modified_at, version, tenant_id, partition_id
) VALUES (
    'dc8pksrfukkkrchk8ki0', NOW(), NOW(), 1, 'c2f4j7au6s7f91uqnojg', 'c2f4j7au6s7f91uqnokg'
) ON CONFLICT (id) DO NOTHING;

-- Repair: bind a hand-created service account to its bot profile, name and
-- client row.
UPDATE service_accounts sa
SET name = 'service_payment_paysafe',
    profile_id = 'dc8pksrfukkkrchk8ki0',
    client_ref = c.id,
    type = 'internal',
    modified_at = NOW()
FROM clients c
WHERE c.client_id = 'service-payment-paysafe'
  AND sa.client_id = c.client_id
  AND (sa.name IS DISTINCT FROM 'service_payment_paysafe'
       OR sa.profile_id IS DISTINCT FROM 'dc8pksrfukkkrchk8ki0'
       OR sa.client_ref IS DISTINCT FROM c.id
       OR sa.type IS DISTINCT FROM 'internal');

-- Repair: point a hand-created client row at its service account; the Hydra
-- client metadata is rebuilt from it on client sync.
UPDATE clients c
SET service_account_id = sa.id,
    token_endpoint_auth_method = 'private_key_jwt',
    modified_at = NOW()
FROM service_accounts sa
WHERE c.client_id = 'service-payment-paysafe'
  AND sa.client_id = c.client_id
  AND (c.service_account_id IS DISTINCT FROM sa.id
       OR c.token_endpoint_auth_method IS DISTINCT FROM 'private_key_jwt');

INSERT INTO oauth_client_recipients (id, tenant_id, partition_id, client_ref, resource_audience, version)
SELECT v.id, c.tenant_id, c.partition_id, c.id, v.aud, 1
FROM clients c
CROSS JOIN (VALUES
    ('dc8pksrfukkkrchk8kj0', 'https://api.stawi.org/payment'),
    ('dc8pksrfukkkrchk8kjg', 'https://api.stawi.org/settings')
) AS v(id, aud)
WHERE c.client_id = 'service-payment-paysafe'
ON CONFLICT DO NOTHING;

INSERT INTO service_account_authorization_policies (id, tenant_id, partition_id, service_account_id, schema_version, generation, applied_generation, status, retry_count, version)
SELECT 'dc8pksrfukkkrchk8kig', sa.tenant_id, sa.partition_id, sa.id, 1, 1, 0, 'pending', 0, 1
FROM service_accounts sa
WHERE sa.client_id = 'service-payment-paysafe'
ON CONFLICT DO NOTHING;

INSERT INTO service_account_authorization_grants (id, tenant_id, partition_id, policy_id, namespace, scope, version)
SELECT v.id, p.tenant_id, p.partition_id, p.id, v.ns, 'partition_tree', 1
FROM service_account_authorization_policies p
JOIN service_accounts sa ON sa.id = p.service_account_id
CROSS JOIN (VALUES
    ('dc8pksrfukkkrchk8kk0', 'service_payment'),
    ('dc8pksrfukkkrchk8klg', 'service_setting')
) AS v(id, ns)
WHERE sa.client_id = 'service-payment-paysafe'
ON CONFLICT DO NOTHING;

INSERT INTO service_account_authorization_permissions (id, tenant_id, partition_id, grant_id, permission, version)
SELECT v.id, g.tenant_id, g.partition_id, g.id, v.perm, 1
FROM service_account_authorization_grants g
JOIN service_account_authorization_policies p ON p.id = g.policy_id
JOIN service_accounts sa ON sa.id = p.service_account_id
JOIN (VALUES
    ('dc8pksrfukkkrchk8kkg', 'service_payment', 'payment_status_update'),
    ('dc8pksrfukkkrchk8kl0', 'service_payment', 'payment_status_view'),
    ('dc8pksrfukkkrchk8km0', 'service_setting', 'setting_view')
) AS v(id, ns, perm) ON v.ns = g.namespace
WHERE sa.client_id = 'service-payment-paysafe'
  AND g.scope = 'partition_tree'
ON CONFLICT DO NOTHING;

-- Repair: a policy already applied must be re-materialised so the permissions
-- reach Keto. A freshly inserted policy is already pending.
UPDATE service_account_authorization_policies p
SET generation = p.generation + 1,
    status = 'pending',
    modified_at = NOW()
FROM service_accounts sa
WHERE p.service_account_id = sa.id
  AND sa.client_id = 'service-payment-paysafe'
  AND p.applied_generation = p.generation
  AND p.applied_generation > 0;
