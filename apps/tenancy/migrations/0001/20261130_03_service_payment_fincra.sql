-- Copyright 2023-2026 Ant Investor Ltd
-- Service account: service_payment_fincra
-- Fincra payment integration of service-payment (apps integrations fincra),
-- Hydra client_id service-payment-fincra. Records collection and payout
-- outcomes (payment StatusUpdate), reads payee names (profile) and per-tenant
-- Fincra connections (settings). Least privilege: payment_status_update,
-- profile_view, setting_view.
--
-- Rows are resolved by client_id and inserted with ON CONFLICT DO NOTHING, as
-- in 20260929_01_service_payment_flutterwave.sql, so the migration is also
-- safe where the client or service account was created by hand first (unique
-- client_id). The repair statements only touch such rows and are no-ops on a
-- greenfield database.

INSERT INTO clients (
    id, tenant_id, partition_id, name, client_id, client_secret,
    type, grant_types, scopes,
    token_endpoint_auth_method, service_account_id, properties, version
) VALUES (
    'dc689rjfukkntmrkk3ag',
    'c2f4j7au6s7f91uqnojg',
    'c2f4j7au6s7f91uqnokg',
    'sa-service_payment_fincra',
    'service-payment-fincra',
    '',
    'internal',
    '{"types": ["client_credentials"]}',
    'system_int openid',
    'private_key_jwt',
    'dc689rjfukkntmrkk3bg',
    '{"jwks_uri": "https://oauth2.stawi.org/.well-known/jwks.json"}',
    1
) ON CONFLICT DO NOTHING;

INSERT INTO service_accounts (
    id, tenant_id, partition_id, name, profile_id,
    client_id, client_ref, type, properties, version
)
SELECT 'dc689rjfukkntmrkk3bg', 'c2f4j7au6s7f91uqnojg', 'c2f4j7au6s7f91uqnokg', 'service_payment_fincra', 'dc689pjfukknnoahohm0',
       c.client_id, c.id, 'internal', '{}', 1
FROM clients c
WHERE c.client_id = 'service-payment-fincra'
ON CONFLICT DO NOTHING;

-- Root owns the bot profile (20261129_01 backfilled bindings only for the
-- service accounts that existed then); creation-time checks then refuse it to
-- every other tenant.
INSERT INTO service_account_profile_bindings (
    id, created_at, modified_at, version, tenant_id, partition_id
) VALUES (
    'dc689pjfukknnoahohm0', NOW(), NOW(), 1, 'c2f4j7au6s7f91uqnojg', 'c2f4j7au6s7f91uqnokg'
) ON CONFLICT (id) DO NOTHING;

-- Repair: bind a hand-created service account to its bot profile, name and
-- client row.
UPDATE service_accounts sa
SET name = 'service_payment_fincra',
    profile_id = 'dc689pjfukknnoahohm0',
    client_ref = c.id,
    type = 'internal',
    modified_at = NOW()
FROM clients c
WHERE c.client_id = 'service-payment-fincra'
  AND sa.client_id = c.client_id
  AND (sa.name IS DISTINCT FROM 'service_payment_fincra'
       OR sa.profile_id IS DISTINCT FROM 'dc689pjfukknnoahohm0'
       OR sa.client_ref IS DISTINCT FROM c.id
       OR sa.type IS DISTINCT FROM 'internal');

-- Repair: point a hand-created client row at its service account; the Hydra
-- client metadata is rebuilt from it on client sync.
UPDATE clients c
SET service_account_id = sa.id,
    token_endpoint_auth_method = 'private_key_jwt',
    modified_at = NOW()
FROM service_accounts sa
WHERE c.client_id = 'service-payment-fincra'
  AND sa.client_id = c.client_id
  AND (c.service_account_id IS DISTINCT FROM sa.id
       OR c.token_endpoint_auth_method IS DISTINCT FROM 'private_key_jwt');

INSERT INTO oauth_client_recipients (id, tenant_id, partition_id, client_ref, resource_audience, version)
SELECT v.id, c.tenant_id, c.partition_id, c.id, v.aud, 1
FROM clients c
CROSS JOIN (VALUES
    ('dc689rrfukknv8u4dbr0', 'https://api.stawi.org/payment'),
    ('dc689rrfukknv8u4dbrg', 'https://api.stawi.org/profile'),
    ('dc689rrfukknv8u4dbs0', 'https://api.stawi.org/settings')
) AS v(id, aud)
WHERE c.client_id = 'service-payment-fincra'
ON CONFLICT DO NOTHING;

INSERT INTO service_account_authorization_policies (id, tenant_id, partition_id, service_account_id, schema_version, generation, applied_generation, status, retry_count, version)
SELECT 'dc689rjfukkntmrkk3c0', sa.tenant_id, sa.partition_id, sa.id, 1, 1, 0, 'pending', 0, 1
FROM service_accounts sa
WHERE sa.client_id = 'service-payment-fincra'
ON CONFLICT DO NOTHING;

INSERT INTO service_account_authorization_grants (id, tenant_id, partition_id, policy_id, namespace, scope, version)
SELECT v.id, p.tenant_id, p.partition_id, p.id, v.ns, 'partition_tree', 1
FROM service_account_authorization_policies p
JOIN service_accounts sa ON sa.id = p.service_account_id
CROSS JOIN (VALUES
    ('dc689rrfukknv8u4dbsg', 'service_payment'),
    ('dc689rrfukknv8u4dbu0', 'service_profile'),
    ('dc689rrfukknv8u4dbv0', 'service_setting')
) AS v(id, ns)
WHERE sa.client_id = 'service-payment-fincra'
ON CONFLICT DO NOTHING;

INSERT INTO service_account_authorization_permissions (id, tenant_id, partition_id, grant_id, permission, version)
SELECT v.id, g.tenant_id, g.partition_id, g.id, v.perm, 1
FROM service_account_authorization_grants g
JOIN service_account_authorization_policies p ON p.id = g.policy_id
JOIN service_accounts sa ON sa.id = p.service_account_id
JOIN (VALUES
    ('dc689rrfukknv8u4dbt0', 'service_payment', 'payment_status_update'),
    ('dc689rrfukknv8u4dbug', 'service_profile', 'profile_view'),
    ('dc689rrfukknv8u4dbvg', 'service_setting', 'setting_view')
) AS v(id, ns, perm) ON v.ns = g.namespace
WHERE sa.client_id = 'service-payment-fincra'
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
  AND sa.client_id = 'service-payment-fincra'
  AND p.applied_generation = p.generation
  AND p.applied_generation > 0;
