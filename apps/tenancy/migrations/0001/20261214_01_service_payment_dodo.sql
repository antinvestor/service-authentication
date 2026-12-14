-- Copyright 2023-2026 Ant Investor Ltd
-- Service account: service_payment_dodo
-- Dodo Payments integration of service-payment (apps/integrations/dodo),
-- Hydra client_id service-payment-dodo. Records payment outcomes
-- (payment_status_update), reads payee names (profile), per-tenant Dodo
-- connections (settings) and mirrors provider-managed subscriptions into
-- billing (provider_subscription_sync). Least privilege.
--
-- Rows are resolved by client_id and inserted with ON CONFLICT DO NOTHING, as
-- in 20260929_01_service_payment_flutterwave.sql, so the migration is also safe
-- where the client or service account was created by hand first.

INSERT INTO clients (
    id, tenant_id, partition_id, name, client_id, client_secret,
    type, grant_types, scopes,
    token_endpoint_auth_method, service_account_id, properties, version
) VALUES (
    '01m9v31fv2zn7sa4xzw5ah7w1v', 'c2f4j7au6s7f91uqnojg', 'c2f4j7au6s7f91uqnokg',
    'sa-service_payment_dodo', 'service-payment-dodo', '',
    'internal', '{"types": ["client_credentials"]}', 'system_int openid',
    'private_key_jwt', '01m9v31fv2cf0n8qp7c23ay2c8',
    '{"jwks_uri": "https://oauth2.stawi.org/.well-known/jwks.json"}', 1
) ON CONFLICT DO NOTHING;

INSERT INTO service_accounts (
    id, tenant_id, partition_id, name, profile_id,
    client_id, client_ref, type, properties, version
)
SELECT '01m9v31fv2cf0n8qp7c23ay2c8', 'c2f4j7au6s7f91uqnojg', 'c2f4j7au6s7f91uqnokg', 'service_payment_dodo', '01m9v31fv2a86z6dhm111tgn1d',
       c.client_id, c.id, 'internal', '{}', 1
FROM clients c
WHERE c.client_id = 'service-payment-dodo'
ON CONFLICT DO NOTHING;

-- Root owns the bot profile; creation-time checks refuse it to other tenants.
INSERT INTO service_account_profile_bindings (
    id, created_at, modified_at, version, tenant_id, partition_id
) VALUES (
    '01m9v31fv2a86z6dhm111tgn1d', NOW(), NOW(), 1, 'c2f4j7au6s7f91uqnojg', 'c2f4j7au6s7f91uqnokg'
) ON CONFLICT (id) DO NOTHING;

-- Repair: bind a hand-created service account to its bot profile, name and client row.
UPDATE service_accounts sa
SET name = 'service_payment_dodo',
    profile_id = '01m9v31fv2a86z6dhm111tgn1d',
    client_ref = c.id,
    type = 'internal',
    modified_at = NOW()
FROM clients c
WHERE c.client_id = 'service-payment-dodo'
  AND sa.client_id = c.client_id
  AND (sa.name IS DISTINCT FROM 'service_payment_dodo'
       OR sa.profile_id IS DISTINCT FROM '01m9v31fv2a86z6dhm111tgn1d'
       OR sa.client_ref IS DISTINCT FROM c.id
       OR sa.type IS DISTINCT FROM 'internal');

-- Repair: point a hand-created client row at its service account.
UPDATE clients c
SET service_account_id = sa.id,
    token_endpoint_auth_method = 'private_key_jwt',
    modified_at = NOW()
FROM service_accounts sa
WHERE c.client_id = 'service-payment-dodo'
  AND sa.client_id = c.client_id
  AND (c.service_account_id IS DISTINCT FROM sa.id
       OR c.token_endpoint_auth_method IS DISTINCT FROM 'private_key_jwt');

INSERT INTO oauth_client_recipients (id, tenant_id, partition_id, client_ref, resource_audience, version)
SELECT v.id, c.tenant_id, c.partition_id, c.id, v.aud, 1
FROM clients c
CROSS JOIN (VALUES
    ('01m9v31fv2kt659bcj6p5t6x3y', 'https://api.stawi.org/payment'),
    ('01m9v31fv2pa31ybkc9a9p2bqw', 'https://api.stawi.org/profile'),
    ('01m9v31fv22ykp20vmhabhnpzv', 'https://api.stawi.org/settings'),
    ('01m9v31fv21yk8mahwy4fmyc89', 'https://api.stawi.org/billing')
) AS v(id, aud)
WHERE c.client_id = 'service-payment-dodo'
ON CONFLICT DO NOTHING;

INSERT INTO service_account_authorization_policies (id, tenant_id, partition_id, service_account_id, schema_version, generation, applied_generation, status, retry_count, version)
SELECT '01m9v31fv2y2ntr05gwndanncr', sa.tenant_id, sa.partition_id, sa.id, 1, 1, 0, 'pending', 0, 1
FROM service_accounts sa
WHERE sa.client_id = 'service-payment-dodo'
ON CONFLICT DO NOTHING;

INSERT INTO service_account_authorization_grants (id, tenant_id, partition_id, policy_id, namespace, scope, version)
SELECT v.id, p.tenant_id, p.partition_id, p.id, v.ns, 'partition_tree', 1
FROM service_account_authorization_policies p
JOIN service_accounts sa ON sa.id = p.service_account_id
CROSS JOIN (VALUES
    ('01m9v31fv2eqsnb4hht3b1r2xa', 'service_payment'),
    ('01m9v31fv20957kxkhrv6ewvyf', 'service_profile'),
    ('01m9v31fv2q993d1f9fs1zjmcp', 'service_setting'),
    ('01m9v31fv2vm0htxe5xnsbepr7', 'service_billing')
) AS v(id, ns)
WHERE sa.client_id = 'service-payment-dodo'
ON CONFLICT DO NOTHING;

INSERT INTO service_account_authorization_permissions (id, tenant_id, partition_id, grant_id, permission, version)
SELECT v.id, g.tenant_id, g.partition_id, g.id, v.perm, 1
FROM service_account_authorization_grants g
JOIN service_account_authorization_policies p ON p.id = g.policy_id
JOIN service_accounts sa ON sa.id = p.service_account_id
JOIN (VALUES
    ('01m9v31fv24sm51v174gw71mpe', 'service_payment', 'payment_status_update'),
    ('01m9v31fv2243gwyyj9m198z9a', 'service_profile', 'profile_view'),
    ('01m9v31fv2kx49tv8wcpcz5sax', 'service_setting', 'setting_view'),
    ('01m9v31fv283v9w0b6g7thg6qd', 'service_billing', 'provider_subscription_sync')
) AS v(id, ns, perm) ON v.ns = g.namespace
WHERE sa.client_id = 'service-payment-dodo'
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
  AND sa.client_id = 'service-payment-dodo'
  AND p.applied_generation = p.generation
  AND p.applied_generation > 0;
