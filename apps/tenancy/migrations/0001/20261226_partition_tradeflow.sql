-- Copyright 2023-2026 Ant Investor Ltd
-- Tradeflow — Offline-first operations and finance app for businesses and service providers.
--
-- All IDs are stable xids registered in apps/tenancy/migrations/IDS.md.
-- Re-seeding is a no-op (ON CONFLICT DO NOTHING).

INSERT INTO tenants (id, tenant_id, partition_id, name, description, environment, version)
VALUES (
    'dcnsjsjfukklbt5vbg90',
    'dcnsjsjfukklbt5vbg90',
    'dcnsjsjfukklbt5vbg9g',
    'Tradeflow',
    'Offline-first operations and finance app for businesses and service providers.',
    'production',
    1
)
ON CONFLICT (id) DO NOTHING;

INSERT INTO partitions (id, tenant_id, partition_id, parent_id, name, description, allow_auto_access, properties, version)
VALUES (
    'dcnsjsjfukklbt5vbg9g',
    'dcnsjsjfukklbt5vbg90',
    'dcnsjsjfukklbt5vbg9g',
    'c2f4j7au6s7f91uqnokg',
    'Tradeflow',
    'Offline-first operations and finance app for businesses and service providers.',
    true,
    '{
      "default_role": "user",
      "allow_auto_access": true,
      "support_contacts": {"msisdn": "+256757546244", "email": "info@stawi.org"}
    }',
    1
)
ON CONFLICT (id) DO NOTHING;

INSERT INTO partition_roles (id, created_at, modified_at, version, tenant_id, partition_id, name, is_default, properties) VALUES
  ('dcnsjsjfukklbt5vbga0',  NOW(), NOW(), 1, 'dcnsjsjfukklbt5vbg90', 'dcnsjsjfukklbt5vbg9g', 'owner',  false, '{"description":"Full control across all services"}'),
  ('dcnsjsjfukklbt5vbgag',  NOW(), NOW(), 1, 'dcnsjsjfukklbt5vbg90', 'dcnsjsjfukklbt5vbg9g', 'admin',  false, '{"description":"Manage partitions, access, roles, and pages"}'),
  ('dcnsjsjfukklbt5vbgb0', NOW(), NOW(), 1, 'dcnsjsjfukklbt5vbg90', 'dcnsjsjfukklbt5vbg9g', 'member', true,  '{"description":"Read-only access, auto-assigned on access creation"}')
ON CONFLICT (id) DO NOTHING;

INSERT INTO clients (
    id, tenant_id, partition_id, name, client_id,
    type, grant_types, response_types, scopes, redirect_uris,
    logo_uri, post_logout_redirect_uris, token_endpoint_auth_method, version
) VALUES (
    'dcnsjsjfukklbt5vbgbg',
    'dcnsjsjfukklbt5vbg90', 'dcnsjsjfukklbt5vbg9g',
    'Tradeflow',
    'dcnsjsjfukklbt5vbgc0',
    'public',
    '{"types": ["authorization_code","refresh_token"]}',
    '{"types": ["code"]}',
    'openid offline_access profile',
    '{"uris": ["org.stawi.tradeflow://sso/redirect", "https://accounts.stawi.org/_internal/fedcm-callback"]}',
    'https://stawi.org/images/logo.png',
    '{"uris": ["org.stawi.tradeflow://sso/logout"]}',
    'none',
    1
) ON CONFLICT (id) DO NOTHING;

INSERT INTO oauth_client_recipients (id, tenant_id, partition_id, client_ref, resource_audience, version) VALUES ('dcnsjsrfukkldad99j3g', 'dcnsjsjfukklbt5vbg90', 'dcnsjsjfukklbt5vbg9g', 'dcnsjsjfukklbt5vbgbg', 'https://api.stawi.org/profile', 1) ON CONFLICT (id) DO NOTHING;

INSERT INTO oauth_client_recipients (id, tenant_id, partition_id, client_ref, resource_audience, version) VALUES ('dcnsjsrfukkldad99j40', 'dcnsjsjfukklbt5vbg90', 'dcnsjsjfukklbt5vbg9g', 'dcnsjsjfukklbt5vbgbg', 'https://api.stawi.org/tradeflow', 1) ON CONFLICT (id) DO NOTHING;
