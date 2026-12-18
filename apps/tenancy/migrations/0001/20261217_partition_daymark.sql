-- Copyright 2023-2026 Ant Investor Ltd
-- Daymark — Track anything, share it, follow what matters.
--
-- All IDs are stable xids registered in apps/tenancy/migrations/IDS.md.
-- Re-seeding is a no-op (ON CONFLICT DO NOTHING).

INSERT INTO tenants (id, tenant_id, partition_id, name, description, environment, version)
VALUES (
    'dchut14pf2t1tsu24so0',
    'dchut14pf2t1tsu24so0',
    'dchut14pf2t1tsu24sog',
    'Daymark',
    'Track anything, share it, follow what matters',
    'production',
    1
)
ON CONFLICT (id) DO NOTHING;

INSERT INTO partitions (id, tenant_id, partition_id, parent_id, name, description, allow_auto_access, properties, version)
VALUES (
    'dchut14pf2t1tsu24sog',
    'dchut14pf2t1tsu24so0',
    'dchut14pf2t1tsu24sog',
    'c2f4j7au6s7f91uqnokg',
    'Daymark',
    'Track anything, share it, follow what matters',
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
  ('dchut14pf2t1tsu24sp0',  NOW(), NOW(), 1, 'dchut14pf2t1tsu24so0', 'dchut14pf2t1tsu24sog', 'owner',  false, '{"description":"Full control across all services"}'),
  ('dchut14pf2t1tsu24spg',  NOW(), NOW(), 1, 'dchut14pf2t1tsu24so0', 'dchut14pf2t1tsu24sog', 'admin',  false, '{"description":"Manage partitions, access, roles, and pages"}'),
  ('dchut14pf2t1tsu24sq0', NOW(), NOW(), 1, 'dchut14pf2t1tsu24so0', 'dchut14pf2t1tsu24sog', 'member', true,  '{"description":"Read-only access, auto-assigned on access creation"}')
ON CONFLICT (id) DO NOTHING;

INSERT INTO clients (
    id, tenant_id, partition_id, name, client_id,
    type, grant_types, response_types, scopes, redirect_uris,
    logo_uri, post_logout_redirect_uris, token_endpoint_auth_method, version
) VALUES (
    'dchut14pf2t1tsu24sqg',
    'dchut14pf2t1tsu24so0', 'dchut14pf2t1tsu24sog',
    'Daymark',
    'dchut14pf2t1tsu24sr0',
    'public',
    '{"types": ["authorization_code","refresh_token"]}',
    '{"types": ["code"]}',
    'openid offline_access profile',
    '{"uris": ["org.stawi.daymark://sso/redirect", "https://accounts.stawi.org/_internal/fedcm-callback"]}',
    'https://static.stawi.org/logo.png',
    '{"uris": ["org.stawi.daymark://sso/logout"]}',
    'none',
    1
) ON CONFLICT (id) DO NOTHING;

INSERT INTO oauth_client_recipients (id, tenant_id, partition_id, client_ref, resource_audience, version) VALUES ('dchut1spf2t1v36tt6v0', 'dchut14pf2t1tsu24so0', 'dchut14pf2t1tsu24sog', 'dchut14pf2t1tsu24sqg', 'https://api.stawi.org/profile', 1) ON CONFLICT (id) DO NOTHING;
