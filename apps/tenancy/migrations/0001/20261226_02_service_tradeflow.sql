-- Copyright 2023-2026 Ant Investor Ltd
-- Service account: service_tradeflow (Tradeflow platform service, stawi-org/service-tradeflow).
-- Owns the service_tradeflow permission namespace; Hydra client_id service-tradeflow.
-- Peers: trustage (workflow registration), notification (templates + reminders),
-- profile (party profile lookup) and tenancy (partition view).

INSERT INTO clients (
    id, tenant_id, partition_id, name, client_id, client_secret,
    type, grant_types, scopes,
    token_endpoint_auth_method, service_account_id, properties, version
) VALUES (
    'dcnsk03fukklf9iu9gig',
    'c2f4j7au6s7f91uqnojg',
    'c2f4j7au6s7f91uqnokg',
    'sa-service_tradeflow',
    'service-tradeflow',
    '',
    'internal',
    '{"types": ["client_credentials"]}',
    'system_int openid',
    'private_key_jwt',
    'dcnsk03fukklf9iu9gj0',
    '{"jwks_uri": "https://oauth2.stawi.org/.well-known/jwks.json"}',
    1
) ON CONFLICT (id) DO NOTHING;

INSERT INTO service_accounts (
    id, tenant_id, partition_id, name, profile_id,
    client_id, client_ref, type, properties, version
) VALUES (
    'dcnsk03fukklf9iu9gj0',
    'c2f4j7au6s7f91uqnojg',
    'c2f4j7au6s7f91uqnokg',
    'service_tradeflow',
    'dcnsk03fukklf9iu9gjg',
    'service-tradeflow',
    'dcnsk03fukklf9iu9gig',
    'internal',
    '{}',
    1
) ON CONFLICT (id) DO NOTHING;

-- Token audiences the service requests.
INSERT INTO public.oauth_client_recipients (
    id, created_at, modified_at, version, tenant_id, partition_id, client_ref, resource_audience
) VALUES
    ('dcnsk03fukklf9iu9gkg', NOW(), NOW(), 1, 'c2f4j7au6s7f91uqnojg', 'c2f4j7au6s7f91uqnokg', 'dcnsk03fukklf9iu9gig', 'https://api.stawi.org/tradeflow'),
    ('dcnsk03fukklf9iu9gl0', NOW(), NOW(), 1, 'c2f4j7au6s7f91uqnojg', 'c2f4j7au6s7f91uqnokg', 'dcnsk03fukklf9iu9gig', 'https://api.stawi.org/profile'),
    ('dcnsk03fukklf9iu9glg', NOW(), NOW(), 1, 'c2f4j7au6s7f91uqnojg', 'c2f4j7au6s7f91uqnokg', 'dcnsk03fukklf9iu9gig', 'https://api.stawi.org/tenancy'),
    ('dcnsk03fukklf9iu9gm0', NOW(), NOW(), 1, 'c2f4j7au6s7f91uqnojg', 'c2f4j7au6s7f91uqnokg', 'dcnsk03fukklf9iu9gig', 'https://api.stawi.org/notification'),
    ('dcnsk03fukklf9iu9gmg', NOW(), NOW(), 1, 'c2f4j7au6s7f91uqnojg', 'c2f4j7au6s7f91uqnokg', 'dcnsk03fukklf9iu9gig', 'https://api.stawi.org/trustage')
ON CONFLICT (client_ref, resource_audience) DO NOTHING;

-- Trustage may call the Tradeflow reminder job and sync endpoints.
WITH added AS (
    INSERT INTO public.oauth_client_recipients (id, created_at, modified_at, version, tenant_id, partition_id, client_ref, resource_audience)
    SELECT 'dcnsk03fukklf9iu9gu0', NOW(), NOW(), 1, c.tenant_id, c.partition_id, c.id, 'https://api.stawi.org/tradeflow'
    FROM public.clients c
    WHERE c.client_id = 'trustage'
      AND c.deleted_at IS NULL
    ON CONFLICT DO NOTHING
    RETURNING client_ref
)
UPDATE public.clients c
SET synced_at = NULL,
    modified_at = NOW()
FROM (SELECT DISTINCT client_ref FROM added) a
WHERE c.id = a.client_ref;

INSERT INTO public.service_account_authorization_policies (
    id, created_at, modified_at, created_by, modified_by, version,
    tenant_id, partition_id, access_id, deleted_at,
    service_account_id, schema_version, generation, applied_generation,
    status, retry_count, last_error_code, last_error, next_attempt_at, synced_at
) VALUES (
    'dcnsk03fukklf9iu9gk0', NOW(), NOW(), '', '', 1,
    'c2f4j7au6s7f91uqnojg', 'c2f4j7au6s7f91uqnokg', '', NULL,
    'dcnsk03fukklf9iu9gj0', 1, 1, 0,
    'pending', 0, '', '', NULL, NULL
) ON CONFLICT (id) DO NOTHING;

INSERT INTO public.service_account_authorization_grants (
    id, created_at, modified_at, created_by, modified_by, version,
    tenant_id, partition_id, access_id, deleted_at,
    policy_id, namespace, scope
) VALUES
    ('dcnsk03fukklf9iu9gn0', NOW(), NOW(), '', '', 1, 'c2f4j7au6s7f91uqnojg', 'c2f4j7au6s7f91uqnokg', '', NULL, 'dcnsk03fukklf9iu9gk0', 'service_trustage', 'partition_tree'),
    ('dcnsk03fukklf9iu9gng', NOW(), NOW(), '', '', 1, 'c2f4j7au6s7f91uqnojg', 'c2f4j7au6s7f91uqnokg', '', NULL, 'dcnsk03fukklf9iu9gk0', 'service_notification', 'partition_tree'),
    ('dcnsk03fukklf9iu9go0', NOW(), NOW(), '', '', 1, 'c2f4j7au6s7f91uqnojg', 'c2f4j7au6s7f91uqnokg', '', NULL, 'dcnsk03fukklf9iu9gk0', 'service_profile', 'partition_tree'),
    ('dcnsk03fukklf9iu9gog', NOW(), NOW(), '', '', 1, 'c2f4j7au6s7f91uqnojg', 'c2f4j7au6s7f91uqnokg', '', NULL, 'dcnsk03fukklf9iu9gk0', 'service_tenancy', 'partition_tree')
ON CONFLICT (id) DO NOTHING;

INSERT INTO public.service_account_authorization_permissions (
    id, created_at, modified_at, created_by, modified_by, version,
    tenant_id, partition_id, access_id, deleted_at,
    grant_id, permission
) VALUES
    ('dcnsk03fukklf9iu9gp0', NOW(), NOW(), '', '', 1, 'c2f4j7au6s7f91uqnojg', 'c2f4j7au6s7f91uqnokg', '', NULL, 'dcnsk03fukklf9iu9gn0', 'workflow_view'),
    ('dcnsk03fukklf9iu9gpg', NOW(), NOW(), '', '', 1, 'c2f4j7au6s7f91uqnojg', 'c2f4j7au6s7f91uqnokg', '', NULL, 'dcnsk03fukklf9iu9gn0', 'workflow_manage'),
    ('dcnsk03fukklf9iu9gq0', NOW(), NOW(), '', '', 1, 'c2f4j7au6s7f91uqnojg', 'c2f4j7au6s7f91uqnokg', '', NULL, 'dcnsk03fukklf9iu9gng', 'notification_send'),
    ('dcnsk03fukklf9iu9gqg', NOW(), NOW(), '', '', 1, 'c2f4j7au6s7f91uqnojg', 'c2f4j7au6s7f91uqnokg', '', NULL, 'dcnsk03fukklf9iu9gng', 'template_manage'),
    ('dcnsk03fukklf9iu9gr0', NOW(), NOW(), '', '', 1, 'c2f4j7au6s7f91uqnojg', 'c2f4j7au6s7f91uqnokg', '', NULL, 'dcnsk03fukklf9iu9gng', 'template_view'),
    ('dcnsk03fukklf9iu9grg', NOW(), NOW(), '', '', 1, 'c2f4j7au6s7f91uqnojg', 'c2f4j7au6s7f91uqnokg', '', NULL, 'dcnsk03fukklf9iu9go0', 'profile_view'),
    ('dcnsk03fukklf9iu9gs0', NOW(), NOW(), '', '', 1, 'c2f4j7au6s7f91uqnojg', 'c2f4j7au6s7f91uqnokg', '', NULL, 'dcnsk03fukklf9iu9gog', 'partition_view'),
    ('dcnsk03fukklf9iu9gsg', NOW(), NOW(), '', '', 1, 'c2f4j7au6s7f91uqnojg', 'c2f4j7au6s7f91uqnokg', '', NULL, 'dcnsk03fukklf9iu9gog', 'partition_manage')
ON CONFLICT (id) DO NOTHING;

-- Re-sync the Hydra client so the audiences land in its allowed audiences.
UPDATE public.clients
SET modified_at = NOW(),
    synced_at = NULL
WHERE client_id = 'service-tradeflow';
