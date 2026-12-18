-- Copyright 2023-2026 Ant Investor Ltd
-- Overdo conversations in the Stawi chat app (2026-12-18): the accounts and
-- audiences Overdo, its chat integration, notification and Trustage use to
-- call each other.
--
-- New internal accounts. Both live in the root partition because the token
-- hook issues the internal role only to root accounts, and chat and
-- notification accept these calls only from internal callers.
--
--   service_overdo (client service-overdo)
--     Stawi partition, service_notification: notification_send (replies and
--       check-ins go to people in the Stawi app).
--     Root partition, service_notification: template_manage. Setup saves the
--       templates under the account's own partition; a send in the Stawi
--       partition falls back to the root partition's templates.
--     Root partition, service_trustage: event_ingest, workflow_manage,
--       workflow_view. Workflows and their events belong to the account's own
--       partition.
--
--   bot_overdo (client bot-overdo), the chat integration and the bot people
--     talk to. Every grant is partition_only on the Stawi partition:
--     service_chat: room_create and stawi_room_resolve (find or open a
--       person's room), event_send and stawi_card_post (post a reply; chat
--       checks both for a service caller, plain text included).
--     service_notification: notification_send (Receive, a person's message)
--       and notification_status_update (delivery outcome).
--
-- Existing accounts:
--   service_notification registers its retention schedule with Trustage:
--     audience /trustage, and workflow_manage and workflow_view on its own
--     (root) partition. It sends no events.
--   trustage calls Overdo's job endpoints: audience /overdo. Overdo checks the
--     token itself, so no grant.
--   The Stawi app and its development client call Overdo's API with the
--     person's token: audience /overdo.
--
-- Stawi partition: 9bsv0s0hijjg02qk7l1g (tenant 9bsv0s0hijjg02z5lbjg).
--
-- Only additions. Rows are inserted with ON CONFLICT DO NOTHING. A client is
-- marked unsynced only when it gained an audience, and a policy moves to a new
-- pending generation only when it gained a permission, so a re-run changes
-- nothing. Existing accounts are matched by client_id. The new ones are matched
-- by row id too (the second column below; empty for an existing account), so an
-- account made by hand under one of their client_ids is left alone and gets no
-- grant from here.

-- 1. Clients.
INSERT INTO clients (
    id, created_at, modified_at, version, tenant_id, partition_id, name, client_id, client_secret,
    type, grant_types, scopes, token_endpoint_auth_method, service_account_id, properties
) VALUES
    ('dcinh94pf2tc541s3740', NOW(), NOW(), 1, 'c2f4j7au6s7f91uqnojg', 'c2f4j7au6s7f91uqnokg',
     'sa-service_overdo', 'service-overdo', '',
     'internal', '{"types": ["client_credentials"]}', 'system_int openid', 'private_key_jwt',
     'dcinh94pf2tc541s374g', '{"jwks_uri": "https://oauth2.stawi.org/.well-known/jwks.json"}'),
    ('dcinh94pf2tc541s37b0', NOW(), NOW(), 1, 'c2f4j7au6s7f91uqnojg', 'c2f4j7au6s7f91uqnokg',
     'sa-bot_overdo', 'bot-overdo', '',
     'internal', '{"types": ["client_credentials"]}', 'system_int openid', 'private_key_jwt',
     'dcinh94pf2tc541s37bg', '{"jwks_uri": "https://oauth2.stawi.org/.well-known/jwks.json"}')
ON CONFLICT DO NOTHING;

-- 2. Service accounts. The name is the service_name claim of their tokens.
INSERT INTO service_accounts (
    id, created_at, modified_at, version, tenant_id, partition_id, name, profile_id, client_id, client_ref,
    type, properties
)
SELECT v.id, NOW(), NOW(), 1, c.tenant_id, c.partition_id, v.name, v.profile_id, c.client_id, c.id, 'internal', '{}'
FROM clients c
JOIN (VALUES
    ('dcinh94pf2tc541s374g', 'dcinh94pf2tc541s3740', 'service-overdo', 'service_overdo', 'dcinh94pf2tc541s3750'),
    ('dcinh94pf2tc541s37bg', 'dcinh94pf2tc541s37b0', 'bot-overdo', 'bot_overdo', 'dcinh94pf2tc541s37c0')
) AS v(id, client_ref, client_id, name, profile_id) ON v.client_ref = c.id AND v.client_id = c.client_id
WHERE c.deleted_at IS NULL
ON CONFLICT DO NOTHING;

-- Root owns the bot profiles; creation-time checks refuse them to other tenants.
INSERT INTO service_account_profile_bindings (id, created_at, modified_at, version, tenant_id, partition_id)
SELECT sa.profile_id, NOW(), NOW(), 1, sa.tenant_id, sa.partition_id
FROM service_accounts sa
WHERE (sa.id, sa.profile_id) IN (
    ('dcinh94pf2tc541s374g', 'dcinh94pf2tc541s3750'),
    ('dcinh94pf2tc541s37bg', 'dcinh94pf2tc541s37c0')
)
ON CONFLICT DO NOTHING;

-- 3. Audiences. A client that gains one is marked unsynced; client sync then
-- writes its full audience list to Hydra. No existing audience is removed.
WITH added AS (
    INSERT INTO oauth_client_recipients (
        id, created_at, modified_at, version, tenant_id, partition_id, client_ref, resource_audience
    )
    SELECT v.id, NOW(), NOW(), 1, c.tenant_id, c.partition_id, c.id, v.aud
    FROM clients c
    JOIN (VALUES
        ('dcinh94pf2tc541s375g', 'dcinh94pf2tc541s3740', 'service-overdo', 'https://api.stawi.org/notification'),
        ('dcinh94pf2tc541s3760', 'dcinh94pf2tc541s3740', 'service-overdo', 'https://api.stawi.org/trustage'),
        ('dcinh94pf2tc541s37cg', 'dcinh94pf2tc541s37b0', 'bot-overdo', 'https://api.stawi.org/chat-drone'),
        ('dcinh94pf2tc541s37d0', 'dcinh94pf2tc541s37b0', 'bot-overdo', 'https://api.stawi.org/notification'),
        ('dcinh94pf2tc541s37i0', '', 'trustage', 'https://api.stawi.org/overdo'),
        ('dcinh94pf2tc541s37ig', '', 'service-notification', 'https://api.stawi.org/trustage'),
        -- Stawi app, then its development client.
        ('dcinh94pf2tc541s37kg', '', 'd6qbqdkpf2t52mcunf40', 'https://api.stawi.org/overdo'),
        ('dcinh94pf2tc541s37l0', '', 'd6qbqdkpf2t52mcunf4g', 'https://api.stawi.org/overdo')
    ) AS v(id, client_ref, client_id, aud) ON v.client_id = c.client_id AND v.client_ref IN ('', c.id)
    WHERE c.deleted_at IS NULL
    ON CONFLICT DO NOTHING
    RETURNING client_ref
)
UPDATE clients c
SET synced_at = NULL,
    modified_at = NOW()
FROM (SELECT DISTINCT client_ref FROM added) a
WHERE c.id = a.client_ref;

-- 4. Policies of the new accounts, pending until applied to Keto.
INSERT INTO service_account_authorization_policies (
    id, created_at, modified_at, version, tenant_id, partition_id,
    service_account_id, schema_version, generation, applied_generation, status, retry_count
)
SELECT v.id, NOW(), NOW(), 1, sa.tenant_id, sa.partition_id, sa.id, 1, 1, 0, 'pending', 0
FROM service_accounts sa
JOIN (VALUES
    ('dcinh94pf2tc541s376g', 'dcinh94pf2tc541s374g'),
    ('dcinh94pf2tc541s37dg', 'dcinh94pf2tc541s37bg')
) AS v(id, service_account_id) ON v.service_account_id = sa.id
WHERE sa.deleted_at IS NULL
ON CONFLICT DO NOTHING;

-- 5. Grants, all partition_only. An empty target is the account's own
-- partition, the root.
INSERT INTO service_account_authorization_grants (
    id, created_at, modified_at, version, tenant_id, partition_id, policy_id, namespace, scope, target_partition_id
)
SELECT v.id, NOW(), NOW(), 1, p.tenant_id, p.partition_id, p.id, v.ns, 'partition_only', v.target
FROM service_account_authorization_policies p
JOIN service_accounts sa ON sa.id = p.service_account_id
JOIN (VALUES
    ('dcinh94pf2tc541s3770', 'dcinh94pf2tc541s374g', 'service-overdo', 'service_notification', '9bsv0s0hijjg02qk7l1g'),
    ('dcinh94pf2tc541s377g', 'dcinh94pf2tc541s374g', 'service-overdo', 'service_notification', ''),
    ('dcinh94pf2tc541s3780', 'dcinh94pf2tc541s374g', 'service-overdo', 'service_trustage', ''),
    ('dcinh94pf2tc541s37e0', 'dcinh94pf2tc541s37bg', 'bot-overdo', 'service_chat', '9bsv0s0hijjg02qk7l1g'),
    ('dcinh94pf2tc541s37eg', 'dcinh94pf2tc541s37bg', 'bot-overdo', 'service_notification', '9bsv0s0hijjg02qk7l1g'),
    ('dcinh94pf2tc541s37j0', '', 'service-notification', 'service_trustage', '')
) AS v(id, sa_id, client_id, ns, target) ON v.client_id = sa.client_id AND v.sa_id IN ('', sa.id)
WHERE sa.deleted_at IS NULL
ON CONFLICT DO NOTHING;

-- 6. Permissions. A policy already applied moves to a new pending generation
-- when it gains one.
WITH added AS (
    INSERT INTO service_account_authorization_permissions (
        id, created_at, modified_at, version, tenant_id, partition_id, grant_id, permission
    )
    SELECT v.id, NOW(), NOW(), 1, g.tenant_id, g.partition_id, g.id, v.perm
    FROM service_account_authorization_grants g
    JOIN service_account_authorization_policies p ON p.id = g.policy_id
    JOIN service_accounts sa ON sa.id = p.service_account_id
    JOIN (VALUES
        ('dcinh94pf2tc541s378g', 'dcinh94pf2tc541s374g', 'service-overdo', 'service_notification', '9bsv0s0hijjg02qk7l1g', 'notification_send'),
        ('dcinh94pf2tc541s3790', 'dcinh94pf2tc541s374g', 'service-overdo', 'service_notification', '', 'template_manage'),
        ('dcinh94pf2tc541s379g', 'dcinh94pf2tc541s374g', 'service-overdo', 'service_trustage', '', 'event_ingest'),
        ('dcinh94pf2tc541s37a0', 'dcinh94pf2tc541s374g', 'service-overdo', 'service_trustage', '', 'workflow_manage'),
        ('dcinh94pf2tc541s37ag', 'dcinh94pf2tc541s374g', 'service-overdo', 'service_trustage', '', 'workflow_view'),
        ('dcinh94pf2tc541s37f0', 'dcinh94pf2tc541s37bg', 'bot-overdo', 'service_chat', '9bsv0s0hijjg02qk7l1g', 'room_create'),
        ('dcinh94pf2tc541s37fg', 'dcinh94pf2tc541s37bg', 'bot-overdo', 'service_chat', '9bsv0s0hijjg02qk7l1g', 'stawi_room_resolve'),
        ('dcinh94pf2tc541s37g0', 'dcinh94pf2tc541s37bg', 'bot-overdo', 'service_chat', '9bsv0s0hijjg02qk7l1g', 'event_send'),
        ('dcinh94pf2tc541s37gg', 'dcinh94pf2tc541s37bg', 'bot-overdo', 'service_chat', '9bsv0s0hijjg02qk7l1g', 'stawi_card_post'),
        ('dcinh94pf2tc541s37h0', 'dcinh94pf2tc541s37bg', 'bot-overdo', 'service_notification', '9bsv0s0hijjg02qk7l1g', 'notification_send'),
        ('dcinh94pf2tc541s37hg', 'dcinh94pf2tc541s37bg', 'bot-overdo', 'service_notification', '9bsv0s0hijjg02qk7l1g', 'notification_status_update'),
        ('dcinh94pf2tc541s37jg', '', 'service-notification', 'service_trustage', '', 'workflow_manage'),
        ('dcinh94pf2tc541s37k0', '', 'service-notification', 'service_trustage', '', 'workflow_view')
    ) AS v(id, sa_id, client_id, ns, target, perm)
        ON v.client_id = sa.client_id AND v.sa_id IN ('', sa.id)
        AND v.ns = g.namespace AND v.target = g.target_partition_id
    WHERE sa.deleted_at IS NULL
      AND g.deleted_at IS NULL
      AND g.scope = 'partition_only'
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
