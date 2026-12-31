-- Copyright 2023-2026 Ant Investor Ltd
-- service-mailbox stores mailbox credentials (OAuth tokens, IMAP/SMTP
-- passwords) and provider OAuth client credentials as secret settings in the
-- shared Settings Service. It needs the /settings audience and the matching
-- service_setting permissions on its root partition_tree grant:
--   Get/List/Set/Delete -> setting_view, setting_manage, setting_secret_manage
--   ResolveSecret       -> setting_secret_read
-- The consent/audit boundary is the Settings Service itself; credentials stay
-- out of the mailbox datastore and deployment env. Only for the service-mailbox
-- client seeded by domains/identity/bootstrap/mailbox-client.yaml in fresh
-- environments, so this migration is a no-op until that bootstrap has run and
-- the bootstrap Job carries the same rows for fresh installs. Idempotent.

-- 1. The /settings audience for service-mailbox; re-sync its Hydra client.
WITH added AS (
    INSERT INTO oauth_client_recipients (id, tenant_id, partition_id, client_ref, resource_audience, version)
    SELECT '01kmailboxrecipient0002', c.tenant_id, c.partition_id, c.id, 'https://api.stawi.org/settings', 1
    FROM clients c
    WHERE c.client_id = 'service-mailbox'
      AND c.deleted_at IS NULL
    ON CONFLICT DO NOTHING
    RETURNING client_ref
)
UPDATE clients c
SET synced_at = NULL,
    modified_at = NOW()
FROM (SELECT DISTINCT client_ref FROM added) a
WHERE c.id = a.client_ref;

-- 2. The service_setting grant on the mailbox policy's root partition.
INSERT INTO service_account_authorization_grants (
    id, created_at, modified_at, version, tenant_id, partition_id, policy_id, namespace, scope
)
SELECT '01kmailboxgrant0000000002', NOW(), NOW(), 1, pol.tenant_id, pol.partition_id, pol.id, 'service_setting', 'partition_tree'
FROM service_account_authorization_policies pol
JOIN service_accounts sa ON sa.id = pol.service_account_id
WHERE sa.client_id = 'service-mailbox'
  AND sa.deleted_at IS NULL
  AND pol.deleted_at IS NULL
  AND NOT EXISTS (
      SELECT 1 FROM service_account_authorization_grants g
      WHERE g.policy_id = pol.id AND g.namespace = 'service_setting' AND g.scope = 'partition_tree' AND g.deleted_at IS NULL
  )
ON CONFLICT DO NOTHING;

-- 3. The four settings permissions; bump the policy generation when added.
WITH added AS (
    INSERT INTO service_account_authorization_permissions (
        id, created_at, modified_at, version, tenant_id, partition_id, grant_id, permission
    )
    SELECT v.id, NOW(), NOW(), 1, g.tenant_id, g.partition_id, g.id, v.perm
    FROM service_account_authorization_grants g
    JOIN service_account_authorization_policies pol ON pol.id = g.policy_id
    JOIN service_accounts sa ON sa.id = pol.service_account_id
    JOIN (VALUES
        ('01kmailboxperm0000000009', 'setting_view'),
        ('01kmailboxperm0000000010', 'setting_manage'),
        ('01kmailboxperm0000000011', 'setting_secret_manage'),
        ('01kmailboxperm0000000012', 'setting_secret_read')
    ) AS v(id, perm) ON TRUE
    WHERE sa.client_id = 'service-mailbox'
      AND sa.deleted_at IS NULL
      AND pol.deleted_at IS NULL
      AND g.deleted_at IS NULL
      AND g.namespace = 'service_setting'
      AND g.scope = 'partition_tree'
      AND NOT EXISTS (
        SELECT 1 FROM service_account_authorization_permissions p
        WHERE p.grant_id = g.id AND p.permission = v.perm AND p.deleted_at IS NULL
      )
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
