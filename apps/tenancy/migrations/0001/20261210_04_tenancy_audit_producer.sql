-- Copyright 2023-2026 Ant Investor Ltd
-- Tenancy audits its writes: service-tenancy becomes an audit producer.
--
-- The tenancy Connect servers now run the common/audit interceptor, which sends
-- one CreateAuditEntry per mutating RPC a person makes (member invites, role
-- changes, access removals, partition and tenant edits) under service_name
-- service_tenancy. The audit service checks audit_create in service_audit and
-- the token audience, so the tenancy service account (SA c2f4j7au6s7f91uqnosg,
-- client service-tenancy) needs:
--   oauth_client_recipients: https://api.stawi.org/audit
--   service_audit audit_create on a partition_tree grant at the platform root
--     (it records actions in every tenant).
-- Only audit_create: tenancy neither reads nor verifies the chain.
--
-- The policy moves to a new pending generation so the setup Job writes the
-- new Keto tuple, and the client is re-synced so Hydra allows the audience.
-- Idempotent: ON CONFLICT DO NOTHING (an existing tenancy service_audit grant
-- or audit_create permission is reused), and the policy is bumped only when
-- the permission row was inserted.

INSERT INTO oauth_client_recipients (id, tenant_id, partition_id, client_ref, resource_audience, version) VALUES ('dcd71hrfukktr9ecee9g', 'c2f4j7au6s7f91uqnojg', 'c2f4j7au6s7f91uqnokg', 'c2f4j7au6s7f91uqnorg', 'https://api.stawi.org/audit', 1) ON CONFLICT (client_ref, resource_audience) DO NOTHING;
INSERT INTO service_account_authorization_grants (id, tenant_id, partition_id, policy_id, namespace, scope, version)
SELECT 'dcd71hrfukktr9eceea0', 'c2f4j7au6s7f91uqnojg', 'c2f4j7au6s7f91uqnokg', p.id, 'service_audit', 'partition_tree', 1
FROM service_account_authorization_policies p
JOIN service_accounts sa ON sa.id = p.service_account_id
WHERE sa.client_id = 'service-tenancy'
  AND sa.deleted_at IS NULL
  AND p.deleted_at IS NULL
ON CONFLICT DO NOTHING;

-- The permission joins whichever live root partition_tree service_audit grant
-- the policy has: the one above, or one an earlier change already made.
WITH added AS (
    INSERT INTO service_account_authorization_permissions (id, tenant_id, partition_id, grant_id, permission, version)
    SELECT 'dcd71hrfukktr9eceeag', g.tenant_id, g.partition_id, g.id, 'audit_create', 1
    FROM service_account_authorization_grants g
    JOIN service_account_authorization_policies p ON p.id = g.policy_id
    JOIN service_accounts sa ON sa.id = p.service_account_id
    WHERE sa.client_id = 'service-tenancy'
      AND sa.deleted_at IS NULL
      AND p.deleted_at IS NULL
      AND g.deleted_at IS NULL
      AND g.namespace = 'service_audit'
      AND g.scope = 'partition_tree'
      AND g.target_partition_id = ''
    ORDER BY g.id
    LIMIT 1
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
    JOIN added a ON a.grant_id = g.id);

UPDATE clients
SET modified_at = NOW(),
    synced_at = NULL
WHERE client_id = 'service-tenancy'
  AND EXISTS (
      SELECT 1 FROM oauth_client_recipients r
      WHERE r.id = 'dcd71hrfukktr9ecee9g');
