-- Copyright 2023-2026 Ant Investor Ltd
-- opportunities-matching (Stawi CV matching, SA opportunities_matching) is the
-- first consumer of the shared Mailbox Service (antinvestor/service-mailbox,
-- proto mailbox/v1/mailbox.proto, namespace service_mailbox). It asks the user
-- to connect a mailbox, consumes the normalized event stream, reads message
-- content on demand, manages its own consumer grant, and erases mailbox data
-- when the seeker deletes their Stawi CV account.
--
-- Calls, with the permission from mailbox's method_permissions:
--   StartConnection, ListConnections, GetConnection, PauseConnection,
--   ResumeConnection, DisconnectConnection, ConnectImap,
--   UpdateImapCredentials                                -> connection_manage
--   ListGrants, RevokeGrant                              -> consumer_grant_manage
--   ListMessages, GetMessage, ListThreadMessages         -> message_view
--   ListEvents                                           -> message_stream_consume
--   ExportProfileData, DeleteProfileData                 -> profile_data_manage
--   (no draft_manage, forwarding_ingest, or sync_run: Stawi CV never drafts or
--    sends, never ingests forwarding mail, and mailbox's own CronJob runs sync)
--
-- One root partition_tree grant on namespace service_mailbox, matching the
-- other peer grants opportunities-matching holds, and the /mailbox audience on
-- its OAuth client. Only additions. A policy that gains a permission moves to a
-- new pending generation; tenancy's setup Job (ReconcilePending) then writes
-- the Keto tuples (once mailbox's setup permissions registered the namespace).
-- Idempotent: ON CONFLICT DO NOTHING and a generation bump only when a
-- permission was inserted.

-- 1. The /mailbox audience for opportunities-matching; re-sync its Hydra client.
WITH added AS (
    INSERT INTO oauth_client_recipients (id, tenant_id, partition_id, client_ref, resource_audience, version)
    SELECT 'dcpombxaud0000000001', c.tenant_id, c.partition_id, c.id, 'https://api.stawi.org/mailbox', 1
    FROM clients c
    WHERE c.client_id = 'opportunities-matching'
      AND c.deleted_at IS NULL
    ON CONFLICT DO NOTHING
    RETURNING client_ref
)
UPDATE clients c
SET synced_at = NULL,
    modified_at = NOW()
FROM (SELECT DISTINCT client_ref FROM added) a
WHERE c.id = a.client_ref;

-- 2. The service_mailbox grant on the policy's root partition.
INSERT INTO service_account_authorization_grants (
    id, created_at, modified_at, version, tenant_id, partition_id, policy_id, namespace, scope
)
SELECT 'dcpombxgrt0000000001', NOW(), NOW(), 1, pol.tenant_id, pol.partition_id, pol.id, 'service_mailbox', 'partition_tree'
FROM service_account_authorization_policies pol
JOIN service_accounts sa ON sa.id = pol.service_account_id
WHERE sa.client_id = 'opportunities-matching'
  AND sa.deleted_at IS NULL
  AND pol.deleted_at IS NULL
  AND NOT EXISTS (
      SELECT 1 FROM service_account_authorization_grants g
      WHERE g.policy_id = pol.id AND g.namespace = 'service_mailbox' AND g.scope = 'partition_tree' AND g.deleted_at IS NULL
  )
ON CONFLICT DO NOTHING;

-- 3. The permissions on that grant; bump the policy generation when added.
WITH added AS (
    INSERT INTO service_account_authorization_permissions (
        id, created_at, modified_at, version, tenant_id, partition_id, grant_id, permission
    )
    SELECT v.id, NOW(), NOW(), 1, g.tenant_id, g.partition_id, g.id, v.perm
    FROM service_account_authorization_grants g
    JOIN service_account_authorization_policies pol ON pol.id = g.policy_id
    JOIN service_accounts sa ON sa.id = pol.service_account_id
    JOIN (VALUES
        ('dcpombxprm0000000001', 'connection_manage'),
        ('dcpombxprm0000000002', 'consumer_grant_manage'),
        ('dcpombxprm0000000003', 'message_view'),
        ('dcpombxprm0000000004', 'message_stream_consume'),
        ('dcpombxprm0000000005', 'profile_data_manage')
    ) AS v(id, perm) ON TRUE
    WHERE sa.client_id = 'opportunities-matching'
      AND sa.deleted_at IS NULL
      AND pol.deleted_at IS NULL
      AND g.deleted_at IS NULL
      AND g.namespace = 'service_mailbox'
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
