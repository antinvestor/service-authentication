-- Copyright 2023-2026 Ant Investor Ltd
-- Geolocation's retention and catch-up run as Trustage schedules (2026-12-09).
--
-- service-profile v1.58.0 (apps/geolocation) drops its in-process scheduler.
-- Its setup Job registers two Trustage workflows (geolocation_retention,
-- geolocation_catchup) and Trustage calls back
-- geolocation.v1.GeolocationService/RunScheduledJob on each tick, with
-- connect.call and its own service token. Both directions need a token
-- audience and a grant:
--
--   setup Job -> Trustage WorkflowService (CreateWorkflow and the list it
--     syncs against): client service-geolocation needs the audience
--     https://api.stawi.org/trustage and service_trustage workflow_manage,
--     workflow_view (the same pair service-billing holds, 20261204_01).
--   Trustage -> geolocation RunScheduledJob: client trustage needs the
--     audience https://api.stawi.org/geolocation (Trustage requests every
--     audience in one token, and Hydra refuses a token request naming an
--     audience outside the client's recipients, so this recipient must reach
--     Hydra before Trustage's deployment requests /geolocation) and
--     service_geolocation scheduler_run, the permission in RunScheduledJob's
--     method_permissions annotation (proto/geolocation/geolocation/v1).
--
-- Both grants are partition_tree at the platform root: the setup Job and the
-- ticks run as the service accounts' own root partition. Geolocation
-- registers scheduler_run in its permissions Job from v1.58.0; until then the
-- trustage grant stays pending and tenancy's ReconcilePending retries it.
--
-- Only additions. Idempotent: every row is inserted with ON CONFLICT DO
-- NOTHING, a client is marked unsynced only when a recipient was inserted and
-- a policy moves to a new pending generation only when a permission was, so a
-- re-run changes nothing.

-- 1. Audiences. The client is marked unsynced so client sync rewrites its
-- Hydra audiences.
WITH added AS (
    INSERT INTO oauth_client_recipients (id, tenant_id, partition_id, client_ref, resource_audience, version)
    SELECT v.id, c.tenant_id, c.partition_id, c.id, v.aud, 1
    FROM clients c
    JOIN (VALUES
        ('dcc7jjspf2t33hgimo5g', 'service-geolocation', 'https://api.stawi.org/trustage'),
        ('dcc7jjspf2t33hgimo60', 'trustage', 'https://api.stawi.org/geolocation')
    ) AS v(id, client_id, aud) ON v.client_id = c.client_id
    WHERE c.deleted_at IS NULL
    ON CONFLICT DO NOTHING
    RETURNING client_ref
)
UPDATE clients c
SET synced_at = NULL,
    modified_at = NOW()
FROM (SELECT DISTINCT client_ref FROM added) a
WHERE c.id = a.client_ref;

-- 2. Grants, partition_tree on the policy's home partition (the root).
INSERT INTO service_account_authorization_grants (id, tenant_id, partition_id, policy_id, namespace, scope, version)
SELECT v.id, p.tenant_id, p.partition_id, p.id, v.ns, 'partition_tree', 1
FROM service_account_authorization_policies p
JOIN service_accounts sa ON sa.id = p.service_account_id
JOIN (VALUES
    ('dcc7jjspf2t33hgimo6g', 'service-geolocation', 'service_trustage'),
    ('dcc7jjspf2t33hgimo70', 'trustage', 'service_geolocation')
) AS v(id, client_id, ns) ON v.client_id = sa.client_id
WHERE sa.deleted_at IS NULL
ON CONFLICT DO NOTHING;

-- 3. Permissions; every policy that gained one moves to a new pending
-- generation.
WITH added AS (
    INSERT INTO service_account_authorization_permissions (id, tenant_id, partition_id, grant_id, permission, version)
    SELECT v.id, g.tenant_id, g.partition_id, g.id, v.perm, 1
    FROM service_account_authorization_grants g
    JOIN service_account_authorization_policies p ON p.id = g.policy_id
    JOIN service_accounts sa ON sa.id = p.service_account_id
    JOIN (VALUES
        ('dcc7jjspf2t33hgimo7g', 'service-geolocation', 'service_trustage', 'workflow_manage'),
        ('dcc7jjspf2t33hgimo80', 'service-geolocation', 'service_trustage', 'workflow_view'),
        ('dcc7jjspf2t33hgimo8g', 'trustage', 'service_geolocation', 'scheduler_run')
    ) AS v(id, client_id, ns, perm) ON v.client_id = sa.client_id AND v.ns = g.namespace
    WHERE sa.deleted_at IS NULL
      AND g.deleted_at IS NULL
      AND g.scope = 'partition_tree'
      AND g.target_partition_id = ''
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
