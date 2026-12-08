-- Copyright 2023-2026 Ant Investor Ltd
-- Geolocation and Trustage call each other with service tokens (2026-12-08).
--
-- service-profile v1.58.0 (apps/geolocation, SA service_geolocation, Hydra
-- client service-geolocation) registers its retention and catch-up schedules
-- with Trustage during setup (workflows.SyncFromFS). That calls
-- CreateWorkflow, ActivateWorkflow and ListWorkflows:
--   service_trustage workflow_manage
--   service_trustage workflow_view
-- The client already carries https://api.stawi.org/devices, /notification,
-- /profile and /tenancy. It has no /trustage recipient, so Hydra refuses the
-- token request. https://api.stawi.org/trustage is added.
--
-- Trustage then calls GeolocationService.RunScheduledJob with its own
-- client-credentials token (SA trustage, client trustage). The RPC requires
-- scheduler_run on service_geolocation, and the token's aud must list
-- https://api.stawi.org/geolocation. The trustage client has no such
-- recipient; it is added.
--
-- scheduler_run is on ROLE_SERVICE in geolocation's manifest, and the OPL
-- permit passes for the service relation or for granted_scheduler_run.
-- Nothing already covers Trustage:
--   tenancy writes a service relation only on tenancy_access (data access).
--   It does not write service_geolocation#service, and geolocation's service
--   relation is not a subject set of tenancy_access#service.
--   Trustage has no service_geolocation grant. A service relation would also
--   allow location_ingest, track_view and the other service-role permits,
--   which RunScheduledJob does not use.
-- service-fintech's limits app was granted limits_job_run explicitly because
-- that permission is bound to no role Trustage holds. scheduler_run is the
-- same shape: one explicit permission, not the service relation.
--
-- Scope: partition_tree at the platform root, the same as both accounts'
-- existing peer grants. Geolocation registers schedules for every tenant it
-- serves, and Trustage runs the job in the tenant's partition.
--
-- Only additions. Existing audiences stay. A policy that gains a permission
-- moves to a new pending generation; tenancy's setup Job (ReconcilePending)
-- then writes the new Keto tuples. Grants in a namespace not registered yet
-- (service_geolocation until geolocation's setup Job runs) stay pending while
-- the rest of the policy is applied. Idempotent: rows are inserted with
-- ON CONFLICT DO NOTHING, a client is marked unsynced only when it gained a
-- recipient, and a policy is bumped only when a statement inserted a
-- permission, so a re-run changes nothing.

-- 1. Audiences. A client that gains one is marked unsynced so client sync
-- rewrites its Hydra audiences. No existing recipient is removed.
WITH added AS (
    INSERT INTO oauth_client_recipients (id, tenant_id, partition_id, client_ref, resource_audience, version)
    SELECT v.id, c.tenant_id, c.partition_id, c.id, v.aud, 1
    FROM clients c
    JOIN (VALUES
        ('dcc8kfsumab10j0j81fg', 'service-geolocation', 'https://api.stawi.org/trustage'),
        ('dcc8kfsumab10j0j81g0', 'trustage', 'https://api.stawi.org/geolocation')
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
    ('dcc8kfsumab10j0j81gg', 'service-geolocation', 'service_trustage'),
    ('dcc8kfsumab10j0j81h0', 'trustage', 'service_geolocation')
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
        ('dcc8kfsumab10j0j81hg', 'service-geolocation', 'service_trustage', 'workflow_manage'),
        ('dcc8kfsumab10j0j81i0', 'service-geolocation', 'service_trustage', 'workflow_view'),
        ('dcc8kfsumab10j0j81ig', 'trustage', 'service_geolocation', 'scheduler_run')
    ) AS v(id, client_id, ns, perm) ON v.client_id = sa.client_id AND v.ns = g.namespace
    WHERE sa.deleted_at IS NULL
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
