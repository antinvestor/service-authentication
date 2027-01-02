-- Copyright 2023-2026 Ant Investor Ltd
-- service-identity owns employee, customer and supplier relationships for
-- Tradeflow business and branch partitions. service-tradeflow syncs party
-- changes through IdentityService/BusinessRelationshipSave and reads master
-- parties through BusinessRelationshipSearch (plus the profile-owned display
-- fields).
--
-- Adds the https://api.stawi.org/identity audience to the service-tradeflow
-- client and grants service_identity business_relationship_view/manage on the
-- Tradeflow Workspaces container's descendants (businesses and their
-- branches). The policy moves to a new pending generation only when a
-- permission/audience was actually inserted.

INSERT INTO public.oauth_client_recipients (
  id, created_at, modified_at, version, tenant_id, partition_id, client_ref, resource_audience
)
SELECT 'dctfidaud00000000001', NOW(), NOW(), 1, c.tenant_id, c.partition_id, c.id, 'https://api.stawi.org/identity'
FROM public.clients c
WHERE c.client_id = 'service-tradeflow'
  AND c.deleted_at IS NULL
ON CONFLICT (client_ref, resource_audience) DO NOTHING;

INSERT INTO public.service_account_authorization_grants (
    id, created_at, modified_at, version, tenant_id, partition_id,
    access_id, deleted_at, policy_id, namespace, scope, target_partition_id
)
SELECT 'dctfidgrant000000001', NOW(), NOW(), 1, g.tenant_id, g.partition_id,
       '', NULL, g.policy_id, 'service_identity', 'partition_descendants',
       'dcoc8gbfukknrk9l2is0'
FROM public.service_account_authorization_grants g
JOIN public.service_account_authorization_policies pol ON pol.id = g.policy_id
JOIN public.service_accounts sa ON sa.id = pol.service_account_id
WHERE sa.client_id = 'service-tradeflow'
  AND g.namespace = 'service_profile'
  AND g.scope = 'partition_descendants'
  AND g.target_partition_id = 'dcoc8gbfukknrk9l2is0'
  AND g.deleted_at IS NULL
LIMIT 1
ON CONFLICT (policy_id, namespace, scope, target_partition_id) DO NOTHING;

WITH added AS (
    INSERT INTO public.service_account_authorization_permissions (
        id, created_at, modified_at, version, tenant_id, partition_id,
        access_id, deleted_at, grant_id, permission
    )
    SELECT v.id, NOW(), NOW(), 1, g.tenant_id, g.partition_id, '', NULL, g.id, v.permission
    FROM public.service_account_authorization_grants g
    JOIN public.service_account_authorization_policies pol ON pol.id = g.policy_id
    JOIN public.service_accounts sa ON sa.id = pol.service_account_id
    CROSS JOIN (VALUES
        ('dctfidperm0000000001', 'business_relationship_view'),
        ('dctfidperm0000000002', 'business_relationship_manage')
    ) AS v(id, permission)
    WHERE sa.client_id = 'service-tradeflow'
      AND g.namespace = 'service_identity'
      AND g.scope = 'partition_descendants'
      AND g.target_partition_id = 'dcoc8gbfukknrk9l2is0'
      AND g.deleted_at IS NULL
    ON CONFLICT (id) DO NOTHING
    RETURNING grant_id
)
UPDATE public.service_account_authorization_policies pol
SET generation = CASE WHEN pol.applied_generation >= pol.generation THEN pol.generation + 1 ELSE pol.generation END,
    status = 'pending',
    retry_count = 0,
    last_error_code = '',
    last_error = NULL,
    next_attempt_at = NULL,
    modified_at = NOW()
FROM public.service_account_authorization_grants g
JOIN added a ON a.grant_id = g.id
WHERE pol.id = g.policy_id;

UPDATE public.clients
SET modified_at = NOW(), synced_at = NULL
WHERE client_id = 'service-tradeflow' AND deleted_at IS NULL;
