-- Copyright 2023-2026 Ant Investor Ltd
-- service_ats (client service-ats, the opportunities ATS) stores company
-- logos in service-files as PUBLIC media. It needs the /files audience and
-- the service_file functional permission content_upload on its home
-- partition, like operations-formstore (20261128_02).
--
-- Only additions. ON CONFLICT DO NOTHING; a policy that gained a permission
-- moves to a new pending generation, and the Hydra client is re-synced so
-- the new audience lands in its allowed audiences.

-- 1. The files audience for service-ats.
INSERT INTO public.oauth_client_recipients (
  id, created_at, modified_at, version, tenant_id, partition_id, client_ref, resource_audience
)
SELECT 'dcpatssfileaud0000001', NOW(), NOW(), 1, c.tenant_id, c.partition_id, c.id, 'https://api.stawi.org/files'
FROM public.clients c
WHERE c.client_id = 'service-ats'
  AND c.deleted_at IS NULL
ON CONFLICT (client_ref, resource_audience) DO NOTHING;

-- 2. service_file grant on the policy's root partition.
INSERT INTO public.service_account_authorization_grants (
  id, created_at, modified_at, version, tenant_id, partition_id, policy_id, namespace, scope
)
SELECT 'dcpatssfilegrt0000001', NOW(), NOW(), 1, pol.tenant_id, pol.partition_id, pol.id, 'service_file', 'partition_tree'
FROM public.service_account_authorization_policies pol
JOIN public.service_accounts sa ON sa.id = pol.service_account_id
WHERE sa.client_id = 'service-ats'
  AND sa.deleted_at IS NULL
  AND pol.deleted_at IS NULL
  AND NOT EXISTS (
    SELECT 1 FROM public.service_account_authorization_grants g
    WHERE g.policy_id = pol.id AND g.namespace = 'service_file' AND g.scope = 'partition_tree' AND g.deleted_at IS NULL
  )
ON CONFLICT DO NOTHING;

-- 3. content_upload on that grant; bump the policy generation when added.
WITH added AS (
  INSERT INTO public.service_account_authorization_permissions (
    id, created_at, modified_at, version, tenant_id, partition_id, grant_id, permission
  )
  SELECT 'dcpatssfileprm0000001', NOW(), NOW(), 1, g.tenant_id, g.partition_id, g.id, 'content_upload'
  FROM public.service_account_authorization_grants g
  JOIN public.service_account_authorization_policies pol ON pol.id = g.policy_id
  JOIN public.service_accounts sa ON sa.id = pol.service_account_id
  WHERE sa.client_id = 'service-ats'
    AND sa.deleted_at IS NULL
    AND pol.deleted_at IS NULL
    AND g.deleted_at IS NULL
    AND g.namespace = 'service_file'
    AND g.scope = 'partition_tree'
    AND NOT EXISTS (
      SELECT 1 FROM public.service_account_authorization_permissions p
      WHERE p.grant_id = g.id AND p.permission = 'content_upload' AND p.deleted_at IS NULL
    )
  ON CONFLICT DO NOTHING
  RETURNING grant_id
)
UPDATE public.service_account_authorization_policies p
SET generation = CASE WHEN p.applied_generation >= p.generation THEN p.generation + 1 ELSE p.generation END,
    status = 'pending',
    retry_count = 0,
    last_error_code = '',
    last_error = '',
    next_attempt_at = NULL,
    modified_at = NOW()
WHERE p.id IN (
  SELECT g.policy_id
  FROM public.service_account_authorization_grants g
  JOIN added a ON a.grant_id = g.id
);

-- Re-sync the Hydra client so the /files audience is applied.
UPDATE public.clients
SET modified_at = NOW(), synced_at = NULL
WHERE client_id = 'service-ats' AND deleted_at IS NULL;
