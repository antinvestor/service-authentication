-- Copyright 2023-2026 Ant Investor Ltd
-- service-tradeflow owns Tradeflow party/member identity linking on the
-- business and branch partitions below the Tradeflow Workspaces container.
-- It searches service-profile by contact before creating a person profile,
-- stores the profile's name, phone/email contact and address/GPS details, and
-- reads avatars. Profile service method permissions:
--   GetById / GetByContact -> profile_view
--   Create                -> profile_create
--   Update                -> profile_update
--   AddContact            -> contact_manage
--
-- The existing service_profile grant is a platform-root partition_tree grant;
-- it does not reach into the authority_boundary Tradeflow Workspaces container
-- (dcoc8gbfukknrk9l2is0). Add a grant scoped to that container's descendants
-- and move the policy to a new pending generation so the reconciler applies it
-- to the existing business partitions as well as future ones.

INSERT INTO public.service_account_authorization_grants (
    id, created_at, modified_at, version, tenant_id, partition_id,
    access_id, deleted_at, policy_id, namespace, scope, target_partition_id
)
SELECT 'dctfprofgrant0000001', NOW(), NOW(), 1, g.tenant_id, g.partition_id,
       '', NULL, g.policy_id, 'service_profile', 'partition_descendants',
       'dcoc8gbfukknrk9l2is0'
FROM public.service_account_authorization_grants g
JOIN public.service_account_authorization_policies pol ON pol.id = g.policy_id
JOIN public.service_accounts sa ON sa.id = pol.service_account_id
WHERE sa.client_id = 'service-tradeflow'
  AND g.namespace = 'service_profile'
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
        ('dctfprofperm000000001', 'profile_view'),
        ('dctfprofperm000000002', 'profile_create'),
        ('dctfprofperm000000003', 'profile_update'),
        ('dctfprofperm000000004', 'contact_manage')
    ) AS v(id, permission)
    WHERE sa.client_id = 'service-tradeflow'
      AND g.namespace = 'service_profile'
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
