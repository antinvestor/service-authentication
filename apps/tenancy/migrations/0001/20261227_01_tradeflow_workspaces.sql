-- Tradeflow connected mode: businesses and branches are platform partitions.
--
-- The public client's partition (dcnsjsjfukklbt5vbg9g) stays the onboarding
-- container: every signing-in user gets auto-access there, so it holds no
-- business data. Businesses are children of a dedicated Tradeflow container
-- partition with no parent and no members (root membership therefore never
-- inherits into a business); branches are children of their business.
--
-- workspace_selector on the onboarding container makes sign-in offer the
-- user's workspace partitions (property workspace=true, same tenant) once
-- they have any; with none the user still gets the container token to create
-- their first business.
--
-- service_tradeflow's tenancy grant moves from the platform root tree to the
-- container's descendants so it can create business partitions below the
-- container and grant the creator owner, but nothing else in another tenant.
-- It gains access_manage, role_manage and permission_grant for that flow.

INSERT INTO public.partitions (
    id, created_at, modified_at, version, tenant_id, partition_id,
    name, description, parent_id, allow_auto_access, properties
) VALUES (
    'dcoc8gbfukknrk9l2is0', NOW(), NOW(), 1,
    'dcnsjsjfukklbt5vbg90', 'dcoc8gbfukknrk9l2is0',
    'Tradeflow Workspaces',
    'Container of Tradeflow business workspaces (managed by service-tradeflow)',
    '', false,
    '{"kind": "tradeflow_workspaces", "allow_auto_access": false, "authority_boundary": true}'
) ON CONFLICT (id) DO NOTHING;

UPDATE public.partitions
SET properties = COALESCE(properties, '{}'::jsonb) || '{"workspace_selector": true}'::jsonb,
    version = COALESCE(version, 0) + 1,
    modified_at = NOW()
WHERE id = 'dcnsjsjfukklbt5vbg9g';

UPDATE public.service_account_authorization_grants g
SET scope = 'partition_descendants',
    target_partition_id = 'dcoc8gbfukknrk9l2is0',
    version = COALESCE(g.version, 0) + 1,
    modified_at = NOW()
FROM public.service_account_authorization_policies pol
JOIN public.service_accounts sa ON sa.id = pol.service_account_id
WHERE g.policy_id = pol.id
  AND sa.client_id = 'service-tradeflow'
  AND g.namespace = 'service_tenancy'
  AND g.scope = 'partition_tree'
  AND g.target_partition_id = '';

INSERT INTO public.service_account_authorization_permissions (
    id, created_at, modified_at, version, tenant_id, partition_id,
    access_id, deleted_at, grant_id, permission
)
SELECT v.id, NOW(), NOW(), 1, g.tenant_id, g.partition_id, '', NULL, g.id, v.permission
FROM public.service_account_authorization_grants g
JOIN public.service_account_authorization_policies pol ON pol.id = g.policy_id
JOIN public.service_accounts sa ON sa.id = pol.service_account_id
CROSS JOIN (VALUES
    ('dcoc8gbfukknrk9l2isg', 'access_manage'),
    ('dcoc8gbfukknrk9l2it0', 'role_manage'),
    ('dcoc8gbfukknrk9l2itg', 'permission_grant')
) AS v(id, permission)
WHERE sa.client_id = 'service-tradeflow'
  AND g.namespace = 'service_tenancy'
ON CONFLICT (id) DO NOTHING;

-- New desired state: bump the policy generation so the reconciler re-applies it.
UPDATE public.service_account_authorization_policies pol
SET generation = generation + 1,
    status = 'pending',
    retry_count = 0,
    next_attempt_at = NULL,
    last_error_code = '',
    last_error = NULL,
    modified_at = NOW()
FROM public.service_accounts sa
WHERE sa.id = pol.service_account_id
  AND sa.client_id = 'service-tradeflow';
