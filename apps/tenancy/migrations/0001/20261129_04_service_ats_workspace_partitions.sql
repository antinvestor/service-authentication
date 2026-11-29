-- Service account: service_ats (client service-ats, opportunities ATS)
-- provisions Stawi CV Hire employer workspaces: each is a parentless
-- partition of the Stawi CV tenant d7gi6lkpf2t67dlsqre0, created with
-- TenancyService.CreatePartition (tenant fixed by the ATS's config; the ATS
-- refuses a partition of any other tenant or with a parent). Parentless, so
-- it inherits no tenancy_access membership from the Stawi CV partition.
-- Membership and roles live in the ATS, so it needs no access_manage,
-- role_manage or permission_grant.
--
-- CreatePartition's method check runs on the caller's own path (root), which
-- a partition_tree grant on the root policy covers: partition_manage to
-- create, partition_view to read a workspace partition back.

INSERT INTO public.service_account_authorization_grants (
  id, created_at, modified_at, version, tenant_id, partition_id, policy_id, namespace, scope
)
SELECT 'dc68o3rfukkicbjn2khg', NOW(), NOW(), 1, pol.tenant_id, pol.partition_id, pol.id, 'service_tenancy', 'partition_tree'
FROM public.service_account_authorization_policies pol
JOIN public.service_accounts sa ON sa.id = pol.service_account_id
WHERE sa.client_id = 'service-ats'
  AND NOT EXISTS (
    SELECT 1 FROM public.service_account_authorization_grants g
    WHERE g.policy_id = pol.id AND g.namespace = 'service_tenancy' AND g.scope = 'partition_tree'
  );

INSERT INTO public.service_account_authorization_permissions (
  id, created_at, modified_at, version, tenant_id, partition_id, grant_id, permission
)
SELECT v.id, NOW(), NOW(), 1, g.tenant_id, g.partition_id, g.id, v.permission
FROM public.service_account_authorization_grants g
JOIN public.service_account_authorization_policies pol ON pol.id = g.policy_id
JOIN public.service_accounts sa ON sa.id = pol.service_account_id
CROSS JOIN (VALUES
  ('dc68o3rfukkicbjn2ki0', 'partition_manage'),
  ('dc68o3rfukkicbjn2kig', 'partition_view')
) AS v(id, permission)
WHERE sa.client_id = 'service-ats'
  AND g.namespace = 'service_tenancy' AND g.scope = 'partition_tree'
  AND NOT EXISTS (
    SELECT 1 FROM public.service_account_authorization_permissions p
    WHERE p.grant_id = g.id AND p.permission = v.permission
  );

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
  AND sa.client_id = 'service-ats';
