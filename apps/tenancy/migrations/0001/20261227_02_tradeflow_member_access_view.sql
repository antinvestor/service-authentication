-- Service-tradeflow manages staff access on the business/branch partitions it
-- provisions: it lists members (access_view), invites and changes roles
-- (access_manage, permission_grant) and removes non-owner members
-- (access_manage). The existing service_tenancy grant already covers the
-- workspace container's descendants; add the one missing read permission.

INSERT INTO public.service_account_authorization_permissions (
    id, created_at, modified_at, version, tenant_id, partition_id,
    access_id, deleted_at, grant_id, permission
)
SELECT 'dcoh0irfukki672igp5g', NOW(), NOW(), 1, g.tenant_id, g.partition_id,
       '', NULL, g.id, 'access_view'
FROM public.service_account_authorization_grants g
JOIN public.service_account_authorization_policies pol ON pol.id = g.policy_id
JOIN public.service_accounts sa ON sa.id = pol.service_account_id
WHERE sa.client_id = 'service-tradeflow'
  AND g.namespace = 'service_tenancy'
ON CONFLICT (id) DO NOTHING;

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
