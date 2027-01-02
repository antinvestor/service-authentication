-- Copyright 2023-2026 Ant Investor Ltd
-- service-tradeflow calls service-profile from its home tenancy (the platform
-- root partition), like service-authentication and the other platform services
-- that own person profiles. Profiles and contacts created there are platform
-- identity data shared across Tradeflow businesses; scoping every profile call
-- to a business partition would put profile writes under partition RLS and
-- stop one business from enriching or reusing a profile created in another.
--
-- Extend service-tradeflow's existing service_profile partition_tree grant on
-- the policy's home partition (the platform root, seeded in
-- 20261226_02_service_tradeflow.sql with profile_view) with the remaining
-- method permissions used by the profile client:
--   Create -> profile_create, Update -> profile_update,
--   AddContact -> contact_manage. GetById/GetByContact already use profile_view.
-- The workspace-descendant grant from 20270102_02 stays in place for any
-- explicitly business-scoped profile call.
--
-- Only additions. ON CONFLICT DO NOTHING; the policy moves to a new pending
-- generation only when a permission was actually inserted.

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
        ('dctfprofrootperm00001', 'profile_create'),
        ('dctfprofrootperm00002', 'profile_update'),
        ('dctfprofrootperm00003', 'contact_manage')
    ) AS v(id, permission)
    WHERE sa.client_id = 'service-tradeflow'
      AND g.namespace = 'service_profile'
      AND g.scope = 'partition_tree'
      AND g.target_partition_id = ''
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
