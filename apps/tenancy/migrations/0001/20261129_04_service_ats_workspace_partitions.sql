-- Service account: service_ats (client service-ats, opportunities ATS)
-- provisions Stawi CV Hire employer workspaces and acts inside them.
--
-- Workspaces live under a dedicated container partition of the Stawi CV
-- tenant (d7gi6lkpf2t67dlsqre0): "Stawi CV Hire", seeded here with no parent
-- and no members. A workspace is created as its child, so it inherits only
-- the container's (empty) tenancy_access membership — never that of the Stawi
-- CV user partition d7gi6lkpf2t67dlsqreg — and every ATS grant can be scoped
-- to the container's tree instead of the platform root.
--
-- Grants are anchored on a target partition (target_partition_id) rather
-- than service_ats's home (the platform root):
--   service_tenancy      partition_tree @ Stawi CV Hire  partition_manage
--                        (create a workspace under the container, remove an
--                        orphan workspace; nothing else in any tenant)
--   service_calendar     partition_tree @ Stawi CV Hire  (moved off the root)
--   service_notification partition_tree @ Stawi CV Hire  (moved off the root)
--   service_notification partition_only @ d7gi6lkpf2t67dlsqreg
--                        (candidate mail + template lookup in the Stawi CV
--                        partition, as 20261129_03 intended)
--   service_profile      partition_only @ d7gi6lkpf2t67dlsqreg  profile_view
--                        (invite acceptance reads the accepting Stawi CV
--                        user's profile)
--
-- The Stawi Opportunities Development tenant (d7gi6lkpf2t67dlsqrh0) gets the
-- same shape: container dc6g9mbfukksmegu491g, and the partition_only grants
-- on its user partition d7gi6lkpf2t67dlsqrhg.

-- Grants are now unique per (policy, namespace, scope, target). AutoMigrate
-- created idx_authorization_grant_target; the old index without the target
-- would refuse a second grant of one namespace and scope.
DROP INDEX IF EXISTS idx_authorization_grant;

INSERT INTO public.partitions (
  id, created_at, modified_at, version, tenant_id, partition_id,
  name, description, parent_id, allow_auto_access, properties
) VALUES (
  'dc6fbhjfukkp5dr673hg', NOW(), NOW(), 1, 'd7gi6lkpf2t67dlsqre0', 'dc6fbhjfukkp5dr673hg',
  'Stawi CV Hire', 'Container of Stawi CV Hire employer workspaces (managed by the opportunities ATS)',
  '', false, '{"kind": "hire_workspaces", "allow_auto_access": false}'
), (
  'dc6g9mbfukksmegu491g', NOW(), NOW(), 1, 'd7gi6lkpf2t67dlsqrh0', 'dc6g9mbfukksmegu491g',
  'Stawi CV Hire', 'Container of Stawi CV Hire employer workspaces (managed by the opportunities ATS)',
  '', false, '{"kind": "hire_workspaces", "allow_auto_access": false}'
) ON CONFLICT (id) DO NOTHING;

-- Calendar and the workspace notification grant move from the root tree to
-- the container tree.
UPDATE public.service_account_authorization_grants g
SET target_partition_id = 'dc6fbhjfukkp5dr673hg',
    modified_at = NOW()
FROM public.service_account_authorization_policies pol
JOIN public.service_accounts sa ON sa.id = pol.service_account_id
WHERE g.policy_id = pol.id
  AND sa.client_id = 'service-ats'
  AND g.namespace IN ('service_calendar', 'service_notification')
  AND g.scope = 'partition_tree'
  AND g.target_partition_id = '';

INSERT INTO public.service_account_authorization_grants (
  id, created_at, modified_at, version, tenant_id, partition_id, policy_id, namespace, scope, target_partition_id
)
SELECT v.id, NOW(), NOW(), 1, pol.tenant_id, pol.partition_id, pol.id, v.namespace, v.scope, v.target
FROM public.service_account_authorization_policies pol
JOIN public.service_accounts sa ON sa.id = pol.service_account_id
CROSS JOIN (VALUES
  ('dc6fbhjfukkp5dr673i0', 'service_tenancy', 'partition_tree', 'dc6fbhjfukkp5dr673hg'),
  ('dc6fbhjfukkp5dr673j0', 'service_profile', 'partition_only', 'd7gi6lkpf2t67dlsqreg'),
  ('dc6fbhjfukkp5dr673k0', 'service_notification', 'partition_only', 'd7gi6lkpf2t67dlsqreg'),
  ('dc6g9mbfukksmegu4920', 'service_tenancy', 'partition_tree', 'dc6g9mbfukksmegu491g'),
  ('dc6g9mbfukksmegu492g', 'service_calendar', 'partition_tree', 'dc6g9mbfukksmegu491g'),
  ('dc6g9mbfukksmegu4930', 'service_notification', 'partition_tree', 'dc6g9mbfukksmegu491g'),
  ('dc6g9mbfukksmegu493g', 'service_notification', 'partition_only', 'd7gi6lkpf2t67dlsqrhg'),
  ('dc6g9mbfukksmegu4940', 'service_profile', 'partition_only', 'd7gi6lkpf2t67dlsqrhg')
) AS v(id, namespace, scope, target)
WHERE sa.client_id = 'service-ats'
  AND NOT EXISTS (
    SELECT 1 FROM public.service_account_authorization_grants g
    WHERE g.policy_id = pol.id AND g.namespace = v.namespace
      AND g.scope = v.scope AND g.target_partition_id = v.target
  );

INSERT INTO public.service_account_authorization_permissions (
  id, created_at, modified_at, version, tenant_id, partition_id, grant_id, permission
)
SELECT v.id, NOW(), NOW(), 1, g.tenant_id, g.partition_id, g.id, v.permission
FROM public.service_account_authorization_grants g
JOIN public.service_account_authorization_policies pol ON pol.id = g.policy_id
JOIN public.service_accounts sa ON sa.id = pol.service_account_id
JOIN (VALUES
  ('dc6fbhjfukkp5dr673ig', 'service_tenancy', 'partition_tree', 'dc6fbhjfukkp5dr673hg', 'partition_manage'),
  ('dc6fbhjfukkp5dr673jg', 'service_profile', 'partition_only', 'd7gi6lkpf2t67dlsqreg', 'profile_view'),
  ('dc6fbhjfukkp5dr673kg', 'service_notification', 'partition_only', 'd7gi6lkpf2t67dlsqreg', 'notification_send'),
  ('dc6fbhjfukkp5dr673l0', 'service_notification', 'partition_only', 'd7gi6lkpf2t67dlsqreg', 'template_view'),
  ('dc6g9mbfukksmegu494g', 'service_tenancy', 'partition_tree', 'dc6g9mbfukksmegu491g', 'partition_manage'),
  ('dc6g9mbfukksmegu4950', 'service_calendar', 'partition_tree', 'dc6g9mbfukksmegu491g', 'calendar_resource_view'),
  ('dc6g9mbfukksmegu495g', 'service_calendar', 'partition_tree', 'dc6g9mbfukksmegu491g', 'calendar_resource_manage'),
  ('dc6g9mbfukksmegu4960', 'service_calendar', 'partition_tree', 'dc6g9mbfukksmegu491g', 'calendar_availability_manage'),
  ('dc6g9mbfukksmegu496g', 'service_calendar', 'partition_tree', 'dc6g9mbfukksmegu491g', 'calendar_slot_view'),
  ('dc6g9mbfukksmegu4970', 'service_calendar', 'partition_tree', 'dc6g9mbfukksmegu491g', 'calendar_booking_view'),
  ('dc6g9mbfukksmegu497g', 'service_calendar', 'partition_tree', 'dc6g9mbfukksmegu491g', 'calendar_booking_manage'),
  ('dc6g9mbfukksmegu4980', 'service_notification', 'partition_tree', 'dc6g9mbfukksmegu491g', 'notification_send'),
  ('dc6g9mbfukksmegu498g', 'service_notification', 'partition_tree', 'dc6g9mbfukksmegu491g', 'template_view'),
  ('dc6g9mbfukksmegu4990', 'service_notification', 'partition_only', 'd7gi6lkpf2t67dlsqrhg', 'notification_send'),
  ('dc6g9mbfukksmegu499g', 'service_notification', 'partition_only', 'd7gi6lkpf2t67dlsqrhg', 'template_view'),
  ('dc6g9mbfukksmegu49a0', 'service_profile', 'partition_only', 'd7gi6lkpf2t67dlsqrhg', 'profile_view')
) AS v(id, namespace, scope, target, permission)
  ON g.namespace = v.namespace AND g.scope = v.scope AND g.target_partition_id = v.target
WHERE sa.client_id = 'service-ats'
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
