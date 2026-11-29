-- Service account: service_ats (client service-ats, opportunities ATS)
-- sends Stawi CV candidate mail (interview invites, application updates)
-- through service-notification in the opportunities partition
-- (d7gi6lkpf2t67dlsqre0/d7gi6lkpf2t67dlsqreg), whose support_contacts.email
-- is the From address. The ATS calls NotificationService.Send and, at boot,
-- TemplateSearch (it checks the interview template exists there); it never
-- manages templates (matching's setup Job owns them). 20260812_02 gave it the
-- notification audience but no service_notification grant, so every send was
-- refused: permission_denied service_notification:<tenant>/<partition>.
--
-- It also gets the matching audience: the ATS lists consented talent from
-- opportunities-matching (GET /_internal/talent), which authorises it by its
-- service_name and audience, not Keto.
--
-- Same shape as matching's grant (20260704_02, policy d94lkmkpf2t39vdkpkp0):
-- namespace service_notification, scope partition_tree on the root.

INSERT INTO public.oauth_client_recipients (
  id, created_at, modified_at, version, tenant_id, partition_id, client_ref, resource_audience
)
SELECT 'dc67t6rfukkr4fkdu4a0', NOW(), NOW(), 1, c.tenant_id, c.partition_id, c.id, 'https://api.stawi.org/matching'
FROM public.clients c
WHERE c.client_id = 'service-ats'
ON CONFLICT (client_ref, resource_audience) DO NOTHING;

-- The grant and permissions are keyed by their natural uniques, so a grant
-- that already exists under another id is reused rather than aborting.
INSERT INTO public.service_account_authorization_grants (
  id, created_at, modified_at, version, tenant_id, partition_id, policy_id, namespace, scope
)
SELECT 'dc67t6rfukkr4fkdu4ag', NOW(), NOW(), 1, pol.tenant_id, pol.partition_id, pol.id, 'service_notification', 'partition_tree'
FROM public.service_account_authorization_policies pol
JOIN public.service_accounts sa ON sa.id = pol.service_account_id
WHERE sa.client_id = 'service-ats'
  AND NOT EXISTS (
    SELECT 1 FROM public.service_account_authorization_grants g
    WHERE g.policy_id = pol.id AND g.namespace = 'service_notification' AND g.scope = 'partition_tree'
  );

INSERT INTO public.service_account_authorization_permissions (
  id, created_at, modified_at, version, tenant_id, partition_id, grant_id, permission
)
SELECT v.id, NOW(), NOW(), 1, g.tenant_id, g.partition_id, g.id, v.permission
FROM public.service_account_authorization_grants g
JOIN public.service_account_authorization_policies pol ON pol.id = g.policy_id
JOIN public.service_accounts sa ON sa.id = pol.service_account_id
CROSS JOIN (VALUES
  ('dc67t6rfukkr4fkdu4b0', 'notification_send'),
  ('dc67t6rfukkr4fkdu4bg', 'template_view')
) AS v(id, permission)
WHERE sa.client_id = 'service-ats'
  AND g.namespace = 'service_notification' AND g.scope = 'partition_tree'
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

-- Re-sync the Hydra client so the matching audience lands in its allowed audiences.
UPDATE public.clients
SET modified_at = NOW(),
    synced_at = NULL
WHERE client_id = 'service-ats';
