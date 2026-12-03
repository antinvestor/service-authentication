-- Copyright 2023-2026 Ant Investor Ltd
-- The WhatsApp and Africa's Talking notification integrations keep only the
-- permissions their code calls.
--
-- Both accounts (service_notification_whatsapp, seeded by
-- 20260906_05_service_notification_whatsapp.sql; and
-- service_notification_africastalking, seeded by the greenfield and auth
-- contract seeds) hold partition_tree grants at the platform root carrying
-- every permission of service_notification (template_manage,
-- notification_release, ...), service_profile (profile_create/merge/update,
-- relationship, roster and address management), service_setting
-- (setting_manage) and service_tenancy (tenant_manage, client_manage,
-- service_account_manage, access_manage, role_manage, permission_grant, ...).
-- A compromised integration bot could make anyone an admin of any partition.
--
-- What the code calls (service-notification apps/integrations/{whatsapp,
-- africastalking} and the shared pkg/utility, pkg/events and
-- pkg/integration/credentials; permission per RPC from the method_permissions
-- annotations). Both integrations make the same calls:
--
--   notification Receive       -> service_notification notification_send
--                                  (pkg/utility ForwardInbound: inbound messages)
--   notification StatusUpdate  -> service_notification notification_status_update
--                                  (delivery callbacks, pkg/events status update)
--   profile CreateContact      -> service_profile contact_manage
--                                  (pkg/utility SenderResolver: unknown senders)
--   profile GetByContact       -> service_profile profile_view
--   profile GetById            -> service_profile profile_view
--                                  (SenderResolver, PopulateContactLink)
--   settings Get               -> service_setting setting_view
--                                  (pkg/integration/credentials: per-route
--                                  provider credentials)
--
-- No integration code calls a tenancy RPC: the setup Job's POST
-- /_internal/register/permissions is authorised by namespace ownership, not by
-- Keto. So service_tenancy goes entirely and access_manage / role_manage /
-- permission_grant are held by neither bot. Every audience these clients
-- carry is used (/notification, /profile, /settings; /tenancy stays: tenancy
-- adds it to every internal client for permission registration), so no
-- audience is dropped and no client needs re-syncing.
--
-- The kept grants stay partition_tree at the platform root: these bots act for
-- every tenant (they forward the tenant's X-Tenant-Id / X-Partition-Id and the
-- callee checks the permission on that partition), so a narrower anchor would
-- refuse real messages.
--
-- Only removals: every kept permission already exists on these accounts. A
-- policy that is about to lose anything first moves to a new pending
-- generation; tenancy's setup Job (ReconcilePending) then diffs it against
-- service_account_applied_tuples and deletes the withdrawn Keto tuples.
-- Idempotent: a re-run finds nothing to remove, so it bumps and deletes
-- nothing. Each statement carries the allow-list itself (no temporary tables),
-- so the file is correct whether or not the runner wraps it in a transaction.

-- 1. A policy with anything to remove moves to a new pending generation.
WITH allowed (client_id, namespace, permission) AS (VALUES
    ('service-notification-integration-whatsapp', 'service_notification', 'notification_send'),
    ('service-notification-integration-whatsapp', 'service_notification', 'notification_status_update'),
    ('service-notification-integration-whatsapp', 'service_profile', 'contact_manage'),
    ('service-notification-integration-whatsapp', 'service_profile', 'profile_view'),
    ('service-notification-integration-whatsapp', 'service_setting', 'setting_view'),
    ('service-notification-integration-africastalking', 'service_notification', 'notification_send'),
    ('service-notification-integration-africastalking', 'service_notification', 'notification_status_update'),
    ('service-notification-integration-africastalking', 'service_profile', 'contact_manage'),
    ('service-notification-integration-africastalking', 'service_profile', 'profile_view'),
    ('service-notification-integration-africastalking', 'service_setting', 'setting_view')
)
UPDATE service_account_authorization_policies p
SET generation = CASE WHEN p.applied_generation >= p.generation THEN p.generation + 1 ELSE p.generation END,
    status = 'pending',
    retry_count = 0,
    last_error_code = '',
    last_error = '',
    next_attempt_at = NULL,
    modified_at = NOW()
FROM service_accounts sa
WHERE p.service_account_id = sa.id
  AND sa.deleted_at IS NULL
  AND sa.client_id IN (
    'service-notification-integration-whatsapp',
    'service-notification-integration-africastalking')
  AND (EXISTS (
          SELECT 1
          FROM service_account_authorization_grants g
          JOIN service_account_authorization_permissions perm ON perm.grant_id = g.id
          WHERE g.policy_id = p.id
            AND NOT EXISTS (
          SELECT 1 FROM allowed a
          WHERE a.client_id = sa.client_id
            AND a.namespace = g.namespace
            AND a.permission = perm.permission))
       OR EXISTS (
          SELECT 1
          FROM service_account_authorization_grants g
          WHERE g.policy_id = p.id
            AND NOT EXISTS (
                SELECT 1 FROM allowed a
                WHERE a.client_id = sa.client_id AND a.namespace = g.namespace)));

-- 2. Permissions the code does not call.
WITH allowed (client_id, namespace, permission) AS (VALUES
    ('service-notification-integration-whatsapp', 'service_notification', 'notification_send'),
    ('service-notification-integration-whatsapp', 'service_notification', 'notification_status_update'),
    ('service-notification-integration-whatsapp', 'service_profile', 'contact_manage'),
    ('service-notification-integration-whatsapp', 'service_profile', 'profile_view'),
    ('service-notification-integration-whatsapp', 'service_setting', 'setting_view'),
    ('service-notification-integration-africastalking', 'service_notification', 'notification_send'),
    ('service-notification-integration-africastalking', 'service_notification', 'notification_status_update'),
    ('service-notification-integration-africastalking', 'service_profile', 'contact_manage'),
    ('service-notification-integration-africastalking', 'service_profile', 'profile_view'),
    ('service-notification-integration-africastalking', 'service_setting', 'setting_view')
)
DELETE FROM service_account_authorization_permissions perm
USING service_account_authorization_grants g,
      service_account_authorization_policies p,
      service_accounts sa
WHERE perm.grant_id = g.id
  AND g.policy_id = p.id
  AND p.service_account_id = sa.id
  AND sa.deleted_at IS NULL
  AND sa.client_id IN (
    'service-notification-integration-whatsapp',
    'service-notification-integration-africastalking')
  AND NOT EXISTS (
          SELECT 1 FROM allowed a
          WHERE a.client_id = sa.client_id
            AND a.namespace = g.namespace
            AND a.permission = perm.permission);

-- 3. Grants in namespaces the account no longer uses (now without
-- permissions; a grant with no permission cannot be reconciled).
WITH allowed (client_id, namespace, permission) AS (VALUES
    ('service-notification-integration-whatsapp', 'service_notification', 'notification_send'),
    ('service-notification-integration-whatsapp', 'service_notification', 'notification_status_update'),
    ('service-notification-integration-whatsapp', 'service_profile', 'contact_manage'),
    ('service-notification-integration-whatsapp', 'service_profile', 'profile_view'),
    ('service-notification-integration-whatsapp', 'service_setting', 'setting_view'),
    ('service-notification-integration-africastalking', 'service_notification', 'notification_send'),
    ('service-notification-integration-africastalking', 'service_notification', 'notification_status_update'),
    ('service-notification-integration-africastalking', 'service_profile', 'contact_manage'),
    ('service-notification-integration-africastalking', 'service_profile', 'profile_view'),
    ('service-notification-integration-africastalking', 'service_setting', 'setting_view')
)
DELETE FROM service_account_authorization_grants g
USING service_account_authorization_policies p,
      service_accounts sa
WHERE g.policy_id = p.id
  AND p.service_account_id = sa.id
  AND sa.deleted_at IS NULL
  AND sa.client_id IN (
    'service-notification-integration-whatsapp',
    'service-notification-integration-africastalking')
  AND NOT EXISTS (
      SELECT 1 FROM allowed a
      WHERE a.client_id = sa.client_id AND a.namespace = g.namespace)
  AND NOT EXISTS (
      SELECT 1 FROM service_account_authorization_permissions perm
      WHERE perm.grant_id = g.id);
