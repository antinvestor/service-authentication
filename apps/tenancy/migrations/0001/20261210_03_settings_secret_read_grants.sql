-- Copyright 2023-2026 Ant Investor Ltd
-- Secret settings: the integrations that read per-tenant provider credentials
-- from service-settings get setting_secret_read.
--
-- service-settings (service-profile apps/settings, antinvestor/service-profile
-- #727) adds two permissions to service_setting:
--   setting_secret_manage, bound to the owner and admin roles;
--   setting_secret_read, bound to no role, not even ROLE_SERVICE.
-- setting_secret_read guards ResolveSecret, the only settings RPC that returns
-- a decrypted credential. It is granted to a service account only by name.
--
-- The accounts below read their per-tenant provider credentials from settings
-- today with setting_view (settings Get). Once credentials are stored as
-- secrets they read them with ResolveSecret instead:
--
-- service-payment-fincra (SA service_payment_fincra, 20261130_03)
--   settings ResolveSecret -> service_setting setting_secret_read
--     (the tenant's Fincra connection credentials)
-- service-payment-paysafe (SA service_payment_paysafe, 20261204_05)
--   settings ResolveSecret -> service_setting setting_secret_read
--     (the tenant's Paysafe connection credentials)
-- service-notification-integration-whatsapp (SA
-- service_notification_whatsapp, 20260906_05, narrowed by 20261203_01)
--   settings ResolveSecret -> service_setting setting_secret_read
--     (pkg/integration/credentials: per-route Meta Cloud API credentials)
-- service-notification-integration-africastalking (SA
-- service_notification_africastalking, greenfield and auth contract seeds,
-- narrowed by 20261203_01)
--   settings ResolveSecret -> service_setting setting_secret_read
--     (pkg/integration/credentials: per-route Africa's Talking credentials)
--
-- Each account already holds service_setting setting_view on a partition_tree
-- grant at the platform root (target_partition_id = ''): they act for every
-- tenant, forwarding the tenant's partition, the same as they read settings
-- now. The new permission joins that grant. Each client already carries
-- https://api.stawi.org/settings, so no audience changes and no client needs
-- re-syncing.
--
-- Not granted: setting_secret_manage (no integration writes a credential), and
-- setting_secret_read for every other account. service-commerce holds
-- setting_view but reads only a non-secret currency setting; the other
-- payment and notification accounts read no credential from settings.
--
-- The allow-lists of 20261130_05 (fincra) and 20261203_01 (whatsapp,
-- africastalking) cannot strip setting_secret_read: the migration runner
-- applies each file once, by name, and this file sorts after them.
--
-- Only additions. A policy that gains a permission moves to a new pending
-- generation; tenancy's setup Job (ReconcilePending) then writes the new Keto
-- tuples. Until service-settings registers setting_secret_read in its
-- namespace, the grant stays pending and is retried. Idempotent: rows are
-- inserted with ON CONFLICT DO NOTHING and a policy is bumped only when a
-- permission was actually inserted, so a re-run changes nothing.

WITH added AS (
    INSERT INTO service_account_authorization_permissions (id, tenant_id, partition_id, grant_id, permission, version)
    SELECT v.id, g.tenant_id, g.partition_id, g.id, v.perm, 1
    FROM service_account_authorization_grants g
    JOIN service_account_authorization_policies p ON p.id = g.policy_id
    JOIN service_accounts sa ON sa.id = p.service_account_id
    JOIN (VALUES
        ('dcd5dh3fukkjmpuq5n2g', 'service-payment-fincra', 'service_setting', 'setting_secret_read'),
        ('dcd5dh3fukkjmpuq5n30', 'service-payment-paysafe', 'service_setting', 'setting_secret_read'),
        ('dcd5dh3fukkjmpuq5n3g', 'service-notification-integration-whatsapp', 'service_setting', 'setting_secret_read'),
        ('dcd5dh3fukkjmpuq5n40', 'service-notification-integration-africastalking', 'service_setting', 'setting_secret_read')
    ) AS v(id, client_id, ns, perm)
      ON v.client_id = sa.client_id
     AND v.ns = g.namespace
    WHERE sa.deleted_at IS NULL
      AND p.deleted_at IS NULL
      AND g.deleted_at IS NULL
      AND g.scope = 'partition_tree'
      AND g.target_partition_id = ''
    ON CONFLICT DO NOTHING
    RETURNING grant_id
)
UPDATE service_account_authorization_policies p
SET generation = CASE WHEN p.applied_generation >= p.generation THEN p.generation + 1 ELSE p.generation END,
    status = 'pending',
    retry_count = 0,
    last_error_code = '',
    last_error = '',
    next_attempt_at = NULL,
    modified_at = NOW()
WHERE p.id IN (
    SELECT g.policy_id
    FROM service_account_authorization_grants g
    JOIN added a ON a.grant_id = g.id);
