-- Backfill service_account_profile_bindings (the table itself is created by
-- AutoMigrate from models.ServiceAccountProfileBinding before this file runs).
--
-- A binding records the one tenant that owns a bot profile used as a
-- service-account subject; its primary key (the profile id) makes concurrent
-- creates from two tenants unable to both bind the same bot.
--
-- Only profiles bound in exactly one tenant are backfilled. A profile that is
-- already shared across tenants is a finding of the service-account profile
-- audit (GET /_internal/audit/service-account-profiles, reason
-- profile_shared_across_tenants); it is skipped here so this migration cannot
-- fail on existing data, and creation-time checks still refuse binding it in
-- any further tenant. The earliest service account's partition is recorded.

INSERT INTO public.service_account_profile_bindings (
  id, created_at, modified_at, version, tenant_id, partition_id
)
SELECT DISTINCT ON (sa.profile_id)
  sa.profile_id, NOW(), NOW(), 1, sa.tenant_id, sa.partition_id
FROM public.service_accounts sa
WHERE sa.deleted_at IS NULL
  AND sa.profile_id <> ''
  AND sa.profile_id IN (
    SELECT profile_id
    FROM public.service_accounts
    WHERE deleted_at IS NULL
    GROUP BY profile_id
    HAVING COUNT(DISTINCT tenant_id) = 1
  )
ORDER BY sa.profile_id, sa.created_at, sa.id
ON CONFLICT (id) DO NOTHING;
