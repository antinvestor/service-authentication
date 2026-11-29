-- Bind every platform bootstrap bot profile to the root tenant.
--
-- service-profile's bootstrap migrations create these BOT profiles for
-- platform services (authz.PlatformBotProfileIDs lists them, and a test keeps
-- that list and this file in step). Many have no tenancy seed, so until they
-- are bound any tenant owner could claim one first: its tokens would carry the
-- platform bot as subject, and root's own create would then be refused.
--
-- A binding another tenant took before this ran is reclaimed for root; the
-- service-account profile audit reports the squatting account (reason
-- platform_bot_outside_root_tenant) and the token hook refuses it.

INSERT INTO public.service_account_profile_bindings (
  id, created_at, modified_at, version, tenant_id, partition_id
)
SELECT bot.id, NOW(), NOW(), 1, 'c2f4j7au6s7f91uqnojg', 'c2f4j7au6s7f91uqnokg'
FROM (VALUES
  ('system_bot_profile_01'),
  ('d75qclkpf2t1uum8ij40'),
  ('d75qclkpf2t1uum8ij4g'),
  ('d75qclkpf2t1uum8ij50'),
  ('d75qclkpf2t1uum8ij5g'),
  ('d75qclkpf2t1uum8ij60'),
  ('d75qclkpf2t1uum8ij6g'),
  ('d75qclkpf2t1uum8ij70'),
  ('d75qclkpf2t1uum8ij7g'),
  ('d75qclkpf2t1uum8ij80'),
  ('d75qclkpf2t1uum8ij8g'),
  ('d75qclkpf2t1uum8ij90'),
  ('d75qclkpf2t1uum8ij9g'),
  ('d75qclkpf2t1uum8ija0'),
  ('d75qclkpf2t1uum8ijag'),
  ('d75qclkpf2t1uum8ijb0'),
  ('d75qclkpf2t1uum8ijbg'),
  ('d75qclkpf2t1uum8ijc0'),
  ('d75qclkpf2t1uum8ijcg'),
  ('d75qclkpf2t1uum8ijd0'),
  ('d75qclkpf2t1uum8ijdg'),
  ('d75qclkpf2t1uum8ije0'),
  ('d75qclkpf2t1uum8ijeg'),
  ('d75qclkpf2t1uum8ijf0'),
  ('d75qclkpf2t1uum8ijfg'),
  ('d75qclkpf2t1uum8ijg0'),
  ('d75qclkpf2t1uum8ijgg'),
  ('d75qclkpf2t1uum8ijh0'),
  ('d75qclkpf2t1uum8ijhg'),
  ('d75qclkpf2t1uum8iji0'),
  ('d75qclkpf2t1uum8ijig'),
  ('d75qclkpf2t1uum8ijj0'),
  ('daenc7kpf2t8pa1q04hg')
) AS bot(id)
ON CONFLICT (id) DO UPDATE
SET tenant_id    = EXCLUDED.tenant_id,
    partition_id = EXCLUDED.partition_id,
    deleted_at   = NULL,
    modified_at  = NOW(),
    version      = public.service_account_profile_bindings.version + 1
WHERE public.service_account_profile_bindings.tenant_id <> EXCLUDED.tenant_id
   OR public.service_account_profile_bindings.partition_id <> EXCLUDED.partition_id
   OR public.service_account_profile_bindings.deleted_at IS NOT NULL;
