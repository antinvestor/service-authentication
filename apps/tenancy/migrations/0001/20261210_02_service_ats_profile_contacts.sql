-- Copyright 2023-2026 Ant Investor Ltd
-- service_ats (client service-ats, the opportunities ATS) resolves message
-- recipients to profile-service contacts and reads the signed-in caller's
-- own profile with its own service-account token. It has held the profile
-- audience since 20260812_02, but no service_profile grant it can use:
-- 20261129_04 anchored profile_view on the Stawi CV user partitions, while
-- the ATS calls service-profile from its home partition (the platform root),
-- where the profiles and contacts it reads are found.
--
-- Calls, with the permission from service-profile's method_permissions
-- (proto/profile/profile/v1/profile.proto):
--   CreateContact -> contact_manage
--     Workspace invites (an invitee's email) and replies to people who post
--     a job by SMS or WhatsApp (their phone) go out through
--     service-notification, which delivers to a contact_id, never to a bare
--     email or phone. The ATS looks the contact up by its detail, or creates
--     it, with CreateContact (lookup-or-create in service-profile) and sends
--     to its id. It creates contacts only, never profiles.
--   GetById       -> profile_view
--     The verified-contact check (creating a workspace, accepting an invite,
--     posting a job) reads the caller's own profile. The caller's token
--     carries no profile audience, so the ATS reads it with its own; the ATS
--     still refuses to read anyone but the caller.
--
-- One grant: service_profile, partition_only on the policy's home partition
-- (the platform root; the reconciler anchors an empty target on the
-- account's own partition, the same root), with exactly these two
-- permissions. Its Keto tuples reach no tenant partition. Both permissions
-- are coarse, at the proto's granularity: contact_manage also allows
-- AddContact, GetContacts, RemoveContact and the verification RPCs;
-- profile_view also allows GetByContact, GetByHandle, Search,
-- GetByIDAndPartition and PropertyHistory. The ATS calls as an internal
-- service account, which service-profile does not tenancy-filter, so what
-- those reads return is bounded by the ATS code (it reads only the caller's
-- own profile and creates contacts only), not by the partition.
-- profile_update and the other service_profile permissions stay withheld.
-- The ATS already has the https://api.stawi.org/profile audience, so the
-- client is not re-synced.
--
-- Only additions. A policy that gains a permission moves to a new pending
-- generation; tenancy's setup Job (ReconcilePending) then writes the new
-- Keto tuples. Idempotent: rows are inserted with ON CONFLICT DO NOTHING and
-- the policy is bumped only when a permission was actually inserted, so a
-- re-run changes nothing.

-- 1. The grant, partition_only on the policy's home partition (the root).
INSERT INTO service_account_authorization_grants (id, tenant_id, partition_id, policy_id, namespace, scope, version)
SELECT v.id, p.tenant_id, p.partition_id, p.id, v.ns, 'partition_only', 1
FROM service_account_authorization_policies p
JOIN service_accounts sa ON sa.id = p.service_account_id
JOIN (VALUES
    ('dcd4g9rfukkpsio67u50', 'service-ats', 'service_profile')
) AS v(id, client_id, ns) ON v.client_id = sa.client_id
WHERE sa.deleted_at IS NULL
  AND p.deleted_at IS NULL
ON CONFLICT DO NOTHING;

-- 2. Permissions on the account's home-anchored partition_only grant; a
-- policy that gained one moves to a new pending generation.
WITH added AS (
    INSERT INTO service_account_authorization_permissions (id, tenant_id, partition_id, grant_id, permission, version)
    SELECT v.id, g.tenant_id, g.partition_id, g.id, v.perm, 1
    FROM service_account_authorization_grants g
    JOIN service_account_authorization_policies p ON p.id = g.policy_id
    JOIN service_accounts sa ON sa.id = p.service_account_id
    JOIN (VALUES
        ('dcd4g9rfukkpsio67u5g', 'service-ats', 'service_profile', 'contact_manage'),
        ('dcd4g9rfukkpsio67u60', 'service-ats', 'service_profile', 'profile_view')
    ) AS v(id, client_id, ns, perm)
      ON v.client_id = sa.client_id
     AND v.ns = g.namespace
    WHERE sa.deleted_at IS NULL
      AND p.deleted_at IS NULL
      AND g.deleted_at IS NULL
      AND g.scope = 'partition_only'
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
