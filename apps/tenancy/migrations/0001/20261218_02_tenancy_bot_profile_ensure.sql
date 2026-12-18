-- Copyright 2023-2026 Ant Investor Ltd
-- Tenancy ensures every service account's bot profile: service-tenancy gets
-- service_profile bot_profile_ensure.
--
-- service-profile adds EnsureBotProfile (antinvestor/service-profile), which
-- creates a service account's bot profile under the profile id tenancy holds
-- for it. Its permission, bot_profile_ensure, is bound to no role, not even
-- ROLE_SERVICE: it is granted to a service account only by name, and only
-- tenancy needs it. Tenancy's client sync calls EnsureBotProfile for every
-- service account whose profile the profile audit does not find.
--
-- The tenancy service account (SA c2f4j7au6s7f91uqnosg, client
-- service-tenancy) already holds service_profile on a partition_tree grant at
-- the platform root (target_partition_id = '') and already carries
-- https://api.stawi.org/profile, so no audience changes and the client needs
-- no re-sync. The new permission joins that grant.
--
-- Only an addition. The policy moves to a new pending generation so tenancy's
-- setup Job (ReconcilePending) writes the new Keto tuple; until
-- service-profile registers bot_profile_ensure in its namespace the grant
-- stays pending and is retried. Idempotent: the row is inserted with ON
-- CONFLICT DO NOTHING and the policy is bumped only when it was inserted.

WITH added AS (
    INSERT INTO service_account_authorization_permissions (id, tenant_id, partition_id, grant_id, permission, version)
    SELECT 'dcilf4bfukkt5hmufm80', g.tenant_id, g.partition_id, g.id, 'bot_profile_ensure', 1
    FROM service_account_authorization_grants g
    JOIN service_account_authorization_policies p ON p.id = g.policy_id
    JOIN service_accounts sa ON sa.id = p.service_account_id
    WHERE sa.client_id = 'service-tenancy'
      AND sa.deleted_at IS NULL
      AND p.deleted_at IS NULL
      AND g.deleted_at IS NULL
      AND g.namespace = 'service_profile'
      AND g.scope = 'partition_tree'
      AND g.target_partition_id = ''
    ORDER BY g.id
    LIMIT 1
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
