-- Copyright 2023-2026 Ant Investor Ltd
-- The sign-in service reclaims contacts: service-authentication gets
-- service_profile contact_reclaim.
--
-- service-profile's ReclaimContact gives a contact whose link to a profile
-- was never proven to the person who has just checked a sign-in code sent to
-- it. Its permission, contact_reclaim, is bound to no role, not even
-- ROLE_SERVICE: it is granted to a service account only by name, and only
-- the sign-in service needs it. service-profile also requires the caller to
-- be the account that issued the checked code.
--
-- The sign-in service account (SA c2f4j7au6s7f91uqnolg, client
-- service-authentication) already holds service_profile on a partition_tree
-- grant at the platform root (target_partition_id = '') and already carries
-- the profile audience, so no audience changes and the client needs no
-- re-sync. The new permission joins that grant.
--
-- Only an addition. The policy moves to a new pending generation so tenancy's
-- setup Job (ReconcilePending) writes the new Keto tuple; until
-- service-profile registers contact_reclaim in its namespace the grant stays
-- pending and is retried. Idempotent: the row is inserted with ON CONFLICT
-- DO NOTHING and the policy is bumped only when it was inserted.

WITH added AS (
    INSERT INTO service_account_authorization_permissions (id, tenant_id, partition_id, grant_id, permission, version)
    SELECT 'dcirpnrfukknocc146d0', g.tenant_id, g.partition_id, g.id, 'contact_reclaim', 1
    FROM service_account_authorization_grants g
    JOIN service_account_authorization_policies p ON p.id = g.policy_id
    JOIN service_accounts sa ON sa.id = p.service_account_id
    WHERE sa.client_id = 'service-authentication'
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
