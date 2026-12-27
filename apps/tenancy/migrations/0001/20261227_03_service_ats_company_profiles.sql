-- Copyright 2023-2026 Ant Investor Ltd
-- service_ats (client service-ats, the opportunities ATS) owns each company
-- workspace's profile-service institution profile: it creates the profile
-- when a company workspace is made, reads it for the Hire UI and public job
-- listings, and updates it when the employer edits the company profile.
--
-- Calls, with the permission from service-profile's method_permissions
-- (proto/profile/profile/v1/profile.proto):
--   Create -> profile_create
--     Creates the INSTITUTION profile for a company workspace (contactless;
--     the ATS passes its idempotency external_ref as contact because the
--     request field is required by the wire contract).
--   Update -> profile_update
--     Saves the company name, logo, description, website, industry and
--     location on that same profile.
--   GetById -> profile_view (held already, 20261210_02).
--
-- Added to the existing service_profile partition_only grant on the policy's
-- home partition (the platform root; the grant from 20261210_02). Only
-- additions. ON CONFLICT DO NOTHING; the policy moves to a new pending
-- generation only when a permission was actually inserted, so a re-run
-- changes nothing.

WITH added AS (
    INSERT INTO service_account_authorization_permissions (id, tenant_id, partition_id, grant_id, permission, version)
    SELECT v.id, g.tenant_id, g.partition_id, g.id, v.perm, 1
    FROM service_account_authorization_grants g
    JOIN service_account_authorization_policies p ON p.id = g.policy_id
    JOIN service_accounts sa ON sa.id = p.service_account_id
    JOIN (VALUES
        ('dcpatsprof0000000001', 'service-ats', 'service_profile', 'profile_create'),
        ('dcpatsprof0000000002', 'service-ats', 'service_profile', 'profile_update')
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
