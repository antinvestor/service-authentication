-- Copyright 2023-2026 Ant Investor Ltd
-- Retire the service-payment-paddle service account.
--
-- The integration it was seeded for (20261203_02, since deleted) will never
-- run. Where that seed was applied, the account is removed the way
-- 20261130_04_retire_payment_stripe_flutterwave.sql removes an account: its
-- grants and permissions are dropped, it is marked STATE_DELETED (4) and its
-- policy moves to a new pending generation. Tenancy's setup Job
-- (ReconcilePending) then deletes the tuples recorded for it, withdraws its
-- Plane-1 access, and finalises the removal: the OAuth client, its
-- recipients and the account are deleted and the Hydra client is removed
-- through client sync.
--
-- A no-op on a database that never ran the seed. Idempotent: every statement
-- is guarded, and after finalisation the soft-deleted rows no longer match.

DELETE FROM service_account_authorization_permissions perm
USING service_account_authorization_grants g,
      service_account_authorization_policies p,
      service_accounts sa
WHERE perm.grant_id = g.id
  AND g.policy_id = p.id
  AND p.service_account_id = sa.id
  AND sa.client_id = 'service-payment-paddle';

DELETE FROM service_account_authorization_grants g
USING service_account_authorization_policies p,
      service_accounts sa
WHERE g.policy_id = p.id
  AND p.service_account_id = sa.id
  AND sa.client_id = 'service-payment-paddle';

-- A new generation only when the current one was applied (or failed); a
-- pending generation is reused so re-runs do not keep bumping it.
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
  AND sa.client_id = 'service-payment-paddle'
  AND sa.deleted_at IS NULL
  AND (sa.state IS DISTINCT FROM 4
       OR p.status <> 'pending'
       OR p.applied_generation >= p.generation);

UPDATE service_accounts sa
SET state = 4,
    modified_at = NOW()
WHERE sa.client_id = 'service-payment-paddle'
  AND sa.deleted_at IS NULL
  AND sa.state IS DISTINCT FROM 4;
