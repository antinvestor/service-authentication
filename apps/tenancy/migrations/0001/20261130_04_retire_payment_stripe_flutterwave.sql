-- Copyright 2023-2026 Ant Investor Ltd
-- Retire the Stripe and Flutterwave payment integration service accounts.
--
-- Neither integration will ever run again (service-payment removed Flutterwave
-- in #324 and Stripe in #355). Their seeded accounts
-- (20260704_01_greenfield_seed.sql: service-payment-stripe;
-- 20260929_01_service_payment_flutterwave.sql: service-payment-flutterwave)
-- held partition_tree grants at the platform root, including
-- service_tenancy access_manage / role_manage / permission_grant.
--
-- The accounts are removed the way the v2 API removes one
-- (RemoveServiceAccount), not by deleting rows: deleting rows would leave the
-- Keto tuples they already materialised in place with nothing left to withdraw
-- them. Instead:
--   1. their grants and permissions are dropped (nothing may re-materialise);
--   2. the account is marked STATE_DELETED (4);
--   3. its policy moves to a new pending generation.
-- Tenancy's setup Job (ReconcilePending) then deletes every tuple recorded in
-- service_account_applied_tuples for the account, withdraws its Plane-1
-- tenancy_access#service tuples on every partition, and finalises the removal:
-- the OAuth client, its recipients and the account are deleted and the Hydra
-- client is removed through client sync.
--
-- Idempotent: every statement is guarded, so re-running changes nothing, and
-- after finalisation the soft-deleted rows no longer match.

DELETE FROM service_account_authorization_permissions perm
USING service_account_authorization_grants g,
      service_account_authorization_policies p,
      service_accounts sa
WHERE perm.grant_id = g.id
  AND g.policy_id = p.id
  AND p.service_account_id = sa.id
  AND sa.client_id IN ('service-payment-stripe', 'service-payment-flutterwave');

DELETE FROM service_account_authorization_grants g
USING service_account_authorization_policies p,
      service_accounts sa
WHERE g.policy_id = p.id
  AND p.service_account_id = sa.id
  AND sa.client_id IN ('service-payment-stripe', 'service-payment-flutterwave');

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
  AND sa.client_id IN ('service-payment-stripe', 'service-payment-flutterwave')
  AND sa.deleted_at IS NULL
  AND (sa.state IS DISTINCT FROM 4
       OR p.status <> 'pending'
       OR p.applied_generation >= p.generation);

UPDATE service_accounts sa
SET state = 4,
    modified_at = NOW()
WHERE sa.client_id IN ('service-payment-stripe', 'service-payment-flutterwave')
  AND sa.deleted_at IS NULL
  AND sa.state IS DISTINCT FROM 4;
