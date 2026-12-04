-- Copyright 2023-2026 Ant Investor Ltd
-- service-payment reads the ledger it posts to.
--
-- service-payment v0.13.10 (apps/default, SA service_payment, Hydra client
-- service-payment) posts every received payment to the ledger. Its deposit
-- posting (ledgerposting PostDeposit -> clearingFor -> heldClearingCode ->
-- FindTransactions) first searches the ledger for the payment's receipt or
-- payout so a replay stays on the same clearing account and stays
-- idempotent. Its ledger reconciliation (reconcile/movements.go,
-- reconcile.go) reads the same transactions and the trial balance.
-- Permission per RPC from the ledger's method_permissions annotations
-- (proto/ledger/v1/ledger.proto):
--
--   ledger SearchTransactions -> service_ledger transaction_view
--     (ledgerposting.go FindTransactions / searchTransactions)
--   ledger GetTrialBalance    -> service_ledger report_view
--     (ledgerposting.go UnbalancedCurrencies, NegativeClearing)
--
-- 20261130_05 kept only account_manage, account_view and transaction_manage
-- on this grant, from the calls the code made then; it predates both calls.
-- Production logs on 2026-12-04 show every deposit refused:
--
--   search transactions: permission_denied: permission denied:
--   d75qclkpf2t1uum8ij70 cannot transaction_view on
--   service_ledger:9bsv0s0hijjg02z5lr4g/d7j42dspf2tfev9jfh40
--
-- (d75qclkpf2t1uum8ij70 is the service_payment profile), so no receipt is
-- ever posted. Until GetTrialBalance is granted too, reconciliation reports
-- its ledger checks as uncheckable (a known grant gap in the deploy repo
-- docs).
--
-- Both permissions join service-payment's existing service_ledger grant,
-- partition_tree at the platform root (seeded by 20260704_02, narrowed by
-- 20261130_05): the bot posts for every tenant, with the tenant's
-- X-Tenant-Id / X-Partition-Id forwarded, so a narrower anchor would refuse
-- real payments. ledger_manage, ledger_view, book_manage and book_view stay
-- withdrawn: the code calls none of them.
--
-- Only additions. Idempotent: rows are inserted with ON CONFLICT DO NOTHING
-- and the policy moves to a new pending generation only when a permission
-- was actually inserted, so a re-run changes nothing. Tenancy's setup Job
-- (ReconcilePending) then writes the two Keto tuples.

WITH added AS (
    INSERT INTO service_account_authorization_permissions (id, tenant_id, partition_id, grant_id, permission, version)
    SELECT v.id, g.tenant_id, g.partition_id, g.id, v.perm, 1
    FROM service_account_authorization_grants g
    JOIN service_account_authorization_policies p ON p.id = g.policy_id
    JOIN service_accounts sa ON sa.id = p.service_account_id
    JOIN (VALUES
        ('dc91jpjfukklqucr77ag', 'service-payment', 'service_ledger', 'partition_tree', '', 'transaction_view'),
        ('dc91jpjfukklqucr77b0', 'service-payment', 'service_ledger', 'partition_tree', '', 'report_view')
    ) AS v(id, client_id, ns, scope, target, perm)
      ON v.client_id = sa.client_id
     AND v.ns = g.namespace
     AND v.scope = g.scope
     AND v.target = g.target_partition_id
    WHERE sa.deleted_at IS NULL
      AND g.deleted_at IS NULL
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
