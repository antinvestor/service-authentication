-- Copyright 2023-2026 Ant Investor Ltd
-- opportunities-matching automatic scam-job guarantee refunds (2027-01-02).
--
-- P2-06 calls BillingService.RefundInvoicePayment to return the seeker's
-- monthly plan payment when a listing they applied to through Stawi CV is
-- confirmed as a scam. Billing gates that RPC on service_billing
-- invoice_refund. Matching already holds invoice_view/invoice_manage
-- partition_only on the Stawi CV partitions from 20261204_06 and has the
-- /billing audience; invoice_refund is the missing permission.
--
-- Anchored partition_only on the production and development Stawi CV
-- partitions (the grants 20261204_02 created), not at the root: at the root
-- matching could refund any tenant's invoices. Only the adding migration is
-- needed; the policy moves to a new pending generation and tenancy's setup
-- Job writes the tuple. Idempotent: ON CONFLICT DO NOTHING and the policy is
-- bumped only when a permission was inserted.
WITH added AS (
    INSERT INTO service_account_authorization_permissions (id, tenant_id, partition_id, grant_id, permission, version)
    SELECT v.id, g.tenant_id, g.partition_id, g.id, 'invoice_refund', 1
    FROM service_account_authorization_grants g
    JOIN service_account_authorization_policies p ON p.id = g.policy_id
    JOIN service_accounts sa ON sa.id = p.service_account_id
    JOIN (VALUES
        ('dcmrefundprod0000001', 'd7gi6lkpf2t67dlsqreg'),
        ('dcmrefunddev00000002', 'd7gi6lkpf2t67dlsqrhg')
    ) AS v(id, target) ON v.target = g.target_partition_id
    WHERE sa.client_id = 'opportunities-matching'
      AND sa.deleted_at IS NULL
      AND g.namespace = 'service_billing'
      AND g.scope = 'partition_only'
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
