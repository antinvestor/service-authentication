-- Copyright 2023-2026 Ant Investor Ltd
-- Trustage may call the opportunities ATS admin sweeps (2027-01-02).
--
-- The opportunities ATS moved its periodic sweeps (workspace cleanup,
-- post expiry, payment reconciliation/refunds, outbox and application-stage
-- outbox drain) to Trustage definitions. Their steps declare
-- auth {mode: service}: Trustage attaches its own token (service account
-- service_trustage) and the ATS /_admin/* routes accept it only when the
-- token carries the ATS resource audience https://api.stawi.org/ats
-- (ADMIN_SERVICE_CALLERS defaults to service_trustage). Trustage requests
-- every audience in one token, and Hydra refuses a token request naming an
-- audience outside the client's recipients, so the trustage client needs
-- this recipient before its release requests /ats.
--
-- The ATS checks service_trustage and the audience; no Keto grant is added
-- and no policy generation moves. The client is marked unsynced only when
-- the recipient was inserted, so client sync rewrites its Hydra audiences
-- once; a re-run changes nothing.
WITH added AS (
    INSERT INTO oauth_client_recipients (id, tenant_id, partition_id, client_ref, resource_audience, version)
    SELECT 'dctrustats0000000001', c.tenant_id, c.partition_id, c.id, 'https://api.stawi.org/ats', 1
    FROM clients c
    WHERE c.client_id = 'trustage'
      AND c.deleted_at IS NULL
    ON CONFLICT DO NOTHING
    RETURNING client_ref
)
UPDATE clients c
SET synced_at = NULL,
    modified_at = NOW()
FROM (SELECT DISTINCT client_ref FROM added) a
WHERE c.id = a.client_ref;
