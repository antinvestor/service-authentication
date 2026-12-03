-- Copyright 2023-2026 Ant Investor Ltd
-- Trustage may request a token for service-billing (2026-12-04).
--
-- service-payment v0.13.4 (apps/billing) schedules one Trustage one-shot per
-- subscription (renew) and per invoice (settle). Their steps declare
-- auth {mode: service}: Trustage attaches its own client-credentials token
-- (service account service_trustage) and billing's
-- /_internal/billing/* routes accept it only when the token's aud lists
-- billing's resource audience, https://api.stawi.org/billing
-- (handlers.RequireInternalCaller). Trustage requests every audience in one
-- token, and Hydra refuses a token request naming an audience outside the
-- client's recipients, so the trustage client needs this recipient before
-- Trustage's deployment requests /billing.
--
-- Billing checks only the token (internal role, service_name
-- service_trustage, audience), not Keto, so no grant is added and no policy
-- generation moves. The client is marked unsynced only when the recipient
-- was inserted, so client sync rewrites its Hydra audiences once; a re-run
-- changes nothing.
WITH added AS (
    INSERT INTO oauth_client_recipients (id, tenant_id, partition_id, client_ref, resource_audience, version)
    SELECT 'dc8q56rfukkr88foam40', c.tenant_id, c.partition_id, c.id, 'https://api.stawi.org/billing', 1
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
