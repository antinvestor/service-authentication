-- Copyright 2023-2026 Ant Investor Ltd
-- service-tradeflow reads hired candidates from the Stawi CV Hire ATS's
-- internal endpoint GET /_internal/hires (Tradeflow employee contracts
-- import). It needs the https://api.stawi.org/ats audience on its service
-- account client; the ATS endpoint itself is gated by its service-caller
-- allowlist (HIRE_SERVICE_CALLERS) and verifies the audience.
--
-- Only addition. ON CONFLICT DO NOTHING; re-sync the Hydra client so the
-- audience lands in its allowed audiences.

INSERT INTO public.oauth_client_recipients (
  id, created_at, modified_at, version, tenant_id, partition_id, client_ref, resource_audience
)
SELECT 'dctfatsaud0000000001', NOW(), NOW(), 1, c.tenant_id, c.partition_id, c.id, 'https://api.stawi.org/ats'
FROM public.clients c
WHERE c.client_id = 'service-tradeflow'
  AND c.deleted_at IS NULL
ON CONFLICT (client_ref, resource_audience) DO NOTHING;

UPDATE public.clients
SET modified_at = NOW(), synced_at = NULL
WHERE client_id = 'service-tradeflow' AND deleted_at IS NULL;
