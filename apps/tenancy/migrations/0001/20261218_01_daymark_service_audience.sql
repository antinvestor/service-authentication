-- Copyright 2023-2026 Ant Investor Ltd
-- Daymark (public clients dchut14pf2t1tsu24sr0 prod, dchut1spf2t1vemum170 dev): allow user tokens for the
-- Daymark service, https://api.stawi.org/daymark, which replaces its Supabase backend. The service accepts only
-- that resource audience, and no other client has it. Both clients get it: there is one Daymark service.
-- Consent grants the client's full audience list, so a user gets the new audience at the next sign-in.

INSERT INTO public.oauth_client_recipients (id, created_at, modified_at, version, tenant_id, partition_id, client_ref, resource_audience) VALUES
  ('dcijfqspf2t02p7e7rhg', NOW(), NOW(), 1, 'dchut14pf2t1tsu24so0', 'dchut14pf2t1tsu24sog', 'dchut14pf2t1tsu24sqg', 'https://api.stawi.org/daymark'),
  ('dcijfqspf2t02p7e7ri0', NOW(), NOW(), 1, 'dchut1spf2t1vemum140', 'dchut1spf2t1vemum14g', 'dchut1spf2t1vemum16g', 'https://api.stawi.org/daymark')
ON CONFLICT (client_ref, resource_audience) DO NOTHING;

-- Re-sync both Hydra clients so the new audience lands in their allowed audiences.
UPDATE public.clients
SET modified_at = NOW(),
    synced_at = NULL
WHERE client_id IN ('dchut14pf2t1tsu24sr0', 'dchut1spf2t1vemum170');
