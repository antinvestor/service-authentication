-- Copyright 2023-2026 Ant Investor Ltd
-- Stawi chat app (public clients d6qbqdkpf2t52mcunf40 prod, d6qbqdkpf2t52mcunf4g dev):
-- allow user tokens for the chat service. The app was given /chat-gateway (the live
-- stream) but not /chat-drone, where it creates rooms, sends messages and reads
-- history; service-chat-drone validates exactly that resource audience and refuses
-- the app's token without it. Consent grants the client's full audience list, so a
-- user gets the new audience at the next sign-in.

INSERT INTO public.oauth_client_recipients (id, created_at, modified_at, version, tenant_id, partition_id, client_ref, resource_audience) VALUES
  ('dchh78spf2t2eitsng10', NOW(), NOW(), 1, '9bsv0s0hijjg02z5lbjg', '9bsv0s0hijjg02qk7l1g', 'd6l82t4pf2t82gudn7tg', 'https://api.stawi.org/chat-drone'),
  ('dchh78spf2t2etjg46q0', NOW(), NOW(), 1, '9bsv0s0hijjg09bzz6dg', '9bsv0s0hijjg02qks6i0', 'd6l82t4pf2t82gudn7u0', 'https://api.stawi.org/chat-drone')
ON CONFLICT (client_ref, resource_audience) DO NOTHING;

-- Re-sync both Hydra clients so the new audience lands in their allowed audiences.
UPDATE public.clients
SET modified_at = NOW(),
    synced_at = NULL
WHERE client_id IN ('d6qbqdkpf2t52mcunf40', 'd6qbqdkpf2t52mcunf4g');
