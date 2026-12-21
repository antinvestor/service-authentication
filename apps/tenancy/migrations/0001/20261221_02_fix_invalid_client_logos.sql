-- Copyright 2023-2026 Ant Investor Ltd
-- Replace seeded OAuth client logo URLs that point at unreachable static hosts
-- with the Stawi logo. Clearing synced_at lets the client sync push the fixed
-- logo_uri to Hydra. A re-run changes no rows.

UPDATE public.clients
SET logo_uri = 'https://stawi.org/images/logo.png',
    synced_at = NULL,
    version = COALESCE(version, 0) + 1,
    modified_at = NOW()
WHERE logo_uri IN (
      'https://static.stawi.org/logo.png',
      'https://static.stawi.dev/logo.png',
      'https://static.antinvestor.com/logo.png'
    );
