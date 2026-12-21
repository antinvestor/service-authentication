-- Copyright 2023-2026 Ant Investor Ltd
-- Product partition sign-in branding defaults.
--
-- The sign-in pages (service-authentication) read a partition's branding_*
-- properties, policy links and support email; without them accounts.stawi.org
-- fell back to a generic purple page. Seed the Stawi defaults on every product
-- partition. Existing keys win the JSONB merge, so Stawi CV's own branding and
-- each product's support_contacts email stay untouched. Hire/workspace
-- containers are not listed, and a re-run changes no rows.

UPDATE public.partitions
SET properties = '{
      "branding_logo_url": "https://stawi.org/images/logo.png",
      "branding_primary_colour": "#0f8534",
      "branding_website_url": "https://stawi.org/",
      "privacy_policy_url": "https://stawi.org/legal/privacy/",
      "terms_of_service_url": "https://stawi.org/legal/terms/"
    }'::jsonb || COALESCE(properties, '{}'::jsonb),
    version = COALESCE(version, 0) + 1,
    modified_at = NOW()
WHERE id IN (
      'd6q1aekpf2taeg5iovpg', -- Ant Investor
      'd6q1aekpf2taeg5iovr0', -- Ant Investor Development
      'dchut14pf2t1tsu24sog', -- Daymark
      'dchut1spf2t1vemum14g', -- Daymark Development
      '9bsv0s0hijjg02qk7l1g', -- Stawi
      '9bsv0s0hijjg02qks6i0', -- Stawi Development
      'd7j42dspf2tfev9jfh40', -- Stawi AI Builder
      '9bsv0s0hijjb83qksr20', -- Stawi AI Builder Development
      'd7gi6lkpf2t67dlsqreg', -- Stawi CV
      'd7gi6lkpf2t67dlsqrhg', -- Stawi CV Development
      'daa7eagthrqitmq0000g', -- Stawi Imports
      'daa7eagthrqitmq0002g', -- Stawi Imports Development
      'd7b4qekpf2tshigkrv60', -- System Operations
      'c2f4j7au6s7f91uqnokg', -- Thesa
      'd8gueekpf2tfslum7ln0'  -- Thesa Development
    )
  AND properties IS DISTINCT FROM '{
      "branding_logo_url": "https://stawi.org/images/logo.png",
      "branding_primary_colour": "#0f8534",
      "branding_website_url": "https://stawi.org/",
      "privacy_policy_url": "https://stawi.org/legal/privacy/",
      "terms_of_service_url": "https://stawi.org/legal/terms/"
    }'::jsonb || COALESCE(properties, '{}'::jsonb);
