-- Copyright 2023-2026 Ant Investor Ltd
-- Stawi CV sign-in branding: the sign-in pages (service-authentication) and
-- the hosted checkout and billing pages (service-payment) read the
-- partition's branding_* properties and policy links. Without them
-- accounts.stawi.org/s/login showed a generic icon and "Sign In", with no
-- product name, way back or terms and privacy links.
--
-- Data only. The values are defaults for the Stawi CV partitions: keys a
-- partition already has are kept (the existing properties win the merge),
-- so a later edit through tenancy is never overwritten.
UPDATE public.partitions
SET properties = '{
      "branding_name": "Stawi CV",
      "branding_logo_url": "https://stawicv.com/images/leaf-mark.svg",
      "branding_primary_colour": "#0f8534",
      "branding_website_url": "https://stawicv.com/",
      "privacy_policy_url": "https://stawicv.com/privacy/",
      "terms_of_service_url": "https://stawicv.com/terms/",
      "support_email": "hello@stawicv.com"
    }'::jsonb || COALESCE(properties, '{}'::jsonb),
    version = COALESCE(version, 0) + 1,
    modified_at = NOW()
WHERE id = 'd7gi6lkpf2t67dlsqreg';

UPDATE public.partitions
SET properties = '{
      "branding_name": "Stawi CV (development)",
      "branding_logo_url": "https://stawicv.com/images/leaf-mark.svg",
      "branding_primary_colour": "#0f8534",
      "branding_website_url": "https://opportunities-dev.stawi.org/",
      "privacy_policy_url": "https://stawicv.com/privacy/",
      "terms_of_service_url": "https://stawicv.com/terms/",
      "support_email": "hello@stawicv.com"
    }'::jsonb || COALESCE(properties, '{}'::jsonb),
    version = COALESCE(version, 0) + 1,
    modified_at = NOW()
WHERE id = 'd7gi6lkpf2t67dlsqrhg';
