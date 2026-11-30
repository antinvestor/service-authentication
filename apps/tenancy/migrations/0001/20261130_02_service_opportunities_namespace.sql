-- Copyright 2023-2026 Ant Investor Ltd
-- Permission namespace service_opportunities: crawl_operate (2026-11-30).
--
-- The opportunities api's admin surface (crawl settings, sources, recipes,
-- catalogue operations) checks service_opportunities:<tenant>/<partition>
-- #crawl_operate on the Stawi CV partition (prod d7gi6lkpf2t67dlsqre0/
-- d7gi6lkpf2t67dlsqreg, dev d7gi6lkpf2t67dlsqrh0/d7gi6lkpf2t67dlsqrhg).
--
-- It is an ordinary role-mapped permission: owner and admin hold it, member
-- (and viewer, operator) do not, as for every other service's management
-- permissions. Access and role changes through tenancy's normal access flow
-- write and delete the role tuples in this namespace (BuildRoleTuples), the
-- periodic sync writes them for existing accesses, and the setup Job gives
-- the root owners/admins the roles on the platform root.
--
-- The api has no Connect service and so no permission manifest; the
-- namespace is registered here, owned by the opportunities api service
-- account (opportunities_api). The Keto OPL class service_opportunities
-- must be deployed before this migration runs: the setup Job writes the
-- root super-user tuples into every registered namespace.
INSERT INTO public.service_namespaces (
    id, created_at, modified_at, version,
    tenant_id, partition_id, access_id,
    namespace, owner_service_account_id, domain,
    permissions, role_bindings, registered_at,
    generation, reconciled_generation
) VALUES (
    'dc6s8obfukklvq595lf0', NOW(), NOW(), 1,
    'c2f4j7au6s7f91uqnojg', 'c2f4j7au6s7f91uqnokg', '',
    'service_opportunities', 'd86tt34pf2tddudk9q00', 'platform',
    '{"values": ["crawl_operate"]}',
    '{"owner": ["crawl_operate"], "admin": ["crawl_operate"]}',
    NOW(),
    1, 1
) ON CONFLICT (namespace) DO NOTHING;
