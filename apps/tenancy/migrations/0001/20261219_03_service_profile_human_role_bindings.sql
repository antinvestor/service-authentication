-- Copyright 2023-2026 Ant Investor Ltd
-- Profile: human roles no longer change other people's profiles (2026-12-19).
--
-- service-profile #742 (profile changes use self-service paths) moved a
-- person's changes to their own profile, contacts and addresses onto
-- self-service paths that need no partition grant, and left changes to
-- someone else's profile to platform service accounts. Its manifest drops
-- profile_update, profile_merge, contact_manage and address_manage from
-- owner and admin; profile_view, profile_update and contact_manage from
-- operator; profile_view from viewer; and the member binding altogether.
-- The production OPL already grants none of these through those roles.
-- v1.58.11 is the first release whose generated descriptor carries the
-- change, and its setup Job gets 409: registration keeps role bindings
-- additive-only and refuses each removal.
--
-- The stored bindings are narrowed here to match. The member binding is
-- removed rather than emptied: registration treats a stored role the
-- manifest omits as a removal (20261027_01). Every other role keeps at least
-- one permission and the service binding is untouched. Roles are rebuilt
-- from jsonb_each, so a role the row lacks stays absent. The generation bump
-- makes the next registration reconcile; the guard keeps a re-run a no-op.

UPDATE service_namespaces
SET role_bindings = (
        SELECT COALESCE(jsonb_object_agg(role,
            CASE role
                WHEN 'owner' THEN perms - ARRAY['profile_update', 'profile_merge', 'contact_manage', 'address_manage']
                WHEN 'admin' THEN perms - ARRAY['profile_update', 'profile_merge', 'contact_manage', 'address_manage']
                WHEN 'operator' THEN perms - ARRAY['profile_view', 'profile_update', 'contact_manage']
                WHEN 'viewer' THEN perms - 'profile_view'
                ELSE perms
            END), '{}'::jsonb)
        FROM jsonb_each(role_bindings) AS rb(role, perms)
        WHERE role <> 'member'
    ),
    generation = generation + 1,
    modified_at = CURRENT_TIMESTAMP
WHERE namespace = 'service_profile'
  AND (role_bindings ? 'member'
       OR role_bindings -> 'owner' ?| ARRAY['profile_update', 'profile_merge', 'contact_manage', 'address_manage']
       OR role_bindings -> 'admin' ?| ARRAY['profile_update', 'profile_merge', 'contact_manage', 'address_manage']
       OR role_bindings -> 'operator' ?| ARRAY['profile_view', 'profile_update', 'contact_manage']
       OR role_bindings -> 'viewer' ? 'profile_view');
