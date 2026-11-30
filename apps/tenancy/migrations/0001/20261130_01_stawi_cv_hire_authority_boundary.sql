-- The Stawi CV Hire containers (prod dc6fbhjfukkp5dr673hg, dev
-- dc6g9mbfukksmegu491g) hold every employer workspace. Mark them as an
-- authority boundary: a role on an ancestor or on the Stawi CV tenant root
-- (d7gi6lkpf2t67dlsqreg / d7gi6lkpf2t67dlsqrhg) grants nothing on a container
-- or its workspaces, so a Stawi CV tenant admin cannot manage the container
-- or grant itself membership of every workspace. service_ats's
-- partition_descendants grants sit on the workspaces themselves and are
-- unaffected; platform authority still applies.
UPDATE public.partitions
SET properties = COALESCE(properties, '{}'::jsonb) || '{"authority_boundary": true}'::jsonb,
    version = COALESCE(version, 0) + 1,
    modified_at = NOW()
WHERE id IN ('dc6fbhjfukkp5dr673hg', 'dc6g9mbfukksmegu491g');
