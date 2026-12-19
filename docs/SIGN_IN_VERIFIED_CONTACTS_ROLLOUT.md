# Turning on `SIGN_IN_REQUIRE_VERIFIED_LEGACY_CONTACTS`

With the flag on, a contact linked to its profile before the profile service
recorded link sources (`legacy`) no longer signs that profile in until the
person checks a code sent to it (the profile service then confirms or moves
the link). New sign-ins, resumed Hydra login sessions and FedCM sessions are
all re-checked by the service. Tokens and Hydra sessions issued *before* the
flag went on are not: this runbook ends them once, for the profiles that still
hold a legacy link.

Do not run it before every prerequisite is deployed. It is a one-time step.

## Prerequisites (in order)

1. `deployment.manifests`: the `contact_reclaim` permit in the identity Keto
   OPL, and the tenancy grant of `contact_reclaim` to the sign-in service.
2. service-profile with link sources and contact reclaim, and its setup Job
   (backfill of `link_source`) completed.
3. service-authentication with the sign-in re-checks and reclaim.

## Steps

Set `ENV` (for example `prod`) and work from a shell with cluster access.

### 1. Turn the flag on

Set `SIGN_IN_REQUIRE_VERIFIED_LEGACY_CONTACTS=true` on service-authentication
through its release values and wait for the rollout to finish. From now on no
new session is created through a legacy link.

### 2. List the profiles that still hold a legacy link

Read-only, against the profile database:

```sh
kubectl -n "${ENV}-identity" get secret db-credentials-profile \
  -o jsonpath='{.data.DATABASE_URL_DIRECT}' | base64 -d > /dev/shm/profile-db-url
psql "$(cat /dev/shm/profile-db-url)" -At -c "
  SELECT DISTINCT profile_id
  FROM contacts
  WHERE deleted_at IS NULL
    AND profile_id <> ''
    AND COALESCE(link_source, '') IN ('legacy', '')
" > /dev/shm/legacy-profiles.txt
shred -u /dev/shm/profile-db-url
wc -l /dev/shm/legacy-profiles.txt
```

Keep the list on tmpfs and delete it when done; it identifies people.

### 3. End their Hydra sessions and tokens

For each profile: revoke its Hydra login sessions (no more "remember me"
skips) and its consent sessions with `all=true` (revokes access and refresh
tokens for every client). Both calls are idempotent; re-run on any failure.

```sh
kubectl -n "${ENV}-identity" port-forward svc/hydra-admin 4445:4445 &
PF=$!
failed=0
while read -r subject; do
  [ -n "$subject" ] || continue
  curl -fsS -X DELETE "http://127.0.0.1:4445/admin/oauth2/auth/sessions/login?subject=${subject}" \
    && curl -fsS -X DELETE "http://127.0.0.1:4445/admin/oauth2/auth/sessions/consent?subject=${subject}&all=true" \
    || { echo "failed: ${subject}" >&2; failed=$((failed + 1)); }
done < /dev/shm/legacy-profiles.txt
kill "$PF"
echo "failures: ${failed}"
```

Re-run with only the failed subjects until there are none.

### 4. Sign out their FedCM sessions

With the flag on, every FedCM assertion already re-checks its session's
contact and refuses sessions that record none. As a second line, mark each
listed profile's FedCM sessions added before now as signed out, in the
authentication database (`fedcm_session_revocations`; a mark only ever moves
later, so re-running is safe):

```sh
kubectl -n "${ENV}-identity" get secret db-credentials-authentication \
  -o jsonpath='{.data.DATABASE_URL_DIRECT}' | base64 -d > /dev/shm/auth-db-url
psql "$(cat /dev/shm/auth-db-url)" -v ON_ERROR_STOP=1 <<'SQL'
CREATE TEMP TABLE legacy_profiles (profile_id varchar(50) PRIMARY KEY);
\copy legacy_profiles FROM '/dev/shm/legacy-profiles.txt'
INSERT INTO fedcm_session_revocations
  (id, profile_id, revoked_before, version, created_at, modified_at,
   tenant_id, partition_id, access_id, created_by, modified_by)
SELECT 'rollout-' || md5(profile_id), profile_id, now(), 1, now(), now(),
       '', '', '', '', ''
FROM legacy_profiles
ON CONFLICT (profile_id) DO UPDATE
  SET revoked_before = GREATEST(fedcm_session_revocations.revoked_before,
                                excluded.revoked_before);
SQL
shred -u /dev/shm/auth-db-url /dev/shm/legacy-profiles.txt
```


## Afterwards

- People with a legacy link sign in again with a code; most are confirmed in
  place. Those the profile service cannot confirm automatically are told to
  contact support. Watch `sign_in_contact_reclaims_total{outcome="needs_support"}`
  and the matching `audit: support case needed` log entries, and open a
  support case for each (support cases are not yet raised automatically).
- Alert on any increase of
  `sign_in_contact_reclaim_revocation_failures_total`.

## Rolling back

Setting the flag back to `false` restores sign-in through legacy links. It
does not restore sessions ended in step 3; affected people sign in again.
