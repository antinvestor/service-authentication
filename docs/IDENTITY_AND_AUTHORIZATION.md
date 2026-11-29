# Identity and Authorization Model

**Canonical reference.** Prefer this document over ad-hoc comments when reasoning
about who is acting, what `client_id` means, and how Keto grants are keyed.

## Invariant

```text
JWT sub  ===  profile_id  ===  ReBAC subject
```

Always. For users and for service accounts. There is no case where `client_id`
is the acting subject for authorization.

## Do not conflate these identifiers

| Identifier | What it is | Used for | **Not** used for |
|------------|------------|----------|------------------|
| **`profile_id` / JWT `sub`** | The **acting principal** (person or bot profile) | Keto subjects on all planes; audit of “who did this” | Naming OAuth clients |
| **`client_id`** | OAuth2 client (RP app or service-account machine client) | Login / token issuance; resolving which **partition** the flow belongs to | Keto relation subjects; actor identity |

### Rules

1. **`sub` is always `profile_id`.**  
   Consent sets this for users. For service accounts, the token enrichment hook
   sets `profile_id` and requests subject override. After authentication, Frame
   `NormalizeIdentity()` ensures in-process claims have `Subject = profile_id`
   even if the wire JWT still has Hydra’s default `sub` for
   `client_credentials`.

2. **Permissions are granted against `profile_id`.**  
   Service accounts have a bot `profile_id`; that profile is the Keto subject.

3. **`client_id` is for login and partition binding only.**  
   It selects the OAuth client (and thus tenant/partition) for the token family.
   It is never the actor requesting resources.

4. **Never write Keto grants with `client_id` as the subject.**

## Hydra note (implementation detail, not a model exception)

Ory Hydra v26 sets wire JWT `sub` to the OAuth `client_id` for
`client_credentials` and the token hook cannot change that field. That is a
Hydra limitation, not a platform design choice.

Our compensation:

1. Token hook always writes `profile_id` into access-token claims (and best-effort
   top-level `subject`).
2. Frame `NormalizeIdentity()` rewrites `RegisteredClaims.Subject` to
   `profile_id` after JWT validation so **every service** sees
   `sub === profile_id`.

Do not “fix” this by keying Keto on `client_id`.

## End-to-end paths

### User (authorization code)

1. User authenticates; consent sets JWT `sub` = user `profile_id`.
2. Claims include `tenant_id`, `partition_id` from the RP `client_id`.
3. ReBAC: subject = `profile_id`, path = `tenant_id/partition_id`.

### Service account (client_credentials)

1. Service authenticates as OAuth client (`client_id` e.g. `service-authentication`).
2. Token webhook loads metadata → bot `profile_id`, tenancy, roles.
3. Claims include `profile_id` (actor). Wire `sub` may still be `client_id`.
4. Frame normalizes → `Subject` / `GetProfileID()` / `GetSubject()` = bot `profile_id`.
5. Keto grants for that bot use subject = **`profile_id`**.

### Service-account profile binding

Because the bot `profile_id` *is* the token subject, binding a service account
to anyone else's profile lets that account act as them in every service that
authorises by subject. Two independent gates prevent this:

1. **Creation (tenancy `CreateServiceAccount`).** The caller-supplied
   `profile_id` must exist in the profile service, be a `BOT` profile, and not
   already be bound — as a service account or an access record — in another
   tenant. The profile service does not expose a profile's tenancy, so
   tenancy's own bindings are the ownership record. The check fails closed
   (`Unavailable`) when the profile service cannot answer. `profile_id` is not
   updatable. The claim is recorded in `service_account_profile_bindings`
   (primary key = profile id, owner = tenant): concurrent creates from two
   tenants cannot both bind one bot; the loser gets `PermissionDenied`. The
   owning tenant may bind its bot in any of its partitions; bindings are never
   released. The backfill migration binds bots used in exactly one tenant and
   skips (leaves to the audit) bots already shared across tenants.
2. **Token mint (token hook).** On a service-account cache miss the hook
   re-reads the profile; a non-`BOT` or missing profile is a definitive 403.
   Root-tenant accounts (seeded platform bots, accounts only root owners can
   create) skip the lookup: the authentication service's own profile client
   mints its token through this hook, and platform bots must mint while the
   profile service starts. The verdict is cached with the account context
   (`auth_sa_claims_v2_`, 10 min); a profile-service outage is a retryable 503.

Tokens keep `profile_id` (Keto subject) and carry `service_account_id` beside
it; no consumer change is needed.

### Internal service accounts are platform-only

The `internal` type maps to the `internal` role, which skips tenancy filters
and lets the caller switch tenant/partition through `X-Tenant-Id` /
`X-Partition-Id` (Frame `EnrichTenancyClaims`). Only the platform root tenant
may hold internal accounts:

- tenancy refuses `type=internal` outside the root tenant on create and on a
  `type` update (`PermissionDenied`); tenant accounts are `external`;
- the token hook refuses (403, not a silent downgrade to external) a
  non-root-tenant account whose type is internal, so an account that predates
  the rule or was written around tenancy cannot mint an internal token.

**Audit.** `GET /_internal/audit/service-account-profiles` (cluster-internal)
lists every account whose profile is not a bot, is missing, or is shared
across tenants, and every internal account outside the root tenant
(`internal_type_outside_root_tenant`). `/_system/sync/clients` runs the same audit and reports the
finding count; per-account findings are logged at error level. Fix a finding
by recreating the account against a bot profile of its own tenant.

## Where grants are written

| Mechanism | Subject |
|-----------|---------|
| `AuthzServiceAccountSyncEvent` | `sa.ProfileID` |
| `EnsureServiceBotTenancyAccess` | `sa.ProfileID` |
| User access / roles | user `profile_id` |

## Product S2S peers vs user access

Do not confuse **human** access to a product with **service-account** rights to
call platform peers (chat-agent, checkout, …).

- **Users:** SPA audiences + partition membership + roles. No SA grant rows per customer.
- **Product bots:** `oauth_client_recipients` + SA policy grants on the **platform**
  product SA (root). One peer contract covers all tenants (`partition_tree`).

Full rules, checklists, and forbidden patterns:
[adr/0002-product-peer-mesh-not-per-tenant-grants.md](adr/0002-product-peer-mesh-not-per-tenant-grants.md).

## Debugging checklist

1. Error subject looks like a **client_id** (`service-authentication`)?  
   → Frame is not normalizing (upgrade frame). Do **not** re-key Keto to client_id.
2. Token missing `profile_id` claim?  
   → Fix token enrichment webhook.
3. Keto missing `#service` / `granted_*` for the **profile_id**?  
   → SA policy sync / service-bot bootstrap.

## Related code

- Frame: `NormalizeIdentity`, `GetProfileID`, tenancy/function checkers
- Token hook: `writeTokenHookResponseWithSubject` (sets `profile_id` + subject)
- SA sync / bot bootstrap under `apps/tenancy/`
- `CLAUDE.md`, `docs/TOKEN_ENRICHMENT.md`
