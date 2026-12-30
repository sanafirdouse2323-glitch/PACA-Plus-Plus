# PACA-Plus-Plus Railway/GitHub reconciliation

> Dates, commit IDs and deployment observations below describe historical checks. Before applying changes, compare the saved source pins and active deployments for the API, OPA, migration runner and backup runner with the approved release. Check the backup schedule and restore evidence separately.

**Status:** proposed configuration and repository implementation; draft-PR review required.  
**Observation date:** 13 December 2026.  
**Repository:** `sanafirdouse2323-glitch/PACA-Plus-Plus`.  
**Reviewed base:** `4c5dc86acc70f000fbefac8771d1695d7ae42328`.  
**Railway project:** `paca-plus-plus-prototype` (`27fec568-776a-44aa-b58f-2f1c6f12f9f1`).  
**Railway environment:** `production` (`067db31f-f9bc-4266-88aa-f3b0f22c42b1`).

This document is the current, source-controlled mapping for the backend prototype.
It distinguishes observed state, proposed GitHub configuration and external
operator prerequisites. It does not authorize or perform changes in Railway,
the identity provider, PostgreSQL, object storage or production secrets.

## Canonical hosted prototype contract

Use this section for the private-mTLS deployment profile. The dated inventories
and OAuth examples below are historical or optional alternative configurations,
not instructions to re-create obsolete resources. This is a target contract,
not proof that live settings, permissions, or tests passed.

- One GitHub repository and one reviewed source revision for API, private
  OPA, migration runner and backup runner. PostgreSQL is separately managed.
  Host the authenticated operator console at `/governance` on the API origin.
  The optional `/demo` diagnostic route uses the same protected-action API;
  the browser-only `demo_site/` remains a local, non-networked teaching fixture.
  Do not provision a separate hosted demo service.
- Auth0 is the inbound identity provider for the synthetic-data prototype;
  validate the configured issuer, JWKS, audience, claim profile and exact
  dashboard callback. Do not confuse the Railway environment label with
  production certification. For Auth0 machine workloads, independently review
  the rendered Credentials Exchange Action, exact client grants, registry and
  gateway `PACA_REVIEWED_CLIENT_BINDINGS` before the coordinated release.
  The hardened candidate rejects legacy fixed-identity tokens and unreviewed
  clients; a missing binding disables that machine path. Do not switch the
  Auth0 token profile or activate the Action in isolation.
- API-to-OPA is private mutual TLS: the API requires `PACA_OPA_URL`,
  `PACA_OPA_TLS_CA_PEM`, `PACA_OPA_TLS_CLIENT_CERT_PEM_B64`,
  `PACA_OPA_TLS_CLIENT_KEY_PEM_B64` and the matching policy revision.
  OPA requires `PACA_OPA_AUTH_MODE=mtls`, `PACA_OPA_CLIENT_CA_PEM_B64`,
  `PACA_OPA_TLS_CERT_PEM_B64` and `PACA_OPA_TLS_KEY_PEM_B64`.
  Omit `PACA_OPA_AUTH_CONFIG_JSON` from OPA and all `PACA_OPA_OAUTH_*`
  and `PACA_OPA_BEARER_TOKEN` settings from the API in this profile.
  Preserve the optional OAuth deployment contract for other providers;
  do not mix the modes. Never remove active inbound Auth0 or adapter credentials.
  Run offline preflight with `--opa-mode mtls` and the actual reviewed JWT
  profile; see [quickstart](../../docs/PROTOTYPE_QUICKSTART.md).
- Migration runner remains dedicated and fail-closed in runtime-audit mode
  until a separate approved database migration. No backup storage secrets
  belong there. Preserve all migration review and rollback guards.
- Candidate backup runner uses only the restricted `PACA_BACKUP_DATABASE_URL`
  and rejects the presence of `DATABASE_URL` (even if empty), other service
  database credentials, runtime signing material and unrelated gateway/OPA
  secrets. Verify the restricted identity and
  scheduled encrypted restore before removing legacy compatibility wiring;
  do not remove a variable still required by a currently deployed revision.
- Review configuration deletions by name, effective consumer and rollback
  dependency. Combine the verified candidate and matching configuration in
  one coordinated release, avoiding intermediate deployments. Do not use a
  mixed API/OPA release. Keep the existing schedule and avoid creating new
  cloud services merely for verification; run synthetic integration locally or
  in CI, then perform consolidated live acceptance with approved test identities.
  All blocking checks in [the integrated gate](../INTEGRATED_RELEASE_GATE.md)
  still apply.

## Historical verified snapshot — 24 December 2026

This dated snapshot supersedes 13 December observations as historical evidence only, not the canonical contract above or authorization to change a live environment.
- GitHub main: `b6c2e52c6a4d2921135882814e359f2b92276ee9`.
- API, OPA, migration runner and backup runner all deploy that exact SHA;
  their latest deployments succeeded.
- API runs `uvicorn paca_service.bootstrap:app` from
  `production_service` and uses the configured synthetic enforcement
  pre-deploy checks.
- OPA uses `production_service/opa/Dockerfile.railway-authenticated`;
  source includes HTTPS/TLS, OPA token authentication and basic
  authorization. Runtime acceptance tests against the actual Production
  identity provider remain outstanding.
- Migration runner invokes
  `/opt/paca-venv/bin/python -I -B /app/railway_prototype_migrate.py --runtime-audit`.
  Its variable-name inventory contains no `AWS_*`, `S3_*` or
  `PACA_BACKUP_*` names. Migration apply is not running.
- Backup runner uses
  `/opt/paca-venv/bin/python /app/railway_prototype_backup.py` on
  `30 20 * * *`. The current normal backup code uses `DATABASE_URL`,
  not the dedicated backup identity DSN. Draft PR #259 proposes a
  fail-closed dedicated-principal requirement; it is not merged or deployed.
- The staged Railway patch
  `85e2bcf4-0cc8-49bb-9884-6ef807849aa3` has four
  `source.checkSuites: false → true` changes and remains unaccepted.
- The S3 backup bucket lists 45 encrypted archive objects and 44 paired
  encrypted evidence sidecars. The latest 23 December 20:33 UTC archive has
  a sidecar; the deployed source uploads it only after archive
  download/decryption, isolated restore and v2 logical-data fingerprint
  checks, then verifies the sidecar authentication round-trip. This is
  strong code-path-correlated latest restore evidence, but the encrypted
  sidecar payload was not decrypted in this audit.
- The 8 December archive
  `paca-prototype/postgres-20261208T064518Z.pacaenc` is the only archive
  without a sidecar and remains unresolved. The reconciliation path is
  non-destructive and was not run. PostgreSQL has one manual 18 December
  volume backup, no native schedule, and PITR disabled.
- Railway native monitors: zero. Project webhooks: zero.
- Main's active ruleset requires 12 status checks but zero approving
  reviews. Independent security review is not enforced.
- No connected Auth0 Production management source is available.

No service, database, secret, backup, plan, staged change or deployment was
modified by this observation.

## 1. Historical observed state — 13 December 2026 (superseded)

The target is the backend project `paca-plus-plus-prototype`, not the separate
`PACA-Plus-Plus-Demo` project. The source repository is
`sanafirdouse2323-glitch/PACA-Plus-Plus`; do not substitute
`PACA-Plus-Plus-New` or a historical OPA branch.

The current `main` branch was verified at
`4c5dc86acc70f000fbefac8771d1695d7ae42328`. The staged Railway source pin
`f7278e916134e541fb2ec89ff209fa4c9e7bbcab` is 49 commits behind that baseline.

The Railway staged patch remains:
- Patch ID: `6367146b-1492-4438-bb30-4c919892c18d`
- State: `STAGED`
- Pending changes: 16
- Not accepted or deployed.

The read-only service inventory and deployment metadata returned:
| Service | Railway service ID | Verified live state (13 December 2026) | Staged-patch conflict |
|---|---|---|---|
| `paca-api` | `c9270e9b-dbcc-4b2b-9c39-8ec52b783163` | Start command remains `python -m paca_service.maintenance`; `/readyz` returned 200, while `/healthz` and business/API routes returned 503. API remains deliberately in maintenance mode. | Staged source pin is old `f7278e9…` and includes a policy-revision variable change. |
| `paca-opa` | `dde542ca-28c9-4f00-92aa-dd0dd0424336` | Live OPA is 1.21.3 on branch `railway-opa`, commit `4565c8b…`, using the standard unauthenticated HTTP server on private endpoint `opa:8080`. Recent logs repeatedly report that OPA is out of date. | Staged Dockerfile is the standard unauthenticated `production_service/opa/Dockerfile`; it is not the authenticated HTTPS target. |
| `paca-migration-runner` | `b40fff4f-1257-45c8-8015-e20fa9a8f031` | Live source is this PR branch at `4b376735669c8acbaa6fe6fa38447c081de69287`; Dockerfile is `production_service/Dockerfile.migration-runner`; start command is `/opt/paca-venv/bin/python /app/railway_prototype_migrate.py`; restart policy `NEVER`. The latest one-shot preflight deployment is `613f3e52-ece1-48e4-b3be-aedf5a1b2a3c` (SUCCESS); the earlier image deployment was `831b0c4c-bb12-44d9-8c66-ad8e31d4e386`. | Staged source pin is old `f7278e9…` and start command switches this migration service to the backup helper. |
| `Postgres` | `157bf444-bfca-4d40-928d-4ca28bb6ce9e` | PostgreSQL 18.7 is online. Railway-managed backups and schedules are empty; PITR is disabled. | No database change is present in the reviewed source target. |

The staged patch is not the desired target configuration. In particular, its
migration-runner change would make the service named `paca-migration-runner`
execute the backup helper, and its OPA configuration does not select the
authenticated HTTPS runtime. Leave that patch unaccepted.

**Backup and recovery evidence — 13 December 2026:** an encrypted
application-level PostgreSQL backup was produced using the existing backup
utility, then decrypted, digest-verified and restored into an isolated
temporary PostgreSQL instance. The restore verification passed for both
exported databases. This closes the application-level encrypted-backup and
isolated-restore check for that run. It does not enable or prove Railway volume
backups, scheduled snapshots or PITR; Railway's backup/schedule listing remains
empty and PITR remains disabled. No old backup object was deleted.

**Migration-preflight evidence — 13 December 2026:** a fresh one-shot
read-only preflight completed successfully on deployment
`613f3e52-ece1-48e4-b3be-aedf5a1b2a3c`, reusing the live dedicated
migration image pinned to code-bearing commit
`4b376735669c8acbaa6fe6fa38447c081de69287`. Structured event
`PACA_MIGRATION_PREFLIGHT_PASS` reported database `railway`, administrator
`postgres`, `apply_mode=false`, five stored-routine inventory entries,
zero runtime-role memberships, and `runtime_role_least_privilege=true`.
Every reported legacy/operational row count was zero:
`ai_applications_legacy`, `ai_application_reviews_legacy`,
`ai_risks_legacy`, `ai_risk_history_legacy`, `incidents`,
`policy_assignments` and `policy_versions`. The reviewed preflight digest
is `f60ad4db13c65a219863bc0af5372785b45fac056e0ea7b4d4ba903294f466c7`;
the separate migration-bundle digest is
`b679e7960727b7dd7e357f4fa68d446571147a1daf2db315a5f29c8b4105d98b`.
Do not substitute the bundle digest for the preflight digest.

The same run emitted `PACA_MIGRATION_RISK_HISTORY_SCHEMA_DIAGNOSTIC`.
The live legacy-shaped `ai_risks.application_id` is `text` and its
validated composite FK points to `ai_applications_legacy(tenant_id,
application_id)`. `ai_risk_history.history_id` is `uuid`; its validated
FK points to `ai_risks(risk_id)`. This is the expected legacy risk/history
shape the SQL migration is designed to preserve under the `*_legacy` names;
it is not a conversion, deletion, or apply approval.

This closes the **read-only preflight execution and digest-capture** gate only.
The helper intentionally omits full stored-routine source text from Railway
logs. An authorized database administrator must still retrieve and review
all five exact routine definitions securely, compare their SHA-256 digests,
and complete the external legacy-consumer/dependency review before either
review acknowledgement can be truthfully set or any migration can be applied.

The API variable-name inventory included no `PACA_OPA_OAUTH_*` or
`PACA_OPA_TLS_CA_PEM` names, and the live OPA variable-name inventory showed
no OPA authentication or TLS configuration names. Variable values are redacted
by the connector. The API's inbound JWT names are present, but the actual
issuer/JWKS/audience contract is not verified against a production identity
provider. Treat all real IdP/M2M credentials, JWKS and TLS certificate/key
material as **unverified external prerequisites**. The migration runner still
has backup-related variable names even though its live image is now migration-
only; a separately provisioned backup service and secret-boundary cleanup
remain outstanding.

## 2. Railway-to-GitHub configuration mapping

All GitHub-backed services must use the exact reviewed PR merge commit (or a
later explicitly reviewed commit), never the old staged source pin.

| Railway service | Repository and build context | Dockerfile | Runtime contract |
|---|---|---|---|
| `paca-api` | `sanafirdouse2323-glitch/PACA-Plus-Plus`; root directory `production_service` | `DOCKERFILE` builder; path `Dockerfile` | Normal application listens on `PORT=8000`; healthcheck `/readyz`. Keep the currently configured maintenance command until every API/OPA/database gate is passed. |
| `paca-opa` | Same repository; repository root build context | `DOCKERFILE` builder; path `production_service/opa/Dockerfile.railway-authenticated` | Authenticated Docker entrypoint owns startup; HTTPS on port `8080`; private Railway networking only; no public domain and no start-command override. |
| `paca-migration-runner` | Same repository; repository root build context | `DOCKERFILE` builder; path `production_service/Dockerfile.migration-runner` | One-shot; `/opt/paca-venv/bin/python /app/railway_prototype_migrate.py`; restart policy `NEVER`; no schedule or public ingress. |
| `paca-backup-runner` (new, separately provisioned) | Same repository; repository root build context | `DOCKERFILE` builder; path `production_service/Dockerfile.backup-runner` | One-shot; `/opt/paca-venv/bin/python /app/railway_prototype_backup.py`; restart policy `NEVER`; no public ingress. Verify the environment cron separately. Each invocation runs once. |
| `Postgres` | Existing Railway-managed database | Managed image | No changes in this PR. |

The API uses a service root directory of `production_service`, so its Dockerfile
path is relative to that directory. The observed API builder was RAILPACK; the
proposed mapping explicitly selects the DOCKERFILE builder. OPA and the utility
runners use repository root as their build context and the DOCKERFILE builder,
so their Dockerfile paths include the `production_service/` prefix. Do not copy
the API's path convention to those root-context services.

The existing runner remains the migration runner. A distinct backup runner
must be provisioned as a separate Railway service only after this PR is
reviewed and an operator approves a separate configuration change. Do not
reuse or rename the migration service to perform scheduled backups.

### API runtime and startup

The normal API image command is declared in
`production_service/Dockerfile`:

```sh
uvicorn paca_service.bootstrap:app --host 0.0.0.0 --port 8000 --workers 2 --no-access-log
```

`bootstrap.py` constructs the PostgreSQL store, OPA client, caller JWT
authenticator and protected-action adapters. The API readiness route calls
both `store.ping()` and `opa.health()`; an unhealthy dependency produces
HTTP 503.

The maintenance listener is intentionally different: it returns 200 for
`GET/HEAD /readyz` but 503 for application routes. Therefore a healthy
Railway healthcheck while maintenance mode is active is not evidence that
normal authorization or execution routes are available. Do not switch to the
normal startup until the migration and OPA gates below are complete.

### Caller-token contract (inbound to PACA)

The API caller identity settings are:
- `PACA_JWT_ISSUER`
- `PACA_JWT_AUDIENCE`
- `PACA_JWT_JWKS_URL`
- `PACA_JWT_TOKEN_USE_CLAIM` (default `token_use`)
- `PACA_JWT_EXPECTED_TOKEN_USE` (default `access`)
- `PACA_JWT_CLAIM_NAMESPACE` (required for reviewed Auth0 machine identity).
- `PACA_REVIEWED_CLIENT_BINDINGS` (reviewed deployment JSON; default empty denies Auth0 machines).

The verifier pins RS256 and validates signature, issuer, audience, expiry,
issue time, subject, trusted `tenant_id` and the configured access-token
purpose marker. Roles, tools and scopes are authorization inputs only after
token verification. An ID token must not be accepted as an API access token.

### API-to-OPA service-token contract (outbound from PACA)

Use OAuth 2.0 client credentials for the authenticated remote OPA service.
Configure these variables on **paca-api**, not on the OPA service:

```dotenv
PACA_OPA_URL=https://opa.railway.internal:8080
PACA_OPA_DECISION_PATH=/v1/data/paca/authz/decision
PACA_OPA_OAUTH_TOKEN_URL=<HTTPS token endpoint>
PACA_OPA_OAUTH_CLIENT_ID=<dedicated OPA M2M client>
PACA_OPA_OAUTH_CLIENT_SECRET=<secret-manager injected>
PACA_OPA_OAUTH_SCOPE=opa.decide
PACA_OPA_OAUTH_RESOURCE=<exact OPA resource/audience URI>
PACA_OPA_TLS_CA_PEM=<public CA PEM when a private CA is used>
```

The token provider uses `client_secret_basic`, sends
`grant_type=client_credentials`, and sends the configured scope and RFC 8707
resource indicator. The API client does not follow redirects and does not
inherit environment proxy settings. TLS certificate and hostname verification
remain enabled.

The OPA service requires these variables on **paca-opa**:

```text
PACA_OPA_AUTH_CONFIG_JSON
PACA_OPA_TLS_CERT_PEM_B64
PACA_OPA_TLS_KEY_PEM_B64
```

The JSON configuration has exactly the following schema (all values must be
real, administrator-controlled values; this example is illustrative only):

```json
{
  "issuer": "https://identity.example.org/",
  "audience": "https://opa.example.org/",
  "client_id": "paca-opa-client",
  "required_scope": "opa.decide",
  "jwks": { "keys": [] }
}
```

The public JWKS must contain the actual public RS256 signing key(s) and must
not contain private JWK members. The token expected by the OPA authorization
policy is an RFC 9068-style access JWT with `typ=at+jwt` or
`application/at+jwt`, RS256 signature, exact issuer, OPA audience,
`client_id`, subject `<client-id>@clients`, `jti`, `iat`, `exp` and the
`opa.decide` scope. Its lifetime must not exceed 600 seconds. OPA's
`system.authz` policy is default-deny and allows only
`POST /v1/data/paca/authz/decision`.

The OPA certificate SAN must match the exact hostname in
`PACA_OPA_URL`. Supply its public CA certificate to
`PACA_OPA_TLS_CA_PEM` only when required; never put the OPA private key in
that API variable. The TLS private key is only injected into the OPA service
through `PACA_OPA_TLS_KEY_PEM_B64`.

### Policy revision coupling

The API expects the same content-addressed application policy revision that
OPA returns. The verified current-main revision is:

```text
sha256:2c2a091a5826671d36938e7c800d1aa84bd3491316fe23e0103cb328d763062d
```

Re-run `python production_service/paca_deploy.py policy-check` from the exact
candidate commit during release review. Update
`PACA_EXPECTED_POLICY_REVISION` only with the matching OPA policy bundle and
API source. Do not independently promote either side.

## 3. Separate runner responsibilities and images

### Backup runner

`Dockerfile.backup-runner` builds only the encrypted backup, audit and
isolated-restore utility. It retains PostgreSQL 18.7 tools, its hash-locked
backup Python dependencies, `railway_prototype_backup.py` and the
read-only privilege-audit SQL input used by that helper. It does not package
the migration helper, migration SQL, migration bootstrap scripts or
stored-routine inventory file.

Required backup-only configuration includes the existing database connection
and CA settings, S3 endpoint/bucket and AWS credentials, and backup encryption
key. Escrow/audit options are enabled only for their explicitly reviewed
operation. Never add migration apply acknowledgements or tenant-key bootstrap
material to the backup service.

**Observed Railway secret boundary — 13 December 2026:** the currently deployed
`paca-migration-runner` service's variable-name inventory still includes
backup-only names, including `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`,
`S3_BUCKET`, `S3_ENDPOINT`, `PACA_BACKUP_ENCRYPTION_KEY_HEX`,
`PACA_BACKUP_EXPORT_KEY_HEX` and backup escrow settings. It also contains the
migration-specific database, preflight, runtime-role and tenant-context
settings. Splitting the Dockerfiles does **not** remove or relocate Railway
service variables. Before deploying the separated images, provision the
dedicated backup service under a separately reviewed Railway change, verify
its backup/restore and key-access contract, and then remove backup-only
variables from the migration service only after confirming that no approved
migration or audit-only operation depends on them. Do not copy all variables
wholesale between services. Keep the migration service's database CA, admin
connection, runtime-role, HMAC bootstrap and preflight controls limited to the
specific operations that need them. Variable values were not read or disclosed
during this inspection.


### Migration runner

`Dockerfile.migration-runner` is a separate PostgreSQL 18.7-based image. It
contains Python's standard library, `psql`, the migration helper, the
self-hashed migration Dockerfile, both read-only inventory scripts, the two
trusted bootstrap scripts and the nine ordered SQL migrations. It does not
install boto3 or copy the backup helper, backup dependency lock, S3 settings
or backup encryption key.

The migration helper's manifest now hashes
`image/Dockerfile.migration-runner` rather than the backup image. The
Dockerfile copies itself to `/app/Dockerfile.migration-runner`, allowing the
helper to hash the exact image definition used for execution. This intentionally
changes the migration-bundle digest. A new preflight must be generated from
this source; previous preflight digests are not reusable.

The migration runner defaults to `PACA_MIGRATION_MODE=preflight`. Keep it
manually invoked, one-shot and unscheduled. Apply mode requires the explicit
acknowledgements and a fresh matching digest; no automatic migration is
performed by the API, runner startup, Railway deploy hook or CI.

## 4. PostgreSQL migration safety contract

The migration order remains:
1. `schema.sql`
2. `security_monitoring.sql`
3. `incident_management.sql`
4. `enterprise_policy.sql`
5. `policy_inheritance.sql`
6. `risk_mitigation.sql`
7. `tenant_directory.sql`
8. `evidence_vault.sql`
9. `runtime_grants.sql`

The helper defaults to read-only preflight and validates the database target,
administrator identity, runtime-role attributes and memberships, active
runtime sessions, legacy relation shapes and row counts, privilege/dependency
inventory and stored-routine signatures/definition digests. Its manifest
hashes the migration helper, migration image Dockerfile, inventory scripts,
bootstrap scripts and all nine migration SQL files. Apply mode re-runs
preflight and rejects a changed digest.

Production apply requires all of:
```text
PACA_MIGRATION_BACKUP_VERIFIED=true
PACA_MIGRATION_MAINTENANCE_CONFIRMED=true
PACA_MIGRATION_LEGACY_CONSUMERS_REVIEWED=true
PACA_MIGRATION_STORED_ROUTINES_REVIEWED=true
PACA_MIGRATION_APPLY_CONFIRMATION=APPLY_PACA_SCHEMA_MIGRATIONS
PACA_MIGRATION_PREFLIGHT_SHA256=<fresh reviewed digest>
```

The boolean review flags are operator attestations, not automated evidence.
An independent database administrator must review the real stored routine
definitions and dependencies, obtain external legacy-consumer attestations,
verify a current backup by isolated restore, stop every API/worker using the
runtime role, and approve apply separately. The helper applies SQL files
sequentially; do not assume the whole nine-file sequence is one transaction.
On any unexpected postflight result, keep runtime services stopped and
investigate before restarting.

No DDL or migration is part of this PR.

## 5. Automated tests and acceptance evidence

The production-service workflow already runs PostgreSQL 18 integration,
migration and backup tests, authenticated OPA container tests, Rego system
tests, a real local Keycloak OIDC test, a remote OPA OAuth-client fixture and
the local Compose stack. This PR adds:
- backup/migration Dockerfile separation checks;
- a build and contents smoke test for each PostgreSQL 18 runner image;
- migration bundle tests binding the dedicated migration Dockerfile;
- real HTTPS OPA negative requests for wrong issuer, audience, client, subject,
  scope, token type, excessive lifetime, future `nbf`, missing `jti` and
  invalid signature;
- authenticated OPA entrypoint startup tests for missing/duplicate config,
  private JWK material, missing TLS files and certificate/key mismatch.

CI uses generated keys, synthetic identities, local containers and a
deterministic OAuth token endpoint. It does not verify the live external
identity tenant, real production M2M grant, production JWKS rotation, live Railway
TLS certificate, actual Railway environment values, production database
preflight or independent security assessment.

## 6. Deployment-readiness gates

Do not consider the deployment ready until these are independently evidenced:

- [ ] Review and merge this PR only after all required CI checks pass.
- [ ] Enable and verify `main` branch protection or a ruleset requiring review
      and the production-service/security CI checks. The 13 December branch
      metadata reported `protected=false`, and the repository ruleset listing
      returned no rulesets. The detailed branch-protection endpoint returned
      HTTP 403 to the connected GitHub integration, so required-review and
      required-check settings were not independently retrievable.
- [ ] Verify API inbound JWT issuer, JWKS, audience and administrator-controlled
      tenant/role claims against the real identity provider.
- [ ] Provision a dedicated OPA M2M client that actually issues the required
      RFC 9068 token profile; confirm its issuer, resource/audience, client ID,
      subject, scope and 600-second maximum lifetime.
- [ ] Inject OPA authentication JSON, TLS certificate and private key through
      Railway secrets; verify the hostname/SAN and public CA chain.
- [ ] Inject API OPA OAuth values and public CA bundle where applicable; verify
      the API service does not reuse a downstream API identity.
- [ ] Verify the exact policy-revision digest and policy bundle for the paired
      API and OPA commit.
- [ ] Build and verify both runner images from the reviewed commit; the
      dedicated migration image is now live on the migration service. The
      backup image passed CI build/content checks, but a separate one-shot
      backup service has not yet been provisioned. Backup-related variable
      names are still present on the migration service and must be separated
      through a separately reviewed Railway change.
- [x] A current-code read-only preflight completed on 13 December
      deployment `613f3e52-ece1-48e4-b3be-aedf5a1b2a3c`; success event,
      zero row counts, least-privilege role checks and digest
      `f60ad4db13c65a219863bc0af5372785b45fac056e0ea7b4d4ba903294f466c7`
      were recovered. The separate bundle digest is
      `b679e7960727b7dd7e357f4fa68d446571147a1daf2db315a5f29c8b4105d98b`.
- [ ] Complete secure source-level review of the five live stored routines,
      compare their definition hashes to that preflight, and obtain independent
      external legacy-consumer/dependency attestations. No review acknowledgements
      have been set; successful inventory is not a substitute for these reviews.
- [x] An encrypted application-level production backup and isolated restore
      passed on 13 December 2026. This does not provide Railway-managed
      snapshots or PITR; those remain unavailable in the current configuration.
- [ ] Obtain separate explicit authorization before any staged-patch
      acceptance, API/OPA deployment or restart, production secret change,
      backup-service provisioning, or PostgreSQL apply operation.
- [ ] After separately authorized cutover, verify API normal startup,
      authenticated OPA HTTPS, PostgreSQL/RLS isolation, allow/deny cases,
      audit correlation and rollback as a matched API/OPA release.

This PR does not accept or modify Railway patch
`6367146b-1492-4438-bb30-4c919892c18d`. The migration-only runner image from
this PR head was deployed as a one-shot service. The runner was temporarily
used to execute the encrypted backup/isolated-restore operation and was then
returned to the migration-only image and preflight command. The API and OPA
were not deployed or restarted, no production secrets were changed, no
PostgreSQL DDL/migration was applied, and no production rows or backup objects
were deleted. The staged patch remains unaccepted.
