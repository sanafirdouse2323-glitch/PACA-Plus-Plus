# PACA-Plus-Plus Railway/GitHub reconciliation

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

## 1. Immutable scope and current observed state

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

The read-only service inventory returned:
| Service | Railway service ID | Current observed/pending issue |
|---|---|---|
| `paca-api` | `c9270e9b-dbcc-4b2b-9c39-8ec52b783163` | Start command remains `python -m paca_service.maintenance`; pending source pin is old `f7278e9…`. |
| `paca-opa` | `dde542ca-28c9-4f00-92aa-dd0dd0424336` | Pending Dockerfile is the standard unauthenticated `production_service/opa/Dockerfile`; pending command directly starts OPA on port 8080. |
| `paca-migration-runner` | `b40fff4f-1257-45c8-8015-e20fa9a8f031` | Live source is migration branch `d8513a23…`; pending config switches to the old `f7278e9…` and starts the backup helper. |
| `Postgres` | `157bf444-bfca-4d40-928d-4ca28bb6ce9e` | Existing PostgreSQL service; this change does not alter it. |

The staged patch is not the desired target configuration. In particular, its
migration-runner change would make the service named `paca-migration-runner`
execute the backup helper. Leave that patch unaccepted and unmodified while
this PR is reviewed.

The Railway variable-name inventory included no `PACA_OPA_OAUTH_*` or
`PACA_OPA_TLS_CA_PEM` names on the API service, and the OPA service returned no
variable names. The API variable values were redacted by the connector. Treat
the authenticated OPA credentials, JWKS, TLS certificate/key and API trust
anchor as **unverified external prerequisites** until an operator independently
confirms their presence and contract in Railway; this PR contains no secrets.

## 2. Railway-to-GitHub configuration mapping

All GitHub-backed services must use the exact reviewed PR merge commit (or a
later explicitly reviewed commit), never the old staged source pin.

| Railway service | Repository and build context | Dockerfile | Runtime contract |
|---|---|---|---|
| `paca-api` | `sanafirdouse2323-glitch/PACA-Plus-Plus`; root directory `production_service` | `DOCKERFILE` builder; path `Dockerfile` | Normal application listens on `PORT=8000`; healthcheck `/readyz`. Keep the currently configured maintenance command until every API/OPA/database gate is passed. |
| `paca-opa` | Same repository; repository root build context | `DOCKERFILE` builder; path `production_service/opa/Dockerfile.railway-authenticated` | Authenticated Docker entrypoint owns startup; HTTPS on port `8080`; private Railway networking only; no public domain and no start-command override. |
| `paca-migration-runner` | Same repository; repository root build context | `DOCKERFILE` builder; path `production_service/Dockerfile.migration-runner` | One-shot; `/opt/paca-venv/bin/python /app/railway_prototype_migrate.py`; restart policy `NEVER`; no schedule or public ingress. |
| `paca-backup-runner` (new, separately provisioned) | Same repository; repository root build context | `DOCKERFILE` builder; path `production_service/Dockerfile.backup-runner` | One-shot; `/opt/paca-venv/bin/python /app/railway_prototype_backup.py`; restart policy `NEVER`; no schedule or public ingress. |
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
- `PACA_JWT_CLAIM_NAMESPACE` (optional).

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
identity tenant, real Auth0 M2M grant, production JWKS rotation, live Railway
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
- [ ] Build and verify both runner images from the reviewed commit; provision
      the backup runner as a separate one-shot service only with its own
      approved configuration.
- [ ] Run current-code migration preflight in read-only mode; review its
      routine/dependency inventory and external legacy-consumer attestations.
- [ ] Verify a fresh encrypted backup and isolated restore without deleting or
      replacing older objects or orphaned evidence.
- [ ] Obtain separate explicit authorization before any Railway patch
      acceptance, deployment/restart, backup run or PostgreSQL apply operation.
- [ ] After separately authorized cutover, verify API normal startup,
      authenticated OPA HTTPS, PostgreSQL/RLS isolation, allow/deny cases,
      audit correlation and rollback as a matched API/OPA release.

This PR does not accept or modify Railway patch
`6367146b-1492-4438-bb30-4c919892c18d`. It does not deploy, restart, alter
secrets, create a production backup, delete backup objects, run DDL or migrate
PostgreSQL. Those actions require separate explicit operator authorization.
