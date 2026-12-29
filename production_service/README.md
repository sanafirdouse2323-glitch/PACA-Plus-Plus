# PACA++ authorization gateway (controlled-evaluation deployment profile)

This directory contains a separate FastAPI authorization gateway that combines RS256 JWT verification, resource-context lookup, OPA/Rego policy decisions, PostgreSQL-backed permits and execution state, and configured file/tool/API adapters.

**Status:** security-engineering prototype and controlled-evaluation deployment profile. It is not production-certified, and the setup instructions are not a substitute for a deployment-specific security review. For repository-wide positioning and the boundaries between this service, the prototype, compiler and agent integration, see [the architecture and scope contract](../docs/ARCHITECTURE_AND_SCOPE.md).

## Quick deployment setup

For a guided setup, use the standard-library helper from this directory:

```sh
python paca_deploy.py init
python paca_deploy.py check
python paca_deploy.py up
python paca_deploy.py status
```

The initializer reads the issuer and JWKS URI from your HTTPS OIDC discovery document, generates independent database and tenant-context secrets, and reads the expected policy revision from the checked-in OPA data. It creates a local `.env` file with restrictive permissions where supported. The helper does not create or configure your identity-provider tenant, users, claims or roles.

See [DEPLOYMENT.md](DEPLOYMENT.md) for prerequisites, non-interactive setup, daily operations, volume safety and enterprise deployment gates. Do not commit `.env`. The `down` command preserves persistent volumes; never use `down -v` as an upgrade shortcut.

For the Railway-only prototype sequence, see [the Railway prototype runbook](docs/RAILWAY_PROTOTYPE_RUNBOOK.md). It documents the administrator-only database bootstrap, OIDC setup, synthetic smoke test and explicit prototype limits.

For the underlying Compose configuration, manual environment setup and detailed security behavior, continue with the sections below.

## Provision trusted resource records and verify a deployment

Tenant membership still comes from administrator-controlled identity-provider claims; this repository does not maintain a separate tenants table. Use the administrator-only `paca_provision.py resources` command to create trusted `protected_resources` rows. It never adds a provisioning endpoint to FastAPI and never grants resource-write privileges to `paca_runtime`. The manifest is create-only, duplicate rows abort the transaction, and each inserted resource gets an append-only provisioning audit event.

After provisioning a non-sensitive file resource and obtaining dedicated owner, same-tenant non-owner, and other-tenant access tokens, run `python paca_deploy.py verify`. It checks a real allowed file read and persisted execution status, a same-tenant ownership denial, and cross-tenant resource/execution isolation. The test tokens are read from environment variables and are not stored in `.env`.

The full manifest contract, exact commands, admin database requirements, smoke-file preparation and verifier token requirements are documented in [DEPLOYMENT.md](DEPLOYMENT.md#provision-trusted-tenant-resources). Use synthetic resources and short-lived test identities; this single-route check is not a complete security assessment.

All tenant-scoped tables (`protected_resources`, `authz_permits`, `authz_executions`, and `audit_events`) have PostgreSQL row-level-security policies that call a database-side verifier. Before each tenant-scoped operation, the API signs the tenant, verified principal, PostgreSQL backend PID, current transaction ID, issue/expiry times, and key ID with HMAC-SHA-256. PostgreSQL verifies the signature using a key in the administrator-owned `paca_private` schema, checks the backend and transaction binding, and accepts only a short-lived context (maximum 60 seconds; the API issues 30-second contexts). RLS does not trust a caller-set tenant GUC by itself. The runtime role can call the verifier/setter functions but cannot read the signing key. Execution rows retain their composite foreign key tying tenant/principal to the referenced permit. Global stale-execution recovery is an administrator-only `SECURITY DEFINER` operation. The API runtime role cannot execute it, and API startup does not run a cross-tenant recovery sweep.

**Signed-context trust boundary:** PostgreSQL custom GUCs remain mutable by a session, so the policies validate the complete signed context rather than trusting those settings. A party holding only the `paca_runtime` database credential can alter the GUC values but cannot forge a valid HMAC, read the key table, or replay a captured context in another backend/transaction. The HMAC key must be independently protected and must never be placed in SQL accessible to the runtime role, logs, tenant input, or plugins. Compromise of the API process/key, database owner/superuser, or host remains outside this control's protection. This does not provide per-principal row isolation within a tenant; application queries and OPA still enforce principal/resource authorization. Keep the runtime credential and signing key in a secrets manager in deployed environments.

**Remote OPA server-side authentication is a separate deployment requirement:** the hosted prototype uses the [private mTLS profile](docs/RAILWAY_GITHUB_RECONCILIATION.md#canonical-hosted-prototype-contract). It requires verified client and server certificates and default-deny decision-surface restrictions, not an Auth0 OPA token. In the optional token-authenticated profile, PACA++ sending `Authorization: Bearer ...` does not enable authentication on OPA. OPA's server authentication and authorization default to `off`. For the optional token-authenticated OPA deployment, configure OPA itself with `--authentication=token` and `--authorization=basic`, and provide a reviewed `system.authz` policy that validates the presented service token and defaults to deny. Restrict that policy to the required `POST /v1/data/paca/authz/decision` operation (plus any explicitly required operational endpoints); do not leave query, compile, policy-management or configuration APIs open. Protect the OPA listener with HTTPS, and ensure PACA verifies the OPA server certificate. Test both a valid service token and invalid/missing tokens against the actual OPA server. The private local Compose OPA is a separate trust model: it is intentionally reachable only on the internal Compose network and does not enable remote OPA authentication.

For configured HTTP effect routes, every non-2xx upstream response is treated as **outcome unknown** by default, including 4xx responses. Remote upstreams require HTTPS and a dedicated service credential; remote OPA also requires HTTPS and its own credential. For the bearer-authenticated integration modes, each service supports either a pre-provisioned static bearer token (`PACA_API_BEARER_TOKEN` or `PACA_OPA_BEARER_TOKEN`) or an independent OAuth 2.0 client-credentials configuration (`PACA_API_OAUTH_*` or `PACA_OPA_OAUTH_*`), but not both for the same service. The OAuth client uses `client_secret_basic` and `grant_type=client_credentials`, sends the configured scope and exactly one optional audience selector (Auth0's `audience` parameter or the RFC 8707 `resource` parameter), caches the returned bearer token in memory, and refreshes before the token's `expires_in` lifetime. Refresh is synchronized across threads. If refresh fails while the previous token remains valid, that token is reused only until its expiry; after expiry, the client fails closed. OPA and downstream API clients have separate credentials and caches; neither reuses an end-user access token.

OAuth service-token configuration is optional for local Compose/loopback OPA and API endpoints and unnecessary for private-mTLS OPA. When selecting OAuth for a remote endpoint, configure the token endpoint, client ID, client secret, and least-privilege scope using a secrets manager; token endpoints must use HTTPS. When configured, the provider sends `PACA_OPA_OAUTH_AUDIENCE` or `PACA_API_OAUTH_AUDIENCE` as the OAuth `audience` form parameter, or the corresponding `*_OAUTH_RESOURCE` as the RFC 8707 `resource` form parameter. These selectors are mutually exclusive. Remote OAuth configurations require one audience selector for audience restriction, and the configuration rejects reuse of the same OPA and downstream audience/resource target. The provider uses one fixed resource per integration; it does not dynamically select an audience per route. The authorization server must issue a token for that resource and the receiving OPA/API must validate its audience and scope. A scope alone does not prove that a token is intended for a particular API. Upstream OAuth client-credentials tokens remain bearer tokens unless sender constraint is separately negotiated and validated by the upstream service. The `paca_service/dpop.py` module is a standalone, partial proof-checking utility; it is not called by the FastAPI request path, does not implement a replay cache or server-nonce validation, and is not a complete RFC 9449 enforcement implementation. Do not rely on it as an active gateway security control. See [RFC 6749](https://www.rfc-editor.org/rfc/rfc6749.html), [RFC 9700](https://www.rfc-editor.org/rfc/rfc9700.html), [RFC 8707](https://www.rfc-editor.org/rfc/rfc8707.html), [RFC 8705](https://www.rfc-editor.org/rfc/rfc8705.html), and [RFC 9449](https://www.rfc-editor.org/rfc/rfc9449.html).

A 4xx response is not proof that no side effect occurred. A route may set `effect_not_applied_statuses` to a unique list of 400–499 status codes only when that specific upstream endpoint contract explicitly guarantees those responses are returned before any effect is applied. Review and test that contract before using the option. Do not set it merely because an error is in the 4xx range. Unknown outcomes must be reconciled with the downstream system; PACA does not automatically retry them.

The API rejects duplicate `Authorization`, `Idempotency-Key`, `Content-Length`, `Transfer-Encoding`, `Host`, `Content-Type`, and `traceparent` headers, rejects conflicting request framing, and limits request bodies to 1 MiB. The downstream HTTP adapter streams response bodies and stops reading after its configured response-size limit. These application checks supplement rather than replace ingress-level body, concurrency, and rate limits.

For a single-host prototype, `ingress/nginx-paca.conf` is an optional edge template with per-source-IP request-rate/concurrent-connection limits, body-size and timeout controls, and loopback-only health/metrics endpoints. It is not included in the Compose stack or automatically deployed by Railway; operators must install it (or equivalent controls) and configure trusted proxy CIDRs correctly. It does not implement tenant/principal quotas.

The API binds to loopback on port 8000. OPA is private on the Compose control-plane network. For remote OPA and effect routes, configure distinct OAuth clients or distinct pre-provisioned service tokens, and inject secrets through a secrets manager. Do not reuse the same identity/client secret for OPA and downstream APIs, and never reuse an end-user token. Do not expose the API externally before configuring and validating TLS ingress, rate/request limits, secrets management, egress controls, backups/restore, audit retention, monitoring, and incident response.

## Real OIDC provider configuration

The gateway validates access tokens against one explicit OIDC issuer, audience, and JWKS URI. The values in `.env.example` are deliberately non-working placeholders, not deployment credentials or a configured external tenant. Before using a real provider, replace all three with values from the provider's own OpenID Connect discovery document.

For a Keycloak realm named `paca`, obtain `issuer` and `jwks_uri` from:

```text
https://YOUR-KEYCLOAK-HOST/realms/paca/.well-known/openid-configuration
```

Set:
- `PACA_JWT_ISSUER` to the exact `issuer` value in that document (including path and trailing-slash behavior exactly as published).
- `PACA_JWT_JWKS_URL` to the exact `jwks_uri` value in that document.
- `PACA_JWT_AUDIENCE` to the API audience configured in the access token; in the example below this is `paca-api`.
- `PACA_JWT_TOKEN_PROFILE` to exactly one profile: `oidc` for the checked-in Keycloak/general OIDC setup, or `rfc9068` for strict RFC 9068 access tokens. For Auth0, use `rfc9068` only after the API's Access Token Profile is explicitly set to RFC 9068 and a real issued access token has been verified.

The provider must issue **RS256-signed access tokens** with `sub`, `iss`, `aud`, `exp`, `iat`, a trusted `tenant_id` claim, and the configured access-only marker (by default `token_use=access`). The marker must not appear in ID tokens. The service also reads optional string-list `roles` and `tools` claims, and authorization scopes from a string-list `scopes` claim or the standard space-delimited `scope` claim. Do not accept tenant membership or privileged roles from user-editable profile fields. Provision/map them through administrator-controlled identity attributes, groups, app roles, or an equivalent trusted authorization source. The OPA policy in this repository currently expects the resource owner to equal the verified token's `sub` (unless a trusted `admin` role applies).

For Auth0, set `PACA_JWT_CLAIM_NAMESPACE` to the exact HTTPS namespace used by the Credentials Exchange Action, without its trailing slash. PACA then reads namespaced claims such as `https://paca-plus-plus.example/tenant_id` while retaining support for the unnamespaced claims used by the checked-in Keycloak/CI realm. If both forms are present with different values, authentication fails closed.

See [IDENTITY_PROVIDER.md](IDENTITY_PROVIDER.md) for the provider claim contract and Keycloak test-provider details. The supplied UK Development Auth0 tenant's M2M and API claim setup is documented separately in [AUTH0_INTEGRATION.md](AUTH0_INTEGRATION.md).

### Live identity integration test

CI starts a real Keycloak server with the isolated test realm in `tests/identity/keycloak-realm.json`. The integration test fetches its live OIDC discovery document, requests access tokens from its token endpoint, verifies those tokens through the real JWKS endpoint, and sends them through the actual FastAPI authorization endpoint, PostgreSQL permit/execution store, OPA policy engine, and sandboxed file adapter. It checks successful execution/status, wrong-audience rejection, cross-tenant isolation, and same-tenant owner denial.

Run the targeted check only while a Keycloak test realm, OPA, and an **isolated disposable PostgreSQL test database** are reachable from the test process. Set both database DSNs first: `PACA_TEST_ADMIN_DATABASE_URL` must use the test database's administrative/fixture-provisioning role, and `PACA_TEST_DATABASE_URL` must use the restricted runtime role. The test intentionally skips if either DSN is absent; a skipped test is not a successful OIDC integration test.

```sh
export PACA_TEST_ADMIN_DATABASE_URL='<admin DSN for disposable test database>'
export PACA_TEST_DATABASE_URL='<restricted runtime DSN for the same test database>'
export PACA_TENANT_CONTEXT_HMAC_KEY="$(openssl rand -hex 32)"
export PACA_TENANT_CONTEXT_KEY_ID=v1
PACA_TEST_OIDC_REALM_URL=http://localhost:8081/realms/paca \
PACA_TEST_OPA_URL=http://127.0.0.1:8181 \
pytest tests/test_oidc_integration.py -q
```

Replace the quoted DSN examples with valid connection URLs; do not point this test at a production database. Provision the same HMAC key into `paca_private.tenant_context_keys` through the administrative connection before running the PostgreSQL tests. The CI workflow provisions an isolated PostgreSQL service with the separate administrative and restricted runtime credentials and runs this end-to-end test explicitly.

The committed test realm is **for automated local/CI testing only**. It uses HTTP, test-only confidential client secrets, service-account identities, client-credentials tokens, and hard-coded demonstration claims. Do not reuse those credentials or hard-coded permissions in production. For production, deploy Keycloak in a supported secure mode behind HTTPS, use a public client with Authorization Code + PKCE for interactive applications, configure the API audience mapper and administrator-controlled tenant/role/scope mappings, and issue the required access-only `token_use=access` marker. Use short-lived access tokens. A successful local/CI flow is integration evidence, not proof that an external organization's tenant has been provisioned or that its policies are correct.

## Stale execution recovery (administrator-only)

The API deliberately does not run global stale-execution recovery with its restricted runtime credential. This avoids giving a stolen `paca_runtime` credential a cross-tenant state-transition capability. If an operator needs to classify executions left in `executing` after a crash, first investigate downstream effects and choose a threshold longer than the maximum legitimate execution duration, with an appropriate reconciliation margin. The recovery trigger permits this cross-tenant transition only when the database session is authenticated as the actual owner of the `authz_permits` and `authz_executions` tables (the trusted migration owner). An administrative role that is not that table owner will fail closed; do not broaden the bypass to arbitrary administrators. Then run the database function using that owner connection:

```sh
psql "$PACA_ADMIN_DATABASE_URL" -v ON_ERROR_STOP=1 \
  -c "SELECT public.paca_mark_stale_executions_unknown(120);"
```

Replace `120` with the reviewed threshold in seconds. The function marks every qualifying stale execution and its permit as `unknown`; it does not retry the external effect. The function is intentionally executable only by its database owner, not by `paca_runtime`. Treat this as a privileged operational action and retain the resulting audit events. An `unknown` status is not proof that the external effect did not happen; reconcile with the downstream system before any new operation.

## HMAC key rotation

The key ID selects a row in `paca_private.tenant_context_keys`. To rotate without invalidating in-flight requests, provision a new key under a new ID first, deploy the matching key and ID to every API instance, wait at least 60 seconds after the last old-key request, then disable the old key with an administrator-only statement such as `UPDATE paca_private.tenant_context_keys SET enabled = FALSE WHERE key_id = 'old-id';`. Never reuse a key ID for different key material while old API instances may still be active. Keep both the database copy and API copy in a secrets manager; the example `.env` workflow is for local evaluation only.

## Upgrading an existing volume safely

The official PostgreSQL image runs `/docker-entrypoint-initdb.d/` scripts only when initializing an **empty** data directory. Editing `.env` and restarting does not create `paca_runtime` or reapply grants to an existing volume.

Before upgrading, take and verify a database backup. Keep the existing data volume. Before applying the schema, monitoring, incident, enterprise-policy, risk-mitigation and grants migrations, run the read-only privilege inventory against the actual target database as a trusted administrator and retain its output securely:

```sh
umask 077
mkdir -p "$SECURE_AUDIT_DIR"
psql "$PACA_ADMIN_DATABASE_URL" -X -v ON_ERROR_STOP=1 \
  -f scripts/audit_pre_upgrade_privileges.sql \
  > "$SECURE_AUDIT_DIR/pre-upgrade-privileges.txt"
```

The inventory reports database/schema ACLs, grants and ownership for relations and routines in all non-system schemas (including extension routines), and direct memberships granted to `paca_runtime`. It is read-only; it does not revoke privileges or prove that an object has no external consumer. Review every `PUBLIC` or `paca_runtime` grant and every object owned by `paca_runtime` outside the intended PACA++ runtime allowlist. In particular, identify whether legacy application, risk, incident, alert or policy tables/functions are consumed by another service before changing their ACLs. The registry migration explicitly repairs the PACA++ authorization objects and old AI-application registry tables; it is not a blanket ACL reset for arbitrary application objects in a shared database. Do not apply a broad `REVOKE ALL` to unrelated tables or routines until their owners and consumers are understood. Stop the migration if unexpected ownership or grants remain unexplained.

Stop the Compose API and every other service or worker using the `paca_runtime` credentials, and keep them stopped until the migrations, runtime grants and HMAC-key provisioning are verified. The `docker compose stop api` command below stops only the API in this Compose project; stop external workers separately. With the old database administrator still available, update `.env` with a strong `PACA_RUNTIME_PASSWORD`, `PACA_TENANT_CONTEXT_HMAC_KEY`, and `PACA_TENANT_CONTEXT_KEY_ID`. Recreate the database container so it receives the new environment, then run these commands from `production_service/`:

```sh
docker compose stop api
docker compose up -d --force-recreate database
docker compose exec database bash -lc 'source /docker-entrypoint-initdb.d/000-runtime-role.sh'
docker compose exec -T database psql -U paca -d paca -v ON_ERROR_STOP=1 -f /docker-entrypoint-initdb.d/001-schema.sql
docker compose exec -T database psql -U paca -d paca -v ON_ERROR_STOP=1 -f /docker-entrypoint-initdb.d/0015-security-monitoring.sql
docker compose exec -T database psql -U paca -d paca -v ON_ERROR_STOP=1 -f /docker-entrypoint-initdb.d/0016-incident-management.sql
docker compose exec -T database psql -U paca -d paca -v ON_ERROR_STOP=1 -f /docker-entrypoint-initdb.d/0017-enterprise-policy.sql
docker compose exec -T database psql -U paca -d paca -v ON_ERROR_STOP=1 -f /docker-entrypoint-initdb.d/0018-risk-mitigation.sql
docker compose exec -T database psql -U paca -d paca -v ON_ERROR_STOP=1 -f /docker-entrypoint-initdb.d/002-runtime-grants.sql
docker compose exec database bash -lc 'source /docker-entrypoint-initdb.d/003-tenant-context-key.sh'
docker compose up --build -d
```

The GitHub Actions PostgreSQL integration service now runs PostgreSQL 18 to match the current Railway database major version; the local Compose fixture remains PostgreSQL 17 so its existing named-volume layout is not silently changed. The official PostgreSQL Docker image changed the default volume mount root in version 18 from `/var/lib/postgresql/data` to `/var/lib/postgresql` and uses a version-specific `PGDATA` directory. Do not change the local Compose image to PostgreSQL 18 without a deliberate volume-layout migration and a verified backup; see the [official PostgreSQL Docker image documentation](https://hub.docker.com/_/postgres).

The role-creation script is idempotent so it can be rerun for a controlled upgrade; it removes every direct role membership and resets `BYPASSRLS` and replication privileges on an existing `paca_runtime` role. `NOINHERIT` alone does not prevent `SET ROLE`, and omitting `NOBYPASSRLS` would leave a legacy RLS bypass enabled. The schema transaction now restores trusted ownership of the public schema, authorization tables and security-definer entry points, and revokes runtime access to them and to the private signing-key store before it commits. The grants migration then restores only the API's reviewed least-privilege capabilities. Reapplying the schema also removes all existing RLS policies and non-internal triggers on the four authorization tables, then recreates the canonical tenant-isolation policies and append-only audit trigger. Do not attach custom policies or triggers to these application tables; such customizations are intentionally removed by the controlled upgrade. It explicitly reassigns the `SECURITY DEFINER` functions to the trusted migration administrator because `CREATE OR REPLACE FUNCTION` does not change an existing function's owner. The schema migration replaces the old GUC-only RLS policies with signed-context verification. The grants migration exposes only the verifier/setter functions to the runtime role and explicitly revokes any legacy runtime grant on global recovery; the final command provisions the HMAC key. Do not start the updated API until the key row exists and the runtime grants are applied. If the old database administrator credential is unavailable, stop and recover access before changing roles. **Do not run `docker compose down -v`** to solve a permission error: that deletes persistent volumes.

## Test and lint

From the repository root for the complete suite (the OIDC test imports `agent/` and requires the separate LangGraph test dependencies):

```sh
# From production_service/; the combined locked test project is at ../ci.
uv sync --project ../ci --locked
uv run --project ../ci --locked --no-sync pytest tests -q
uv run --project ../ci --locked --no-sync ruff check .
```

The POSIX filesystem-hardening cases require Linux/WSL or the repository's Docker/CI environment. They intentionally refuse to run on Windows, where `O_NOFOLLOW`, FIFOs, Unix permission bits and unrestricted symlink creation are unavailable. That is a platform limitation of the test boundary, not permission to weaken the adapter.

PostgreSQL integration tests need both `PACA_TEST_DATABASE_URL` (restricted runtime role) and `PACA_TEST_ADMIN_DATABASE_URL` (fixture/schema administration). If either is missing, those tests are skipped; skipped tests are not passing database tests.


## Agent isolation and standalone utility boundaries

The reproducible host-isolation test is `agent/security_harness/`. Run it from the repository root with `bash agent/security_harness/run.sh`. It creates an agent container on an internal gateway network, a test gateway connected to both the gateway and protected-effect networks, and synthetic PostgreSQL/downstream services on the protected network. It checks the specific file, filesystem, database, downstream API and internet-egress paths in that topology.

The harness is not the production FastAPI gateway or a customer host. Its passing result does not prove arbitrary Docker/Kubernetes deployments, host processes, mounts, credentials or alternate execution paths are isolated. See [the test scope and deployment requirements](docs/AGENT_NETWORK_ISOLATION.md).

`paca_service/dpop.py` contains a DPoP proof-validation utility with unit tests. It is not currently invoked by the FastAPI request path, so incoming API calls are not protected by DPoP validation in this gateway revision.

`paca_service/telemetry.py` is wired into FastAPI request handling. Uvicorn raw access logging and HTTPX informational request logging are suppressed so raw request targets and resource identifiers are not duplicated into generic logs; the middleware records route templates instead. It creates a request ID, parses or generates W3C trace context, returns both identifiers in response headers, writes allow-listed JSON request-completion logs, and propagates unique child traceparent values plus the request ID to OPA and configured HTTP adapters. An optional authenticated `/metrics` endpoint exposes low-cardinality request counters and latency histograms when `PACA_METRICS_ENABLED=true` and a separate token of at least 32 characters is configured; it is disabled by default. The supplied Docker images configure Prometheus multiprocess storage, and the sample Nginx ingress restricts `/metrics` to loopback. This provides correlation, structured logs and basic request metrics, not a full OpenTelemetry SDK/exporter, database spans, per-tenant quotas, dashboards or alert rules.

## Residual limits

- Compose is for local evaluation, not a production deployment recipe.
- Remote PostgreSQL must use `sslmode=verify-full`; remote OPA and downstream HTTP endpoints must use HTTPS. The Railway prototype's exact `opa.railway.internal:8080` exception is documented in the Railway runbook and relies on its private WireGuard network; it is not available to arbitrary remote OPA hosts.
- The runtime role cannot provision or alter trusted resource facts. An administrator-controlled process must provision them.
- The checked-in OPA policy enforces the configured action/scope, tenant, resource status and owner/admin rules for its supported file, document and tool operations. When a trusted active application policy is present in the gateway-built context, Rego also enforces that policy's action allowlist. The base Rego sample remains small and is not an enterprise-wide ABAC language. Separately, the gateway's signed PostgreSQL claim path now resolves optional policy assignments in the order application > department > environment > tenant; department/environment values must already appear in that tenant's AI-application inventory.
- The tenant-scoped AI application registry stores workload subject, owner, department metadata, provider/model, purpose, environment, data-scope metadata and lifecycle status (`pending`, `approved`, `suspended`, `revoked`). The API exposes `POST/GET /v1/applications`, application lookup, reviewer history, and `POST /v1/applications/{application_id}/reviews`. Registration always starts pending; only `admin` or `security` token roles can register or review, and `auditor` can read. A registrant or declared owner cannot approve the same application. Review transitions are constrained, rationale is mandatory, review history is append-only, and `revoked` is terminal.
- Registry enforcement is opt-in through `PACA_ENFORCE_AI_APPLICATION_REGISTRY`, defaulting to `false` for compatibility. When enabled, the gateway resolves the workload from the verified access-token `workload_id` claim (or `sub` when the claim is absent), checks tenant-scoped approval before resource lookup/OPA evaluation and permit issuance, and checks it again in the PostgreSQL execution-claim transaction before idempotent replay or dispatch. Each issued permit is bound to its workload application ID. Suspension/revocation transactionally invalidates all still-issued permits; a claimed execution is serialized against review and blocks the transition while the external effect remains in `executing`. A later review does not falsely claim to cancel an arbitrary dispatched effect. Unknown, pending, suspended and revoked workloads fail closed. Execution records store the originating workload subject; with enforcement enabled, status lookups require a currently approved workload and filter by that recorded subject, so a different workload sharing the same human `sub` cannot read the execution status. Legacy execution rows without a workload identity are not returned through that workload-filtered lookup. The setting must not be enabled until the registry schema and runtime grants have been applied and intended workloads have been registered and independently approved.
- Registry `data_scopes` and `department_id` remain inventory metadata. Arbitrary data-scope entitlements and department lifecycle rules are not enforced. Credential material and credential issuance/rotation remain outside the registry.
- Enterprise policy management is implemented as a bounded per-application lifecycle. `POST /v1/policies` creates a policy with version 1 in `draft`; `POST /v1/policies/{policy_id}/versions` creates later immutable definitions; `POST /v1/policies/{policy_id}/versions/{version_number}/test` evaluates a bounded representative suite that must include expected `allow`, `redact` and `block` cases; a different `admin` or `security` subject must independently approve the tested version using `/review`; `/activate` activates the approved version; activating a prior approved version performs rollback; `/deactivate` removes the active assignment. `GET /v1/policies` and `GET /v1/policies/{policy_id}/versions` and `GET /v1/policies/{policy_id}/history` provide tenant-scoped version and append-only lifecycle views. The SQL migration uses forced tenant RLS, immutable version contents, append-only history, signed-context `SECURITY DEFINER` transition/lock functions and read-only runtime table grants. An active per-application policy remains the strongest override. Optional tenant, department and environment assignments can now point to a separately tested/reviewed/activated policy, with precedence application > department > environment > tenant. The resolver locks the selected assignment and policy version during the protected execution claim. Scope assignments are tenant-scoped and require an existing department/environment value in that tenant; a configured but inactive higher-precedence policy fails closed rather than silently falling back.
- The production gateway binds active policy ID/version/digest and the input data-protection decision into the authorization context and permit digest. It rechecks context at execution and the PostgreSQL claim locks the active policy/version rows via a narrow signed-context database function, serializing the final local claim against activation, rollback or deactivation. Activation and deactivation are also refused while a protected application effect is in `executing`, keeping the selected policy stable through output inspection/finalization. A changed policy causes the prior permit to be revoked; no protected adapter is called on that stale request.
- Deterministic DLP is an initial prototype, not comprehensive classification. The five baseline rules recognize common email/phone patterns, Luhn-valid payment-card candidates, labelled credentials and a fixed PAN-like pattern. Policies may also opt into checksum-validated IBANs, format-validated US SSNs, AWS access-key IDs and bounded PEM private-key block detection. Each detector has separate input/output allow/redact/block actions. Named numeric payment-card, phone and SSN fields retain their detector classification through nested arrays, including common plural field aliases. Arbitrary unnamed numeric data and unrelated object fields are not inferred to be sensitive by this bounded heuristic. Input inspection occurs before OPA and permit issue; when redacting, only transformed arguments go to OPA and adapters. Output is inspected before persistence/release; a block stores only a safe marker, and idempotent replay stays blocked. Audit stores policy metadata, detector/classification/action/count and outcomes, never matched values. Regex/format heuristics can miss variants and produce false positives; they are not suitable as the sole protection for regulated or sensitive production data.
- `PACA_ENFORCE_ENTERPRISE_POLICY=true` requires `PACA_ENFORCE_AI_APPLICATION_REGISTRY=true`. It additionally denies registered workloads with no active policy. Both flags default to false; apply `enterprise_policy.sql`, `risk_mitigation.sql` and updated runtime grants as part of the ordered DB migration, then register/approve workloads and independently test/review/activate their policies before enabling the flags in a controlled environment.
- The production service includes a tenant-scoped AI risk register: `ai_risks` is linked to a registered AI application; risk assessments carry likelihood/impact scores, a calculated inherent severity, mitigation plan, accountable `owner_subject`, optional review due date, lifecycle status, residual scores and an optimistic version. `ai_risk_history` stores append-only before/after snapshots and rationale. The API exposes `POST/GET /v1/risks`, `GET /v1/risks/{risk_id}`, `PATCH /v1/risks/{risk_id}` and `GET /v1/risks/{risk_id}/history`. `admin` and `security` roles can create/update; `admin`, `security` and `auditor` can read. Updates require the expected version and a rationale; `accepted`/`closed` states require residual scores, and `closed` is terminal. Writes are performed by signed-context `SECURITY DEFINER` functions; the runtime role has read-only table access, and risk history cannot be updated/deleted by the runtime role. Risk history and safe audit metadata are written in the same database transaction as the risk change. The severity bands are score-based: 1–5 low, 6–11 medium, 12–19 high, 20–25 critical.
- Risk mitigation tasks are separate tenant-scoped records. `POST/GET /v1/risks/{risk_id}/mitigations`, `PATCH /v1/risks/{risk_id}/mitigations/{mitigation_id}` and `GET /v1/risks/{risk_id}/mitigations/{mitigation_id}/history` create, assign, list and version-update tasks (`open`, `in_progress`, `completed`, `cancelled`) with owner identity reference, optional due date, rationale and append-only before/after history. Optional tenant-directory enforcement checks risk owners, mitigation owners and incident assignees against a manually maintained PACA-local roster of OIDC subject identifiers. It is not an external enterprise-directory integration or automatic user-provisioning workflow; no reminder scheduler is implemented.
- Evidence metadata is added with `POST/GET /v1/risks/{risk_id}/mitigations/{mitigation_id}/evidence`; a separate reviewer uses `POST /v1/risks/{risk_id}/mitigations/{mitigation_id}/evidence/{evidence_id}/verify`, and `GET .../history` returns append-only submission/verification history. The payload accepts a constrained evidence type, an opaque identifier (not a URL), SHA-256 digest and short description. Evidence submission is immutable; it can receive one `pending` → `accepted` or `rejected` decision only. The submitter cannot verify their own evidence. Task completion requires at least one accepted item and no pending evidence; a risk cannot be closed while tasks are open/in progress or evidence remains pending. These checks are also enforced in PostgreSQL with row locks/triggers, not only in API request validation.
- A separate evidence-artifact API can upload and retrieve a bounded artifact (maximum 1 MiB plaintext) at `POST/GET /v1/risks/{risk_id}/mitigations/{mitigation_id}/evidence/{evidence_id}/artifact`. Upload requires the supplied bytes' SHA-256 to match the existing evidence metadata and encrypts the payload with AES-256-GCM before tenant-scoped PostgreSQL storage; downloads authenticate/decrypt and recheck digest and length. This protects stored bytes at rest and detects alteration, but it does not prove that the artifact originated from the named external system, that the uploader is its issuer, or that the original record is genuine. PACA does not fetch external URLs or provide trusted provider connectors or independent chain-of-custody. Key rotation is not implemented: retain and back up the configured encryption key securely outside the database; changing it makes existing blobs unreadable until the matching key is restored. The governance snapshot and JSON/CSV export still include bounded task/evidence metadata only. The browser console displays that metadata read-only; artifact upload/download and task/evidence mutations are separate authenticated API operations.
- The risk register is a prototype capability, not a complete GRC product. Optional directory enforcement validates owner/assignee references on active risk, mitigation and incident assignments against PACA's manually administered tenant roster. The roster stores OIDC subject identifiers and basic display/department metadata; it is not synchronized with an external IdP/SCIM directory, does not model enterprise groups or department lifecycle, and does not validate the AI-application registrant/owner field. The evidence metadata lifecycle remains separate from the encrypted artifact API: different subjects review evidence metadata, while the artifact endpoint stores/retrieves the corresponding encrypted bytes. The artifact digest is checked against supplied metadata but source authenticity is not proved; there are no trusted source connectors, automated external retrieval or external chain-of-custody guarantees. Key rotation and automated reminders are not implemented. PostgreSQL enforces signed tenant/principal context, runtime write fences, one-time evidence verification, accepted-evidence requirements for task completion and no outstanding tasks/pending evidence when closing a risk. The governance dashboard/export includes bounded metadata and counts, not evidence bytes or source-authenticity attestations.
- Security monitoring includes a tenant-filtered audit-event feed and an explicitly invoked repeated-authorization-denial alert evaluator with persisted alert lifecycle/history. Incident management supports manual incident creation, assignment, investigation, resolution/closure and atomic containment: approved workloads are suspended and outstanding permits revoked in the same transaction as the incident update; containment is refused while a protected execution is active. The tenant-scoped governance dashboard and JSON/CSV report endpoints provide a read-only snapshot of application, risk, mitigation-task, evidence-review, alert, incident and audit-event metadata. These are bounded prototype workflows, not a continuously scheduled SIEM, pager, notification or case-management service. Automated incident creation from alerts, scheduled monitoring, incident evidence attachment, full enterprise directory administration and comprehensive compliance reporting remain incomplete.
- PostgreSQL cannot atomically commit an arbitrary external API effect. On ambiguous outcomes, the service records `unknown` and does not blindly retry; downstream idempotency/reconciliation remains required.
- An in-database append-only trigger is not immutable against an owner or superuser. Export audit events to independently controlled retention-protected storage.
- Passing CI is not a penetration test, formal proof, independent audit, external benchmark, standards-compliance claim, or proof of research novelty.

For the reviewer-operated three-workload synthetic integration, see the repository-level [THREE_WORKLOAD_DEMO.md](../docs/THREE_WORKLOAD_DEMO.md). It records exact local prerequisites, commands, ports, report output, cleanup behavior and non-production boundaries.

For a reproducible local three-workload synthetic reviewer scenario, follow [THREE_WORKLOAD_DEMO.md](../docs/THREE_WORKLOAD_DEMO.md). The script uses isolated test-only Keycloak, OPA and PostgreSQL resources and cleans up only its own Compose project by default.

See [THREAT_MODEL.md](THREAT_MODEL.md) for trust boundaries and deployment gates.



## Security event monitoring and alerts

- `GET /v1/events` provides a tenant-scoped audit-event feed with event-type/time filters and a stable event-ID cursor.
- `POST /v1/alerts/evaluate` runs the current repeated-denial rule. `threshold` is bounded to 3–100 events and `window_seconds` to 60–3600 seconds.
- `GET /v1/alerts`, `GET /v1/alerts/{alert_id}`, `GET /v1/alerts/{alert_id}/history` and `PATCH /v1/alerts/{alert_id}` support alert review, acknowledgement and resolution.
- The rule groups `authorization_denied` and `workload_authorization_denied` events by tenant, principal and event type. It records at most 100 evidence event IDs, not raw request payloads. Severity is medium at 3–9 events, high at 10–19, and critical at 20 or more.
- Alert records and history are tenant-isolated with forced RLS. Runtime table writes are denied; signed-context database functions create, refresh, acknowledge and resolve alerts. History is append-only for the runtime role.
- Operators can invoke evaluation through the API. The optional background monitor is described under [Governance access and monitoring](#governance-access-and-monitoring). Tune the rule against operational baselines before relying on it.


## Incident investigation and containment

- `POST /v1/incidents` creates a tenant-scoped incident linked to a registered AI application and optionally an alert. `GET /v1/incidents` and `GET /v1/incidents/{incident_id}` list and retrieve incidents; `GET /v1/incidents/{incident_id}/history` returns append-only lifecycle history.
- `PATCH /v1/incidents/{incident_id}` supports investigation, assignment, resolution and closure. Resolution/closure require a non-empty resolution summary. Updates use optimistic version checks; closed incidents cannot be reopened.
- `POST /v1/incidents/{incident_id}/contain` performs containment in one database transaction. If the linked AI application is approved, the existing reviewer transition suspends it and revokes outstanding permits; the same transaction marks the incident contained and writes incident/application audit events and history.
- Containment fails closed while a protected adapter execution is active. The transaction rolls back, leaving the application approved and the incident unchanged for a later retry.
- Runtime users have read-only table access; incident writes use signed-context `SECURITY DEFINER` functions. Incident history is append-only and forced tenant RLS applies to incident and history tables.
- When optional tenant-directory enforcement is enabled, `assigned_to` must refer to an active member of the manually maintained PACA-local OIDC-subject roster. This is not external enterprise-directory synchronization. Incidents are created manually (optionally linked to an alert); there is no automatic case creation, evidence attachment workflow, external ticketing/SIEM integration, notification channel or permanent-revocation action in this workflow.

## Governance dashboard and reporting

- `GET /v1/governance/dashboard?limit=100` returns tenant-scoped counts and recent application, risk, alert, incident and audit-event metadata. The caller must have an `admin`, `security` or `auditor` role. `limit` is bounded to 1–250 records per category; totals are not truncated by this item limit.
- The snapshot includes bounded mitigation-task and evidence-review metadata, not artifact bytes. Task/evidence create, update, submit and verify operations and encrypted artifact upload/download remain separate authenticated APIs. The dashboard does not retrieve or upload evidence artifacts and does not validate external source authenticity.
- `GET /v1/governance/report?format=json&limit=100` returns the same snapshot as a JSON attachment. `GET /v1/governance/report?format=csv&limit=100` returns a CSV attachment. Both use the same repeatable-read, read-only database snapshot as the dashboard and set `Cache-Control: no-store`.
- The snapshot is tenant-bound to the verified principal's signed PostgreSQL context. It reports application/risk/mitigation/evidence/alert/incident status counts, risk severity and overdue-review counts, overdue mitigation counts, active alert/incident severity counts, and audit-event counts for the last 24 hours.
- Dashboard/export rows contain an explicit metadata allow-list. Full risk descriptions, mitigation plans, incident descriptions/resolution notes, raw audit details and request payloads are not included. CSV text cells are neutralized when they begin with spreadsheet formula characters.
- This is a compact operational overview and metadata export, not a full GRC suite, immutable evidence package, policy report or compliance attestation. The console does not expose policy assignment administration, tenant-directory management, general-purpose data-protection views, department administration, artifact transfer, automated alert scheduling or external SIEM/reporting integration. Its task/evidence tables are read-only; task/evidence writes and encrypted artifact upload/download remain authenticated API operations.
## Independent audit retention exporter

The production PostgreSQL audit table is tenant-scoped and append-only for the PACA runtime role. For retention outside that database's administrative boundary, an optional exporter is available:

- Apply `paca_service/audit_export.sql` as the trusted database migration administrator. It creates a separate `paca_audit_exporter` role with read-only access to `audit_events` and write-only delivery-state permissions in the separate `paca_audit.exported_events` schema. It does not grant access to permits, executions, protected resources or the private signing-key schema.
- From the repository root, install the committed combined environment with `uv sync --project ci --locked`, then run `uv run --project ci --locked --no-sync paca-audit-export` using a login role that can `SET ROLE paca_audit_exporter`.
- Configure an S3 bucket owned by a different AWS account or independently administered security boundary. Create it with Object Lock enabled and versioning enabled. Supply the customer-managed KMS key's full ARN (not an alias or bare key ID) and configure the exporter to write objects with per-object COMPLIANCE retention. On retry, the exporter verifies the stored object's SSE-KMS algorithm and exact KMS key ARN in addition to its checksum and retention.
- Required settings: `PACA_AUDIT_EXPORT_DATABASE_URL`, `PACA_AUDIT_S3_BUCKET`, `PACA_AUDIT_S3_KMS_KEY_ID`, `PACA_AUDIT_RETENTION_DAYS` and `AWS_REGION`. Optional settings: `PACA_AUDIT_S3_PREFIX`, `PACA_AUDIT_EXPORT_BATCH_SIZE`, `PACA_AUDIT_EXPORT_POLL_SECONDS`.

The exporter is at-least-once. Each event has a deterministic object key and canonical JSON SHA-256 digest. If the process stops after the S3 write but before the local delivery checkpoint, the next run validates the existing object's checksum, COMPLIANCE lock mode and retention before recording delivery. It does not delete or update source audit rows and it does not advance a numeric high-water cursor.

The AWS bucket, KMS key, account boundary, IAM policy, retention period, lifecycle rules and monitoring must be created and administered outside this repository. The exporter role must not be allowed to delete S3 objects or versions, bypass Object Lock retention, alter bucket policy, or administer the KMS key. The identity used by the exporter needs the S3 permissions required to verify bucket Lock/versioning, read object retention, put retained objects, and use the configured KMS key. Because object HEAD requests enable SHA-256 checksum retrieval, the KMS identity and key policy must also allow the required `kms:Decrypt` and `kms:GenerateDataKey` operations. This code does not create the customer's AWS resources, and a CI mock-S3 test does not prove that a live external bucket is independently controlled or compliant.

## Remote PostgreSQL with a private CA

For a remote PostgreSQL endpoint whose certificate chain is anchored by a private CA, set
`PACA_DATABASE_SSLROOTCERT_PEM` to the **public root CA certificate** in PEM format.
The service writes it at startup to a mode-`0600` temporary file and adds that path as
libpq's `sslrootcert` connection parameter. The original database URL must still use
`sslmode=verify-full`; this option only supplies the trust anchor and does not weaken
hostname or certificate verification. Do not set this variable together with an
`sslrootcert` URL parameter. Never supply `root.key`, `server.key`, or a private key.

## Browser governance console

### Governance access and monitoring

After deploying the updated package, open the same-origin path /governance on the PACA host (for example, https://YOUR-PACA-HOST/governance). The page is a same-origin, no-store browser client for the existing governance APIs. It displays persisted tenant-scoped application inventory, risk records, read-only mitigation-task and evidence-review metadata, alert summaries, incident records, recent audit-event metadata and summary counts; JSON and CSV downloads use the authenticated report endpoint.

When `PACA_DASHBOARD_CLIENT_ID` and the required issuer and audience settings are configured, the console offers Auth0 Authorization Code sign-in with PKCE (S256). Register the exact HTTPS `/governance` callback on the API origin. Alternatively, paste a short-lived API access token from an approved client for `PACA_JWT_AUDIENCE`. Do not paste an ID token, long-lived credential, client secret or administrator credential. The token remains in page memory only and is cleared when the operator disconnects or closes/reloads the page. Do not enable browser extensions or third-party scripts that can read page state.

#### Authorization boundaries
- The console calls same-origin PACA endpoints. Interactive sign-in also contacts the configured identity provider. The access token stays in page memory.
- The dashboard snapshot is tenant-scoped by the authenticated API, uses a repeatable-read read-only snapshot, limits each category, and excludes raw audit payloads and sensitive risk/incident descriptions.
- The API enforces governance read roles (admin, security, auditor). Opening the HTML page does not grant access to data. A 401 means the access token is missing/invalid/expired or does not match the token contract; 403 means the caller lacks a governance read role.
- Authorized exercises can register and review synthetic applications, record risks, create mitigation tasks and submit evidence references. These writes persist. Use an isolated test tenant and independent reviewers. The API must check every operation even if a button is disabled.
- Enterprise policy authoring/activation/rollback, general-purpose data classification and loss prevention, department-level administration, continuous alert scheduling/notifications and automated alert-to-incident creation are not implemented by this console or implied by its summary tiles.

The console uses a per-response CSP nonce, no-store headers and DOM text insertion for untrusted values. It also supports explicit denial checks and advisory alert analysis. Only enable model analysis after reviewing the destination and permitted data.

#### Background monitoring

Set `PACA_INTERNAL_MONITOR_TENANT` to one tenant ID to enable the Linux API worker. An unset or empty value disables it. The worker evaluates five denials in a 300-second window and waits 60 seconds between cycles. Its file lock coordinates workers within one container. Closing the browser stops browser checks while the API worker continues. API downtime stops the worker. Multi-replica coordination, external paging and independent uptime checks require separate infrastructure.

