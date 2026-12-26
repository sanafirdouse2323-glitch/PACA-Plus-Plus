# PACA++ Architecture Simplification — Phase A Inventory

**Audited baseline:** `main` at `03229380b301880464895a0cfde6f22119fe7c4c`  
**Scope:** Static source inventory only. No runtime behavior, tests, Railway state, or production configuration were changed by this assessment.  
**Purpose:** Establish evidence for bounded refactoring. This is not a security certification or proof of runtime behavior.

## 1. Evidence collected

The following files were fetched from the exact `main` baseline and inspected:

- `production_service/paca_service/app.py` — 150,555 bytes, 3,425 lines.
- `production_service/paca_service/store.py` — 113,730 bytes, 2,423 lines.
- `production_service/paca_service/config.py` — 28,562 bytes, 626 lines.

The counts below are source-level inventories, not measured runtime complexity or defect counts.

## 2. HTTP application inventory

### 2.1 Structure

`app.py` contains:

- 27 Pydantic request/model classes (including request-field base classes and specialized request models).
- 57 HTTP route decorators.
- A single `create_app(...)` factory that constructs shared services and defines many request helpers and endpoint handlers as nested functions.
- Middleware and router composition for the request boundary, observability, demo console and governance console.
- Authentication dependency, governance-role checks, request-ID access, context construction, policy evaluation and audit error handling.
- Response serialization and CSV/report helpers.

This is more than a composition root. The nested-handler structure means routes share dependencies through lexical closure. A router extraction must make those dependencies explicit without changing their authorization order or error handling.

### 2.2 Route ownership inventory

| Domain | Route count | Existing route family |
|---|---:|---|
| Operations/readiness | 4 | `/metrics`, `/healthz`, `/readyz`, `/readyz/enforcement` |
| AI application registry | 5 | `/v1/applications...` |
| Enterprise policy lifecycle and assignments | 12 | `/v1/policies...` |
| Tenant directory | 3 | `/v1/directory...` |
| Security incidents | 6 | `/v1/incidents...` |
| Governance dashboard/report | 2 | `/v1/governance...` |
| Audit event listing | 1 | `/v1/events` |
| Security alerts | 6 | `/v1/alerts...` |
| AI risk, mitigations and evidence | 15 | `/v1/risks...` |
| Authorization | 1 | `/v1/authorizations` |
| Execution | 2 | `/v1/executions...` |
| **Total** | **57** | |

Two evidence-artifact routes use dynamically constructed decorator arguments, so they are included in the risk/evidence family even though their path strings are not visible in the simple literal-path inventory.

### 2.3 Recommended extraction order

Do not move the authorization and execution handlers first. Begin with lower-coupling domain groups, after a contract snapshot:

1. Extract Pydantic models and serializers by domain, preserving import compatibility where tests or downstream code rely on current symbols.
2. Extract risk/evidence and incident/alert route groups behind router factories that receive explicit dependencies.
3. Extract application registry, policy and directory routes.
4. Keep readiness/metrics/lifespan and shared security dependencies in the composition layer.
5. Extract authorization and execution last, after a dedicated review of permit issuance, policy revision, revocation, idempotency, unknown outcomes and effect mediation.

This is a proposed sequence, not completed implementation.

## 3. Shared dependency and lifecycle boundary

The inspected `create_app` factory currently:

- Creates or accepts a `SecurityAnalyst` and creates an `EvidenceVault`.
- Creates the authorization context provider when one is not supplied.
- Rejects custom context providers that would bypass enabled AI-application-registry or enterprise-policy enforcement.
- Opens and pings the store during application lifespan.
- Runs stale-execution monitoring inside the application lifespan.
- Closes the adapter router, OPA client and store during shutdown.
- Installs request-boundary and request-observability middleware.
- Builds the bearer-token authentication dependency and governance-role checks.

These behaviors should remain centralized or be passed as explicit, typed dependencies. Router modules must not instantiate their own privileged store, OPA client, authenticator or adapter router.

## 4. Persistence inventory and transaction risks

### 4.1 Current organization

`PostgresStore` owns a broad set of database operations:

- Store lifecycle and signed tenant-context installation.
- Resource and AI-application lookup/registration/review.
- Tenant directory and policy assignment/version lifecycle.
- Risk, mitigation and evidence records and evidence blobs.
- Audit event listing and recording.
- Security alert and incident lifecycle.
- Governance snapshots.
- Permit issue/read/revoke.
- Execution claim, completion and status.

This is a wide persistence façade. Its size alone does not prove that it should be split into multiple independently pooled stores.

### 4.2 Security-sensitive transaction boundary

The inspected permit/execution methods use explicit PostgreSQL transactions and call the signed tenant-context installer within those transactions.

In particular, `claim_execution` performs several security-relevant operations in one transaction, including workload approval checks, active enterprise-policy consistency checks, idempotency lookup/locking, permit locking and validation, resource locking and context-digest validation, execution insertion, permit state transition and audit insertion.

**Do not split this sequence into separate transactions or services as a file-organization exercise.** Any future extraction must preserve transaction ownership, lock ordering, rollback semantics and database role/RLS behavior. The database functions and grants must be reviewed alongside Python changes.

The helper `_audit` writes using the caller's existing connection; the public `record_audit` method opens its own transaction. Keep this distinction explicit when introducing repository interfaces.

### 4.3 Safe persistence refactor prerequisite

Before moving methods, produce a method-to-domain matrix containing:

- method name and callers;
- tables and database functions touched;
- database role and tenant context required;
- transaction and lock boundaries;
- audit events written in the same transaction;
- exception/result semantics;
- integration tests covering positive and negative behavior.

No persistence extraction should begin until that matrix and its reviewers agree on ownership.

## 5. Configuration inventory

`Settings` is a single frozen dataclass loaded through `Settings.from_env`. It includes configuration for:

- PostgreSQL connection and signed tenant-context key;
- OPA endpoint, policy decision path, timeout and expected revision;
- JWT issuer, audience, JWKS and token-use/claim handling;
- permit TTL and execution timeout;
- external API routes and bearer/OAuth credentials;
- database and OPA trust material;
- demo console;
- optional security analyst;
- evidence encryption key and key identifier;
- AI application registry and enterprise policy enforcement;
- metrics and metrics authentication.

The class intentionally marks sensitive fields with `repr=False`. Preserve that property and verify that validation errors, logs and diagnostics never reveal secret values.

The current configuration is not yet proven to have a safe, small profile matrix. Before introducing profiles, capture the actual deployment environment's variable *names* and non-secret settings, identify all supported combinations, and add positive and negative startup tests. Do not infer Railway's live settings from repository defaults.

## 6. Refactoring decisions supported by this inventory

### Supported

- `app.py` is the clearest first implementation target because it has a large set of domain routes nested in one factory.
- Domain routers can be introduced incrementally, with explicit dependency objects and endpoint-contract tests.
- Request schemas and serializers are separable candidates where they have stable domain ownership.
- The broad store façade merits a method/caller/table/transaction map before any extraction.
- Configuration profiles merit analysis, but only after the deployed configuration is known and test coverage exists.

### Not supported

- Replacing OPA, PostgreSQL, FastAPI, OIDC or LangGraph merely to reduce dependency count.
- Splitting permit claim or execution finalization across transactions.
- Moving privileged client construction into router modules.
- Changing endpoint paths, response codes, auth dependencies, policy ordering or audit semantics as part of a file move.
- Removing settings or optional capabilities before importer, deployment and test usage is established.
- Claiming that the application is production-ready, non-bypassable or independently assured based on this static inventory.

## 7. Phase A status

| Item | Status |
|---|---|
| Exact baseline and source files identified | Complete |
| app.py classes, route families and factory structure inventoried | Complete |
| store.py major method domains and execution transaction boundary inspected | Partial — full caller/table/role matrix remains open |
| config.py settings surface inventoried | Partial — full environment-variable/profile matrix remains open |
| Baseline test commands, coverage and durations recorded | Open |
| OpenAPI and route-contract snapshot captured | Open |
| Reviewer-approved dependency/transaction map | Open |

**Phase A is partially complete, not passed.** Static source inspection is not a substitute for running the test suite or reviewing live deployment state. The next safe implementation step is a separate, narrow PR extracting one low-coupling domain router while retaining existing route contracts and shared security dependencies.


## 8. Protected-operation dependency path — source-verified

The following is the source-level request path observed in `app.py`, `auth.py`, `context.py`, `opa.py`, `store.py`, `service_tokens.py`, `adapter_router.py` and `adapter_base.py`. It is a code inspection, not a runtime trace.

### 8.1 Identity and trusted context

1. FastAPI's bearer dependency calls `JWTAuthenticator.authenticate`.
2. The authenticator retrieves a signing key through the configured JWKS client and pins JWT verification to RS256, configured issuer and audience, and required `sub`, `exp`, `iat`, `iss` and `aud` claims. It checks the configured access-token-use claim and validates tenant/principal-related claims before constructing `Principal`.
3. The JWKS client is configured with a 300-second key-set cache, 30-second cooldown and configured timeout. A JWKS connection failure is represented as identity-provider unavailability; invalid tokens are rejected.
4. `AuthorizationContextProvider` derives workload identity from the verified token's workload claim or subject, then retrieves workload approval, active enterprise policy and resource facts from the store as configured.
5. `PostgresStore` installs a short-lived signed tenant context inside each database transaction. The database-side context verifier and RLS/privilege configuration remain separate enforcement layers that must be tested with the actual runtime roles.

### 8.2 Policy and permit issuance

1. The authorization route builds trusted context.
2. Configured input data-protection inspection may block or transform the input.
3. The gateway sends the resulting context to OPA. OPA is the PDP; the gateway is the PEP.
4. The OPA client disables redirects and environment-proxy inheritance, bounds response size, requires a boolean decision, and rejects undefined/malformed responses or a missing/mismatched policy revision. Its HTTP request uses the configured timeout. Remote OPA requires the configured trust/credential arrangement.
5. On allow, `issue_permit` persists a permit bound to tenant, principal, action, resource, argument digest, context digest and policy revision. Permit insertion and its permit-issued audit event occur in one database transaction.

### 8.3 Execution and external effect

The execution route deliberately performs fresh checks; it is not simply a replay of the authorization response:

1. Load the permit for the authenticated tenant/principal and compare action, resource and argument digest.
2. Rebuild current trusted context, including current workload approval and policy assignment where configured.
3. Re-run input data-protection inspection and compare the current context digest with the permit.
4. Re-evaluate OPA and compare the current policy revision with the permit's revision.
5. Select exactly one adapter. No matching adapter is rejected; multiple matching adapters are treated as ambiguous configuration.
6. Call `claim_execution`. In one PostgreSQL transaction the store installs signed tenant context, checks workload and active-policy state, locks the idempotency key and permit, validates permit/context/resource bindings, inserts the execution claim, changes permit state and writes the execution-started audit event.
7. Execute the external effect outside that database transaction. This is important: PostgreSQL cannot make an arbitrary remote API/file/tool effect atomic with the local transaction.
8. Where enterprise policy applies, re-read the active policy and inspect the output before returning it.
9. Persist the terminal result and audit state. If the external effect or durable finalization may have happened but cannot be proved, return an explicit `unknown` outcome and mark retry unsafe.

### 8.4 What must not be removed as “complexity”

The following are intentional security boundaries or consistency controls and should not be collapsed without a stronger equivalent:

- revalidation of workload, resource context and policy at execution time;
- binding permits to the principal, tenant, action, resource, arguments, context and policy revision;
- atomic database claim/locking/idempotency before external dispatch;
- a distinct remote-effect boundary outside the local database transaction;
- explicit unknown outcomes after uncertain effects or failed finalization;
- output-policy re-check after the effect, where enterprise policy applies;
- one-and-only-one adapter selection.

Removing a repeated database lookup or policy call may improve latency, but it can also create a stale-authorization window. Any proposed cache or combined query must define freshness, invalidation, lock ordering and revocation race semantics and pass race-oriented tests.

## 9. Additional dependencies and failure semantics observed

| Boundary | Source-observed behavior | Simplification constraint |
|---|---|---|
| OIDC/JWKS | RS256 and issuer/audience/claim validation; JWKS caching and cooldown; configured timeout | Do not invent a second token validator or assume instantaneous JWKS key/revocation propagation. Test key rotation, cache expiry and issuer outage. |
| OPA | Bounded HTTP response; no redirects/environment proxy inheritance; strict decision shape and expected revision; unavailable/malformed decisions raise a fail-closed error | Do not add fail-open fallback or a second policy interpreter. A cache must be revision-bound and revocation-safe. |
| OPA OAuth token provider | Thread-safe client-credentials cache; bounded token response; redirects disabled; still-valid token may be used after proactive refresh fails; expired token fails closed | Treat token issuer, cache timing, credential scope and expiry as explicit dependencies; test refresh failure both before and after expiry. |
| Adapter router | Selects exactly one supporting adapter; zero is not-found and multiple matches are ambiguous configuration | Do not use first-match or silent fallback dispatch. |
| Internal monitor | Started only when `PACA_INTERNAL_MONITOR_TENANT` is set; uses a Linux `fcntl` lock on the module file and runs a periodic worker in the application process | The source describes a single-Linux-container monitor. Verify the actual replica/process topology; this lock is not evidence of distributed leader election across independent containers. |
| External effect | Runs after the local execution claim and may outlive the request/transaction | Preserve no-automatic-retry semantics for uncertain effects and provide explicit reconciliation. |

The monitor's lock and the JWKS/OAuth caches are examples of dependencies that are easy to miss when reading only route files. They are not automatically defects; their deployment assumptions and lifecycle need explicit ownership and tests.

## 10. Architecture decision from this evidence

**Do not simplify the protected-operation pipeline by removing checks or fusing authorization and execution.** The current design intentionally makes authorization and execution separate phases, re-checks current state before dispatch, commits an idempotent local claim, then performs the external effect and records a terminal or unknown outcome.

The safest initial code-level simplification is therefore structural and contract-preserving:

- keep the enforcement sequence as one documented, testable orchestration contract;
- make dependencies explicit when extracting routers or service functions;
- keep identity, OPA, store and adapter lifecycles in one application composition layer;
- extract lower-coupling governance/risk HTTP route groups only after OpenAPI and authorization-order baselines exist;
- do not create additional service processes, network hops, caches or credential copies just to make modules look cleaner.

**Current limitation:** the repository source inventory does not prove which credentials, replicas, environment variables, database grants, OPA revision or adapter endpoints are actually active in Railway. Those require environment-specific runtime inspection and tests.


## 11. Configuration ownership and hidden environment dependencies

### 11.1 Settings-managed configuration

`Settings.from_env` is the primary validated configuration boundary. Its required startup inputs are:

- `PACA_DATABASE_URL`
- `PACA_TENANT_CONTEXT_HMAC_KEY`
- `PACA_OPA_URL`
- `PACA_JWT_ISSUER`
- `PACA_JWT_AUDIENCE`
- `PACA_JWT_JWKS_URL`
- `PACA_EXPECTED_POLICY_REVISION`

The code also supports these groups:

| Capability | Settings | Important constraints/defaults |
|---|---|---|
| PostgreSQL | database URL, optional root CA PEM, tenant-context HMAC key and key ID | Remote DB URLs require `sslmode=verify-full`; HMAC key must be 32 bytes; key ID defaults to `v1`. |
| OPA | URL, decision path, expected revision, timeout, TLS CA and static bearer or OAuth client credentials | Static bearer and OAuth are mutually exclusive; remote OPA must be authenticated; remote OAuth requires a resource or audience indicator; private Railway OPA has an exact hostname/port exception. |
| OIDC/JWKS | issuer, audience, JWKS URL, token-use claim/value, claim namespace and timeout | Issuer/JWKS URLs are HTTPS; token-use defaults to `token_use=access`; issuer, audience and JWKS URL are required. |
| Permit/execution | permit TTL and execution timeout | Defaults: 30-second permit TTL and 10-second execution timeout, subject to configured limits. |
| Downstream API adapter | route-map JSON, base URL, static bearer or OAuth credentials | Base URL and service credential are required when remote routes are configured; OPA and API credentials/targets are explicitly checked for reuse. |
| Optional enforcement features | AI registry and enterprise-policy enforcement | Both default to false; enterprise-policy enforcement requires registry enforcement. |
| Optional UI/operations | demo console, metrics enablement/token | Metrics require a separate sufficiently long bearer token and reject reuse of protected PACA credentials. |
| Optional security analyst | endpoint, model, API key and timeout | Endpoint and model must be configured together; key requires the endpoint/model pair. |
| Optional evidence encryption | 32-byte hex encryption key and key ID | Key defaults to unset; the key ID defaults to `v1`. |
| Local file adapter | file root | Optional; the local Compose API service supplies `/var/lib/paca/files`. |

The checked-in `production_service/compose.yaml` requires additional orchestration inputs such as `PACA_API_ROUTES_JSON` even though `Settings.from_env` defaults it to an empty object. Distinguish code-required startup settings from Compose-template-required substitutions.

The checked-in Compose API service passes the runtime database URL, tenant HMAC key, OPA configuration/credentials, OIDC configuration, downstream API configuration, optional registry/policy flags, demo console, security analyst, metrics and file-root settings. The checked-in Compose file does not pass the optional evidence-encryption key variables, so that sample profile does not demonstrate an enabled encrypted evidence-artifact path. This observation applies to the checked-in Compose file, not to an uninspected Railway environment.

### 11.2 Runtime environment reads outside `Settings`

A source search found additional production-service environment reads that are not fields in `Settings`:

| Variable | Reader | Read timing / behavior | Architectural concern |
|---|---|---|---|
| `PACA_SUBJECT_CUTOFFS_JSON` | `bootstrap.py` | Read while constructing `JWTAuthenticator` at process startup | Security-critical identity/suspension input bypasses the primary Settings object. |
| `PACA_INTERNAL_MONITOR_TENANT` | `monitor.py` | Read when application lifespan enters the internal monitor | Enables a tenant-scoped worker independently of Settings; deployment assumption is one Linux container/replica. |
| `PACA_COMPONENT_INVENTORY` | `inventory.py` | Read by an `lru_cache(maxsize=1)` loader | Deployment-owned enforcement data is cached at process scope and has no normal per-request refresh path. |
| `PACA_DASHBOARD_CLIENT_ID` | `governance_console.py` | Read while router is constructed | UI authentication configuration is separate from validated Settings, although issuer/audience are passed in. |
| `PROMETHEUS_MULTIPROC_DIR` | `metrics.py` | Checked when metrics are rendered | Runtime mode depends directly on process environment; Dockerfile/Compose set the directory. |
| `PACA_ADMIN_DATABASE_URL` | `paca_provision.py` | Read by a provisioning utility, not the API bootstrap | Privileged maintenance identity must remain separate from the runtime API identity. |

Other non-Settings variables such as `PORT`, `LOG_LEVEL`, AWS region and test-only database URLs belong to process, exporter, provisioning or CI entry points; do not automatically fold them into the API runtime Settings.

**Finding:** The API has one primary validated Settings object, but several security- or behavior-relevant values are read directly from `os.environ`/ `os.getenv` in other modules. This is a genuine hidden-configuration surface. It is not a reason to merge every process variable into one giant dataclass. The safer target is explicit ownership: API startup settings, optional feature configuration, deployment-owned inventory, UI configuration, metrics process configuration and privileged maintenance configuration must each have a named owner, validation point and reload/restart contract.

**Recommended follow-up:** create a complete variable-to-reader-to-deployment-source matrix (including the live environment only when it can be inspected), then decide which API runtime values should be passed explicitly at startup. Do not silently change existing variable names or default behavior during a refactor.

## 12. PostgreSQL store and privilege map — initial static inventory

The inspected `PostgresStore` class has 71 methods including initialization, lifecycle, tenant-context setup and private serialization/audit helpers. The façade covers these distinct domains:

| Domain | Methods / representative operations | Tables or database functions observed | Write boundary |
|---|---|---|---|
| Tenant/resource and workload context | resource fetch; workload application fetch | `protected_resources`, `ai_applications`; signed tenant-context functions | Direct tenant-scoped reads. |
| AI application registry | register, read/list, reviews | `ai_applications`, `ai_application_reviews`; `paca_register_ai_application`, `paca_review_ai_application`, `paca_lock_ai_application_for_execution` | Lifecycle writes through database functions; selected reads direct. |
| Tenant directory | upsert/list/settings/enforcement | `ai_tenant_directory_members`, `ai_tenant_directory_settings`; `paca_upsert_ai_tenant_directory_member`, `paca_set_ai_tenant_directory_enforcement` | Mutations through database functions; reads direct. |
| Enterprise policies | policy, version and assignment create/review/activate/deactivate/read/history | `ai_application_policies`, `ai_application_policy_versions`, `ai_application_policy_history`, `ai_policy_scope_assignments`; corresponding `paca_*` lifecycle functions and policy-lock function | Lifecycle transitions through database functions; selected reads direct. |
| AI risks | create/read/list/update/history | `ai_risks`, `ai_risk_history`; `paca_create_ai_risk`, `paca_update_ai_risk` | Mutations through database functions; reads direct. |
| Risk mitigations/evidence | task create/update/history; evidence submit/verify; encrypted artifact store/read | `ai_risk_mitigations`, history/evidence/blob tables; `paca_create/update_ai_risk_mitigation`, evidence submit/verify/store functions | Mutations through database functions; selected reads direct. |
| Alerts/incidents | evaluate/read/update alerts; create/read/update/contain incidents | alert and incident tables/history; `paca_evaluate_security_alerts`, update/create/contain functions | Lifecycle mutations through database functions; selected reads direct. |
| Audit/governance | event list/by-ID; audit helper; governance snapshot | `audit_events` and multiple domain tables | Audit insert participates in the caller's transaction when `_audit(conn, ...)` is used; standalone `record_audit` opens its own transaction. |
| Permit/execution | issue/read/revoke permit; claim/finish/read execution | `authz_permits`, `authz_executions`, `audit_events`; lock functions for workload, active policy and resource | Critical permit/execution state transitions use explicit PostgreSQL transactions and row locks. |

### 12.1 Runtime database role boundary in checked-in grants

The checked-in `runtime_grants.sql` explicitly revokes broad access from `PUBLIC` and `paca_runtime`, then grants the runtime role selected capabilities. Examples include:

- Direct `SELECT` on `protected_resources`.
- `SELECT` on `authz_permits` and `authz_executions`; column-scoped `INSERT` grants allow the initial permit and execution claim fields only.
- No direct runtime `UPDATE` privilege on either authorization table. A signed-context `SECURITY DEFINER` function provides the narrow permit row lock required for claim serialization; permit transitions go through a separate signed-context function, and execution finalisation goes through an atomic `SECURITY DEFINER` function.
- Database triggers reject invalid permit/execution state transitions, changes to immutable request/identity bindings, inconsistent permit/execution terminal states, and malformed terminal results.
- `SELECT/INSERT` on `audit_events`.
- Selected `SELECT` rights on registry, risk, policy, alert, incident, directory and evidence tables.
- Explicit `EXECUTE` grants for the intended `paca_*` functions that mediate domain state transitions and lock protected records.
- The tenant-context key table and verifier internals in `paca_private` are not directly accessible to `paca_runtime`; the signed-context functions are the boundary.

This source-level grant design means a Python repository extraction cannot be judged only by which table a method names. Reviewers must also know whether a call is a direct runtime-role operation, a SECURITY DEFINER function, or an administrator-only operation, and must inspect function ownership, fixed `search_path`, row-level policies and the live role grants.

### 12.2 Transaction hot spots

Static method inspection found:

- `claim_execution` performs 11 SQL execute calls inside one explicit transaction. Its work includes workload/active-policy/resource locking, idempotency and permit checks, context-digest validation, execution insertion, permit transition and audit insertion.
- `get_governance_snapshot` performs 21 SQL execute calls across the governance domains within one transaction. Its consistency/isolation contract should be documented before extracting reporting queries.
- `finish_execution` updates execution and permit state and records the completion audit event in one transaction.
- `issue_permit` inserts the permit and audit event in one transaction.
- `_audit` uses the caller's connection; `record_audit` creates its own transaction. These are intentionally different transaction contracts.

**Decision:** Do not split the store by table name or move methods into new pools/services yet. First complete the method-to-caller-to-table-to-function-to-role matrix, review every referenced SQL function (including owner and `search_path`), and identify the exact atomicity/locking contracts. Keep the execution transaction as one boundary unless a rigorously tested equivalent is demonstrated.

**Evidence limitation:** this section describes checked-in Python and SQL source only. It does not establish that the live Railway database has these exact grants, owners, RLS policies, schema revisions or role memberships. Live database catalog inspection and negative tests using the actual runtime identity remain open.

## 13. Updated Phase A status

| Item | Status |
|---|---|
| Exact baseline and source files identified | Complete |
| app.py classes, route families and factory structure inventoried | Complete |
| Protected-operation dependency path inspected | Complete (static source) |
| Direct environment reads outside Settings identified | Complete (static source search) |
| Settings/Compose configuration surfaces inventoried | Partial — live environment reconciliation open |
| PostgresStore methods and principal table/function groups inventoried | Partial — complete caller/role/function-owner/search_path matrix open |
| Route/OpenAPI contract snapshot captured | Open |
| Baseline test commands, coverage and durations recorded | Open |
| Reviewer-approved dependency/transaction map | Open |

**Phase A remains partial.** The next code-level step may proceed only on a separate bounded change after the API schema-boundary extraction passes its complete applicable CI. No persistence refactor is authorized by this inventory alone.


## 14. First router extraction candidate — tenant directory

The tenant-directory route group is the most suitable first router-extraction candidate identified so far. It is a small, cohesive domain with three routes and a bounded dependency surface. It is not the most security-critical part of the protected execution path.

### Current route responsibilities

| Route | Operation | Required behavior |
|---|---|---|
| `GET /v1/directory` | Read tenant member roster and enforcement settings | Governance read role; bounded list limit; tenant-scoped store reads; stable response envelope. |
| `PUT /v1/directory/members/{subject}` | Upsert a tenant directory member | Governance write role; subject validation; request correlation; stable 404/409/422/503 mappings; store audit event. |
| `PUT /v1/directory/enforcement` | Enable/disable directory enforcement | Governance write role; request correlation; preserve the store's validation/conflict semantics and audit event. |

### Current dependencies

The handlers depend on:

- the existing verified-principal FastAPI dependency (`current_principal`);
- the shared governance-role check (`require_governance_role`);
- the request-correlation helper (`request_id`);
- the existing store's three directory operations;
- Pydantic request models now owned by `schemas.py`;
- standard response serialization and error handling.

They do not directly construct or call OPA, identity-provider clients, database pools, execution adapters or external API clients.

The intended router factory should receive `store`, `current_principal`, `require_governance_role` and `request_id` explicitly. It must not instantiate clients, read environment variables or bypass the shared role/identity checks. This keeps the dependencies visible without creating a new service or additional network hop.

### Existing regression coverage

The existing production-service test `test_tenant_directory_routes_and_owner_assignment_validation` already exercises:

- denial of directory writes to a read-only auditor;
- registration and approval of an AI application before enabling the relevant workflow;
- member upsert for active and inactive subjects;
- tenant roster reads and initial enforcement state;
- enabling directory enforcement;
- denial of invalid owners in AI risk, mitigation and incident flows;
- acceptance of active owners;
- the directory member-upserted and enforcement-changed audit events.

The extraction must preserve this cross-domain behavior. Directory enforcement is not merely a console preference: it affects owner/assignee validation in risk, mitigation and incident workflows. Database-side enforcement and the existing runtime grants remain authoritative.

### Extraction acceptance gates

The next code PR may extract only this router after the request-schema boundary PR has a complete green CI result on its final head. That PR must:

1. move only the three directory route handlers into a new router module;
2. inject the four shared dependencies listed above;
3. preserve exact paths, methods, parameter names, request schemas, response schemas and status/error codes;
4. preserve role-check order, tenant scoping, request IDs and audit behavior;
5. keep store transactions, database functions, RLS and grants unchanged;
6. add an explicit route path/method contract assertion and retain all existing directory integration tests;
7. compare OpenAPI paths and operation IDs before/after for the affected routes;
8. run all production-service tests and required repository CI on the exact PR head.

No persistence extraction, SQL change, configuration change or production deployment belongs in that PR.

**Decision:** tenant directory is a candidate, not yet an implementation. Do not begin the extraction until the current schema-only PR passes. This sequencing separates one structural change from another and keeps failures attributable.
