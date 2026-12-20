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
