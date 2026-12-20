# PACA++ Architecture Simplification and Integration Assurance Plan

**Baseline:** `main` at `03229380b301880464895a0cfde6f22119fe7c4c` (20 December 2026 audit snapshot)

**Status:** Assessment and staged plan only. This document does not claim that refactoring, integration remediation, or deployment validation has been completed.

## 1. Objective

Reduce avoidable architectural and maintenance complexity without weakening PACA++'s authorization, tenant-isolation, execution, audit, or recovery guarantees.

The target is not the smallest dependency count. It is the smallest set of independently understandable and testable components required to enforce the documented security boundaries.

## 2. Baseline observations

The current production-service package already has distinct modules for authentication, configuration, resource context, OPA, database storage, adapters, data protection, evidence, telemetry, monitoring, and governance. This is a useful starting point; a wholesale rewrite or replacement of the core stack is not justified by the technology count alone.

The following files are unusually large and deserve focused responsibility and change-coupling reviews:

| File | Approximate size at baseline | Risk to investigate |
|---|---:|---|
| `paca_service/app.py` | 150,555 bytes | HTTP routing, request schemas, lifecycle and multiple governance domains may be coupled |
| `paca_service/store.py` | 113,730 bytes | Database access for several bounded domains may share one large implementation |
| `paca_service/config.py` | 28,562 bytes | Many optional modes and cross-setting invariants increase configuration-state space |
| `paca_service/schema.sql` | 85,131 bytes | Schema, grants and lifecycle evolution need explicit migration ownership and compatibility checks |
| `agent/langgraph_adapter.py` | 28,575 bytes | Agent lifecycle mediation and persistence integration need clearly separated interfaces |

Large files are not, by themselves, proof of defects. Before extracting code, map public symbols, imports, route ownership, transaction boundaries, fixtures and test dependencies. Avoid line-count-driven splitting.

The test suite also has large integration files (including service, OIDC and PostgreSQL tests). Their size may make failures harder to localize, but the existing tests protect important security invariants. Preserve coverage and fixtures while reorganizing tests.

## 3. Target component boundaries

### Mandatory enforcement core

1. **Identity boundary** — validate issuer, audience, signature, token use, expiry and trusted tenant/principal claims.
2. **Context and resource boundary** — resolve trusted resource and workload context; never trust caller-supplied ownership or classification as authority.
3. **Policy decision boundary** — call OPA, validate decision shape and expected policy revision, and fail closed on ambiguity or unavailability.
4. **Permit and execution boundary** — bind permits to principal, tenant, action, resource, arguments and policy revision; enforce expiry, replay/idempotency and explicit unknown outcomes.
5. **Persistence boundary** — enforce tenant-scoped access, signed context and least-privilege database roles.
6. **Effect boundary** — route only declared operations through configured adapters; document and constrain all alternate host/network/credential paths.

These boundaries must remain in the critical path. Do not make authorization, tenant isolation or effect mediation optional through a convenience configuration.

### Optional capabilities

Keep optional capabilities behind explicit interfaces and deployment flags:
- LangGraph/agent adapters.
- Audit export to external object storage.
- Governance and risk-management workflows.
- Data-protection transformations.
- Metrics and request correlation.
- Internal monitoring and analyst assistance.

Optional means not required to start the core gateway, not that a required security check can be disabled for a protected deployment. Each deployment profile must state which capabilities are enabled and which guarantees are consequently unavailable.

## 4. Recommended refactoring sequence

### Phase A — map before moving code

- Generate a symbol/import/dependency map for `app.py`, `store.py`, and `config.py`.
- Identify route groups, request/response models, database transaction ownership and shared fixtures.
- Record each module's public API and current import paths.
- Establish baseline test commands, durations, coverage and exact commit.
- Identify duplicated validation or policy logic before considering consolidation.

**Exit condition:** reviewed dependency map and baseline test evidence. No behavior changes.

### Phase B — reduce HTTP application coupling

- Keep `app.py` as a composition root: application construction, lifespan, middleware and router registration.
- Extract request/response models into domain-specific schema modules only where there is a stable ownership boundary.
- Extract route groups into routers (authorization/execution, AI application registry, governance/risk, evidence/audit, operations) without changing endpoint paths, dependencies, response codes or authorization order.
- Avoid circular imports and avoid making routers construct their own privileged database or policy clients.

**Exit condition:** route inventory unchanged; OpenAPI schema and authorization behavior regression tests pass.

### Phase C — modularize persistence conservatively

- First inventory every public `PostgresStore` method and map it to a domain, table set, role and transaction boundary.
- Separate repository/domain methods behind narrow interfaces only where transaction ownership remains explicit.
- Keep signed tenant-context installation, RLS behavior, permit claiming, idempotency and execution finalization in one clearly reviewed transaction boundary.
- Do not split a security-sensitive transaction across modules if that obscures atomicity.
- Keep administrator-only operations inaccessible to the runtime role.

**Exit condition:** existing PostgreSQL integration suite passes, plus explicit cross-tenant, principal-binding, RLS-context forgery, replay, concurrency, revocation and crash-recovery tests.

### Phase D — simplify configuration profiles

Define and validate a small set of explicit profiles, for example:
- local development;
- single-host prototype;
- remote/private OPA deployment;
- agent-enabled deployment;
- backup/export-enabled operations.

Do not create a combinatorial matrix of independent booleans where a profile can encode a safe, documented combination. Reject unsupported combinations at startup. Keep secrets outside source control and avoid logging values.

**Exit condition:** each supported profile has a positive startup test and negative tests for missing, conflicting and insecure settings. Existing deployed profile is not changed until its live settings are reconciled.

### Phase E — integration and adversarial verification

Run tests against the exact candidate commit and pinned images:
- real OIDC issuer/JWKS behavior and invalid-token matrix;
- actual OPA authentication, default-deny behavior and policy revision pinning;
- PostgreSQL least-privilege roles, RLS and tenant isolation;
- concurrent permit claim, replay, changed arguments, expiry and revocation;
- process crash before/after local commit and after remote effect;
- downstream timeout and unknown-outcome reconciliation;
- LangGraph checkpoint/restart and duplicate tool-call behavior;
- backup encryption, key/CA handling and isolated restore;
- host/network bypass tests from the actual deployment topology.

A CI pass is evidence for the tested scenarios only. It is not independent assurance or proof of universal non-bypass.

## 5. Dependency discipline

Do not remove dependencies solely to lower a count. For each direct dependency, record:
- exact runtime or development purpose;
- which component imports it;
- whether it is mandatory, optional or test-only;
- whether an existing dependency already provides the capability;
- security update and compatibility policy;
- whether it is present in the production image.

Specific review points:
- `opentelemetry-api` must not be described as a complete tracing implementation unless an SDK/exporter and instrumentation are configured.
- `prometheus-client` and the optional metrics endpoint do not provide alert routing or incident response.
- `dpop.py` is documented as a standalone utility, not an active incoming-request control; do not imply otherwise.
- Auth0 and Keycloak are identity-provider integrations/test environments, not necessarily simultaneous production services.
- Nginx and S3 export are optional deployment capabilities, not mandatory request-path components.

Do not replace OPA, PostgreSQL, OIDC, FastAPI or LangGraph without evidence that the replacement reduces risk and preserves tested security properties.

## 6. Non-negotiable invariants

Any refactor must preserve:
1. fail-closed behavior for unavailable, malformed or wrong-revision policy decisions;
2. verified issuer/audience/signature/token-use checks;
3. trusted server-side resource and tenant context;
4. database-enforced tenant isolation and least privilege;
5. permit binding to principal, tenant, action, resource, arguments and policy revision;
6. replay/idempotency and concurrency guarantees within the documented boundary;
7. explicit unknown outcomes for uncertain remote effects;
8. no claim of exactly-once remote execution without downstream guarantees;
9. audit integrity claims limited to the actual trust boundary;
10. no direct resource bypass outside the gateway in accepted deployments.

## 7. Change-control rules

- Work on a feature branch; never refactor directly on `main`.
- Make one bounded change per pull request.
- Keep security behavior changes separate from file moves or formatting.
- Do not combine this work with the outstanding backup namespace PR.
- Require all applicable CI checks on the exact PR head.
- Require independent human review for security-sensitive changes where repository governance permits.
- Do not deploy refactoring candidates to Railway until CI, staged integration tests and rollback procedures pass.
- If behavior equivalence cannot be demonstrated, do not merge.

## 8. Explicit non-goals

This plan does not:
- remove technologies for cosmetic reasons;
- replace the authorization architecture;
- weaken RLS, token validation, policy checks or negative tests;
- claim complete prompt-injection, DLP or host-level protection;
- claim independent security certification;
- change production Railway configuration;
- claim a successful refactor before code changes and tests exist.

## 9. Acceptance definition

The simplification effort is complete only when:
- each core component has one clear responsibility and documented interface;
- optional capabilities cannot silently bypass the mandatory enforcement path;
- supported deployment profiles are explicit and tested;
- no security invariant is weakened;
- the exact candidate revision passes the full required CI and integration suite;
- host-level and deployment-specific tests provide evidence for the intended threat model;
- a reviewer can trace a protected request from identity through policy, permit, persistence and effect without ambiguous ownership.

**Current status: Phase A planning baseline documented; implementation and all later phases remain open.**


## 10. Engineering decision rule: simplify the system, not its appearance

The governing objective is:

> The objective is not a smaller-looking repository. It is a simpler system with fewer hidden dependencies, fewer failure paths and stronger, demonstrable security boundaries.

Every proposed simplification must answer four questions:

1. **What coupling or failure path is removed?** Identify the exact dependency edge, duplicated authority, implicit configuration, shared mutable state, hidden credential, asynchronous hand-off or alternate execution path.
2. **What replaces it?** Name the explicit interface, owner, trust boundary, timeout/retry semantics, identity, and failure behavior.
3. **Which security properties must remain invariant?** State the authorization, tenant isolation, permit, audit, data-protection, execution and recovery guarantees that must not change.
4. **What evidence proves the result is safer and simpler?** Supply before/after dependency maps, exact test results, adversarial negative tests, failure-injection results and deployment evidence for the relevant threat model.

A change that only moves code, reduces line counts, removes a library, hides an exception or reduces visible services without answering these questions is not an architectural simplification.

## 11. Complexity accounting

Use a lightweight architecture ledger before and after each material change. Count and describe meaningful system relationships rather than rewarding a low component count.

For each component or external dependency, record:

- **Execution role:** request-path critical, asynchronous/operational, optional capability, development/test-only.
- **Dependency edges:** callers, callees, data stores, queues, network services, callbacks and lifecycle hooks.
- **Authority:** which component authenticates, authorizes, supplies trusted context, issues permits, persists state or executes effects.
- **Credentials:** credential purpose, owning service, scope, audience, storage location, rotation/revocation path and which processes can read it.
- **Configuration:** required settings, defaults, cross-setting constraints, profile applicability and behavior when a setting is absent or contradictory.
- **Failure semantics:** timeout, retry budget, cancellation, fallback, fail-closed/fail-open behavior, idempotency and whether an outcome can become unknown.
- **Observability and recovery:** correlation/evidence produced, alert path, restart behavior, reconciliation and restore dependencies.
- **Verification:** tests that prove the intended contract and tests that attempt to violate it.

Classify dependency edges as control-flow, data-flow, trust/identity, credential, configuration, temporal/asynchronous, network or operational. Make implicit edges explicit before removing or consolidating components.

Track, when measurable:
- number of independently deployed runtime components in the protected path;
- number of cross-service calls and trust transitions per protected operation;
- number of credentials and processes that can access each credential class;
- number of independent configuration switches and unsupported combinations;
- number of alternate paths to protected data or external effects;
- number of failure states with ambiguous or untested handling;
- import cycles and cross-domain dependencies;
- duplicated policy, identity or tenant-context decisions.

These are diagnostic measures, not targets to minimize blindly. A deliberate extra control may increase component count while reducing privilege or blast radius. An opaque monolith may decrease visible calls while increasing internal coupling and common-mode failure.

## 12. PACA++ simplification rules

### 12.1 One authority per security decision

- Identity verification has one documented trust source and validation contract.
- Trusted tenant, principal, workload and resource context is derived from authenticated/server-side sources, not caller-controlled fields.
- OPA remains the policy decision point (PDP); the PACA++ gateway remains the policy enforcement point (PEP). Do not duplicate policy interpretation in routes, adapters or database helpers.
- Permit issuance and claim are bound to the same explicit principal, tenant, action, resource, arguments, context and policy revision.
- PostgreSQL roles/RLS remain an independent persistence boundary; application filters do not replace database enforcement.
- Protected external effects must pass through declared adapters. The accepted deployment threat model must constrain alternate host, network and credential paths.

### 12.2 Explicit dependencies, not hidden convenience

- Pass shared services to routers/adapters through explicit constructors or typed dependency containers.
- Avoid module-level mutable clients, implicit singleton creation, hidden environment lookups after startup and route-specific privileged client construction.
- Keep secrets scoped to the process/service that requires them. A process must not receive backup, migration, identity-provider or downstream API credentials merely because those credentials are available in a shared deployment template.
- Avoid duplicated policy/configuration caches unless ownership, invalidation, revision binding and stale behavior are explicit.
- Avoid configuration booleans that silently disable mandatory enforcement in protected profiles.

### 12.3 Make failure behavior part of the interface

For each network/database/adapter boundary, document and test:
- connect/read/write timeout and an overall operation deadline;
- retryability and bounded retry policy (never blindly retry non-idempotent external effects);
- cancellation and shutdown behavior;
- default-deny behavior when identity or policy dependencies are unavailable or stale;
- idempotency and replay handling;
- explicit `unknown` outcome and reconciliation when a remote effect may have happened;
- observable reason codes without secrets or sensitive payloads.

Do not add retries, caches, fail-open fallbacks or circuit breakers as generic reliability improvements. They can weaken revocation, amplify load, or duplicate side effects unless designed for the specific operation.

### 12.4 Remove paths, not evidence

When retiring a dependency or execution path:
- prove no supported profile, migration, restore process, scheduled job or operator workflow still needs it;
- identify existing persisted data and backward-compatibility requirements;
- preserve audit and backup evidence;
- stage removal with an explicit rollback/recovery plan;
- verify that the removed path cannot still be reached through an alternate route, credential or network identity.

## 13. Required before/after evidence for a simplification PR

Each PR that claims to simplify architecture must include:

1. **Before/after dependency graph:** changed nodes and edges, owners and trust transitions.
2. **Security-boundary table:** identity, context, PDP/PEP, permit, database and effect boundaries; who enforces each one and how it is tested.
3. **Failure-path table:** dependency failure, injected condition, expected safe behavior, observed result, telemetry and recovery.
4. **Configuration diff:** supported variables/profiles, secret ownership, rejected combinations and compatibility impact.
5. **Behavior equivalence:** route/OpenAPI contract, response/error semantics, authorization order and audit event compatibility for affected flows.
6. **Security regression evidence:** cross-tenant access, forged context, invalid/revoked identity, stale policy, replay, concurrency, permission and bypass-negative tests as relevant.
7. **Operational evidence:** exact commit and image digest, startup/health checks, rollback/recovery path and environment-specific smoke test when deployment is affected.

CI success is limited to the checks and scenarios it actually runs. It does not by itself prove a smaller failure surface, a live service configuration, host-level non-bypass or independent security assurance.

## 14. No-go conditions

Do not merge a purported simplification when any of the following is true:

- A dependency, credential, trust relationship or fallback is still implicit or ownerless.
- The change creates another authority for identity, tenant context or policy interpretation.
- A protected effect can bypass the enforcement gateway in the accepted deployment.
- An unknown remote outcome is collapsed into success or failure without evidence.
- Retry/caching changes permit replay, stale authorization or duplicate effects.
- Database role/RLS protections or transaction atomicity are weakened or untested.
- Required audit, recovery or backup evidence is deleted, rewritten or made inaccessible.
- The exact PR head lacks applicable CI, security regression coverage or required review.
- The simplification benefit is asserted only from fewer files, lines, packages or services.

**Decision standard:** prefer the design with fewer implicit relationships, fewer privileged paths, clearer ownership and better tested failure semantics—even when it has the same or a greater number of source files or runtime components.
