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
