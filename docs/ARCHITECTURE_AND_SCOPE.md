# PACA++ architecture and scope contract

> **17 December 2026** — [Current verification record](ENTERPRISE_CONTROLS.md) supersedes older deployment snapshots. Release 658e20d demonstrated synthetic application registration, risk recording and populated recovery. Application approval remains pending.

> **16 December 2026 · Evidence baseline** — The production prototype at `4b9b2791a9f7b627cc4c975f36738885a5fe9d31` supersedes the deployment observations dated 15 December. The API and OPA were online. Backup and migration runner deployments succeeded. The latest migration preflight had writes disabled. Historical maintenance, failed OPA and pending patch references below describe earlier observations. See the [control matrix and verification record](ENTERPRISE_CONTROLS.md) for acceptance limits. Agent adapters remain optional.

This document is the repository-level source of truth for product positioning and implementation boundaries. Package-specific READMEs and threat models add detail; they must not be read as merging separate implementations.

## 1. Canonical seven-layer architecture

PACA++ has one authoritative protected-action enforcement path: the production FastAPI gateway. The seven layers describe responsibilities around that path; they are not seven separate authorization engines.

1. **Production gateway — enforcement authority.** `production_service/` is the policy-enforcement point (PEP). It authenticates requests, obtains trusted context, calls OPA and dispatches only configured protected effects.
2. **Identity — OIDC and trusted ownership.** The gateway validates configured RS256 access tokens and derives tenant/principal identity from verified issuer claims. Resource ownership and authorization attributes come from trusted server-side data, not model/request assertions.
3. **Policy — OPA/Rego.** OPA is the policy decision point (PDP). Decisions must be well-formed and carry the exact expected policy revision; undefined, unavailable and stale decisions fail closed.
4. **Execution — permits and recovery.** Short-lived permits bind the request, identity, trusted context and policy revision. PostgreSQL claims local idempotency/execution state; uncertain remote outcomes become `unknown` and require reconciliation.
5. **Agent integration — mediated protected tools.** The Python client and LangGraph adapter route declared protected operations through the gateway. A host must not expose a direct alternate route to the same protected effects. Host-specific authentication, ownership and bypass validation remain integration responsibilities.
6. **Evidence — tenant-scoped audit.** The service persists structured tenant-scoped audit events. An optional S3 Object Lock exporter supports independently administered retention, but the live bucket, IAM/KMS permissions, custody and retention policy require deployment validation.
7. **Operations — repeatable deployment and controls.** Dockerfiles, Compose, deployment runbooks, health/readiness checks and CI support controlled setup and validation. They do not replace ingress rate limits, production monitoring, enforced branch rules, live recovery drills or independent review.

**Historical 15 December 2026 Railway deployment reality (environment-specific, not a product guarantee; GitHub `main` reviewed at `56b8a19f2ae0e5ab131483c943520cdaabb74bac`):** the connected production project currently runs the API in `paca_service.maintenance` mode, so it is not serving protected actions. Its latest OPA deployment failed because the `opa` executable was not found. A 28-field Railway patch (`6367146b-1492-4438-bb30-4c919892c18d`) is staged, not live; it selects the authenticated OPA Dockerfile and certificate/key variables, but the candidate also requires `PACA_OPA_AUTH_CONFIG_JSON` and API-side OAuth client-credentials settings that are not present in the currently reported service variable-name lists. The earlier `opa` executable failure is consistent with the previous `/opa` image path being invoked as `opa` on PATH. The candidate entrypoint changes to an absolute binary path, but it is not verified until all required auth configuration is provisioned and startup, API-to-OPA TLS, token validation and policy decisions pass. PostgreSQL is online, but PITR and scheduled backups are off. The dashboard has seven panels but zero monitors/webhooks. See [the dated engineering security evidence record](SECURITY_AUDIT.md) and [the deployment guide](../production_service/DEPLOYMENT.md) for exact IDs and gates. Do not infer deployed controls from a staged configuration or passing CI.

The product vision also covers AI-system inventory, governance, data protection, risk, monitoring and incident response. The [Enterprise Prototype Scope and Completion Roadmap](ENTERPRISE_PROTOTYPE_ROADMAP.md) tracks these broader capabilities separately. A documented target is not evidence of implementation; use runtime code and exact-commit tests to establish status.

### Request-to-effect sequence

1. Validate the OIDC access token.
2. Resolve trusted tenant, principal, resource ownership and authorization facts.
3. Ask OPA to evaluate the requested action and current context.
4. Issue a short-lived permit bound to the request and policy revision.
5. Re-check the permit, request binding, trusted context and current policy before execution.
6. Atomically claim local execution/idempotency state and dispatch through one server-configured adapter.
7. Persist the result or mark it `unknown`, and persist the associated audit event.

The gateway is not an identity provider or a replacement for an organization's complete IAM lifecycle.

## 2. Product scope and implementation boundaries

### Enterprise AI Security — product direction

The intended product is broader than the currently implemented gateway. Beyond the existing inventory, approval workflow, risk register, alert/incident workflows and dashboard, the enterprise-policy candidate adds a partial per-application policy lifecycle (immutable versions, tests, independent review, activation/rollback and active-policy enforcement) and a bounded deterministic input/output data-protection layer. Those two additions remain partial: policy targeting is per application only, and DLP uses a limited regex/format detector set rather than comprehensive semantic or multimodal classification. Organization/user/department administration, policy inheritance, mitigation evidence, continuous monitoring, automated incident creation and the integrated three-application enterprise lifecycle remain target capabilities. The [enterprise prototype roadmap](ENTERPRISE_PROTOTYPE_ROADMAP.md) records their acceptance gates; source, runtime integration and reproducible tests—not documentation alone—determine implementation status.

### Policy-aware authorization — existing enforcement foundation

The current production service demonstrates a concrete gateway that centralizes policy decisions and guards configured protected effects across services and agent tools. This is the repository's existing enforcement core and the foundation to extend—not a claim that the complete enterprise governance product already exists.

### Database security — implemented capability, not a complete database security product

The production service applies PostgreSQL RLS to its tenant-bearing tables. Its database verifier validates a short-lived HMAC context bound to tenant, verified principal, backend PID and transaction ID. This prevents a party holding only the restricted runtime database credential from forging a different tenant context under the tested conditions.

The boundary does not protect against compromise of the API process/signing key, database owner/superuser, host, or database server. It is tenant-level isolation, not a replacement for OPA's principal/resource authorization. The separate prototype PostgreSQL store does not provide the same tenant-RLS guarantee.

### Enterprise access management — integration/application area

The production service validates tokens from one configured OIDC issuer/audience and uses trusted claims and resource facts for authorization. This supports an access-management use case, but does not implement a complete IAM suite. User lifecycle, provisioning/deprovisioning, directory administration, MFA/SSO user experience, access certification and enterprise-wide entitlement governance remain external responsibilities.

## 3. Implementation boundaries

| Component | Owns | Does not imply |
|---|---|---|
| `production_service/` | FastAPI gateway, RS256 access-token validation including access-only token-purpose claim, OPA decisions, PostgreSQL permits/executions, signed tenant context/RLS, configured adapters, and separate remote OPA/downstream credentials supplied as pre-provisioned bearer tokens or OAuth 2.0 client-credentials tokens | Features from the prototype, complete IAM, incoming DPoP enforcement in the FastAPI request path, full OpenTelemetry SDK/exporter and database span instrumentation, arbitrary agent-framework execution inside the service |
| `prototype/` | Python reference prototype, legacy in-memory example, separate OPA/OIDC hardening path, agent boundaries/reference runtime and prototype stores; hardening errors/helpers and SQLite permit persistence are separated into `hardening_core.py` and `sqlite_store.py`, with `hardening.py` retaining compatibility imports | Same schema, same identity model or same RLS guarantees as production_service |
| `compiler/` | Experimental parser/emitter for an explicitly limited policy subset | Complete ALFA/UCON+ support or semantic equivalence between ASP and Cedar |
| `legacy_policy_engine/` | Separately packaged experimental legacy policy DSL parser/compiler/evaluator and policy registry; its complete test directory is run by the compiler-regression workflow | Not a production API, not integrated into the FastAPI gateway, and not the separate `PACA-Plus-Plus-New` implementation. The package distribution is named `paca-legacy-policy-engine`. |
| `agent/` | Thin standard-library client plus a LangGraph `StateGraph`/`ToolNode` reference adapter and PostgreSQL operation ledger; registered side-effecting tools use PACA authorize/execute | A complete LLM agent, adapters for every framework, customer-deployment validation, or proof that all host effects use the gateway |
| `archive/paca-plus-plus-new/` | Text snapshot and recovery notes from the separate newer repository | Current source, importable modules, runnable package, or evidence for this repository |

A test result belongs to the component and exact commit that ran it. Never transfer a passing result from one component to another.

## 4. Separate successor repository and archival snapshot

This repository uses PACA++ to mean **Policy-Aware Authorization and Controlled Action**. [PACA-Plus-Plus-New](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus-New) reuses the PACA++ name for **Provenance-Anchored Continuous Authorization for LLM agents** and is a separate, provenance-focused reference-monitor project. Its in-process monitor, author-written simulation, optional AgentDojo integration and benchmark evidence are not the implementation or test suite of this repository's FastAPI/PostgreSQL service. Do not transfer feature claims, test results or benchmark numbers between the repositories.

The `archive/paca-plus-plus-new/` directory in this repository is a text-only historical snapshot with recovery notes. It is not a working copy of the newer repository and must not be imported as application code. Use the standalone repository for its current source.

## 5. Effect semantics and distributed-systems limit

A local database transaction cannot atomically commit an arbitrary remote HTTP/API effect. PACA++ can create durable local permits, atomically claim local execution state, pass a stable execution idempotency key downstream, and record an uncertain outcome. It cannot guarantee exactly-once remote execution unless the downstream system supplies a compatible durable idempotency and reconciliation contract. The resource-row lock used by the production gateway is held during the local execution-claim transaction and is released when that transaction commits, before the external adapter call. OPA is not transactionally coupled to PostgreSQL or the downstream system, so policy/resource changes after the final check/claim can race with the effect. High-impact downstreams need their own authorization or conditional/version enforcement and durable idempotency/reconciliation.

For ambiguous timeouts, connection loss or process crashes, the safe state may be `unknown`. Do not automatically retry an effect whose completion is uncertain. Reconcile with the downstream system before deciding whether a retry is safe.

## 6. AI-agent security boundary

The prototype includes a synchronous `GuardedAgentRuntime` that composes configured retrieval/provenance checks, tool-boundary invocation and output release. Its optional inter-agent ingress now invokes a supplied per-run `InterAgentMessageBoundary` before retrieval or model execution, and adds accepted messages to model context with the fixed `untrusted_agent_message` label. The host must still authenticate the sender at its transport boundary and supply that verified identity separately from the message envelope; the runtime does not authenticate transport credentials. The message boundary uses in-memory replay tracking only and does not provide cross-process replay persistence or semantic prompt-injection detection. Separately, `agent/langgraph_adapter.py` provides a LangGraph `StateGraph`/`ToolNode` path in which the declared side-effecting tools route through the production PACA API and journal the permit/idempotency key before execution. The LangGraph adapter obtains tenant and principal identity only from the production gateway's JWT-verified authorization response. It re-authorizes the exact operation before each journal lookup/replay and binds the verified tenant, principal, trusted-context digest and policy revision into the journal namespace/fingerprint and idempotency key. The PostgreSQL operation ledger also persists `dispatch_started` immediately before the execution HTTP request. A fresh permit may replace the journaled permit only before that marker; after dispatch may have started, the original permit and idempotency key are retained and ambiguous outcomes require reconciliation. The migration treats preexisting rows as potentially dispatched. The LangGraph CI suite exercises tenant/principal separation, cached-result reauthorization, context-change rejection, pre-dispatch permit renewal, refusal to refresh after dispatch, PostgreSQL-backed checkpointer/framework-store/operation-ledger persistence and reconstruction after a process restart, with deterministic model and PACA HTTP-client doubles. The separate Docker host-isolation harness uses a test gateway and synthetic protected services. These tests do not validate a live model provider, live customer PACA deployment or every host effect path. Neither implementation understands every prompt injection, guarantees all host paths are guarded, or makes untrusted retrieved/tool content safe. A real deployment must integrate its actual model and tool adapters, authenticate the host/agent identity, bind tools and resources server-side, and ensure there is no alternate path to protected effects.

The production-service gateway is an authorization/effect service; it is not by itself a full autonomous-agent runtime.

## Security baseline

See [the current standards mapping, implemented controls and prioritized gaps](SECURITY_BASELINE.md). It is an engineering checklist, not a certification or claim of complete standards conformance.


**Checkpoint ownership and store boundary:** the LangGraph wrapper requires a host-supplied resolver that authenticates the request, verifies the caller owns the requested conversation using server-side state, and returns the verified tenant, principal and server-controlled thread ID. The wrapper derives the checkpoint key from that tuple, removes caller-selected checkpoint snapshot selectors, and requires the gateway's verified identity to match before protected-tool journal access. The resolver is an integration contract, not a substitute for host authentication or ownership storage. Every host entry point must use the returned wrapped graph; direct access to the compiled graph or raw checkpointer bypasses the wrapper. The wrapper does not automatically namespace arbitrary `BaseStore` access by custom host nodes; those nodes must enforce tenant/principal namespaces themselves.
## 7. Evidence standard

Claims must be labelled by evidence type:

- **Implemented:** code exists in the named component.
- **Unit/integration tested:** specified automated tests passed on a named commit.
- **Evaluated:** reproducible measurements against declared baselines and workloads exist.
- **Independently assessed:** an external reviewer or auditor has examined the system and scope.
- **Production deployed:** a real deployment has completed operational and security acceptance.

CI success alone does not establish comparative effectiveness, research novelty, production readiness, standards compliance or universal security.

## 8. Required deployment gates

Before sensitive workloads: deployment-specific threat model and independent review; real OIDC/JWKS configuration and claim governance; separate secrets and database roles; backup/restore and migration rehearsal; private OPA with a dedicated service credential for remote endpoints and controlled policy rollout; TLS ingress and database verification; authenticated remote effect routes; network/egress controls; rate/concurrency limits; monitoring and incident response; audit export to independently controlled storage; and downstream idempotency/reconciliation tests.

## 9. Research evaluation required to substantiate effectiveness

Compare at least: (a) agent/application without PACA++; (b) a clearly specified conventional authorization baseline; and (c) PACA++ under the same agent, tools, policies and workloads. Report attack success rate, legitimate-task success/utility, false-denial rate, authorization bypasses, latency overhead, throughput, recovery correctness and resource consumption. Publish scenarios, seeds, configurations, raw results and analysis. Do not claim superiority until the comparison is completed and independently reproducible.


## 10. Additional implementation-status notes

- `production_service/paca_service/service_tokens.py` implements a thread-safe OAuth 2.0 client-credentials token provider. `bootstrap.py` wires separate providers to remote OPA and downstream API clients when their respective `PACA_OPA_OAUTH_*` or `PACA_API_OAUTH_*` settings are configured. Static bearer tokens and OAuth settings are mutually exclusive for each integration. Remote configurations require HTTPS and the configured resource/audience restriction. Do not describe client-credentials acquisition/refresh as absent.
- `production_service/paca_service/dpop.py` remains a standalone utility; incoming DPoP validation is not enforced by the FastAPI request path. `telemetry.py` is now wired for request IDs, W3C traceparent propagation to OPA/downstream HTTP adapters, allow-listed JSON request logs and optional authenticated Prometheus metrics. Full OpenTelemetry SDK/exporter, database span instrumentation and metrics alerting are not included.
- LangGraph PostgreSQL persistence is tested in CI with deterministic model and gateway-client doubles. Deployment-specific model/provider, credential lifecycle and host-bypass validation remain external integration work.
