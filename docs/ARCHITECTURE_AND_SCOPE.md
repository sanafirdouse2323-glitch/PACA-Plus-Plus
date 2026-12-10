# PACA++ architecture and scope contract

This document is the repository-level source of truth for product positioning and implementation boundaries. Package-specific READMEs and threat models add detail; they must not be read as merging separate implementations.

## 1. Canonical seven-layer architecture

PACA++ is organized around one security path: **the production gateway is the authoritative policy-enforcement point (PEP) for protected actions**. The other layers establish identity, make decisions, mediate agent calls, preserve evidence and operate the service. They are not competing authorization engines.

1. **Production gateway — enforcement authority.** `production_service/` owns the FastAPI authorization and execution boundary. Protected effects are dispatched only through configured gateway adapters. An application or agent that can reach the same downstream system through an unguarded alternate path is outside this enforcement guarantee.
2. **Identity — trusted caller and resource context.** The gateway validates configured OIDC access tokens, including signature, issuer, audience, expiry and the access-token-purpose claim. Tenant and principal identity come from verified claims; resource ownership and authorization attributes come from trusted server-side storage, never from model-supplied assertions. The LangGraph wrapper additionally requires the host to authenticate a request and prove conversation ownership before checkpoint access, then checks that the gateway identity matches the host-resolved owner.
3. **Policy — centralized decision point.** OPA/Rego evaluates the action against trusted resource and request context. Permits bind the policy revision and context used for the decision. The registered-application lifecycle adds versioned per-application policies and controlled activation; this is bounded policy management, not a complete enterprise IAM or organization-wide policy-administration suite.
4. **Execution — controlled, recoverable effects.** Short-lived permits are checked again at execution. PostgreSQL claims local idempotency state before dispatch, and the gateway records uncertain remote outcomes as `unknown`. Local transactions cannot make arbitrary remote HTTP effects exactly once; downstream idempotency and reconciliation remain necessary.
5. **Agent integration — no bypass for protected tools.** The LangGraph reference adapter exposes host-configured operations that call the gateway. Any additional framework or host adapter must use the same gateway for protected effects and include tests for direct-tool, filesystem, database, API and network bypasses. The current adapter does not prove that every host application is mediated.
6. **Evidence — tenant-scoped records and independent retention.** The service stores structured tenant-scoped audit events. An optional S3 Object Lock exporter can copy events to separately administered immutable storage; real bucket configuration, IAM/KMS permissions, custody and retention must be validated independently. CI's fake-S3 tests are not live-storage evidence.
7. **Operations — repeatable and governed deployment.** Compose/runbooks, health/readiness checks and GitHub Actions provide reproducible deployment and automated validation. These do not replace environment-specific secret management, monitoring, incident response, recovery drills or enforced repository branch rules. The current `main` branch has no required CI checks configured.

The product vision also includes AI-system inventory, governance, data protection, risk management, monitoring, incident response and evidence. The [Enterprise Prototype Scope and Completion Roadmap](ENTERPRISE_PROTOTYPE_ROADMAP.md) tracks those broader targets separately from the seven-layer enforcement architecture. A documented target is not evidence of an implemented capability; use the runtime code and exact-commit tests to establish implementation status.

### Request-to-effect sequence

1. Validate the caller's OIDC access token.
2. Resolve trusted tenant, principal, resource ownership and authorization facts.
3. Ask OPA to evaluate the requested action against the applicable policy and context.
4. Issue a short-lived permit bound to the principal, tenant, action, resource, arguments, context and policy revision.
5. Re-check the permit, request binding, current context and current policy before execution.
6. Atomically claim local execution/idempotency state, then dispatch through a configured adapter.
7. Persist the outcome or mark it `unknown` if the remote outcome cannot safely be determined; persist the associated audit event.

This is an authorization architecture, not an identity provider or replacement for an organization's complete IAM lifecycle.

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
| `production_service/` | FastAPI gateway, RS256 access-token validation including access-only token-purpose claim, OPA decisions, PostgreSQL permits/executions, signed tenant context/RLS, configured adapters, and separate remote OPA/downstream credentials supplied as pre-provisioned bearer tokens or OAuth 2.0 client-credentials tokens | Features from the prototype, complete IAM, incoming DPoP enforcement in the FastAPI request path, integrated traceparent propagation, arbitrary agent-framework execution inside the service |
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

The prototype includes a synchronous `GuardedAgentRuntime` that composes configured retrieval/provenance checks, tool-boundary invocation and output release. Its optional inter-agent ingress now invokes a supplied per-run `InterAgentMessageBoundary` before retrieval or model execution, and adds accepted messages to model context with the fixed `untrusted_agent_message` label. The host must still authenticate the sender at its transport boundary and supply that verified identity separately from the message envelope; the runtime does not authenticate transport credentials. The message boundary uses in-memory replay tracking only and does not provide cross-process replay persistence or semantic prompt-injection detection. Separately, `agent/langgraph_adapter.py` provides a LangGraph `StateGraph`/`ToolNode` path in which the declared side-effecting tools route through the production PACA API and journal the permit/idempotency key before execution. The LangGraph adapter uses two identity checks for different boundaries: a host-supplied resolver must authenticate the request and prove ownership of the conversation before the wrapper reads or changes checkpoint state; then the production gateway's JWT-verified authorization response must identify the same tenant and principal before a protected tool operation can access the journal or execute. The journal namespace/fingerprint and idempotency key bind the gateway-verified tenant/principal, trusted-context digest and policy revision. The host resolver is a required integration contract, not an implementation of the host's authentication or conversation database. The PostgreSQL operation ledger also persists `dispatch_started` immediately before the execution HTTP request. A fresh permit may replace the journaled permit only before that marker; after dispatch may have started, the original permit and idempotency key are retained and ambiguous outcomes require reconciliation. The migration treats preexisting rows as potentially dispatched. The LangGraph CI suite exercises tenant/principal separation, cached-result reauthorization, context-change rejection, pre-dispatch permit renewal, refusal to refresh after dispatch, PostgreSQL-backed checkpointer/framework-store/operation-ledger persistence and reconstruction after a process restart, with deterministic model and PACA HTTP-client doubles. The separate Docker host-isolation harness uses a test gateway and synthetic protected services. These tests do not validate a live model provider, live customer PACA deployment or every host effect path. Neither implementation understands every prompt injection, guarantees all host paths are guarded, or makes untrusted retrieved/tool content safe. A real deployment must integrate its actual model and tool adapters, authenticate the host/agent identity, bind tools and resources server-side, and ensure there is no alternate path to protected effects.

The production-service gateway is an authorization/effect service; it is not by itself a full autonomous-agent runtime.

## Security baseline

See [the current standards mapping, implemented controls and prioritized gaps](SECURITY_BASELINE.md). It is an engineering checklist, not a certification or claim of complete standards conformance.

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
- `production_service/paca_service/dpop.py` and `telemetry.py` are currently standalone utilities covered by their own unit tests. Code search at the reviewed revision found no runtime import/use from the FastAPI request path. DPoP validation and W3C traceparent propagation must not be claimed as active gateway controls until they are wired and tested end-to-end.
- LangGraph PostgreSQL persistence is tested in CI with deterministic model and gateway-client doubles. Deployment-specific model/provider, credential lifecycle and host-bypass validation remain external integration work.
