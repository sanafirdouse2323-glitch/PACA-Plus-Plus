# PACA++ Engineering Security Review and Evidence Record

**Review scope:** \`sanafirdouse2323-glitch/PACA-Plus-Plus\` only.  
**Baseline reviewed:** \`main\` at commit \`a76d384d1b049a99463b706c642dcc9ac02c9446\` (30 November 2026); follow-up repository and CI verification: 1 December 2026.  
**Status:** repository engineering review; not an independent audit, penetration-test report, certification, formal verification or production approval.

This document records implementation boundaries, selected code-level findings, CI evidence and residual risks. It must not be presented as an external assessor's opinion. The companion repository \`PACA-Plus-Plus-New\` and the text-only archive in this repository are outside the implementation scope.

## 1. Executive assessment

The repository contains a substantial authorization gateway and separate reference components. Its central design binds a policy decision to a specific principal, tenant, action, resource, argument digest, trusted context and policy revision, then re-checks current context and policy before attempting a protected effect.

That architecture is meaningful as a security-engineering prototype, but the available evidence does not justify claims that the system is universally secure, production-ready, formally proven, standards-compliant or independently assessed. The production gateway, Python prototype, LangGraph adapter and policy compiler are separate implementations and must be assessed separately.

## Repository and CI evidence snapshot (1 December 2026)

The initial implementation review was performed on `main` at `a76d384d1b049a99463b706c642dcc9ac02c9446`; all four workflows passed on that SHA. Documentation-only PR #39 added the portfolio guide and merged as `449b9684998c1eb23de5ae8371c5bfbb9a50fdc5`. Documentation-only PR #40 corrected evidence references and merged as `0abf8ef8c6fc65e4bcde168cc695650aebe83fd4`. Documentation-only PR #42 refreshed the portfolio and security evidence links and merged as `9e094672619db78f7d3b5da7a52ac73ffad316e7`. PR #43 corrected the RFC 8707 and DPoP documentation and utility docstrings and merged as `e77620014912832d9eae3845a7e41a265cb969dd`; it did not change runtime behavior. All four repository workflows passed on that verified snapshot (1 December 2026):

- [Production-service checks](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/46692486302)
- [Prototype and hardening checks](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/46692487124)
- [LangGraph adapter checks](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/46692486988)
- [Compiler regression checks](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/46692487014)

These runs validate only the jobs and tests in those workflows. They do not amount to an independent assessment, live customer deployment, live-model evaluation or production approval. At this review, `main` is not protected by a branch ruleset or required checks. This is a repository-governance gap: enable a protection rule requiring review and the relevant CI checks before treating the repository as a team-maintained or release-managed project.

## 2. Evidence standard

Use these labels consistently:

- **Implemented:** the named component contains the mechanism.
- **Tested:** a named automated test exercises specified cases on a particular commit.
- **Evaluated:** reproducible measurements against declared baselines and workloads exist.
- **Independently assessed:** a qualified external assessor, independent of implementation, has examined the pinned scope and issued findings.
- **Production accepted:** a real deployment has passed its own security, operational and customer acceptance process.

A passing unit test or CI job supports only its tested cases. It is not proof of the complete threat model, deployment correctness, comparative effectiveness, standards conformance or research novelty.

The companion [assessment and benchmark plan](INDEPENDENT_ASSESSMENT_AND_BENCHMARK_PLAN.md) remains a plan. It explicitly records that no independent assessment, certification or confirmatory comparative benchmark is claimed as completed.

## 3. Production-service gateway review

### Implemented mechanisms

The \`production_service/\` package contains:

- FastAPI authorization, execution and status endpoints.
- RS256 JWT verification against a configured OIDC issuer, audience and JWKS endpoint, including a configurable access-token-purpose claim.
- Trusted resource-context lookup and OPA/Rego decisions with fail-closed handling and expected policy-revision checks.
- Short-lived permits bound to the verified principal, tenant, action, resource, argument digest, context digest and decision revision.
- Execution-time permit/request/context checks and policy re-evaluation before adapter dispatch.
- PostgreSQL permits, executions and tenant-bearing tables protected by row-level security. The HMAC context is bound to tenant, principal, backend PID, transaction ID, issue/expiry times and key ID.
- Restricted runtime database permissions and administrator-controlled resource provisioning.
- Configured file, in-process tool and HTTP API adapters. Ambiguous remote outcomes are represented as unknown rather than blindly retried.
- Separate downstream API and remote OPA credentials. The code implements OAuth 2.0 client-credentials token acquisition, caching and refresh in \`service_tokens.py\`; \`bootstrap.py\` wires separate providers for the two integrations. Static bearer credentials and OAuth configuration are mutually exclusive per integration.
- Structured local audit events and an optional S3 Object Lock exporter. The exporter requires an independently operated bucket, KMS key, identity and retention policy.

### Important limits

- The PostgreSQL HMAC/RLS boundary is designed to resist a caller holding only the restricted runtime database credential under the tested conditions. It does not protect against compromise of the API process or HMAC key, database owner/superuser, host or database server.
- Tenant-level RLS does not replace principal/resource authorization in OPA and application queries.
- A local transaction cannot atomically commit an arbitrary downstream HTTP effect. Exactly-once remote effects require downstream idempotency and reconciliation support. Unknown outcomes must be reconciled.
- The production gateway re-fetches trusted resource context and re-evaluates OPA before the local execution claim. The PostgreSQL resource-row lock and claim transaction are released/committed before the external adapter runs. A policy or resource change after that check/claim but before the downstream effect can therefore race; the design does not provide an atomic transaction across OPA, PostgreSQL and the external effect. High-impact downstreams need their own conditional/version enforcement and authorization, plus durable idempotency and reconciliation/coordination.
- The database append-only audit trigger constrains the runtime role; it is not immutable against a privileged database administrator. Independent retention requires operating and verifying the separate export destination.
- OAuth token audience/resource acceptance, client registration, key/secret custody and server-side token validation remain deployment responsibilities.
- The current FastAPI request path does **not** invoke \`DPoPValidator\`. The DPoP module is a standalone utility with unit tests, not an active sender-constrained-token control in the gateway.
- The current FastAPI request path does **not** wire \`TraceparentParser\` into middleware or propagate W3C trace context across OPA, PostgreSQL and downstream adapters. The telemetry module is a standalone utility with unit tests, not an end-to-end tracing implementation.
- The former \`production_service/compose.sandbox.yaml\` profile was stale: it referenced a missing \`agent/Dockerfile\` and old gateway environment-variable names. It is removed from the supported path. The separate \`agent/security_harness/\` is a test harness using a mock gateway and synthetic services, not a production gateway deployment.

## 4. Prototype review

The \`prototype/\` directory contains distinct code paths:

1. **Legacy in-memory engine.** \`prototype/src/paca_mvp/engine.py\` uses process-local policy/state versions, expiring permits and a local lock. Its own \`prototype/THREAT_MODEL.md\` correctly limits claims to this class and its stated assumptions. It does not provide distributed coordination, durable state, production identity, database RLS or transactional rollback of arbitrary callback effects.
2. **Hardened prototype gateway.** The separate OPA/OIDC path includes SQLite single-host and PostgreSQL shared-store implementations, authorization context, adapters and audit outbox/exporter code. Its security properties are not identical to those of \`production_service/\`. In particular, the prototype's PostgreSQL store does not provide the production gateway's tenant-scoped RLS boundary.
3. **Agent boundaries.** Retrieval provenance, tool invocation, output checks and inter-agent message ingress are separate controls. The host must authenticate inter-agent senders and explicitly invoke the message boundary. Output patterns are partial mitigation, not comprehensive DLP or a universal prompt-injection detector. The message boundary does not provide cross-process replay persistence.

The prototype's own threat model, hardening guide, runtime guide and threat-coverage matrix remain the relevant evidence. Do not transfer production-service PostgreSQL results to the prototype.

## 5. LangGraph adapter review

The \`agent/langgraph_adapter.py\` adapter binds model-visible tools to a host-configured \`PACAOperation\` allowlist and uses strict Pydantic argument models. The separate \`PostgresOperationLedger\` records request identity/fingerprint, permit ID, stable idempotency key, lease and terminal outcome.

### Follow-up: tenant/principal journal isolation

The reviewed `main` implementation used only the LangGraph thread ID and tool-call ID as its journal key and could return a stored successful result before a fresh gateway authorization. In a shared host or ledger, this did not itself enforce that the caller was the same verified principal and tenant that created the record. A host that strictly isolated thread IDs could reduce exposure, but the adapter/ledger did not enforce that invariant.

The proposed correction in this branch obtains a fresh authorization for the exact action, resource and arguments before every journal lookup, including successful-result replay. The gateway response now includes the tenant and principal taken from the already verified bearer-token claims, plus the trusted-context digest and policy revision. The adapter uses those values—not model arguments or caller-supplied identity fields—to scope the hashed journal key and stable idempotency key, and includes context digest/policy revision in the request fingerprint. Thus a different tenant/principal cannot address the same cached record, and a changed policy/context or denied authorization cannot reuse a previous result.

The PostgreSQL ledger also detects pre-change unscoped rows and fails closed for a matching old thread/tool-call pair. Deployment must stop old workers and reconcile pending/unknown operations before upgrade; legacy rows must not be deleted merely to enable replay. New host-generated thread IDs should be used for new workflows. Tests have been added for tenant/principal separation, context changes, denied cached replay, gateway identity response validation, PostgreSQL identity scope and legacy-row fail-closed behavior. The implementation commit `c896ead003e8797847dd01fac0c498391bb72a91` passed all four repository workflows on 1 December 2026: [LangGraph adapter](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/46706582486), [production service](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/46706582788), [prototype/hardening](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/46706582535) and [compiler regressions](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/46706582762). This evidence covers the listed workflow jobs only; the final PR head must still be checked after any subsequent commit.

At the implementation baseline commit `a76d384d1b049a99463b706c642dcc9ac02c9446`, the LangGraph workflow completed successfully ([run 46504436284](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/46504436284)). It also passed on the subsequent documentation-only verification snapshots `0abf8ef8c6fc65e4bcde168cc695650aebe83fd4` ([run 46653853560](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/46653853560)) and `f402da93181cadbb85c8158ae6e12c493e22d6b0` ([run 46655064346](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/46655064346)). It also passed on the verified post-PR #43 snapshot `e77620014912832d9eae3845a7e41a265cb969dd` ([run 46692486988](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/46692486988)). The workflow provisions a real PostgreSQL service and runs the LangGraph adapter, PostgreSQL checkpointer/store, operation-ledger and process-reconstruction tests, then runs the declared Docker host-isolation harness.

The tests use a deterministic fake chat model and test PACA HTTP client; the host-isolation topology uses a test gateway and synthetic downstream services. This is meaningful adapter/persistence and declared-topology evidence, not validation of a live model provider, customer identity deployment or all host execution paths. The host application must not expose direct unguarded side-effecting tools or alternate routes to protected systems. The adapter currently uses a caller-supplied access token; token acquisition/refresh and sender-constrained token support are not implemented by this adapter.

## 6. Compiler and historical code

The top-level \`compiler/\` and \`legacy_policy_engine/\` are experimental/historical components. Their existence does not establish complete ALFA/UCON+ semantics or semantic equivalence between ASP and Cedar. Their CI coverage is separate from the production gateway.

The \`archive/paca-plus-plus-new/\` subtree is an intentionally retained text-only historical snapshot and recovery record. It is not executable application source. Do not delete it as a duplicate package or use it as current code for the separate successor repository.

## 7. Confirmed documentation and repository hygiene corrections

The baseline review found the following inconsistencies:

1. The root README claimed the gateway actively enforced DPoP and propagated traceparent through the authorization lifecycle. Code search found references only in standalone utility modules and their tests; neither is wired into the FastAPI request path.
2. The network-isolation guide described \`production_service/compose.sandbox.yaml\` as a working zero-bypass profile. That file referred to a missing agent Dockerfile and stale gateway environment variables. The verified harness is \`agent/security_harness/\`, which uses a test gateway and synthetic services.
3. The architecture contract said OAuth client-credentials acquisition/refresh was not implemented. \`service_tokens.py\` implements the provider, and \`bootstrap.py\` wires distinct providers for remote OPA and downstream API integrations.
4. The architecture contract understated the LangGraph persistence tests. CI exercises PostgreSQL-backed checkpoint, store and operation-ledger reconstruction with deterministic model/client doubles.
5. The production-service README repeated the remote OPA authentication explanation. The duplicate paragraph is removed.
6. The earlier security-audit document used unsupported conclusions such as "production-ready", "mathematically sound", "tamper-proof" and an invented reviewer persona. Those conclusions are replaced with scoped implementation and evidence statements.
7. Seven Ruff findings blocked the production-service job on the baseline commit. They concern import order and unused imports only; they do not require changing security behavior or test assertions.
8. The production-service README still overstated DPoP enforcement and understated OAuth resource-indicator support. The provider sends the configured RFC 8707 `resource` parameter; the DPoP utility is not wired into FastAPI and does not implement replay-cache or server-nonce validation. The README, security baseline and utility docstring are corrected; no DPoP runtime behavior was added.

## 8. Duplicate/dead-file review

| Item | Finding | Decision |
|---|---|---|
| \`production_service/compose.sandbox.yaml\` | Broken/stale Compose profile: missing \`agent/Dockerfile\`, old OIDC variable names and no current CI validation | Remove; point readers to the separate, explicitly scoped test harness |
| Duplicate remote OPA paragraph in \`production_service/README.md\` | Same operational instruction repeated twice | Keep one copy |
| \`production_service/paca_service/dpop.py\` and \`telemetry.py\` | Not imported by the current gateway request path, but each has its own unit tests and a discrete utility API | Retain as standalone utilities; do not advertise as active controls |
| \`archive/paca-plus-plus-new/snapshot/\` | Text-only recovery archive, not live Python source | Retain as an explicitly scoped archive |
| \`compiler/\` and \`legacy_policy_engine/\` | Different experimental parser/emitter and historical policy-engine scopes | Retain; not duplicates of the production gateway |
| \`prototype/THREAT_MODEL.md\` | Intentionally covers only the legacy in-memory engine | Retain; its scope is correctly explicit |

The recursive Git-tree duplicate scan on the maintenance candidate found 24 non-empty exact-blob pairs. Every pair is between a text file under `archive/paca-plus-plus-new/snapshot/` and its corresponding source file under `legacy_policy_engine/`; these are retained archive/source overlaps, not duplicate imports in the runtime package. The archive README pins its origin to the separate `PACA-Plus-Plus-New` commit and states that the snapshot is archival text, while `legacy_policy_engine/` has its own package metadata and tests. Both are retained: removing the archive would discard recovery provenance; removing the package would remove the separately scoped historical policy-engine package and its test surface. The tree also contains a shared empty-blob group used by empty package marker files and empty archival placeholders; it contains no duplicate implementation. Repeated basenames (`README.md`, `compose.yaml`, `THREAT_MODEL.md`, `pyproject.toml`, and similarly named tests) occur in separate package boundaries and are not exact duplicate content. No evidence justified deleting those files.

The same tree scan found one empty, unreferenced source stub, `agent/mock_agent.py` (zero bytes; no code-search references and no mention in the agent package guide). It is removed. The remaining empty `__init__.py` files are package markers, and the empty archive entries are preserved as part of the source snapshot. This is a scoped static dead-file review, not a claim that every possible dynamic/plugin-loaded path in the repository has been exhaustively ruled out.

No other file was deleted based only on a filename, line count or apparent similarity. A definitive unused-file decision requires import/dependency analysis and the relevant package test suite; repository-wide code motion or removal without those checks would be unsafe.

## 9. Module-size and modularisation decision

The 470-line production adapter module was split along its existing effect boundaries:

| Module | Responsibility |
|---|---|
| `adapter_base.py` | Shared adapter errors, request record and execution interface |
| `http_api_adapter.py` | Fixed-route HTTP adapter, upstream credentials and bounded response handling |
| `tool_registry_adapter.py` | Explicit in-process tool registration and result validation |
| `sandboxed_file_adapter.py` | POSIX no-follow file read/create operations |
| `adapter_router.py` | Unique adapter selection and lifecycle close |
| `adapters.py` | Compatibility facade re-exporting the original public names |

The class bodies were moved without intentional logic changes. Existing callers continue to import from `paca_service.adapters`; the facade re-exports the same types so application bootstrap and existing tests do not need to change. The adapter test suite is the required behavior-regression check for this extraction. PR #38 was merged after all four pre-merge workflows passed on its exact head SHA; all four post-merge workflows then passed on the resulting main SHA `a76d384d1b049a99463b706c642dcc9ac02c9446`.

Other inspected modules remain separate because they own coherent lifecycle or transaction boundaries:

| Module | Approx. lines at baseline | Responsibility |
|---|---:|---|
| `production_service/paca_service/app.py` | 521 | HTTP request validation and authorization/execution/status lifecycle |
| `production_service/paca_service/store.py` | 532 | PostgreSQL transactions, permits, execution state and audit operations |
| `production_service/paca_service/config.py` | 375 | Environment parsing and cross-setting validation |
| `agent/langgraph_adapter.py` | 443 | LangGraph tool construction, graph routing and operation recovery |
| `agent/operation_ledger.py` | 462 | In-memory and PostgreSQL ledger implementations sharing one contract |
| `prototype/src/paca_mvp/agent_runtime.py` | 430 | Reference runtime ordering for model, retrieval, tool and output boundaries |

I did not split the PostgreSQL store, FastAPI lifecycle, LangGraph adapter or operation ledger in this pass. Their transaction, permit, concurrency and recovery semantics need dedicated contract tests and a separately reviewed extraction plan. Reducing line counts alone would not justify moving those security-critical boundaries.

## 10. Evidence still required

Before sensitive production use or claims of comparative effectiveness:

- Run the complete production-service workflow on the exact release candidate, including PostgreSQL upgrade/least-privilege tests, real OPA checks, remote OPA authentication checks, real Keycloak OIDC integration and Compose health/readiness.
- Run every repository workflow on the same final commit; do not combine green checks from different SHAs.
- Independently assess the pinned production deployment and its actual ingress, egress, secrets, identities, databases, downstream APIs, recovery and audit-retention configuration.
- Test the real host application for direct filesystem, database, HTTP/API, shell/subprocess and network bypass paths.
- Validate the downstream idempotency and reconciliation contract under timeout-before-effect, timeout-after-effect and crash-after-commit conditions.
- Configure and independently verify external audit retention; a mocked S3 CI test is not a live AWS account/policy/KMS assessment.
- Run the preregistered comparative benchmark described in the separate plan before reporting effectiveness claims.

Until that evidence exists, describe PACA++ as a security-engineering prototype with tested properties and explicitly documented residual risks—not as a production-certified security platform.
