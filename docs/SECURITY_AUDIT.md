# PACA++ Engineering Security Review and Evidence Record

**Review scope:** `sanafirdouse2323-glitch/PACA-Plus-Plus` only.  
**Implementation baseline reviewed:** commit `61284d8ab393daf1cac06d69a2e46e814b7c4710` on `main` (2 December 2026), including PR #61's authenticated inter-agent ingress integration, PR #75's bounded demo/legacy policy inputs, PR #76's legacy policy test-discovery repair, PR #77's legacy package identity and repository-boundary corrections, and PR #80's distinct prototype audit-exporter command.  
**Status:** repository engineering review; not an independent audit, penetration-test report, certification, formal verification or production approval.

**Evidence boundary:** this review's original implementation baseline and workflow links are historical. PR #102 and PR #104 have since been merged; their exact combined CI evidence is recorded below. None of those CI results validates a live Railway deployment, actual customer data or an independent security assessment.

**Merged implementation and CI note (8 December 2026):** PR #102 is merged as `db1d13809383815b08b496a1e674a69a0be1df4d`; all four post-merge `main` workflows passed (runs 48133136071, 48133136078, 48133135996 and 48133136059). PR #104 is merged as `63c99a9e26da5de7aefca727c0a98119e534c416`; the combined candidate head `27979d4fc08ad9edfa29bb6efa1ea48d3494f187` passed all four workflows: [production service run 48133387949](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/48133387949), [prototype/hardening run 48133387925](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/48133387925), [LangGraph adapter run 48133387900](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/48133387900), and [compiler regression run 48133388034](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/48133388034). The combined production-service workflow reported 428 passed and 2 intentionally skipped in the general Python/PostgreSQL collection; the dedicated authenticated remote-OPA and Keycloak OIDC stages passed. The separate backup-helper suite reported 45 passed. PostgreSQL migration/idempotency, backup image build, containerized agent-host, Compose readiness and cleanup also passed. Post-merge push workflows on `main` at `63c99a9e26da5de7aefca727c0a98119e534c416` also all passed: [production service run 48134012798](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/48134012798), [prototype/hardening run 48134012574](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/48134012574), [LangGraph adapter run 48134012650](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/48134012650), and [compiler regressions run 48134012817](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/48134012817). These are disposable synthetic CI results, not live Railway recovery, live deployment, production data validation, external security assessment, certification or production approval.

**Security-sensitive implementation review of merged PR #102:** The policy resolver applies precedence application > department > environment > tenant. A selected but inactive/unusable higher-priority policy fails closed rather than falling through. Scope mutation uses an exclusive tenant-scoped transaction advisory lock; the protected resolution/claim path takes the shared lock through its transaction. PostgreSQL integration tests verify precedence, fail-closed behavior and lock retention. Directory enforcement is optional and uses a manually maintained PACA-local OIDC-subject roster, not an external enterprise directory. Roster administration, enforcement changes and risk/mitigation/incident assignment triggers share a tenant-scoped transaction advisory lock. The regression test verifies that the trigger retains that lock until its assignment transaction commits and that an assigned member cannot then be deactivated while the risk remains active.

The new policy-scope, directory and evidence-blob tables use forced tenant RLS. Runtime table access is read-only; mutations use narrow signed-context `SECURITY DEFINER` functions whose search paths and trusted owners are set by the migration/grant process. API write routes enforce governance write roles; read routes use governance read roles. The encrypted evidence-artifact API uses AES-256-GCM with authenticated associated data binding tenant/risk/mitigation/evidence identifiers, digest, content type and key ID; retrieval verifies the authentication tag, plaintext length and SHA-256. Artifact plaintext is bounded to 1 MiB and downloads are returned as `application/octet-stream` with no-store/nosniff headers. These controls protect stored bytes and tenant boundaries; they do not prove that an uploaded file came from the named external system or that its contents are genuine. External evidence connectors, independent source authentication, chain-of-custody, key rotation and external key recovery automation are not implemented. The PACA-local directory is not synchronized with IdP/SCIM and does not provide organization/group lifecycle administration. DLP additions remain bounded format heuristics, not comprehensive classification.

The earlier failing run on an intermediate PR #102 head exposed test-fixture expectations, not a production-path defect: the roster assertion omitted a deliberately added legacy owner, and an assignment-removal test deleted a different department scope from the one it created. Both assertions were corrected; the final PR #102 validation included those fixes and the new lock test. PR #102 and PR #104 have since been merged. No Railway deployment, live database migration, production secret/environment change or enforcement-flag change was performed by these merges. No independent review approval or penetration test is recorded.

This document records implementation boundaries, selected code-level findings, CI evidence and residual risks. It must not be presented as an external assessor's opinion. The companion repository `PACA-Plus-Plus-New` and the text-only archive in this repository are outside the implementation scope.

## 1. Executive assessment

The repository contains a substantial authorization gateway and separate reference components. Its central design binds a policy decision to a specific principal, tenant, action, resource, argument digest, trusted context and policy revision, then re-checks current context and policy before attempting a protected effect.

That architecture is meaningful as a security-engineering prototype, but the available evidence does not justify claims that the system is universally secure, production-ready, formally proven, standards-compliant or independently assessed. The production gateway, Python prototype, LangGraph adapter and policy compiler are separate implementations and must be assessed separately.

## Repository and CI evidence snapshot (1–2 December 2026)

The initial implementation review was performed on `main` at `a76d384d1b049a99463b706c642dcc9ac02c9446`. The subsequent documentation and DPoP-utility corrections were verified on `e77620014912832d9eae3845a7e41a265cb969dd`. PR #46, merged as `652021dbd9726c1707e4e52490ecc949bd5bd35c`, corrected LangGraph journal identity isolation and replay authorization. Its exact final PR head `962be79f1c5bac1bb62c69a10a2233d7b3177d43` passed all five required check runs. PR #47, merged as `78c64aded156c4683d4cbac7f69edd2042683b05`, added authorization and execution security regression tests. PR #48, merged as `b705f8fc121a48e36deeb5e134d750f7226ecc94`, refreshed the portfolio and security documentation. PR #49, merged as `68b87cc015d32a4e31f7db8eec9ce2e76807e246`, added a durable dispatch marker and safe pre-dispatch permit renewal; its exact final PR head `083efa5fade0d0a9125bc6c0a5fb4c746db3076e` passed all five required check runs. PR #50, merged as `9dc5243ba041bee880a63aedd7d4b551eb5d14eb`, aligned the repository and architecture documentation with those changes. PR #51, merged as `c9717481810c5bdbf91d0f567a662805628a87a3`, split the prototype SQLite persistence implementation from the hardening facade; its exact final head `abcc890d45b3aa6effb8fdd343b65352239cc997` passed all five required check runs.

All four repository workflows passed on the verified implementation snapshot `c9717481810c5bdbf91d0f567a662805628a87a3` (1 December 2026), immediately before this documentation-only refresh:

- [Production-service, PostgreSQL, OIDC/Keycloak, OPA and Compose checks](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/46713937462)
- [Prototype and hardening checks](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/46713937451)
- [LangGraph adapter checks](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/46713937485)
- [Compiler regression checks](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/46713937437)

The four runs above all target the same exact implementation SHA. They validate only the jobs and tests in those workflows. PR #56 subsequently connected the Keycloak/OIDC gateway test to PostgreSQL-backed LangGraph checkpointing, framework storage and the separately permissioned operation ledger. All four workflows passed on exact PR head `5e04731a01a180fb1a951023765796c7f9f655f0`: [production-service run 46776041977](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/46776041977), [LangGraph run 46776041991](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/46776041991), [prototype run 46776041998](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/46776041998) and [compiler run 46776041975](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/46776041975). The integrated test uses a deterministic model and an in-process FastAPI test-client bridge; it does not constitute a live-model evaluation, deployed-host assessment or independent security review. The squash merge is `8443617f77de7a109bb6cb9c131ad2966e1eb8a7`. These results do not amount to an independent assessment, live customer deployment or production approval.

PR #59 adds a separate containerized host demonstration. The exact final PR #59 head `45e52e51f8fe1f73440fe2522d08401bdaa242c4` passed all four repository workflows before its squash merge as `c140b9a5dd8849421f9b60db484220960a5c0a73`: [production-service run 46785392079](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/46785392079), [LangGraph run 46785391869](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/46785391869), [prototype run 46785391896](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/46785391896) and [compiler run 46785391788](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/46785391788). The earlier implementation-only head `0855aca3caa5273d9278cf42eeda89c888e48acd` also passed all four workflows. The production-service run executes the actual gateway and OPA/PostgreSQL services with the test Keycloak realm, then starts a non-root LangGraph agent container. A short-lived provisioner using the production API image verifies the synthetic Keycloak token; the agent itself reaches the API and Keycloak only through an internal TLS reverse proxy with no host-published port. The test confirms an authorized file read, same-tenant wrong-owner, cross-tenant and wrong-audience denials, PostgreSQL-backed checkpoint/store/ledger state, absence of the protected file mount, EROFS on root-filesystem writes, and no direct agent route to the gateway database, OPA, API, Keycloak or public internet.

This is evidence for the declared Docker topology and synthetic test identities only. The model is deterministic; the agent does not use a live model provider. It is not an independent host/kernel assessment, arbitrary-host bypass proof, live customer deployment or production approval. A fresh GitHub branch read on 9 December 2026 still reports `main` as unprotected (`protected=false`; `protection.enabled=false`) with required-status-check enforcement off and no required contexts configured. The new CODEOWNERS file only routes review requests; it does not enforce approval. CI results are therefore not enforced merge gates. Configure a branch ruleset or protection rule that requires the relevant workflows before relying on CI as a merge control.

PR #61 connected the existing `InterAgentMessageBoundary` to `GuardedAgentRuntime` as optional ingress. The host still authenticates each sender at the transport layer and supplies that identity separately; the runtime checks the configured route, recipient, message shape, size, replay and budget before retrieval or model execution, and inserts accepted content with the fixed `untrusted_agent_message` trust label. The change preserves the existing tool boundary and does not add transport authentication, durable/distributed replay state or semantic prompt-injection detection. The exact PR head `a6f8b7cbeda187c268faca4997ff65baf860cd10` passed all four workflows before squash merge as `7b2c13822cecf708bcf5ad1a55dcb37684f7212d`: [prototype run 46803995153](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/46803995153), [production-service run 46803995154](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/46803995154), [LangGraph run 46803995168](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/46803995168) and [compiler run 46803995200](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/46803995200). All four corresponding push workflows also passed on the merge commit: [prototype run 46833405223](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/46833405223), [production-service run 46833405255](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/46833405255), [LangGraph run 46833405345](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/46833405345) and [compiler run 46833405571](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/46833405571). These tests exercise the stated code paths only; they do not establish durable replay protection, live transport authentication or a complete multi-agent protocol.

## Current-main maintenance evidence (2 December 2026)

PRs #64, #66, #67, #69, #71, #73 and #74 corrected OAuth configuration/documentation, bounded FIFO/file operations and provisioning-manifest reads. PR #75 bounded demo identity-provider responses and both legacy policy-file readers, added regression coverage, and documented the SQLite filesystem trust assumption. PR #76 repaired the legacy package test layout and added complete-suite CI execution. PR #77 gave the experimental legacy policy package a distinct distribution identity, removed unsupported license metadata and orphaned files, corrected legacy examples/documentation, and aligned repository documentation with the package boundaries. These maintenance changes do not alter the production authorization decision or effect protocol.

All seven check runs passed on implementation baseline commit `653d8de0918f62b27232568a1cc91ca68e797038`: [production-service checks](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/46855028166), [LangGraph adapter](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/46855028170), [prototype](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/46855028160), and [compiler/legacy-policy](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/46855028159). The production-service workflow contributes four checks, LangGraph one, prototype one, and compiler one. The compiler workflow installed the separately named legacy distribution, verified its `0.2.0` metadata, and passed its complete test directory (14 tests). These CI results are evidence for the named checks and exact implementation commit only; artifact existence is not a benchmark result.

PR #80 gives the prototype audit exporter its own console command (`paca-mvp-audit-export`) instead of colliding with the production exporter's `paca-audit-export`. The change is limited to package metadata, prototype documentation and a packaging regression test; it does not merge the two exporters or change their storage/security boundaries. All seven checks passed on exact PR head `aeb6d99fa575161874d9550e46eac674299b39f4`, including the prototype suite (178 tests; [prototype run](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/46866403945)). All seven post-merge checks also passed on implementation baseline `61284d8ab393daf1cac06d69a2e46e814b7c4710`: [production service](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/46866824713), [LangGraph adapter](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/46866824482), [prototype and hardening](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/46866824597), and [compiler regressions](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/46866824874). The production workflow published artifacts `15595323275` and `15593984733`; their payloads have not been analyzed, so no new benchmark measurements are asserted. These checks validate named CI paths only and do not extend the independent-assessment or production-readiness claims.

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

The `production_service/` package contains:

- FastAPI authorization, execution and status endpoints.
- RS256 JWT verification against a configured OIDC issuer, audience and JWKS endpoint, including a configurable access-token-purpose claim.
- Trusted resource-context lookup and OPA/Rego decisions with fail-closed handling and expected policy-revision checks.
- Short-lived permits bound to the verified principal, tenant, action, resource, argument digest, context digest and decision revision.
- Execution-time permit/request/context checks and policy re-evaluation before adapter dispatch.
- PostgreSQL permits, executions and tenant-bearing tables protected by row-level security. The HMAC context is bound to tenant, principal, backend PID, transaction ID, issue/expiry times and key ID.
- Restricted runtime database permissions and administrator-controlled resource provisioning.
- Configured file, in-process tool and HTTP API adapters. Ambiguous remote outcomes are represented as unknown rather than blindly retried.
- Separate downstream API and remote OPA credentials. The code implements OAuth 2.0 client-credentials token acquisition, caching and refresh in `service_tokens.py`; `bootstrap.py` wires separate providers for the two integrations. Static bearer credentials and OAuth configuration are mutually exclusive per integration.
- Structured local audit events and an optional S3 Object Lock exporter. The exporter requires an independently operated bucket, KMS key, identity and retention policy.

### Important limits

- The PostgreSQL HMAC/RLS boundary is designed to resist a caller holding only the restricted runtime database credential under the tested conditions. It does not protect against compromise of the API process or HMAC key, database owner/superuser, host or database server.
- Tenant-level RLS does not replace principal/resource authorization in OPA and application queries.
- A local transaction cannot atomically commit an arbitrary downstream HTTP effect. Exactly-once remote effects require downstream idempotency and reconciliation support. Unknown outcomes must be reconciled.
- The production gateway re-fetches trusted resource context and re-evaluates OPA before the local execution claim. The PostgreSQL resource-row lock and claim transaction are released/committed before the external adapter runs. A policy or resource change after that check/claim but before the downstream effect can therefore race; the design does not provide an atomic transaction across OPA, PostgreSQL and the external effect. High-impact downstreams need their own conditional/version enforcement and authorization, plus durable idempotency and reconciliation/coordination.
- The database append-only audit trigger constrains the runtime role; it is not immutable against a privileged database administrator. Independent retention requires operating and verifying the separate export destination.
- OAuth token audience/resource acceptance, client registration, key/secret custody and server-side token validation remain deployment responsibilities.
- The current FastAPI request path does **not** invoke `DPoPValidator`. The DPoP module is a standalone utility with unit tests, not an active sender-constrained-token control in the gateway.
- The current FastAPI request path does **not** wire `TraceparentParser` into middleware or propagate W3C trace context across OPA, PostgreSQL and downstream adapters. The telemetry module is a standalone utility with unit tests, not an end-to-end tracing implementation.
- The former `production_service/compose.sandbox.yaml` profile was stale: it referenced a missing `agent/Dockerfile` and old gateway environment-variable names. It is removed from the supported path. The separate `agent/security_harness/` is a test harness using a mock gateway and synthetic services, not a production gateway deployment.

## 4. Prototype review

The `prototype/` directory contains distinct code paths:

1. **Legacy in-memory engine.** `prototype/src/paca_mvp/engine.py` uses process-local policy/state versions, expiring permits and a local lock. Its own `prototype/THREAT_MODEL.md` correctly limits claims to this class and its stated assumptions. It does not provide distributed coordination, durable state, production identity, database RLS or transactional rollback of arbitrary callback effects.
2. **Hardened prototype gateway.** The separate OPA/OIDC path includes SQLite single-host and PostgreSQL shared-store implementations, authorization context, adapters and audit outbox/exporter code. Its security properties are not identical to those of `production_service/`. In particular, the prototype's PostgreSQL store does not provide the production gateway's tenant-scoped RLS boundary.
3. **Agent boundaries.** Retrieval provenance, tool invocation, output checks and inter-agent message ingress remain distinct controls. The synchronous `GuardedAgentRuntime` now optionally invokes the supplied `InterAgentMessageBoundary` before retrieval/model execution; the host must authenticate each sender independently and supply the verified identity separately from the envelope. Accepted message content is passed to the model as untrusted data. Replay tracking remains in memory for one receiver-run boundary instance; it is not durable or distributed. Output patterns are partial mitigation, not comprehensive DLP or a universal prompt-injection detector.

The prototype's own threat model, hardening guide, runtime guide and threat-coverage matrix remain the relevant evidence. Do not transfer production-service PostgreSQL results to the prototype.

## 5. LangGraph adapter review

The `agent/langgraph_adapter.py` adapter binds model-visible tools to a host-configured `PACAOperation` allowlist and uses strict Pydantic argument models. The separate `PostgresOperationLedger` records request identity/fingerprint, permit ID, stable idempotency key, lease and terminal outcome.

### Follow-up: tenant/principal journal isolation

The pre-correction implementation keyed the journal only by LangGraph thread ID and tool-call ID and could return a stored successful result before a fresh gateway authorization. In a shared host or ledger, the adapter did not itself enforce that the caller was the same verified principal and tenant that created the record. This was a confirmed isolation gap in the adapter's enforcement boundary; exploitability in a particular deployment also depends on host thread-ID isolation and access controls.

**Historical correction (PR #46):** fresh authorization was added for the exact action, resource and arguments before every journal lookup, including successful-result replay. The gateway response supplies JWT-verified tenant/principal values plus the trusted-context digest and policy revision. Those gateway-derived values—not model arguments—scope the hashed journal key and stable idempotency key, and bind context/policy into the request fingerprint.

The PostgreSQL ledger detects pre-change unscoped rows and fails closed for a matching old thread/tool-call pair. Before upgrade, stop old LangGraph workers and reconcile pending/unknown operations; do not delete legacy rows merely to enable replay. Use new host-generated thread IDs for new workflows. Tests cover tenant/principal separation, changed context, denied cached replay, gateway identity response validation, PostgreSQL identity scope and legacy-row fail-closed behavior. The exact final PR #46 head `962be79f1c5bac1bb62c69a10a2233d7b3177d43` passed all five required check runs. The merged implementation is also covered by all four workflows on verified implementation SHA `c9717481810c5bdbf91d0f567a662805628a87a3` (see the exact run links above).

The correction narrows the journal-replay identity risk; it does not prove that every LangGraph host routes every protected effect through this adapter. The host must still prevent direct unguarded side-effecting tools and alternate routes to protected systems.

**Current checkpoint ownership correction (PR #112):** the adapter now also requires a host-supplied `thread_identity_resolver`. Before any checkpoint read/write/state/history/stream/resume operation, the wrapper uses the authenticated host context to resolve the tenant, principal and server-controlled conversation ID, then derives the checkpoint key and discards caller-selected checkpoint snapshot selectors. Before a protected tool operation accesses the journal, the gateway's JWT-verified tenant/principal must match the resolved host owner. This is defense in depth across two trust boundaries; it does not make an untrusted resolver safe, and every host entry point must use the returned wrapper rather than the raw compiled graph/checkpointer. The example resolver intentionally raises `NotImplementedError` until the integrating host supplies its real ownership lookup. PR #112 CI tests this adapter contract with deterministic test doubles; it does not validate a live host resolver or arbitrary host bypass paths.

**Pre-dispatch permit recovery correction merged:** PR #49 added the durable `dispatch_started` journal marker. A newly authorized permit may replace the stored permit only while the operation is still authorized and no execution request may have been sent; the operation fingerprint and idempotency key remain unchanged. Immediately before HTTP execution, the adapter persists the marker under the worker lease. After that point it retains the original permit and idempotency key, because the remote outcome may be ambiguous. The migration marks every preexisting row as potentially dispatched and sets the default for new rows to undispatched. Old workers must be stopped before migration, and pre-upgrade pending/unknown operations must be reconciled. Tests cover pre-dispatch process interruption, refusal to refresh after dispatch, PostgreSQL behavior and migration defaults. The exact final PR #49 head `083efa5fade0d0a9125bc6c0a5fb4c746db3076e` passed all five required check runs; the merged result is covered by the four current-main workflows linked above.

This deliberately leaves a conservative residual case: if the dispatch marker was persisted but the request never reached the gateway and the old permit expires, the adapter requires manual reconciliation. It does not silently mint a new logical operation. This avoids trading a recoverability improvement for a possible duplicate side effect.

At the implementation baseline commit `a76d384d1b049a99463b706c642dcc9ac02c9446`, the LangGraph workflow completed successfully ([run 46504436284](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/46504436284)). It also passed on the subsequent documentation-only verification snapshots `0abf8ef8c6fc65e4bcde168cc695650aebe83fd4` ([run 46653853560](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/46653853560)) and `f402da93181cadbb85c8158ae6e12c493e22d6b0` ([run 46655064346](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/46655064346)). It also passed on the verified post-PR #43 snapshot `e77620014912832d9eae3845a7e41a265cb969dd` ([run 46692486988](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/46692486988)). The workflow provisions a real PostgreSQL service and runs the LangGraph adapter, PostgreSQL checkpointer/store, operation-ledger and process-reconstruction tests, then runs the declared Docker host-isolation harness.

The tests use a deterministic fake chat model and test PACA HTTP client; the host-isolation topology uses a test gateway and synthetic downstream services. This is meaningful adapter/persistence and declared-topology evidence, not validation of a live model provider, customer identity deployment or all host execution paths. The host application must not expose direct unguarded side-effecting tools or alternate routes to protected systems. The adapter currently uses a caller-supplied access token; token acquisition/refresh and sender-constrained token support are not implemented by this adapter.

## 6. Compiler and historical code

The top-level `compiler/` and `legacy_policy_engine/` are separate experimental components. The top-level compiler tests its limited parser/emitter subset; the legacy package has its own parser/compiler/evaluator tests, which run in the compiler-regression workflow but remain separate from the production gateway. Neither establishes complete ALFA/UCON+ semantics or semantic equivalence between ASP and Cedar.

The `archive/paca-plus-plus-new/` subtree is an intentionally retained text-only historical snapshot and recovery record. It is not executable application source. Do not delete it as a duplicate package or use it as current code for the separate successor repository.

## 7. Confirmed documentation and repository hygiene corrections

The baseline review found the following inconsistencies:

1. The root README claimed the gateway actively enforced DPoP and propagated traceparent through the authorization lifecycle. Code search found references only in standalone utility modules and their tests; neither is wired into the FastAPI request path.
2. The network-isolation guide described `production_service/compose.sandbox.yaml` as a working zero-bypass profile. That file referred to a missing agent Dockerfile and stale gateway environment variables. The verified harness is `agent/security_harness/`, which uses a test gateway and synthetic services.
3. The architecture contract said OAuth client-credentials acquisition/refresh was not implemented. `service_tokens.py` implements the provider, and `bootstrap.py` wires distinct providers for remote OPA and downstream API integrations.
4. The architecture contract understated the LangGraph persistence tests. CI exercises PostgreSQL-backed checkpoint, store and operation-ledger reconstruction with deterministic model/client doubles.
5. The production-service README repeated the remote OPA authentication explanation. The duplicate paragraph is removed.
6. The earlier security-audit document used unsupported conclusions such as "production-ready", "mathematically sound", "tamper-proof" and an invented reviewer persona. Those conclusions are replaced with scoped implementation and evidence statements.
7. Seven Ruff findings blocked the production-service job on the baseline commit. They concern import order and unused imports only; they do not require changing security behavior or test assertions.
8. The production-service README still overstated DPoP enforcement and understated OAuth resource-indicator support. The provider sends the configured RFC 8707 `resource` parameter; the DPoP utility is not wired into FastAPI and does not implement replay-cache or server-nonce validation. The README, security baseline and utility docstring are corrected; no DPoP runtime behavior was added.

9. The prototype hardening module combined OPA/gateway behavior, shared helpers and a 631-line SQLite permit/idempotency/audit store. PR #51 extracted the store to `prototype/src/paca_mvp/sqlite_store.py` and shared errors/helpers to `hardening_core.py`, retaining the original `hardening.py` import facade. The extracted class, helper definitions and connection wrapper were byte-for-byte preserved; prototype and PostgreSQL tests passed.

## 8. Duplicate/dead-file review

| Item | Finding | Decision |
|---|---|---|
| `production_service/compose.sandbox.yaml` | Broken/stale Compose profile: missing `agent/Dockerfile`, old OIDC variable names and no current CI validation | Remove; point readers to the separate, explicitly scoped test harness |
| Duplicate remote OPA paragraph in `production_service/README.md` | Same operational instruction repeated twice | Keep one copy |
| `production_service/paca_service/dpop.py` and `telemetry.py` | Not imported by the current gateway request path, but each has its own unit tests and a discrete utility API | Retain as standalone utilities; do not advertise as active controls |
| `archive/paca-plus-plus-new/snapshot/` | Text-only recovery archive, not live Python source | Retain as an explicitly scoped archive |
| `compiler/` and `legacy_policy_engine/` | Different experimental parser/emitter and legacy policy-engine scopes; the legacy package is separately named and has independent CI tests | Retain as separate packages; neither is a duplicate or runtime dependency of the production gateway |
| `prototype/THREAT_MODEL.md` | Intentionally covers only the legacy in-memory engine | Retain; its scope is correctly explicit |

A fresh recursive Git-tree exact-blob scan at the reviewed implementation baseline `61284d8ab393daf1cac06d69a2e46e814b7c4710` finds 13 non-empty identical-blob pairs between `archive/paca-plus-plus-new/snapshot/` and `legacy_policy_engine/`. These are retained archive/source overlaps, not runtime duplicate imports. PR #77 removed the malformed active `legacy_policy_engine/examples/sample_policy.alfa` file while preserving its archived text snapshot; it also removed the unused duplicate requirements file. The archive remains intentionally preserved for provenance. The archive README pins its origin to the separate `PACA-Plus-Plus-New` commit and states that the snapshot is archival text, while `legacy_policy_engine/` has its own package metadata and tests. Both are retained: removing the archive would discard recovery provenance; removing the package would remove the separately scoped historical policy-engine package and its test surface. The tree also contains a shared empty-blob group used by empty package marker files and empty archival placeholders; it contains no duplicate implementation. Repeated basenames (`README.md`, `compose.yaml`, `THREAT_MODEL.md`, `pyproject.toml`, and similarly named tests) occur in separate package boundaries and are not exact duplicate content. No evidence justified deleting those files.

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

