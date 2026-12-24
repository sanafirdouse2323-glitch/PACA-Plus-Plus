# PACA++ security baseline and hardening roadmap

> Dates, commit IDs and deployment observations below describe historical checks. Before applying changes, compare the saved source pins and active deployments for the API, OPA, migration runner and backup runner with the approved release. Check the backup schedule and restore evidence separately.

**Scope:** this document covers this repository only: the FastAPI production-service gateway, PostgreSQL tenant-isolation implementation, Python reference prototype and its guarded agent runtime, the limited top-level compiler experiment, the separately packaged experimental legacy policy engine, and the host-side client in `agent/`. It does not describe or import the separate `PACA-Plus-Plus-New` implementation.

## Current verified release-assurance snapshot — 24 December 2026

The following is a read-only current snapshot for the connected
`PACA-Plus-Plus` production environment. It supersedes the older dated
deployment summaries below; those summaries remain historical evidence only.

- GitHub `main`: `b6c2e52c6a4d2921135882814e359f2b92276ee9`.
- Railway API, OPA, migration runner and backup runner all report the exact
  same deployed commit SHA. All four latest deployments succeeded.
- Current main push workflows: five workflow groups and 17 job runs
  completed successfully. The 12 required main ruleset contexts passed,
  including the seven-image build/scan/SBOM job and its fail-closed
  critical/fixable-HIGH vulnerability enforcement.
- API runs the FastAPI production service from `production_service`; its
  pre-deploy checks include synthetic OPA allow/deny, component restrictions
  and two-way PostgreSQL tenant-isolation checks. These are deployment
  readiness tests, not independent authorization certification.
- OPA selects the authenticated Railway Dockerfile and source entrypoint
  configuring HTTPS/TLS, token authentication and basic authorization.
  Live Production token acceptance, key rotation and Auth0 tenant settings
  remain unverified.
- Migration runner uses the direct isolated `--runtime-audit` entrypoint.
  Its live variable-name inventory contains no `AWS_*`, `S3_*` or
  `PACA_BACKUP_*` names. It is not running migration apply.
- Backup runner is scheduled at `30 20 * * *`. The current normal backup
  path still uses `DATABASE_URL`; a dedicated `PACA_BACKUP_DATABASE_URL`
  is not configured. Draft PR #259 proposes fail-closed use of the
  `paca_backup` login, but must not be merged or deployed until the role
  and authorized service configuration are provisioned and verified.
- Railway patch `85e2bcf4-0cc8-49bb-9884-6ef807849aa3` remains staged with
  four non-destructive `source.checkSuites: false → true` changes. It has
  not been accepted or deployed.
- The S3 backup bucket currently lists 45 encrypted archive objects and
  44 encrypted evidence sidecars. The latest archive (23 December 20:33:53
  UTC, 43,959 bytes) has a paired encrypted sidecar (20:33:56 UTC, 1,147
  bytes). The deployed source uploads the sidecar only after archive
  download/decryption, isolated PostgreSQL restore, v2 logical-data
  fingerprint verification, and a sidecar authentication round-trip. This
  is strong code-path-correlated evidence of the latest backup/restore
  completing; the encrypted sidecar payload was not decrypted in this audit.
- The 8 December archive
  `paca-prototype/postgres-20261208T064518Z.pacaenc` (14,093 bytes) is the
  only one of 45 archives without a paired evidence sidecar. It remains an
  unresolved orphan; the checked-in reconciliation path is non-destructive
  and was not invoked. No object was deleted or overwritten.
- PostgreSQL has one manual Railway volume backup dated 18 December, no
  native backup schedule and PITR disabled. This is separate from the
  application-managed encrypted S3 backup chain.
- Railway native monitors and project webhooks: zero. Dashboard query panels
  are not alert delivery.
- The active main ruleset requires all 12 CI contexts but currently requires
  zero approving reviews and no CODEOWNER review. Independent approval is
  therefore not enforced.
- No connected Auth0 Production management source or independent external
  assessor report is available. Neither is claimed as verified/completed.

Do not interpret a successful deployment, a passing CI workflow, or a
historical verifier result as production acceptance or independent
assessment. No production configuration, secrets, database, backup,
deployment, plan or identity-provider settings were changed by this snapshot.

## Historical implementation and deployment snapshot — 11 December 2026 (superseded)

The PR #134 merge commit is `d480b138b0f16192858ced4027453ba359130413`, produced after exact-head validation. Post-merge push workflows for compiler regressions, interactive demo, production service, prototype/hardening and LangGraph adapter passed (runs 48735974601, 48735974514, 48735974576, 48735974526 and 48735974550). The security/supply-chain workflow (run 48735974519) also completed successfully, including lock generation, CodeQL, all five Python dependency-audit jobs, container vulnerability inventory and SBOM generation. Its Trivy scans remain report-only (`exit-code: 0`) and ignore unfixed findings; this is not a blocking severity gate or proof that every image finding has been independently dispositioned.

The merge did not change Railway. The API remains in maintenance mode; the staged Railway patch still references older API/OPA revisions; the live OPA deployment remains on its older branch/image while the new main-branch OPA candidate uses a different path, command and port. The candidate image does not enable OPA server-side authentication/authorization. The Railway PostgreSQL database has no native backup objects or schedules and PITR is disabled. No live database migration, backup/restore, service deployment or cutover is evidenced by these repository checks.

The connection reports `protected=false` and no rulesets, but cannot read the classic branch-protection details (HTTP 403). Required-check and review enforcement therefore remains unverified; a repository owner must confirm it directly in GitHub settings. No independent human security approval or external assessment is recorded for the merged candidate. This engineering evidence record is not production approval.

**Review date:** 8 December 2026.

**Implementation baseline:** `main` at `61284d8ab393daf1cac06d69a2e46e814b7c4710` (2 December 2026). This includes the LangGraph identity/recovery corrections, prototype persistence modularization, integrated OIDC-to-LangGraph PostgreSQL persistence test, local and containerized demonstrations, bounded demo identity responses, bounded legacy policy-file reads, legacy policy package test-discovery and metadata corrections, and the prototype audit-exporter command deconfliction. PRs #75, #76, #77, #79 and #80 are merged. **Verified CI evidence snapshot:** all four repository workflows passed on this exact implementation commit: [production-service run 46866824713](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/46866824713), [LangGraph run 46866824482](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/46866824482), [prototype run 46866824597](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/46866824597), and [compiler/legacy-policy run 46866824874](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/46866824874). The production-service workflow exposes seven successful checks, including local and containerized demonstrations. The prototype suite passed 178 tests, including the new packaging-entry-point regression; the legacy policy suite passed 14 tests in the compiler workflow. These are CI results for this exact commit, not an independent security assessment. The production-service workflow exercises Keycloak-issued tokens, FastAPI, OPA, gateway PostgreSQL and a separate non-root LangGraph agent container with PostgreSQL checkpointing, framework storage and a separately permissioned operation ledger. The deterministic model and synthetic identities keep the demonstration reproducible. See [SECURITY_AUDIT.md](SECURITY_AUDIT.md) for exact run links and limitations. This is an engineering evidence record, not an independent security assessment.

**Follow-up boundary (4 December 2026):** commits after the historical evidence baseline add Railway prototype deployment documentation, a Railway-compatible container, and configurable Auth0 namespaced-claim support. Those follow-up changes are not covered by the CI run links above. The current local audit found 109 focused production-service tests passing; full production-service collection additionally requires the optional LangGraph dependencies, and POSIX filesystem-hardening cases require Linux/WSL/Docker/CI. Do not attribute the historical CI results to the follow-up commits without rerunning the workflows on the exact current commit.

**Current implementation snapshot (6 December 2026):** `main` is at `014253c36ba9eff50931f4299173d30fb927d200`, which includes the tenant-scoped AI application registry, partial risk register, manually invoked repeated-denial alert evaluator, manual incident workflow with transactional containment, tenant-scoped governance snapshot/report APIs and the read-only browser console merged in [PR #97](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/pull/97). All four repository workflows passed on this exact merge commit: [production service run 47626083533](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/47626083533), [prototype/hardening run 47626083623](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/47626083623), [compiler regression run 47626083574](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/47626083574), and [LangGraph adapter run 47626083725](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/47626083725). These CI results verify the exact merged baseline, not production readiness or an independent assessment.

**Historical candidate note (6 December 2026):** the enterprise-policy/DLP work described in the preceding historical review was later merged in PR #98. It is part of current `main`; the old candidate statement above is retained only as a dated record and must not be read as current status.

**Pre-PR #102 repository baseline (8 December 2026):** Immediately before the risk-mitigation follow-through in PR #102, `main` was at `6781a0307b949283120bb665913255817fa6b75a`, the squash merge for PR #101. PRs #98 (enterprise policy, bounded DLP and advisory analyst), #99 (standalone interactive dashboard), #100 (evidence corrections) and #101 (three-workload backend integration and resource-tagged department/data-scope enforcement) are merged. All four push-triggered repository workflows passed on this exact commit: [production service run 47978715302](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/47978715302), [prototype/hardening run 47978715220](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/47978715220), [LangGraph adapter run 47978715301](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/47978715301), and [compiler regression run 47978715325](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/47978715325). These are CI results for the identified commit only, using declared synthetic paths; they do not establish production readiness, an independent security assessment or live deployment.

The repository does not establish a live Railway deployment or live recovery of the PACA++ database. PR #101, PR #102 and PR #104 did not perform a Railway deployment, live database migration, production data change, production secret/environment change, enforcement-flag change or backup execution. The standalone dashboard remains synthetic and browser-local. PR #101 adds the backend OIDC/OPA/PostgreSQL three-workload integration plus resource-tagged department/data-scope enforcement; its exact merge-commit push workflows are linked above. PR #102's merged commit is `db1d13809383815b08b496a1e674a69a0be1df4d`; it adds tenant-scoped mitigation/evidence lifecycle, optional policy inheritance and opt-in PACA-local assignment validation. PR #104's merged commit is `63c99a9e26da5de7aefca727c0a98119e534c416`; it adds a separate one-shot encrypted PostgreSQL backup and restore-verification helper. The integrations use synthetic Keycloak identities/resources and ephemeral test databases. All four post-merge `main` push workflows on the PR #104 merge commit `63c99a9e26da5de7aefca727c0a98119e534c416` passed: runs 48134012798, 48134012574, 48134012650 and 48134012817. The broader platform remains a prototype: bounded detectors, manual alert evaluation, human-driven incident response, incomplete enterprise identity/department administration and no independent external security assessment.

The enterprise target remains **partially implemented**. The three-workload backend integration is present and tested. PR #102 is merged and adds tenant-scoped versioned mitigation tasks, opaque evidence references/SHA-256 digests, independent evidence verification, append-only history, database closure guards, optional application/department/environment/tenant policy assignments, optional validation of active risk owners/mitigation owners/incident assignees against a manually maintained PACA-local OIDC-subject roster, expanded opt-in DLP heuristics, and an AES-256-GCM evidence-artifact upload/download API with a 1 MiB plaintext limit. Uploaded bytes must match the supplied metadata digest; the vault authenticates encrypted storage but does not authenticate the source system or prove artifact genuineness. The roster is not synchronized with external IdP/SCIM, and key rotation is not implemented. PR #104 is merged and adds a one-shot encrypted PostgreSQL backup and isolated restore-verification helper; its CI restore uses synthetic data and does not prove recoverability of the live Railway database, external object-store retention, separate-account custody or independently held keys. The governance console and JSON/CSV exports still show bounded read-only task/evidence metadata; artifact transfer and governance mutations use separate authenticated APIs. Continuous monitoring, automatic alert-to-incident creation, full enterprise directory administration, comprehensive data classification/reporting, and independent security assessment remain incomplete. Keep the roadmap's 0/14 full-scope tracker conservative until every defined gate is fully connected and supported by reproducible evidence. Required-status-check protection remains unverified through the connected integration: repository metadata reports `protected=false` and the rulesets collection is empty, but the classic branch-protection details endpoint returns HTTP 403. Passing CI must not be treated as an enforced merge gate until an owner/admin confirms the ruleset directly.

**Earlier PR #102 dashboard-code checkpoint (8 December 2026):** commit `20db8db587f731b2f4ef66a7de8a516c384b3592` was an earlier fully tested dashboard candidate, not the final branch head.

**Historical PR #102 exact-source CI evidence (pre-merge):** Revision `9038265426f70a1538de57b28247af3334282e98` passed all four PR workflows: [production service run 48117288651](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/48117288651), [prototype/hardening run 48117288629](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/48117288629), [LangGraph adapter run 48117288700](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/48117288700), and [compiler regression run 48117288845](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/48117288845). These runs are retained as historical evidence for that source revision only; the final PR #102 merge and combined PR #104 validation records above supersede them for current status. This is synthetic CI evidence—not live Railway deployment, live customer data, independent security assessment or production approval.

This is a threat-informed engineering baseline, not a certification, compliance assessment, independent penetration test or proof of effectiveness. The frameworks below are used as design and verification references; PACA++ does not claim conformance to every requirement in them. The legacy policy engine is an isolated experimental package; its test results do not validate the production gateway or establish policy-language standards conformance.

## 1. Current reference baseline

| Reference | Relevant guidance | How PACA++ uses it |
|---|---|---|
| [NIST SP 800-207 — Zero Trust Architecture](https://csrc.nist.gov/pubs/sp/800/207/final) | Do not infer trust from network location; make access decisions about subjects and protected resources. | Treat the API as a policy enforcement point; authenticate the caller and resolve trusted resource context before each protected action. |
| [IETF RFC 9700 — OAuth 2.0 Security Best Current Practice](https://www.rfc-editor.org/rfc/rfc9700.html) | Restrict token privileges and audiences; consider sender-constrained tokens such as DPoP or mutual TLS to reduce bearer-token replay. | Pin issuer, audience and RS256; use HTTPS JWKS and a configured access-token-only claim. DPoP/mTLS sender-constrained access tokens are not implemented in this repository. |
| [IETF RFC 8725 — JSON Web Token Best Current Practices](https://www.rfc-editor.org/rfc/rfc8725.html) | Pin acceptable algorithms, validate issuer and audience, do not trust token-supplied key URLs, and use mutually exclusive validation rules for different JWT kinds. | Use a fixed configured JWKS endpoint, RS256-only verification, issuer/audience checks, required claims and the configured `token_use=access` marker. The gateway can use independent OAuth 2.0 client-credentials providers for OPA and downstream API routes; each uses client_secret_basic, in-memory expiry-aware caching, synchronized proactive refresh, and fail-closed behavior after expiry. Static bearer tokens remain supported as a mutually exclusive compatibility mode. When configured, each provider sends its fixed RFC 8707 `resource` indicator; remote OAuth configurations require a resource value for audience restriction, and OPA/downstream integrations cannot reuse the same resource indicator. The provider does not dynamically select an audience per route; the authorization server must issue the correct token and the receiving service must validate its audience and scope. OPA responses are capped at 1 MB. The resulting access tokens are still bearer tokens; DPoP/mTLS sender constraint is not implemented or claimed without authorization-server issuance and resource-server verification. The service does not claim full RFC 9068 JWT Access Token Profile conformance. |
| [IETF RFC 9449 — DPoP](https://www.rfc-editor.org/rfc/rfc9449.html) | Bind OAuth tokens to proof of possession to reduce replay of stolen tokens. | Not implemented: a client-side DPoP header alone is insufficient. The authorization server must issue a DPoP-bound token and each protected resource must validate the proof, token binding, nonce/replay rules, HTTP method and target URI. |
| [OWASP API Security Top 10:2023](https://owasp.org/API-Security/) | Broken object/function authorization, authentication failures, unrestricted resource consumption, SSRF, misconfiguration and unsafe upstream API consumption. | Test tenant/resource ownership and action/scope rules; constrain routes and input sizes; require network controls and deployment-level rate limits. |
| [OWASP ASVS 5.0.0](https://asvs.owasp.org/) | A verification requirement catalogue for web applications and services. | Use as a test-planning and review checklist. No ASVS level or compliance claim is made. |
| [OWASP Top 10 for Agentic Applications 2026](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/) and [Securing Agentic Applications V2](https://genai.owasp.org/resource/securing-agentic-applications-v2/) | Threats and mitigations spanning agent identity, tool misuse, runtime protection, supply chain and assurance testing. V2 was published 10 November 2026. | Map guarded tool calls, trusted tool/resource configuration, provenance, output boundaries, least privilege and end-to-end host integration to these concerns. |
| [OWASP Agent Control Standard (ACS)](https://genai.owasp.org/resource/agent-control-standard-acs/) | Emerging guidance for inspectable, traceable and runtime-controllable agents and policy hooks. | A future interoperability target for framework hooks; this repository does not yet implement ACS middleware or claim ACS conformance. |
| [NIST AI RMF Generative AI Profile (AI 600-1)](https://airc.nist.gov/technical-reports/) | Voluntary risk management guidance for generative-AI systems, including testing, evaluation and governance. | Use to structure the risk register and evaluation plan; not a technical security certification. |

## 2. Implemented controls and evidence boundaries

| Security objective | Implemented control in this repository | Evidence that should be checked | Boundary that remains |
|---|---|---|---|
| Authenticate the API caller | Production service validates signed RS256 tokens against one configured HTTPS JWKS endpoint, exact issuer and audience, expiry/issue time, tenant claim and a configured access-token-purpose marker (default `token_use=access`). | `production_service/tests/test_clients.py`; `production_service/tests/test_oidc_integration.py`; Keycloak CI job. | The token-purpose marker must be configured by the trusted issuer in access tokens only. Bearer tokens are replayable if stolen; DPoP/mTLS and immediate token revocation are not implemented. |
| Prevent cross-tenant resource lookups | Tenant comes from the verified token. Resource lookup uses tenant-scoped rows; PostgreSQL RLS verifies a short-lived HMAC context bound to tenant, principal, backend PID and transaction ID. | `production_service/tests/test_postgres_store.py`; `production_service/tests/test_tenant_context.py`; runtime-role and key-forgery tests in CI. | This is tenant isolation, not per-principal row isolation by itself. OPA/application checks still enforce ownership. API/key, host, database-owner and superuser compromise remain outside this boundary. |
| Make authorization decisions fail closed | OPA decision requires a boolean result and the expected policy revision; missing/malformed/unavailable results are not permits. For remote OPA, PACA sends a dedicated bearer credential over HTTPS, but OPA server-side authentication is not enabled by the client: OPA defaults authentication and authorization to off. The remote OPA operator must enable token authentication and an authorization policy (for example, `--authentication=token` and `--authorization=basic` with default-deny `system.authz` rules) that validates the token and permits only the required decision API. Also require TLS and test rejection of missing/invalid credentials. The private local Compose OPA instead relies on its internal network boundary. Policy uses tenant, resource status, scopes, tool registration and ownership/admin rules. | OPA policy tests; `production_service/tests/test_service.py`; real OPA CI smoke test. | A correct result depends on accurate issuer-controlled claims, trusted resource provisioning and controlled policy rollout. |
| Bind permits to the exact operation | Short-lived permits bind principal/tenant, action, resource, argument digest, trusted-context digest and policy revision. Execution re-fetches current context and the persistent store locks/checks resource state before claiming execution. | `production_service/tests/test_service.py`; `production_service/tests/test_postgres_store.py`; full Keycloak/PostgreSQL/OPA integration workflow. | Policy/context changes cannot be made atomic with every arbitrary downstream service effect. Keep the permit short-lived and test the deployed effect integration. |
| Avoid duplicate external operations | Durable local execution claims and idempotency keys; unknown outcomes are not automatically replayed. | Store concurrency/idempotency tests and adapter fault tests. | Exactly-once remote execution is not provided unless the downstream service has a compatible durable idempotency and reconciliation contract. |
| Classify upstream failures conservatively | The production HTTP adapter treats every non-2xx response as outcome-unknown by default. Specific 4xx responses can be classified as definite no-effect rejections only when a route explicitly declares a documented upstream guarantee. Redirects are not followed. | `production_service/tests/test_adapters.py`. | The route-level no-effect status list is a trust decision about the upstream contract. Verify it against the actual upstream implementation; do not infer it from the HTTP status family. |
| Provide a guarded agent reference path | Prototype tool boundaries validate allowlists, action/resource bindings, JSON argument schemas, budgets and trusted approval evidence. The reference runtime orders retrieval, model turns, tool calls and output release. Shared hardening errors/helpers and the SQLite permit/idempotency/audit store now live in `hardening_core.py` and `sqlite_store.py`; `hardening.py` remains the compatibility facade. | `prototype/tests/test_agent_boundary.py`; `prototype/tests/test_agent_runtime.py`; `prototype/tests/test_hardening.py`; `prototype/docs/THREAT_COVERAGE.md`. | A host can bypass an in-process runtime unless all protected paths are integrated and downstream access is constrained. The reference runtime is not a vendor SDK or universal prompt-injection detector. High-impact tools requiring approval fail closed until a trusted approval integration exists. The module split preserves existing behavior and imports; it does not change the prototype's trust boundary. |
| Route LangGraph protected tools through PACA | `agent/langgraph_adapter.py` builds a LangGraph `StateGraph`/`ToolNode` from a host-configured operation allowlist; it obtains tenant/principal identity, trusted-context digest and policy revision from the PACA gateway's JWT-verified authorization response, re-authorizes before journal access/replay, and scopes journal/idempotency identity accordingly. It persists a dispatch-start marker and refreshes a permit only before any execution request may have been sent. | `agent/langgraph_tests/`; `.github/workflows/langgraph-agent.yml`; PostgreSQL-backed identity-scope, legacy-row and pre-dispatch permit-refresh tests; Keycloak/OPA/PostgreSQL `file.read` integration; `scripts/run-containerized-agent-demo.sh`; `agent/security_harness/production_agent_probe.py`. | PR #46 merged identity-scoped replay; PR #49 merged the dispatch marker and conservative pre-dispatch permit renewal. PR #56 added the integrated Keycloak-to-gateway-to-LangGraph PostgreSQL persistence path. PR #59 adds a separate Dockerized non-root agent host using the actual production gateway, OPA, PostgreSQL and test Keycloak realm. The implementation commit `0855aca3caa5273d9278cf42eeda89c888e48acd` passed all four workflows; see [production-service run 46784843372](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/46784843372) and [LangGraph run 46784843437](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/46784843437). The agent has no direct route to the gateway DB, OPA, API, Keycloak or public internet, and the protected file is not mounted into it. The model and identities remain deterministic/synthetic; this does not establish live-model behavior, arbitrary-host mediation, token refresh/revocation or independent host/kernel assessment. Unknown post-dispatch outcomes still require reconciliation. |
| Validate optional inter-agent ingress in the prototype runtime | `prototype/src/paca_mvp/agent_runtime.py` accepts authenticated host-supplied inter-agent envelopes and invokes the supplied per-run `InterAgentMessageBoundary` before retrieval or model execution. The boundary checks the authenticated sender against configured routes, recipient, envelope shape, message size and replay; accepted content is labelled `untrusted_agent_message`. | `prototype/tests/test_agent_runtime.py` and `prototype/tests/test_inter_agent_boundary.py`; prototype/hardening workflow. PR #61 integrates the boundary with `GuardedAgentRuntime`; its exact PR head `a6f8b7cbeda187c268faca4997ff65baf860cd10` passed all four repository workflows, and the squash merge is `7b2c13822cecf708bcf5ad1a55dcb37684f7212d`. | The host must authenticate the sender at the transport layer and supply that verified identity separately; this code does not authenticate transport credentials. Replay tracking is in memory for one receiver-run boundary instance, not durable or distributed. It does not detect semantic prompt injection or prove that every host ingress path uses this runtime. |
| Reduce unsafe content influence | Provenance-aware retrieval, untrusted labels for tool results, bounded context and output checks. | Prototype content-boundary and runtime tests. | Labels do not prove truth or stop semantic prompt injection. Output filtering is not comprehensive DLP; multimodal inspection is not implemented. |
| Limit HTTP request ambiguity and size | Production API rejects selected duplicate security/framing headers and conflicting request framing, and applies a bounded request body. HTTP adapters use configured routes, fixed upstream origins and no redirects. | `production_service/tests/test_http_boundary.py`; adapter tests. | Rate/concurrency controls, TLS ingress, DNS/egress restrictions, WAF/API gateway policy and service-level monitoring must be configured at deployment. |
| Preserve audit evidence | Production service writes structured audit events transactionally with relevant state transitions. Prototype includes hash-linked audit and an at-least-once outbox/export worker. | Production audit/store tests; prototype audit export tests. | Production-service audit is not immutable against database administrators and no independent WORM/SIEM destination is provisioned by this repository. The prototype exporter requires a separately operated idempotent receiver. |

### Request correlation and ingress controls

The FastAPI path returns a generated request ID and W3C traceparent context, emits bounded JSON request-completion logs, and propagates request ID/traceparent to OPA and configured downstream HTTP calls. An optional authenticated Prometheus endpoint exposes request counters and latency histograms; it is disabled by default and uses multiprocess aggregation in the supplied Docker images. This is not a full OpenTelemetry SDK/exporter, database span instrumentation, tenant quota system or metrics alerting backend.

The API request-body/header boundary is not a rate limiter. A sample Nginx edge configuration at `production_service/ingress/nginx-paca.conf` applies per-source-IP request-rate and concurrent-connection limits. It is not enabled by Compose or Railway automatically, does not provide tenant quotas and must be deployed with trusted-proxy CIDRs configured correctly. The deployment operator remains responsible for service/tenant quotas, WAF/ingress controls and abuse monitoring.

## 3. Execution and retry contract

The safe client integration is deliberately two-phase:

1. Call `POST /v1/authorizations` and persist the returned `permit_id`.
2. Choose one idempotency key for the logical protected operation and persist it with the operation record.
3. Call `POST /v1/executions` with the same action, resource, arguments, permit ID and idempotency key.
4. If the request times out or the connection drops, retry only the execution request with the **same permit ID and idempotency key**. Do not obtain a new permit merely because the execution response was lost.
5. If PACA returns `status=unknown`, inspect the execution status and reconcile the downstream system before deciding whether a retry or compensating action is safe.

The convenience `PACAClient.authorize_and_execute()` method exposes an issued `permit_id` on execution-request errors, but applications that need process-restart-safe retries should use `authorize()` and `execute()` separately and durably store both identifiers.

A database transaction cannot atomically commit an arbitrary remote HTTP/API effect. A local idempotency record does not force the downstream API to deduplicate. No component should claim exactly-once delivery without a tested downstream contract.

## 4. Prioritized gaps before sensitive production use

These are deployment and engineering gates, not claims that the repository already provides them.

### Priority 0 — required for a real sensitive deployment

- Complete a deployment-specific threat model and independent security review.
- Use a real HTTPS identity provider and JWKS endpoint; verify the access-only token marker, tenant/role/scope governance, audience restriction, key rotation, expiry and revocation response.
- Use least-privilege database roles, separate signing/database credentials, remote PostgreSQL TLS peer verification, backup/restore drills and an approved key-rotation procedure.
- Put the API behind authenticated TLS ingress with request, tenant and concurrency limits. Do not expose unauthenticated OPA or database interfaces.
- Enforce egress allowlists and network segmentation. Every upstream route must be administrator-configured and its idempotency, redirect, timeout and failure semantics tested.
- Export security audit records to independently controlled, retention-protected storage. Restrict and monitor access to both the application and audit database.
- Integrate the LangGraph reference adapter into an actual agent host and validate its model/provider, identity and token lifecycle. CI already exercises the PostgreSQL-backed checkpointer, framework store and operation ledger with deterministic model/gateway doubles. The remaining assurance work is host-specific: inventory alternate effect paths, constrain credentials and network access, and independently test that protected effects cannot bypass the configured adapter.
- Add approval gates for high-impact/destructive actions using a separately authenticated approval service. Never accept approval state from model output.

### Priority 1 — high-value hardening

- Add sender-constrained access tokens using DPoP or mutual TLS where the identity provider and client ecosystem support it; otherwise use tightly scoped, short-lived bearer tokens and document the residual replay risk.
- Establish a tested token revocation strategy. The current verifier validates token cryptography and claims but does not consult a per-token revocation/denylist service.
- Deploy and validate the sample Nginx or equivalent ingress request/concurrency limits; add tenant/principal quotas, abuse monitoring, alerting and resource-consumption controls in the trusted deployment boundary.
- Configure an operational metrics backend and alerting. Current JSON request logs, W3C trace-context propagation and Prometheus counters/histograms are operational signals, not a full OpenTelemetry SDK/exporter, database span instrumentation or alerting system.
- Run fault-injection tests against each real downstream adapter, including timeout-after-commit, gateway 4xx/5xx after partial work, process termination, duplicate submission and reconciliation.
- Run a reproducible agent-security evaluation against relevant external tasks and conventional baselines. Report attack success, benign utility, false denials, latency, throughput and recovery; do not infer superiority from the repository's hand-authored tests.

### Priority 2 — interoperability and expanded assurance

- Add adapters for additional frameworks only when each can preserve trusted identity, bind the complete effect-relevant request, enforce the guard at the actual executor boundary and demonstrate no-bypass behavior; the existing LangGraph reference adapter still needs deployment-specific host/no-bypass validation.
- Add an MCP server/client integration only with the MCP authorization and token-audience requirements implemented at the transport boundary; this repository currently does not claim MCP support.
- Evaluate adoption of the OWASP Agent Control Standard hooks and map applicable OWASP ASVS/AISVS requirements into testable acceptance criteria.
- Add multimodal and whole-plan/compositional attack coverage only with explicit implementations and independent test corpora.

## 5. Release evidence rule

A green CI run means only that the workflows declared in that exact commit passed. It does not establish a certification, independent audit, complete standards conformance, real-host integration, effectiveness against unknown attacks or production approval.

Every release or research claim should identify:
- repository and exact commit SHA;
- component and configuration exercised;
- test or benchmark corpus, version and seed;
- test result, skipped cases and failure handling;
- external systems and trust assumptions;
- residual risks and unsupported integrations.

Keep the separate `PACA-Plus-Plus-New` codebase and its benchmark evidence out of this repository's release claims.

