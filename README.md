# PACA++ — Enterprise AI Security

**Product vision:** an integrated enterprise AI security prototype for AI-system inventory, governance, policy control, data protection, access enforcement, risk management, monitoring and incident response.

**Existing enforcement foundation:** Policy-Aware Authorization and Controlled Action. The current repository contains a substantial authorization gateway and related reference components; the broader enterprise governance capabilities are a target to build, not a claim that they are all implemented today.

PACA++ is a security-engineering prototype for policy-aware authorization at the boundary where an application or AI agent attempts a protected action. The gateway binds authorization decisions to the authenticated principal, tenant, action, resource, arguments, trusted context and policy revision.

**Status:** enterprise AI security prototype intended for technical demonstration, portfolio review and controlled evaluation. It is not independently security-assessed, formally verified, standards-certified or approved for sensitive production deployment. Passing CI demonstrates only the specific tests that ran on the exact commit.

**Public interactive walkthrough:** the `demo_site/` page is a self-contained visitor demo with synthetic workload governance, policy lifecycle, action authorization, data-protection, incident and audit exercises. It is hosted as an isolated service in the existing Railway project `PACA-Plus-Plus-Demo`; it does not connect to PACA's API, OPA, PostgreSQL, an identity provider or a model. **Live public demo:** [https://paca-ai-security-demo-production.up.railway.app](https://paca-ai-security-demo-production.up.railway.app) · Uses synthetic, browser-local scenarios only; no live tenant data is exposed. See [the public demo guide](docs/PUBLIC_DEMO.md). The authenticated FastAPI `/governance` console remains a separate operator interface and is not exposed as a public data dashboard.

**Working AI security operations slice (merged PR #98):** PACA++ can triage tenant-scoped alerts produced by its manually invoked repeated-authorization-denial evaluator. The analyst sends minimized event evidence to an optional configured model, validates response schema and cited event IDs, and gives human-review recommendations without response tools. A deterministic fallback exists. This is a narrow advisory workflow—not continuous detection, a SIEM, an autonomous SOC, or evidence of model accuracy. The standalone `demo_site/` dashboard is a separate synthetic browser simulation; it does not call the API or represent live telemetry.

## Enterprise AI Security prototype roadmap

The target lifecycle is:

**Discover AI systems → Register them → Assess risk → Approve them → Apply policies → Protect data → Enforce access → Monitor activity → Respond to incidents.**

**Canonical architecture:** PACA++ is organized around seven connected layers: (1) the production gateway as the authoritative enforcement point, (2) OIDC identity and trusted resource ownership, (3) OPA/Rego policy decisions, (4) permit-bound execution and idempotency, (5) gateway-mediated agent adapters, (6) tenant-scoped audit with optional independently administered immutable export, and (7) repeatable operations and CI. These are implementation boundaries, not a claim that every enterprise capability is complete. See [Architecture and Scope](docs/ARCHITECTURE_AND_SCOPE.md) for the precise contracts and limitations.

The detailed [Enterprise Prototype Scope and Completion Roadmap](docs/ENTERPRISE_PROTOTYPE_ROADMAP.md) records all 11 target capability areas, their acceptance tests, the target architecture, cross-cutting engineering requirements, nine implementation phases, the integrated three-application demonstration, explicit out-of-scope items, definition of done and a 14-item completion tracker.

## Current implementation status

PACA++ is a **partial, demonstrable software prototype**, not a complete enterprise security product.

**Implemented and exercised:**
- OIDC access-token validation, tenant-scoped PostgreSQL authorization state and OPA/Rego policy decisions.
- AI application registration, independent approval, suspension and revocation.
- Per-application versioned policies plus optional application/department/environment/tenant assignments with deterministic precedence; bounded input/output allow, redact and block checks.
- A tenant-scoped risk register, versioned mitigation tasks, optional local-roster owner validation, independent evidence review and database-enforced closure guards; encrypted evidence-artifact upload/download is available through a separate API.
- Manually invoked security-alert evaluation, manual incident handling and transactional workload containment.
- A same-origin governance console and JSON/CSV export. The console is read-only and displays bounded mitigation-task and evidence-review metadata.

**Known limits:** PR #102 was merged into `main` as `db1d13809383815b08b496a1e674a69a0be1df4d`; it adds optional policy inheritance, optional validation against a manually administered PACA-local OIDC-subject roster, bounded DLP heuristics and an AES-256-GCM evidence-artifact API. The roster is not synchronized with an external IdP/SCIM directory. Evidence-byte integrity checks do not authenticate the external source system; key rotation and external chain-of-custody are not implemented. PR #104 was merged into `main` as `63c99a9e26da5de7aefca727c0a98119e534c416`; it adds a separate one-shot encrypted PostgreSQL backup and isolated restore-verification helper. Its CI evidence does not prove a live Railway backup/restore, external object-store retention or independent key custody. PR #121 was merged as `b3e4327f38b57f71835b833cb1eafe2a1c67c4c9`; it strengthens the Railway migration's read-only preflight/postflight with schema-shape-bound exact row-count preservation for legacy AI registry tables, broader dependency inventory and matching runbook guidance. PR #122 was merged as `2241faf64dd7888443808057f4018d98e95217cd`; it preserves the legacy `ai_application_reviews.review_id` sequence and its default dependency when the old table is archived, and rejects shared sequence consumers transactionally. Both changes improve migration safety; neither performs production DDL or means the migration has been applied. DLP remains heuristic, alerts are not evaluated continuously, alert-to-incident creation is manual, full enterprise directory administration and comprehensive compliance reporting remain incomplete, and no independent external security assessment or production approval is claimed.

PR #101 established the earlier three-workload Keycloak/OPA/PostgreSQL demonstration. PR #102 and PR #104 are now also merged, with merge commits recorded above. All demonstrated workflows use disposable synthetic infrastructure; they are not live-deployment evidence. The roadmap's **0/14 fully verified gates** measures the broader enterprise acceptance objectives only; it is not the prototype-readiness score and does not mean zero working capabilities. The [seven core prototype acceptance capabilities](docs/ENTERPRISE_PROTOTYPE_ROADMAP.md#10-seven-core-prototype-capabilities--acceptance-assessment) are assessed separately from the 14 broader enterprise work areas; the same roadmap records which checks run in the main demo and which are covered by focused regression suites. The separate [14-work-area prototype-scope assessment](docs/ENTERPRISE_PROTOTYPE_ROADMAP.md#9-prototype-scope-assessment-of-the-14-work-areas) records the broader capability boundaries. See the [roadmap](docs/ENTERPRISE_PROTOTYPE_ROADMAP.md), [portfolio demo](docs/PORTFOLIO_DEMO.md) and [security review](docs/SECURITY_AUDIT.md) for exact evidence and remaining scope.

**Governance and AI security console:** after deploying the updated production-service package, open `/governance` on the same origin as the API. It requires an access token issued for the configured PACA API. Dashboard reads allow `admin`, `security` or `auditor`; AI alert triage requires `admin` or `security`. The page does not implement interactive OIDC login; it accepts a short-lived access token in memory only. All API authorization and tenant isolation remain server-side. Configure `PACA_SECURITY_ANALYST_API_URL`, `PACA_SECURITY_ANALYST_MODEL` and the optional server-side API key to enable model analysis.
The backend demonstration uses three synthetic applications: Synthetic Customer Support AI (approved), Synthetic Fraud Detection AI (approved), and Synthetic Document Processing AI (pending). It exercises registry-to-gateway enforcement, cross-department denial, allow/redact/block data handling, manually evaluated alerts, human-driven incident containment/suspension, workload authorization revocation, and persisted tenant-scoped governance-dashboard API data with CSV export. CI calls the dashboard API; it does not perform a browser end-to-end test of the `/governance` page. The standalone `demo_site/` remains a separate browser-local simulation and must not be presented as live telemetry.

**Start here:** [Repository/component guide](REPOSITORY_GUIDE.md) · [Seven-layer architecture diagrams](docs/ARCHITECTURE_DIAGRAMS.md) · [HTTP API reference](docs/API_REFERENCE.md) · [Adapter development](docs/ADAPTER_DEVELOPMENT.md) · [Policy authoring](docs/POLICY_AUTHORING.md) · [Repository governance](docs/REPOSITORY_GOVERNANCE.md) · [GitHub branch protection](docs/GITHUB_BRANCH_PROTECTION.md) · [Three-workload reviewer runbook](docs/THREE_WORKLOAD_DEMO.md) · [Production deployment](production_service/DEPLOYMENT.md) · [Security review](docs/SECURITY_AUDIT.md).

## Current verification and deployment state — 12 December 2026

Current GitHub `main` is `f7278e916134e541fb2ec89ff209fa4c9e7bbcab`; all five main push workflow suites passed on that exact commit. PRs #166 (repository/Railway reconciliation), #167 (authenticated TLS OPA runtime) and #168 (stored-routine migration guard) are open and unmerged; #167 is ready for review after all exact-head suites passed, and #168 is ready for review after its latest exact-head CI passed. Their heads and CI status must be checked on the exact current commits before review or merge. Earlier checks on superseded heads are not evidence for later commits. No submitted reviews were present on these PRs at the 12 December review. Green CI is not production approval.

The Railway backend remains restricted: the API is intentionally in maintenance mode and normal protected-action routes return 503; live OPA remains on the existing private `opa` endpoint; PostgreSQL 18.7 is online. The 16-change Railway candidate remains staged and unaccepted. PR #167's authenticated OPA image is a separate runtime and is not the image/start-command pair in that staged patch. Production IdP issuer/audience/client credentials, public signing JWKS, CA-issued OPA certificate and API trust anchor have not been provisioned and matched; do not invent or stage placeholder credentials. The migration remains blocked on a fresh exact-head preflight and human review of live stored-routine definitions and all external/offline consumers. No migration approval is established. See the [current security evidence](docs/SECURITY_AUDIT.md), [Railway runbook](production_service/docs/RAILWAY_PROTOTYPE_RUNBOOK.md) and [remote OPA authentication guide](production_service/docs/REMOTE_OPA_AUTH.md).

GitHub main-branch protection is not enabled and no repository rulesets were returned by the read-only check. The interactive-demo check now runs on main PRs in the reconciliation candidate, but it is not an enforced required check until an owner/admin creates and verifies a ruleset. The repository has **176 branch refs** and three open PRs; see [branch hygiene](docs/BRANCH_HYGIENE.md) and the [branch-protection setup record](docs/GITHUB_BRANCH_PROTECTION.md). No branch deletion or license selection has been performed.

## Core authorization flow

The production gateway implements a two-phase protocol:

1. Authenticate the caller using the configured OIDC issuer, JWKS endpoint, audience and access-token-purpose claim.
2. Retrieve trusted resource and authorization facts from server-controlled storage.
3. Ask Open Policy Agent (OPA) to evaluate the request against the configured Rego policy and expected policy revision.
4. Issue a short-lived permit bound to the principal, tenant, action, resource, argument digest, context digest and policy revision.
5. On execution, re-check the permit, request binding, current context and policy decision.
6. Atomically claim local execution/idempotency state before dispatching a configured adapter.
7. Persist the result, or classify an ambiguous remote outcome as unknown instead of blindly retrying it.

A local PostgreSQL transaction cannot atomically commit an arbitrary remote HTTP effect. Exactly-once remote execution is not guaranteed unless the downstream system independently provides a compatible durable idempotency and reconciliation contract.

## Repository components

| Path | Responsibility | Important boundary |
|---|---|---|
| `production_service/` | FastAPI gateway; RS256 OIDC access-token validation; OPA/Rego decisions; PostgreSQL permits, executions and tenant RLS; configured file/tool/HTTP adapters; separately configured OPA and downstream service credentials | Client credentials only add an outbound Authorization header. A remote OPA server must independently enable token/TLS authentication and a reviewed default-deny `system.authz` policy; the checked-in OPA image does not enable that server-side control. Keep it within a trusted private-service boundary until this is configured and tested. This is not a complete IAM platform or a guarantee that every host effect is mediated. |
| `agent/` | Standard-library PACA client and LangGraph `StateGraph`/`ToolNode` adapter with a PostgreSQL operation ledger | The journal is scoped to gateway-verified tenant/principal identity; a durable dispatch marker controls safe pre-dispatch permit renewal. The production-service CI includes a Keycloak-issued access-token flow through the FastAPI gateway, real OPA and gateway PostgreSQL, followed by a deterministic LangGraph model using PostgreSQL checkpointing, framework storage and a separately permissioned PostgreSQL operation ledger. Separate LangGraph tests use deterministic gateway doubles for restart and concurrency cases. A separate Docker harness tests one declared network topology; neither proves arbitrary host applications cannot bypass the gateway. |
| `prototype/` | Separate Python authorization/agent reference prototype, including a legacy in-memory engine and a distinct OPA/OIDC hardening path; shared hardening core and SQLite permit store are split into focused modules | Its stores, identity model and PostgreSQL isolation properties are not interchangeable with `production_service/`. Read its own threat and coverage documents. |
| `compiler/` | Experimental parser/emitter for a deliberately limited policy subset, tested by the compiler regression workflow | Not a standards-compliant ALFA/UCON+ compiler; generated Cedar/ASP text is not proven semantically equivalent. |
| `legacy_policy_engine/` | Separately packaged experimental legacy policy DSL parser/compiler/evaluator; its complete test directory runs in the compiler regression workflow | Distribution name is `paca-legacy-policy-engine`; not the production gateway, not the separate `PACA-Plus-Plus-New` implementation, and not a supported production API. |
| `archive/paca-plus-plus-new/` | Text-only historical snapshot and recovery notes for a separate repository | Not executable source and not evidence about this repository's implementation. |

The separate repository [PACA-Plus-Plus-New](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus-New) has a different provenance-focused reference-monitor scope. Do not transfer code, features, tests, attack results or benchmark evidence between the repositories.

## Security controls and limits

The production service includes:

- RS256 access-token verification against a configured issuer, audience and JWKS source, including an access-only token-purpose claim.
- OPA decisions with fail-closed handling and expected policy-revision checks.
- PostgreSQL row-level security for the gateway's tenant-bearing tables, using a short-lived HMAC-signed tenant context bound to the verified principal, backend PID and transaction ID.
- The OPA/Rego policy applies tenant, resource status, owner/admin, action and scope checks to supported operations. This branch adds exact-match enforcement for trusted resource `department_id` and `data_scopes` tags when registry enforcement supplies approved workload context. Untagged resources retain existing behavior; this does not provide a directory-backed department hierarchy or automatic resource classification.
- A tenant-scoped AI application registry now supports admin/security registration, inventory, reviewer history, and approval/suspension/revocation. Registration always starts pending; a registrant or declared owner cannot approve the application. Review transitions, append-only review history, audit events and revocation of all still-issued workload permits are committed in one transaction. Suspension/revocation is refused while a claimed external effect remains in the `executing` state; an already-dispatched effect is not represented as cancellable.
- With `PACA_ENFORCE_AI_APPLICATION_REGISTRY=true`, the gateway resolves the workload from the verified OIDC `workload_id` claim (or `sub` fallback), checks approval before resource lookup/OPA evaluation and permit issuance, and checks it again before execution. Each permit is bound to its application ID; suspension or revocation atomically invalidates all still-issued permits. Active executions serialize with review and block suspension/revocation until finalization. Unknown, pending, suspended and revoked workloads fail closed. The setting defaults to false; apply the registry schema/grants and independently approve all intended workloads before enabling it.
- Enterprise governance is partially implemented: tenant-scoped risk and mitigation records, independent evidence review, manually evaluated alerts, manual incident/containment workflows and a read-only governance console. The console shows bounded application, risk, mitigation-task and evidence-review metadata; task/evidence writes remain authenticated API operations, and external evidence files are never fetched. See `production_service/README.md` and the roadmap for exact API behavior and limitations.
- Restricted runtime database privileges and administrator-controlled resource provisioning.
- Permit/request binding, execution-time context and policy re-checks, local idempotency state and explicit unknown-outcome handling.
- Configurable effect adapters with fixed server-side route configuration, redirect rejection and bounded response handling.
- Optional, separately configured OAuth 2.0 client-credentials token acquisition for remote OPA and downstream APIs. The two integrations have independent configuration and credentials.
- An optional audit exporter for independently administered S3 Object Lock retention. The repository does not create or administer the external AWS account, bucket, KMS key or IAM policy.

The HMAC/RLS boundary is designed to constrain a party holding only the restricted runtime database credential under the tested conditions. It does not protect against compromise of the API process or HMAC key, database owner/superuser, host or database server. Local append-only audit protections are not immutable against privileged database administrators.

### Utilities that are not active gateway controls

`production_service/paca_service/dpop.py` contains a DPoP proof-validation utility and its unit tests, but the current FastAPI request path does not invoke it. Request correlation is wired: the gateway generates request IDs, propagates W3C traceparent headers to OPA and configured HTTP adapters, emits allow-listed JSON request-completion logs and offers an optional authenticated Prometheus `/metrics` endpoint (disabled by default). This is not a full OpenTelemetry SDK/exporter or database span integration.

### Agent integration boundary

The LangGraph adapter restricts model-proposed calls to host-configured PACA operations. Its journal is scoped to gateway-verified tenant/principal identity and binds the current authorization context. A durable dispatch marker permits renewal only before an execution request may have been sent; after that boundary the original permit/idempotency key are retained and uncertain outcomes require reconciliation. Its PostgreSQL CI tests exercise the checkpointer, framework store and operation ledger with a deterministic model and test gateway client. The host-isolation harness uses a test gateway and synthetic services. In a deployment, the host must still ensure that every sensitive effect has no alternate direct execution path and that network, filesystem, credential and downstream controls match the declared threat model.

## Running the local end-to-end demonstrations

For the fast synthetic Keycloak/OPA/PostgreSQL/LangGraph integration test, see [the local integration demo](docs/PORTFOLIO_DEMO.md#run-the-self-contained-local-integration-demonstration). From the repository root, install the locked environment and run:

```sh
uv sync --project ci --locked
uv run --project ci --locked --no-sync bash scripts/run-local-oidc-demo.sh
```

For the stronger containerized host demonstration, see [the production-gateway agent-host demo](docs/PORTFOLIO_DEMO.md#run-the-containerized-production-gateway-agent-host-demonstration). Install the host-side production-service dependencies from the committed hash lock, then run:

```sh
python -m pip install --require-hashes -r production_service/requirements-test.lock
python -m pip install --no-build-isolation --no-deps -e production_service
bash scripts/run-containerized-agent-demo.sh
```

It starts the actual production FastAPI container, OPA, PostgreSQL and test-only Keycloak, then runs a separate non-root LangGraph agent container through a restricted TLS proxy. The agent has no direct network path to the gateway database, OPA, API or Keycloak and does not receive the protected file mount.

## Running the production-service checks

The production-service package supports Python 3.11 or newer. The combined locked integration environment uses Python 3.12. From the repository root, run the complete collection (including OIDC/LangGraph integration) with:

~~~sh
uv sync --project ci --locked
uv run --project ci --locked --no-sync pytest production_service/tests -q
uv run --project ci --locked --no-sync ruff check production_service
~~~

On Windows, the POSIX filesystem-hardening cases are expected to be unavailable because the platform does not provide `O_NOFOLLOW`, FIFOs, Unix permission bits or unrestricted symlink creation. Run those cases in Linux/WSL or the repository's Docker/CI environment; do not weaken the adapter to make them pass on Windows.

The historical implementation validation for the PR #134 integration (11 December 2026) targeted merge commit `d480b138b0f16192858ced4027453ba359130413`. The compiler regression, interactive demo, production-service, prototype/hardening and LangGraph adapter push workflows passed: [compiler run 48735974601](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/48735974601), [interactive demo run 48735974514](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/48735974514), [production service run 48735974576](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/48735974576), [prototype/hardening run 48735974526](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/48735974526), and [LangGraph adapter run 48735974550](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/48735974550). The separate [security and supply-chain run 48735974519](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/48735974519) also completed successfully, including dependency-lock generation, CodeQL, all five Python dependency-audit jobs, container vulnerability inventory and SBOM generation. Its Trivy scans remain report-only (`exit-code: 0`) and ignore unfixed findings; a green workflow is not a blocking severity gate or proof that every image finding has been independently dispositioned. These are disposable CI results, not evidence of a live Railway deployment, live database backup/restore, customer-data validation, independent security assessment, certification or production approval.

The legacy policy-engine tests are installed and run separately by `.github/workflows/paca-fuzzer.yml`; they validate only that experimental package. The LangGraph integration dependencies are defined in `agent/pyproject.toml` and `agent/uv.lock`, with tests in `agent/langgraph_tests/`. The host-isolation harness is run from the repository root with:

~~~sh
bash agent/security_harness/run.sh
~~~

See [the architecture and scope contract](docs/ARCHITECTURE_AND_SCOPE.md), [the production-service threat model](production_service/THREAT_MODEL.md), [the prototype threat model](prototype/THREAT_MODEL.md), and [the evidence-based security review](docs/SECURITY_AUDIT.md) for component boundaries, assumptions, test evidence and remaining work.

