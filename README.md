# PACA++ — Enterprise AI Security

**Product vision:** an integrated enterprise AI security prototype for AI-system inventory, governance, policy control, data protection, access enforcement, risk management, monitoring and incident response.

**Existing enforcement foundation:** Policy-Aware Authorization and Controlled Action. The current repository contains a substantial authorization gateway and related reference components; the broader enterprise governance capabilities are a target to build, not a claim that they are all implemented today.

PACA++ is a security-engineering prototype for policy-aware authorization at the boundary where an application or AI agent attempts a protected action. The gateway binds authorization decisions to the authenticated principal, tenant, action, resource, arguments, trusted context and policy revision.

**Status:** enterprise AI security prototype intended for technical demonstration, portfolio review and controlled evaluation. It is not independently security-assessed, formally verified, standards-certified or approved for sensitive production deployment. Passing CI demonstrates only the specific tests that ran on the exact commit.

**Working AI security operations slice (merged PR #98):** PACA++ can triage tenant-scoped alerts produced by its manually invoked repeated-authorization-denial evaluator. The analyst sends minimized event evidence to an optional configured model, validates response schema and cited event IDs, and gives human-review recommendations without response tools. A deterministic fallback exists. This is a narrow advisory workflow—not continuous detection, a SIEM, an autonomous SOC, or evidence of model accuracy. The standalone `demo_site/` dashboard is a separate synthetic browser simulation; it does not call the API or represent live telemetry.

## Enterprise AI Security prototype roadmap

The target lifecycle is:

**Discover AI systems → Register them → Assess risk → Approve them → Apply policies → Protect data → Enforce access → Monitor activity → Respond to incidents.**

The detailed [Enterprise Prototype Scope and Completion Roadmap](docs/ENTERPRISE_PROTOTYPE_ROADMAP.md) records all 11 target capability areas, their acceptance tests, the target architecture, cross-cutting engineering requirements, nine implementation phases, the integrated three-application demonstration, explicit out-of-scope items, definition of done and a 14-item completion tracker.

**Status discipline:** the roadmap is a target specification, not a live implementation report. The production-service foundation includes OIDC access-token validation, OPA decisions, PostgreSQL tenant isolation, permit-bound execution, audit events and agent-framework integration. It also contains an opt-in, tenant-scoped AI application registry with independent reviewer approval, suspension and terminal revocation; a partial tenant-scoped risk register; a manually invoked repeated-denial alert evaluator; a manual incident workflow with transactional containment; tenant-scoped governance snapshot and JSON/CSV metadata-export APIs; and a same-origin read-only governance console. The current enterprise-policy increment adds one tenant-scoped policy per registered AI application, immutable numbered versions, test evidence, independent review, activation, deactivation and rollback, with active policy binding in the existing authorization and execution path. It also adds deterministic input/output detection and policy-driven allow/redact/block handling for a bounded set of email, phone, payment-card, labelled-credential and PAN patterns. Risk management now has versioned mitigation tasks and evidence metadata with append-only history, a one-time independent evidence-review decision, and database-enforced guards against completing a task or closing a risk while required evidence/work remains outstanding. Evidence content is not uploaded or fetched: PACA stores an opaque source reference and SHA-256 digest, and reviewers must inspect the source artefact out of band. These remain partial prototype capabilities: policy assignment is application-level (not department/environment policy inheritance), DLP is a deterministic heuristic rather than comprehensive data classification, and task owners are not checked against an enterprise identity directory. Department/user administration, automatic resource classification/tagging, an external evidence vault/chain-of-custody service, continuous monitoring, automated incident creation, and comprehensive compliance reporting remain incomplete. PR #101 is merged in `main` as `6781a0307b949283120bb665913255817fa6b75a`; its backend three-workload integration exercises the real test-Keycloak/PostgreSQL/OPA lifecycle, redaction/blocking, department/data-scope enforcement, alert triage, containment, dashboard/export, and Compose health/readiness checks. All four post-merge workflows passed on that exact commit: [production service](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/47978715302), [prototype/hardening](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/47978715220), [LangGraph adapter](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/47978715301), and [compiler regressions](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/47978715325). These are synthetic CI results, not a live deployment, independent assessment or proof that the full roadmap is complete. The enterprise roadmap tracker remains **0/14 fully verified target gates** as a conservative full-scope tracker.

**Governance and AI security console:** after deploying the updated production-service package, open `/governance` on the same origin as the API. It requires an access token issued for the configured PACA API. Dashboard reads allow `admin`, `security` or `auditor`; AI alert triage requires `admin` or `security`. The page does not implement interactive OIDC login; it accepts a short-lived access token in memory only. All API authorization and tenant isolation remain server-side. Configure `PACA_SECURITY_ANALYST_API_URL`, `PACA_SECURITY_ANALYST_MODEL` and the optional server-side API key to enable model analysis.
The required demonstration uses three synthetic applications: Customer Support AI (approved), Fraud Detection AI (approved), and Document Processing AI (pending). It must prove real registry-to-gateway enforcement, cross-department denial, allow/redact/block data handling, monitoring alerts, incident containment/suspension, policy or approval revocation, live dashboard data and report export. It must not rely on hard-coded metrics or simulated authorization outcomes.

**Start here:** [Three-workload reviewer runbook](docs/THREE_WORKLOAD_DEMO.md) · [Portfolio demonstration guide](docs/PORTFOLIO_DEMO.md) · [Architecture and scope](docs/ARCHITECTURE_AND_SCOPE.md) · [Production-service deployment](production_service/DEPLOYMENT.md) · [Security review and evidence](docs/SECURITY_AUDIT.md).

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
| `production_service/` | FastAPI gateway; RS256 OIDC access-token validation; OPA/Rego decisions; PostgreSQL permits, executions and tenant RLS; configured file/tool/HTTP adapters; separately configured OPA and downstream service credentials | Remote OPA and downstream API credentials can use distinct pre-provisioned bearer tokens or separately configured OAuth 2.0 client-credentials providers. This is not a complete IAM platform or a guarantee that every host effect is mediated. |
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
- The production service provides a partial tenant-scoped risk register, manually evaluated repeated-denial alerts, manual incident workflows with transactional workload containment, a tenant-scoped governance snapshot/report API, and a browser console at `/governance`. A tenant-scoped application policy lifecycle and deterministic input/output DLP are now implemented as partial capabilities: each application can have a versioned allowlist/data-handling policy; a version must be tested and independently approved before activation; policy changes are included in permit context and serialized against the final PostgreSQL execution claim; input is redacted/blocked before adapter dispatch; output is redacted/blocked before release; audit metadata excludes matched values. Limitations remain: there is no department/environment inheritance or user-directory integration, detectors are bounded regex/format heuristics, and policy administration is API-based rather than a full policy-authoring console. The new tenant-scoped risk mitigation API supports task assignment and versioned updates, evidence references/digests, independent evidence verification, append-only history and risk/task completion guards. The `/governance` console now displays bounded, read-only mitigation-task and evidence-review metadata, and JSON/CSV exports include the same metadata. Task/evidence changes remain authenticated API operations; the console does not fetch source artefacts. Continuous alert scheduling/notifications, automated alert-to-incident creation, enterprise directory validation, department/environment policy inheritance, and comprehensive compliance reporting remain incomplete. The browser console is a thin authenticated API client; it does not create a separate authorization path.
- Restricted runtime database privileges and administrator-controlled resource provisioning.
- Permit/request binding, execution-time context and policy re-checks, local idempotency state and explicit unknown-outcome handling.
- Configurable effect adapters with fixed server-side route configuration, redirect rejection and bounded response handling.
- Optional, separately configured OAuth 2.0 client-credentials token acquisition for remote OPA and downstream APIs. The two integrations have independent configuration and credentials.
- An optional audit exporter for independently administered S3 Object Lock retention. The repository does not create or administer the external AWS account, bucket, KMS key or IAM policy.

The HMAC/RLS boundary is designed to constrain a party holding only the restricted runtime database credential under the tested conditions. It does not protect against compromise of the API process or HMAC key, database owner/superuser, host or database server. Local append-only audit protections are not immutable against privileged database administrators.

### Utilities that are not active gateway controls

`production_service/paca_service/dpop.py` contains a DPoP proof-validation utility and its unit tests, but the current FastAPI request path does not invoke it. `production_service/paca_service/telemetry.py` contains a traceparent parser/generator and its unit tests, but the current gateway does not wire it into request middleware or propagate spans through OPA, PostgreSQL and downstream adapters. Do not treat either utility as an active gateway security or tracing control.

### Agent integration boundary

The LangGraph adapter restricts model-proposed calls to host-configured PACA operations. Its journal is scoped to gateway-verified tenant/principal identity and binds the current authorization context. A durable dispatch marker permits renewal only before an execution request may have been sent; after that boundary the original permit/idempotency key are retained and uncertain outcomes require reconciliation. Its PostgreSQL CI tests exercise the checkpointer, framework store and operation ledger with a deterministic model and test gateway client. The host-isolation harness uses a test gateway and synthetic services. In a deployment, the host must still ensure that every sensitive effect has no alternate direct execution path and that network, filesystem, credential and downstream controls match the declared threat model.

## Running the local end-to-end demonstrations

For the fast synthetic Keycloak/OPA/PostgreSQL/LangGraph integration test, see [the local integration demo](docs/PORTFOLIO_DEMO.md#run-the-self-contained-local-integration-demonstration) and run `bash scripts/run-local-oidc-demo.sh`. It exercises the FastAPI application in-process under its test client.

For the stronger containerized host demonstration, see [the production-gateway agent-host demo](docs/PORTFOLIO_DEMO.md#run-the-containerized-production-gateway-agent-host-demonstration) and run `bash scripts/run-containerized-agent-demo.sh`. It starts the actual production FastAPI container, OPA, PostgreSQL and test-only Keycloak, then runs a separate non-root LangGraph agent container through a restricted TLS proxy. The agent has no direct network path to the gateway database, OPA, API or Keycloak and does not receive the protected file mount.

## Running the production-service checks

The production-service package requires Python 3.11 or newer. The focused gateway suite can be run from `production_service/`. The complete collection, including the OIDC/LangGraph integration module, should be run from the repository root after installing the optional LangGraph test dependencies:

~~~sh
python -m pip install -e "production_service[dev,audit-export]" -r agent/requirements-langgraph.txt
PYTHONPATH=.:production_service pytest production_service/tests -q
ruff check production_service
~~~

On Windows, the POSIX filesystem-hardening cases are expected to be unavailable because the platform does not provide `O_NOFOLLOW`, FIFOs, Unix permission bits or unrestricted symlink creation. Run those cases in Linux/WSL or the repository's Docker/CI environment; do not weaken the adapter to make them pass on Windows.

The complete production-service GitHub Actions workflow additionally provisions PostgreSQL, starts pinned OPA, tests OPA allow/default-deny behavior, configures a real Keycloak test realm, exercises the OIDC-to-authorization/execution path and starts the Compose stack. A workflow step skipped after an earlier failure is not a passing test. The containerized production-gateway/agent-host demonstration also runs in the [verified production-service workflow](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/46866824713); the [LangGraph workflow](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/46866824482) exercises the durable agent adapter and Docker host-isolation harness.

The legacy policy-engine tests are installed and run separately by `.github/workflows/paca-fuzzer.yml`; they validate only that experimental package. The LangGraph integration dependencies and tests are defined separately in `agent/requirements-langgraph.txt` and `agent/langgraph_tests/`. The host-isolation harness is run from the repository root with:

~~~sh
bash agent/security_harness/run.sh
~~~

See [the architecture and scope contract](docs/ARCHITECTURE_AND_SCOPE.md), [the production-service threat model](production_service/THREAT_MODEL.md), [the prototype threat model](prototype/THREAT_MODEL.md), and [the evidence-based security review](docs/SECURITY_AUDIT.md) for component boundaries, assumptions, test evidence and remaining work.

