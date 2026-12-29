# PACA++ — Enterprise AI Security and Governance

**Can this AI application use this resource for this action, right now?** PACA++ helps security and platform teams answer that question and enforce the answer before the action runs.

PACA++ stands for **Policy-Aware Authorization and Controlled Action**. It is an open-architecture prototype for protecting enterprise AI applications. Its gateway checks the caller, tenant, resource and policy when issuing a short-lived permit. It checks again at execution, so a suspension can stop an action even after the application received permission.

[Try the local demo](#running-the-local-end-to-end-demonstrations) · [Operator quickstart](docs/PROTOTYPE_QUICKSTART.md) · [Explore the architecture](docs/ARCHITECTURE_AND_SCOPE.md) · [Review the evidence](#current-implementation-status)

**Evaluation status** — Use synthetic data in a controlled environment. Independent security assessment, certification, production capacity and suitability for sensitive workloads remain unverified. The gateway can enforce only operations routed through it. Restrict direct access to protected data, models and downstream APIs.

## Where PACA++ can help

Start a pilot with one of three workflows.

- **Internal AI assistants.** Check whether the caller and application may retrieve a document before its contents reach a model.
- **Multi-tenant SaaS.** Keep each customer's documents, execution permits and receipts within that customer's tenant.
- **Governance at runtime.** Make a change in application approval affect the next protected operation, then give reviewers an audit trail.

These examples describe potential deployments. Each requires trusted identity and ownership data, integration with the protected system and validation in the target environment.

| Sector | Example AI workflow | Decision to enforce |
|---|---|---|
| Banking | Branch assistant | May this employee retrieve this customer's record? |
| Healthcare | Clinical document summary | Is this care team authorised to use this record for the requested purpose? |
| Insurance | Claims processing | Is this model approved for this claim type? |
| Manufacturing | Equipment diagnostics | May this plant's assistant retrieve another site's engineering documents? |
| Government | Internal knowledge search | Is this document within the requesting department's remit? |
| Legal | Contract review | Does the user belong to the team assigned to this matter? |
| Education | Student support | May this adviser access the requested student's records? |
| SaaS | Customer support copilot | Does the requested execution receipt belong to the caller's tenant? |
| Enterprise IT | Shared AI platform | Is this application still approved to invoke this model? |
| Finance | Invoice classification | Are the input, model and policy approved, and is execution within budget? |

### Worked example — a suspended invoice application

A finance application requests `invoice.classify` for `invoice-features-v1`. The gateway uses signed synthetic features instead of accepting feature values from the caller. The [OPA policy](production_service/opa/policies/authz.rego) requires both `document:read` and `invoice:classify`, plus matching tenant, workload and resource checks.

| Scenario in the isolated integration test | Observed outcome |
|---|---|
| Approved owner submits the permitted operation | The fixture returns the label `review`. The receipt omits the label. |
| Another tenant requests the owner's receipt or tries to use its permit | The gateway returns HTTP 404. |
| The owner replays the completed request | The gateway returns HTTP 409 and requires a fresh read. |
| The daily execution budget is exhausted | Execution returns HTTP 429. |
| A reviewer suspends the application after permit issuance | Execution returns HTTP 403 with the code `workload_not_approved`. |

The [integration test](production_service/tests/test_oidc_integration.py) uses Keycloak, PostgreSQL and OPA with two synthetic tenants. It measures enforcement on a fixed example. It establishes neither fraud detection accuracy nor live Auth0 access. Hosted activation requires separate approvals and [signed document configuration](production_service/SIGNED_RETRIEVAL.md). See the [invoice review guide](production_service/docs/INVOICE_RELEASE_REVIEW.md).

## Choosing a demonstration

**Public interactive walkthrough** — the `demo_site/` page is a self-contained visitor demo with synthetic workload governance, policy lifecycle, action authorization, data-protection, incident and audit exercises. It does not connect to the PACA API, OPA, PostgreSQL, an identity provider or a model. The standalone demo is available in source for local evaluation; no separate live demo service is claimed. See [the public demo guide](docs/PUBLIC_DEMO.md). The authenticated FastAPI `/governance` console is a separate operator interface, not a public data dashboard.

**Connected operator console** — Open `/governance` on the API origin. The optional `/demo` route exercises protected execution through the same gateway and links back to governance; neither requires a separate hosted service. Use configured Auth0 sign-in or a short-lived PACA API access token. The API checks tenant and role for each request. `auditor`, `security` and `admin` can read reports. A read role alone grants no write access. See the [operator guide](production_service/README.md#governance-access-and-monitoring).

## How PACA++ fits into an enterprise

```mermaid
flowchart TD
    App[AI application] -->|Protected request| Gateway[FastAPI gateway]
    IdP[OIDC identity provider] -->|Signing keys| Gateway
    Gateway <-->|Tenant state, permits and audit| DB[(PostgreSQL)]
    Gateway <-->|Policy input and decision| OPA[Open Policy Agent]
    Gateway -->|Denied| Stop[Stop and record decision]
    Gateway -->|Allowed after recheck| Adapter[Configured adapter]
    Adapter --> Target[Document, model or business API]
```

The gateway enforces the decision. OPA evaluates policy. A model can advise an analyst, but its output cannot authorise an action. Agent integrations are optional. Teams can use the same control pattern for conventional AI applications without adopting an agent framework.

### Layered design and minimal architecture

| Layer | Technology | Why it is retained |
|---|---|---|
| Core enforcement | Python / FastAPI | Validate identity and handle policy-aware authorization and controlled execution |
| Policy decisions | OPA / Rego | Independent, versioned and deterministic policy evaluation |
| Durable state | PostgreSQL | Tenant isolation, permits, operation state, governance and audit evidence |
| Identity | Standard OIDC / OAuth 2.0; Auth0 for the hosted prototype | Replaceable identity provider; separate human and workload identities |
| Deployment and verification | Docker, Railway, GitHub Actions | Portable containers, managed prototype hosting and repeatable CI |
| Optional integrations | LangGraph adapter, security analyst and future threat-screening connectors | Integrate AI workloads or advisory intelligence without giving a model authority to approve actions |

### Integrated release contract

GitHub is the source and test authority; Railway hosts the API, private authenticated OPA, PostgreSQL and separated migration/backup runners; Auth0 issues audience-scoped identity tokens. A release requires reconciliation of the exact source revision, policy revision, identity/token contract, runtime settings, security scans, tenant-boundary tests and recovery evidence. Do not promote merely because a service reports healthy. Require independent review and CI before release, isolate credentials and rehearse rollback. The [integrated release gate](production_service/INTEGRATED_RELEASE_GATE.md) and [repository governance](docs/REPOSITORY_GOVERNANCE.md) document the operating boundaries.

Use [OWASP AISVS](https://github.com/OWASP/AISVS/releases), [OWASP ASVS](https://asvs.owasp.org/), [NIST AI RMF](https://www.nist.gov/itl/ai-risk-management-framework), [NIST Zero Trust Architecture](https://csrc.nist.gov/pubs/sp/800/207/final) and [OAuth security best current practice (RFC 9700)](https://www.rfc-editor.org/rfc/rfc9700) as engineering and verification references. The [AI controls and assurance plan](docs/AI_SECURITY_CONTROLS_AND_ASSURANCE_PLAN.md) and [versioned OWASP register](docs/OWASP_REVIEW.csv) track evidence and gaps. Mapping a requirement is not a verified pass or certification.

## Enterprise AI Security prototype roadmap

The next priorities build on the existing [authorization flow](#core-authorization-flow).

| Priority | What to demonstrate next |
|---|---|
| Continuous authorization and tenant isolation | Repeat the allow, denial, suspension and replay checks with separately authenticated hosted tenants. |
| Secure retrieval and provenance | Verify document access before retrieval, signed model and dataset identity, and handling of sensitive inputs and outputs. |
| Operational evidence and resilience | Correlate each decision with its audit record, test alert delivery and recovery, and measure tail latency and rejection rates under sustained load. |
| Portability and cost control | Validate additional identity providers and model adapters, enforce usage budgets and make deployment repeatable across environments. |

Potential integrations include Microsoft Entra ID, model APIs from OpenAI, Azure OpenAI, Anthropic and Google, self-hosted models and Kubernetes. Each needs its own compatibility and security tests. The [local quickstart](#running-the-local-end-to-end-demonstrations) runs an isolated demonstration. Bounded data checks cannot guarantee protection against every prompt injection or disclosure. High availability, automatic failover and one-command production deployment remain goals.

### Target lifecycle

**Discover AI systems → Register them → Assess risk → Approve them → Apply policies → Protect data → Enforce access → Monitor activity → Respond to incidents.**

**Canonical architecture:** PACA++ is organized around seven connected layers: (1) the production gateway as the authoritative enforcement point, (2) OIDC identity and trusted resource ownership, (3) OPA/Rego policy decisions, (4) permit-bound execution and idempotency, (5) gateway-mediated agent adapters, (6) tenant-scoped audit with optional independently administered immutable export, and (7) repeatable operations and CI. These are implementation boundaries, not a claim that every enterprise capability is complete. See [Architecture and Scope](docs/ARCHITECTURE_AND_SCOPE.md) for the precise contracts and limitations.

The detailed [Enterprise Prototype Scope and Completion Roadmap](docs/ENTERPRISE_PROTOTYPE_ROADMAP.md) records all 11 target capability areas, their acceptance tests, the target architecture, cross-cutting engineering requirements, nine implementation phases, the integrated three-application demonstration, explicit out-of-scope items, definition of done and a 14-item completion tracker.

## Current implementation status

PACA++ is a **partial, demonstrable software prototype**, not a complete enterprise security product.

**Implemented and exercised**

- OIDC access-token validation, tenant-scoped PostgreSQL authorization state and OPA/Rego policy decisions.
- AI application registration, independent approval, suspension and revocation.
- Per-application versioned policies plus optional application/department/environment/tenant assignments with deterministic precedence; bounded input/output allow, redact and block checks.
- A tenant-scoped risk register, versioned mitigation tasks, optional local-roster owner validation, independent evidence review and database-enforced closure guards; encrypted evidence-artifact upload/download is available through a separate API.
- Repeated-denial detection through an API request or an opt-in background monitor, advisory alert triage and human-directed incident containment.
- A governance console with bounded JSON/CSV exports and role-checked synthetic exercises. Exercises write persistent tenant records. Use an authorized test tenant.

**Limits.** Data protection uses bounded rules. A local assignment roster does not synchronize with an enterprise directory. Evidence hashes check byte integrity without establishing source authenticity. Alert triage can use a configured model or deterministic fallback and cannot perform containment. A successful backup job alone cannot establish independent key custody, retention or point-in-time recovery.

**Evidence.** The [roadmap](docs/ENTERPRISE_PROTOTYPE_ROADMAP.md) separates seven prototype capabilities from 14 broader enterprise work areas. For control evidence and gaps, see the [controls matrix](docs/ENTERPRISE_CONTROLS.md). Treat dated audits as snapshots. Check each release against its own CI results and live deployment records.

### What the integration demo proves
The backend demonstration uses three synthetic applications: Synthetic Customer Support AI (approved), Synthetic Fraud Detection AI (approved), and Synthetic Document Processing AI (pending). It exercises registry-to-gateway enforcement, cross-department denial, allow/redact/block data handling, manually evaluated alerts, human-driven incident containment/suspension, workload authorization revocation, and persisted tenant-scoped governance-dashboard API data with CSV export. CI calls the dashboard API; it does not perform a browser end-to-end test of the `/governance` page. The standalone `demo_site/` remains a separate browser-local simulation and must not be presented as live telemetry.

**Start here:** [Repository/component guide](REPOSITORY_GUIDE.md) · [Seven-layer architecture diagrams](docs/ARCHITECTURE_DIAGRAMS.md) · [HTTP API reference](docs/API_REFERENCE.md) · [Adapter development](docs/ADAPTER_DEVELOPMENT.md) · [Policy authoring](docs/POLICY_AUTHORING.md) · [Repository governance](docs/REPOSITORY_GOVERNANCE.md) · [Three-workload reviewer runbook](docs/THREE_WORKLOAD_DEMO.md) · [Production deployment](production_service/DEPLOYMENT.md) · [Security review](docs/SECURITY_AUDIT.md).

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
| `production_service/` | FastAPI gateway; RS256 OIDC access-token validation; OPA/Rego decisions; PostgreSQL permits, executions and tenant RLS; configured file/tool/HTTP adapters; separately configured OPA and downstream service credentials | Client credentials only add an outbound Authorization header. A remote OPA server must independently enable token/TLS authentication and a reviewed default-deny `system.authz` policy; the local OPA image does not enable that server-side control; the separate authenticated Railway image is intended to do so. Keep it within a trusted private-service boundary until this is configured and tested. This is not a complete IAM platform or a guarantee that every host effect is mediated. |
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
- Independent application approval and evidence review require separate reviewers. Keep exercise records pending until reviewed. The public demo cannot approve or change tenant records.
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

For the fast synthetic Keycloak/OPA/PostgreSQL/LangGraph integration test, see [the local integration demo](docs/PORTFOLIO_DEMO.md#run-the-self-contained-local-integration-demonstration). From a clean clone on Linux with Bash, a local Docker Engine (Unix socket), Docker Compose v2 and uv installed, run this command from the repository root. The first run needs network access for the Python 3.12 environment, locked dependencies and container images.

```sh
bash scripts/run-local-oidc-demo.sh --quickstart
```

The evaluation uses synthetic identities and data. It starts disposable local infrastructure and exercises the gateway in the test process. It does not install a permanent API, connect to Railway or configure a production tenant. Use a dedicated local Docker context on a trusted machine. The demo uses test credentials and loopback ports 55432, 18181 and 18081. To avoid collisions set `PACA_DEMO_POSTGRES_PORT`, `PACA_DEMO_OPA_PORT` and `PACA_DEMO_KEYCLOAK_PORT` to distinct free ports from 1024 through 65535. Unset Docker host and context overrides first. The quickstart runs with a minimal environment, so custom proxy and registry settings may need separate setup.

Require a zero exit code and a fresh JSON report at the printed path. The fixture checks eight adverse scenarios and legitimate task completion. It cannot establish security against arbitrary inputs or prove live enterprise isolation. Keep the report for comparison. Each run generates a new Compose project and requests cleanup on exit. For a persistent gateway follow the [deployment guide](production_service/DEPLOYMENT.md).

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

Implementation validation snapshot (23 December 2026): `b6c2e52c6a4d2921135882814e359f2b92276ee9` passed all five triggered GitHub Actions workflow suites, including [production-service checks](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/51323127599) (785 passed, 2 skipped, 20 subtests passed) and [security and supply-chain checks](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/51323127750). Container scans block critical and vendor-fixable high findings; unfixed high findings still require disposition. This is historical exact-revision evidence, not a claim about subsequent commits or independently verified enterprise readiness. Check [current Actions](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions) and the live deployment before release.

The legacy policy-engine tests are installed and run separately by `.github/workflows/paca-fuzzer.yml`; they validate only that experimental package. The LangGraph integration dependencies are defined in `agent/pyproject.toml` and `agent/uv.lock`, with tests in `agent/langgraph_tests/`. The host-isolation harness is run from the repository root with:

~~~sh
bash agent/security_harness/run.sh
~~~

See [the architecture and scope contract](docs/ARCHITECTURE_AND_SCOPE.md), [the production-service threat model](production_service/THREAT_MODEL.md), [the prototype threat model](prototype/THREAT_MODEL.md), and [the evidence-based security review](docs/SECURITY_AUDIT.md) for component boundaries, assumptions, test evidence and remaining work.

