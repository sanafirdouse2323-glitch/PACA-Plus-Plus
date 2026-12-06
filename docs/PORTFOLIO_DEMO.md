# PACA++ portfolio demonstration guide

## Purpose

This guide is for a professor, technical reviewer or hiring panel who wants to understand what PACA++ does and verify that the implementation is real.

PACA++ is an **AI enterprise security operations prototype**. Its working AI analyst investigates tenant-scoped security alerts, correlates bounded audit evidence, assigns a validated classification/severity, cites event IDs, and recommends human review actions. It uses the existing policy enforcement and incident-containment layer to support safe response. It is not a foundation model, a complete IAM/SIEM platform, a continuous detection service or a production-certified security product.

The best demonstration is a small, controlled example with synthetic identities and a harmless file resource. It shows the security flow without suggesting that a toy business scenario is a deployed customer system.

## Latest verified implementation evidence (6 December 2026)

The current `main` baseline is `014253c36ba9eff50931f4299173d30fb927d200`. All four repository workflows passed on that exact commit: [production service](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/47626083533), [prototype/hardening](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/47626083623), [LangGraph adapter](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/47626083725), and [compiler regressions](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/47626083574). GitHub reported all seven check runs successful on this commit. The production workflow includes PostgreSQL-backed checks, a local OIDC/OPA/PostgreSQL integration demonstration, a containerized agent-host demonstration, and OPA policy checks. These results are evidence for the declared synthetic CI paths only; they are not an independent security assessment, live customer deployment, live-model evaluation or production approval.

The `main` baseline includes the opt-in tenant-scoped AI application registry, partial risk management, manually invoked repeated-denial alerts, manual incident management with transactional workload containment, tenant-scoped governance snapshot/report APIs, and the read-only same-origin browser console at `/governance`. These are bounded prototype features; the roadmap acceptance tracker remains 0/14 fully verified gates.

## AI security operations analyst and response workflow

[PR #98](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/pull/98) is an **open draft**, not part of `main`. This branch adds an authenticated `POST /v1/alerts/{alert_id}/triage` path and an **AI Security Analyst** panel under Governance → Security alerts:

1. An operator runs the existing repeated-authorization-denial evaluator to create a tenant-scoped alert.
2. A security-role reviewer selects the alert and asks the analyst to triage it.
3. PACA retrieves only that alert’s tenant-scoped audit evidence. It sends minimal fields (event IDs, times, action/reason codes and policy revision) to a configured model; it omits principal IDs, resource IDs, event details and request arguments.
4. The model must return a strict schema with cited evidence IDs and a fixed list of suggested action codes. PACA rejects references outside the retrieved evidence, bounds the response, and records audit metadata without storing the model narrative.
5. The analyst can recommend creating an incident or considering workload suspension. It has no tools to execute actions. An authorized human reviews evidence and separately uses the existing incident workflow and transactional containment endpoint.

Configure `PACA_SECURITY_ANALYST_API_URL` and `PACA_SECURITY_ANALYST_MODEL` plus a server-side `PACA_SECURITY_ANALYST_API_KEY` when required by the chosen OpenAI-compatible chat-completions provider. The UI never receives the provider key. With no configured provider, triage still works in a clearly marked deterministic rules-fallback mode. CI uses a mock model transport to check request minimization, output validation and citation rejection; it does not test model quality or a live provider. Treat model output as advisory.

The same draft includes the bounded enterprise-policy lifecycle: real disposable OIDC/OPA/PostgreSQL demo for workload registration and independent approval, policy creation/test/review/activation, email redaction before adapter dispatch and from adapter output, payment-card blocking, and action allowlisting. This remains one synthetic workload path; the integrated three-application lifecycle, external SIEM/EDR connectors, continuous monitoring, broad threat coverage and live model evaluation are incomplete. Both enforcement flags remain disabled by default, and the candidate has not been deployed to Railway.

## The five-minute reviewer path

1. Read the [root README](../README.md) for project scope and components.
2. Review the [architecture and scope contract](ARCHITECTURE_AND_SCOPE.md) and [production-service threat model](../production_service/THREAT_MODEL.md).
3. Inspect the [FastAPI request path](../production_service/paca_service/app.py), [OIDC validator](../production_service/paca_service/auth.py), [OPA policy](../production_service/opa/policies/authz.rego), [PostgreSQL store](../production_service/paca_service/store.py), [schema](../production_service/paca_service/schema.sql) and [runtime grants](../production_service/paca_service/runtime_grants.sql).
4. Watch the [production-service CI run](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/47626083533). It runs PostgreSQL-backed gateway tests, OPA and remote-OPA authentication checks, a real Keycloak OIDC integration, the integrated LangGraph protected-file read with PostgreSQL checkpoint/store/ledger persistence, and the Compose health/readiness path.
5. Review the [LangGraph CI run](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/47626083725) for worker concurrency, restart recovery, identity-scoped journal behavior, pre-dispatch permit renewal and the declared Docker host-isolation harness.

Historical evidence: all four workflows passed on the earlier implementation snapshot `c9717481810c5bdbf91d0f567a662805628a87a3` on 1 December 2026: [production service](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/46713937462), [LangGraph adapter](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/46713937485), [prototype/hardening](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/46713937451) and [compiler regressions](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/46713937437). PR #46 added identity-scoped journal replay; PR #49 added the durable dispatch marker and conservative pre-dispatch permit renewal; PR #51 modularized the prototype SQLite store without changing its implementation.

On 2 December, PR #56 merged as `8443617f77de7a109bb6cb9c131ad2966e1eb8a7`. All four workflows passed on its exact final PR head `5e04731a01a180fb1a951023765796c7f9f655f0`: [production service](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/46776041977), [LangGraph adapter](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/46776041991), [prototype/hardening](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/46776041998) and [compiler regressions](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/46776041975). The production-service run now executes the real Keycloak-issued token flow through FastAPI, OPA and the gateway PostgreSQL store, then invokes a deterministic LangGraph model through the protected-file tool using a PostgreSQL checkpointer, LangGraph store and separately permissioned PostgreSQL operation ledger. The model is deterministic and the PACA HTTP client is bridged to FastAPI's in-process test client; this is an integrated software test, not a live-model or deployed-host assessment. CI passing is evidence for the executed checks only.

The separate Python reference prototype keeps its SQLite persistence implementation in `prototype/src/paca_mvp/sqlite_store.py`, shared errors and canonical helpers in `hardening_core.py`, and existing imports through the `hardening.py` compatibility facade. This is a code-organization improvement; it does not make the prototype's stores interchangeable with the production gateway.

## What to demonstrate

Use one synthetic tenant, one owner, one same-tenant non-owner, one second-tenant user, and one harmless file resource.

| Demonstration | Expected behavior | What it shows |
|---|---|---|
| Owner requests an allowed `file.read` action | PACA issues a short-lived permit, accepts the matching execution request and returns the configured file result | Identity-aware, policy-driven protected-action flow |
| Same-tenant non-owner requests the owner's resource | Authorization is denied | Resource ownership is checked in addition to tenant membership |
| User from another tenant requests the resource or its execution | The resource/execution is not disclosed across tenant boundaries | Tenant-scoped data access and response behavior |
| Execution request changes the action, resource or arguments after authorization | The permit is rejected as a mismatch | Permit binding to the operation, not merely to a user session |
| OPA is unavailable or returns an invalid/stale decision | PACA fails closed rather than issuing an authorization permit | Dependency failure does not become an allow decision |
| A remote adapter outcome is ambiguous | The execution is classified as unknown and is not blindly retried | Conservative handling of uncertain remote side effects |

The local verifier in `production_service/paca_deploy.py verify` exercises a bounded live file-read scenario with three short-lived access tokens. It is a deployment smoke check, not a penetration test. The exact prerequisites and resource-manifest format are in [DEPLOYMENT.md](../production_service/DEPLOYMENT.md).

## Architecture at a glance

```mermaid
flowchart LR
    A["Agent or application"] -->|"Bearer access token + action"| G["FastAPI gateway / PEP"]
    G --> I["OIDC JWT validation"]
    I --> C["Trusted resource context"]
    C --> P["OPA / Rego policy decision"]
    P -->|"Allow + policy revision"| R["Short-lived request-bound permit"]
    R --> D[("PostgreSQL permits / executions")]
    A -->|"Permit + same operation + idempotency key"| G
    G --> V["Re-fetch context and re-evaluate policy"]
    V --> L["Claim local execution state"]
    L --> X["Configured effect adapter"]
    X --> E["File / registered tool / fixed HTTP route"]
    G --> Q[("Audit events")]
    D --- T["Tenant RLS + signed transaction-bound context"]
```

The permit binds the verified principal and tenant, action, resource, argument digest, trusted-context digest and policy revision. At execution, the gateway re-fetches trusted context and re-evaluates policy before claiming local execution state and dispatching the configured adapter.

The database claim and an arbitrary remote HTTP side effect are not one distributed transaction. A policy or resource change can race after the local check/claim and before the remote effect; exactly-once remote execution is not guaranteed unless the downstream system provides compatible durable idempotency and reconciliation. See the threat model for the exact trust boundaries.

## Run the containerized production-gateway agent-host demonstration

This is the stronger host-integration demonstration. It runs the actual production FastAPI gateway in its Compose container and a separate non-root LangGraph agent container, using the test-only Keycloak realm.

Install the host provisioning and agent dependencies in a virtual environment:

```sh
python -m venv .venv
source .venv/bin/activate
python -m pip install -e "production_service[dev]" -r agent/requirements-langgraph.txt
bash scripts/run-containerized-agent-demo.sh
```

Docker Compose and OpenSSL are required. The runner creates short-lived test TLS material and random database credentials, starts the production gateway with real OPA and PostgreSQL services, imports the synthetic Keycloak realm, provisions two file resources using a cryptographically verified test identity via a short-lived control-plane provisioner container, and starts the isolated agent host.

The agent runs a real LangGraph `StateGraph`/`ToolNode` with a deterministic test model and the production `PACAClient`. It reaches the gateway and Keycloak only through a TLS reverse proxy that exposes the required `/v1/` and `/realms/paca/` paths. It uses separate PostgreSQL databases for its checkpoint/store and operation ledger. The agent container is non-root, has a read-only root filesystem, dropped capabilities, no-new-privileges, no protected-file mount and no direct route to the gateway database, OPA, API, Keycloak or public internet.

The run verifies a permitted protected-file read, a same-tenant wrong-owner denial, a cross-tenant denial, a wrong-audience token denial, durable LangGraph state and the declared network/filesystem restrictions. The root-filesystem probe specifically requires `EROFS`, not merely a permission-denied error.

**Verified final PR CI evidence:** all four workflows passed on exact final PR #59 head `45e52e51f8fe1f73440fe2522d08401bdaa242c4` before its squash merge: [production-service run](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/46785392079), [LangGraph run](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/46785391869), [prototype run](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/46785391896) and [compiler run](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/46785391788).

This is evidence for this declared local Docker topology only. The model is deterministic, the identities and resources are synthetic, and no live model provider or external identity tenant is used. The agent uses a supplied short-lived test access token; token refresh, revocation propagation and production host/orchestrator controls are not established by this demo. The script removes its uniquely named Compose project, volumes and temporary secrets/certificates on exit. To retain the stack for debugging, set `KEEP_PACA_DEMO_STACK=1`.

## Run the self-contained local integration demonstration

For a reproducible software demonstration without configuring an external identity provider, use the committed **test-only** Keycloak realm and isolated local infrastructure.

From the repository root, create and activate a virtual environment, install the test dependencies, then run:

```sh
python -m venv .venv
source .venv/bin/activate
python -m pip install -e "production_service[dev]" -r agent/requirements-langgraph.txt
bash scripts/run-local-oidc-demo.sh
```

The script starts an isolated PostgreSQL instance, pinned OPA and the test-only Keycloak realm. It creates fresh random database passwords and a tenant-context HMAC key, applies the production gateway schema and restricted grants, provisions separate LangGraph checkpoint/store and operation-ledger databases, then runs the same end-to-end OIDC integration test used by CI.

The test obtains signed access tokens from Keycloak, exercises the FastAPI application and OPA policy, verifies protected file access and authorization denials, and invokes the deterministic LangGraph agent with PostgreSQL-backed checkpointing, framework storage and a separately permissioned operation ledger. It writes a benchmark JSON report under the system temporary directory by default.

This is an integration test and demonstration harness: the FastAPI app runs in-process under its test client, while PostgreSQL, OPA and Keycloak run in isolated Docker containers. It does not start the production Compose API container, connect to an external identity provider, use real user data, or evaluate a live LLM. The script removes only its uniquely named demo Compose project and its volumes on exit. To retain the containers for debugging, set `KEEP_PACA_DEMO_STACK=1`; to change ports, set `PACA_DEMO_POSTGRES_PORT`, `PACA_DEMO_OPA_PORT` or `PACA_DEMO_KEYCLOAK_PORT`.

Do not reuse the test realm's clients, secrets, claims, HTTP settings or credentials outside this local test harness. Do not use personal, university, employer or customer identities or data for a portfolio demonstration.

## Run a local controlled demonstration

This separate deployment path uses an OIDC provider that you administer or are authorised to use. Do not use personal, university, employer or customer identities or data for a portfolio demonstration.

### 1. Configure and start the gateway

Requirements: Python 3.11+, Docker Engine/Desktop with Compose v2, and an HTTPS OIDC discovery endpoint.

From `production_service/`:

```sh
python -m pip install -e ".[dev,audit-export]"
python paca_deploy.py init --discovery-url "https://YOUR-TEST-IDP/realms/YOUR-REALM/.well-known/openid-configuration" --audience paca-api
python paca_deploy.py check
python paca_deploy.py up
python paca_deploy.py status
```

Use the exact issuer and JWKS metadata from your test identity provider. Configure it to issue RS256-signed access tokens with an administrator-controlled `tenant_id`, the expected access-token-purpose claim (default `token_use=access`), the `paca-api` audience, and only the roles/scopes needed for the demonstration. Do not derive tenant membership or privileged roles from user-editable profile data.

The initializer creates `.env` with generated local secrets and owner-only permissions where supported. Keep it out of source control and screen recordings. The API is bound to loopback on port 8000 by default.

### 2. Provision a harmless test resource

Follow the [trusted-resource provisioning instructions](../production_service/DEPLOYMENT.md#provision-trusted-tenant-resources). Create a reviewed manifest for a single synthetic file resource owned by the demonstration user. Put a non-sensitive text file under the configured `PACA_FILE_ROOT` using an operator-controlled volume or mount.

Do not add a public provisioning API endpoint or grant the application runtime role permission to change trusted resource ownership or authorization attributes.

### 3. Verify owner, same-tenant and cross-tenant behavior

Obtain three short-lived access tokens from your test identity provider:

- An owner token whose verified `sub` and `tenant_id` match the provisioned resource.
- A different subject in the same tenant, with the same ordinary `file:read` scope and without the privileged `admin` role.
- A token belonging to a different tenant.

Set the values in a private shell environment, following [the verifier instructions](../production_service/DEPLOYMENT.md#verify-a-live-deployment), then run:

```sh
python paca_deploy.py verify
```

The verifier checks a permitted file read, execution status, same-tenant non-owner denial, and cross-tenant isolation for the resource and execution record. It does not print the protected file contents. Unset the token variables after the demonstration. Never paste tokens into source files, command-line arguments, issues, chat, or recordings.

### 4. Show the LangGraph adapter separately

The LangGraph integration is a host-side reference adapter, not a model provider. The production-service CI now exercises a real Keycloak-issued access token through the FastAPI gateway, real OPA policy evaluation and PostgreSQL gateway store, then invokes a real LangGraph `StateGraph`/`ToolNode` with a deterministic model and a PACA client bridge to the FastAPI test client. The graph uses a PostgreSQL checkpointer and framework store in a dedicated persistence database, plus a `PostgresOperationLedger` in a separate database whose runtime role has only the required journal permissions. The test verifies the protected file read, saved graph checkpoint, framework-store record and identity-scoped terminal operation record. The separate LangGraph workflow continues to test worker concurrency, process reconstruction, denied replay, context changes, pre-dispatch permit renewal and the Docker host-isolation harness with deterministic gateway doubles. This demonstrates connected authorization and durable agent integration; it is not a live-LLM evaluation or proof that arbitrary host effects cannot bypass PACA.

See [agent/README.md](../agent/README.md) for host wiring and the [production-service integration run](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/46776041977) and [LangGraph workflow run](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/46776041991).

## Suggested presentation script

A concise and accurate explanation is:

> I built PACA++ as a security-engineering prototype for controlling selected actions requested by applications and AI agents. The gateway validates the caller's access token, obtains trusted resource facts, asks OPA to evaluate the request, and issues a short-lived permit bound to the principal, tenant, action, resource, arguments, context and policy revision. Before execution it checks the permit and current policy again, claims local execution state, and dispatches only through a configured adapter. The demonstration shows an allowed owner action, an ownership denial, cross-tenant isolation and the automated integration tests. It is a prototype: it does not claim universal mediation, a complete IAM lifecycle, universal prompt-injection prevention or production certification.

A useful five-minute sequence is: architecture (one minute), successful owner action (one minute), same-tenant denial and cross-tenant isolation (one minute), permit binding and failure behavior (one minute), then CI evidence and limitations (one minute).

## What this prototype does not claim

- It does not contain or train a foundation model.
- It does not implement a complete IAM lifecycle or replace an OIDC provider.
- It does not guarantee that every process, framework, database, SDK, shell or network path in an arbitrary host is mediated.
- It is not a universal prompt-injection detector or comprehensive data-loss-prevention system.
- It does not provide atomic transactions across PostgreSQL and arbitrary remote APIs or guarantee exactly-once remote effects.
- It has not been independently security-assessed, formally verified or certified, and it is not approved for sensitive production deployment.

Those limitations are part of a credible engineering demonstration: they show that the design boundaries and evidence have been considered rather than hidden.
