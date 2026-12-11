# PACA++ portfolio demonstration guide

## Purpose

This guide is for a professor, technical reviewer or hiring panel who wants to understand what PACA++ does and verify that the implementation is real.

PACA++ is an **AI enterprise security operations prototype**. Its working AI analyst investigates tenant-scoped security alerts, correlates bounded audit evidence, assigns a validated classification/severity, cites event IDs, and recommends human review actions. It uses the existing policy enforcement and incident-containment layer to support safe response. It is not a foundation model, a complete IAM/SIEM platform, a continuous detection service or a production-certified security product.

The best demonstration is a small, controlled example with synthetic identities and a harmless file resource. It shows the security flow without suggesting that a toy business scenario is a deployed customer system.

## Merged main implementation and combined validation evidence (8 December 2026)

Immediately before the PR #102 follow-through, `main` was at `6781a0307b949283120bb665913255817fa6b75a` (the PR #101 squash merge). All four push-triggered repository workflows passed against this exact commit: [production service](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/47978715302), [prototype/hardening](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/47978715220), [LangGraph adapter](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/47978715301), and [compiler regressions](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/47978715325). The production-service workflow includes the real test-Keycloak OIDC-to-FastAPI/OPA/PostgreSQL integration, the three-workload lifecycle, Compose health/readiness and containerized agent-host jobs. These are reproducible synthetic CI paths only; they are not independent assessment, live-model evaluation, comparative effectiveness or production approval.

PRs #98, #99, #100 and #101 were merged before the follow-through. PR #102 is now merged as `db1d13809383815b08b496a1e674a69a0be1df4d`; it adds tenant-scoped mitigation tasks/evidence metadata, independent evidence review, append-only history and database closure guards, optional policy inheritance (application > department > environment > tenant), opt-in PACA-local roster validation for risk/mitigation/incident assignments, expanded opt-in DLP patterns, and an AES-256-GCM evidence-artifact API with a 1 MiB plaintext limit. The evidence digest is compared with supplied metadata; PACA does not authenticate the source system or provide trusted external provenance. The governance dashboard remains read-only and shows metadata only; artifact transfer and governance mutations use separate authenticated APIs. PR #104 is merged as `63c99a9e26da5de7aefca727c0a98119e534c416` and adds a one-shot encrypted PostgreSQL backup and isolated restore-verification helper. Neither feature set makes PACA++ a production GRC or disaster-recovery service. The enterprise roadmap remains 0/14 integrated acceptance gates fully verified because wider gate definitions are not all met.

The standalone interactive dashboard at [`demo_site/index.html`](../demo_site/index.html) is a public-facing synthetic browser simulation. It includes workload registration/review, policy draft/test/reviewer/activation/rollback steps, an allow/deny authorization trace, a selected-pattern data-protection lab, incident review/containment simulation, and a local audit timeline. It does not call PACA, OPA, PostgreSQL, an identity provider or a model; counters and event labels are illustrative, not production telemetry or effectiveness measurements. The [public demo](https://paca-ai-security-demo-production.up.railway.app) runs in the separate `paca-ai-security-demo` service in the existing Railway `PACA-Plus-Plus-Demo` project; Railway reports it online. It is isolated from the backend API, OPA and PostgreSQL. See the [public demo guide](PUBLIC_DEMO.md) for its boundaries and deployment setup. The standalone `demo_site/` and authenticated `/governance` console are separate: the former is public synthetic state, while the latter requires the matching FastAPI package and a short-lived access token for an authorised governance role. Passing repository CI does not by itself verify live API deployment or public hosting.

**PR #102 dashboard-code checkpoint (8 December 2026):** commit `20db8db587f731b2f4ef66a7de8a516c384b3592` was an earlier fully tested dashboard candidate. The branch subsequently received additional implementation follow-through and documentation updates. The latest implementation-bearing revision and its exact-source CI evidence are recorded below; the earlier checkpoint is retained only to make the change history clear.

**Historical PR #102 implementation snapshot and CI evidence (8 December 2026):** Revision `fc0f499bca45344ce52e1532924d97452d1daa24` passed the four listed workflows at that earlier point: [production service run 48070260280](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/48070260280), [prototype/hardening run 48070260282](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/48070260282), [LangGraph adapter run 48070260407](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/48070260407), and [compiler regression run 48070260435](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/48070260435). Those runs validate only that earlier source revision. Later changes to PR #102 were validated separately before merge; see the merged records below. The historical runs do not represent the final PR #102 head or the combined PR #104 candidate. All CI evidence uses disposable synthetic infrastructure, not live Railway deployment, live customer data, independent security assessment or production approval.

**Merged PR #102 and PR #104 validation status (8 December 2026):** PR #102 merged at `db1d13809383815b08b496a1e674a69a0be1df4d`; all four post-merge `main` workflows passed (runs 48133136071, 48133136078, 48133135996 and 48133136059). PR #104 merged at `63c99a9e26da5de7aefca727c0a98119e534c416`; its combined candidate head `27979d4fc08ad9edfa29bb6efa1ea48d3494f187` passed all four workflows: [production service run 48133387949](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/48133387949), [prototype/hardening run 48133387925](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/48133387925), [LangGraph adapter run 48133387900](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/48133387900), and [compiler regression run 48133388034](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/48133388034). The combined production-service workflow reported 428 passed and 2 intentionally skipped in the general service/PostgreSQL collection; dedicated authenticated remote-OPA and Keycloak OIDC integration stages passed. The backup helper suite reported 45 passed, the PostgreSQL 18 runner image built, the migration/idempotency rehearsal passed, and the combined run completed Compose readiness/cleanup and the containerized agent-host demonstration. Post-merge push workflows on `main` at `63c99a9e26da5de7aefca727c0a98119e534c416` also all passed: [production service run 48134012798](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/48134012798), [prototype/hardening run 48134012574](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/48134012574), [LangGraph adapter run 48134012650](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/48134012650), and [compiler regressions run 48134012817](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/48134012817). The PACA-local roster is not external IdP/SCIM; evidence checks do not authenticate source systems; the one-shot backup helper's CI restore does not prove live Railway or external object-store recovery. Continuous alert scheduling, automatic alert-to-incident creation, a comprehensive compliance pack and independent security assessment remain incomplete. No production approval is claimed.

## AI security operations analyst and response workflow

The merged `POST /v1/alerts/{alert_id}/triage` path supports human-requested triage of an alert created by the existing repeated-denial evaluator. PACA retrieves tenant-scoped, minimized audit evidence (event IDs, times, action/reason codes and policy revision), omitting principal/resource identifiers, details and request arguments. Output is schema-validated, citations must match retrieved evidence, response size is bounded, and audit metadata omits the model narrative. The optional OpenAI-compatible provider is configured server-side; without it a deterministic fallback is used. The analyst has no response tools. CI uses a mock provider transport and does not measure live model accuracy.

The merged policy increment supports an immutable, numbered policy version per registered AI application with tests, independent review, activation/deactivation and rollback. Input/output checks cover bounded patterns and policy-driven allow/redact/block actions. These are not comprehensive DLP or semantic classification; enforcement flags default off, while continuous monitoring and external SIEM/EDR connectors remain incomplete. PR #101 is merged. Its backend three-workload lifecycle, tagged department/data-scope enforcement, redaction/blocking, alert/incident flow, persisted dashboard/export and Compose integration all passed the four post-merge workflows linked above. The identities/resources are synthetic and the result does not establish a live deployment, independent security assessment or full-scope enterprise readiness.

## Reproduce the three-workload backend demonstration

The exact prerequisites, setup commands, default ports, port overrides, expected output, benchmark-report location, project-scoped cleanup and security limitations are in the [three-workload reviewer runbook](THREE_WORKLOAD_DEMO.md). From the repository root, after installing its prerequisites, run `bash scripts/run-local-oidc-demo.sh`. This runs the real test-Keycloak/OIDC → FastAPI → OPA → PostgreSQL integration and the LangGraph persistence check with synthetic test identities. It does not deploy the application or change Railway/production settings. The separate `scripts/run-containerized-agent-demo.sh` tests a different Dockerized agent-host topology; it is supplemental, not a substitute for the three-workload lifecycle demo.

## The five-minute reviewer path

1. Read the [root README](../README.md) for project scope and components.
2. Review the [architecture and scope contract](ARCHITECTURE_AND_SCOPE.md) and [production-service threat model](../production_service/THREAT_MODEL.md).
3. Inspect the [FastAPI request path](../production_service/paca_service/app.py), [OIDC validator](../production_service/paca_service/auth.py), [OPA policy](../production_service/opa/policies/authz.rego), [PostgreSQL store](../production_service/paca_service/store.py), [schema](../production_service/paca_service/schema.sql) and [runtime grants](../production_service/paca_service/runtime_grants.sql).
4. Review the exact [PR #101 merge-commit production-service workflow](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/47978715302) for PostgreSQL-backed gateway tests, remote-OPA authentication, Keycloak OIDC, three-workload integration, full Compose health/readiness and containerized gateway/agent-host checks.
5. Review the [LangGraph adapter workflow](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/47978715301), [prototype/hardening workflow](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/47978715220) and [compiler regression workflow](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/47978715325). All four links point to push-triggered runs for the current main merge commit `6781a0307b949283120bb665913255817fa6b75a`.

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
uv sync --project ci --locked
uv run --project ci --locked --no-sync bash scripts/run-containerized-agent-demo.sh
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
uv sync --project ci --locked
uv run --project ci --locked --no-sync bash scripts/run-local-oidc-demo.sh
```

The script starts an isolated PostgreSQL instance, pinned OPA and the test-only Keycloak realm. It creates fresh random database passwords and a tenant-context HMAC key, applies the production gateway schema and restricted grants, provisions separate LangGraph checkpoint/store and operation-ledger databases, then runs the same end-to-end OIDC integration test used by CI.

The test obtains signed access tokens from Keycloak, exercises the FastAPI application and OPA policy, verifies protected file access and authorization denials, and invokes the deterministic LangGraph agent with PostgreSQL-backed checkpointing, framework storage and a separately permissioned operation ledger. It writes a benchmark JSON report under the system temporary directory by default.

This is an integration test and demonstration harness: the FastAPI app runs in-process under its test client, while PostgreSQL, OPA and Keycloak run in isolated Docker containers. It does not start the production Compose API container, connect to an external identity provider, use real user data, or evaluate a live LLM. The script removes only its uniquely named demo Compose project and its volumes on exit. To retain the containers for debugging, set `KEEP_PACA_DEMO_STACK=1`; to change ports, set `PACA_DEMO_POSTGRES_PORT`, `PACA_DEMO_OPA_PORT` or `PACA_DEMO_KEYCLOAK_PORT`.

Do not reuse the test realm's clients, secrets, claims, HTTP settings or credentials outside this local test harness. Do not use personal, university, employer or customer identities or data for a portfolio demonstration.

## Run a local controlled demonstration

This separate deployment path uses an OIDC provider that you administer or are authorised to use. Do not use personal, university, employer or customer identities or data for a portfolio demonstration.

### 1. Configure and start the gateway

Requirements: uv 0.13.14 with Python 3.12 available for the locked combined environment, Docker Engine/Desktop with Compose v2, and an HTTPS OIDC discovery endpoint. The production-service package itself supports Python 3.11+.

From the repository root:

```sh
uv sync --project ci --locked
uv run --project ci --locked --no-sync python production_service/paca_deploy.py init --discovery-url "https://YOUR-TEST-IDP/realms/YOUR-REALM/.well-known/openid-configuration" --audience paca-api
uv run --project ci --locked --no-sync python production_service/paca_deploy.py check
uv run --project ci --locked --no-sync python production_service/paca_deploy.py up
uv run --project ci --locked --no-sync python production_service/paca_deploy.py status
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
