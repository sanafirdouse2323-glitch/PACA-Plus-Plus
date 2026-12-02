# PACA++: Policy-Aware Authorization and Controlled Action

PACA++ is a security-engineering prototype for policy-aware authorization at the boundary where an application or AI agent attempts a protected action. The gateway binds authorization decisions to the authenticated principal, tenant, action, resource, arguments, trusted context and policy revision.

**Status:** security-engineering prototype intended for technical demonstration, portfolio review and controlled evaluation. It is not independently security-assessed, formally verified, standards-certified or approved for sensitive production deployment. Passing CI demonstrates only the specific tests that ran on the exact commit.

**Start here:** [Portfolio demonstration guide](docs/PORTFOLIO_DEMO.md) · [Architecture and scope](docs/ARCHITECTURE_AND_SCOPE.md) · [Production-service deployment](production_service/DEPLOYMENT.md) · [Security review and evidence](docs/SECURITY_AUDIT.md).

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

The production-service package requires Python 3.11 or newer. From `production_service/`:

~~~sh
python -m pip install -e ".[dev,audit-export]"
pytest
ruff check .
~~~

The complete production-service GitHub Actions workflow additionally provisions PostgreSQL, starts pinned OPA, tests OPA allow/default-deny behavior, configures a real Keycloak test realm, exercises the OIDC-to-authorization/execution path and starts the Compose stack. A workflow step skipped after an earlier failure is not a passing test. The containerized production-gateway/agent-host demonstration also runs in the [verified production-service workflow](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/46855028166); the [LangGraph workflow](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/46855028170) exercises the durable agent adapter and Docker host-isolation harness.

The legacy policy-engine tests are installed and run separately by `.github/workflows/paca-fuzzer.yml`; they validate only that experimental package. The LangGraph integration dependencies and tests are defined separately in `agent/requirements-langgraph.txt` and `agent/langgraph_tests/`. The host-isolation harness is run from the repository root with:

~~~sh
bash agent/security_harness/run.sh
~~~

See [the architecture and scope contract](docs/ARCHITECTURE_AND_SCOPE.md), [the production-service threat model](production_service/THREAT_MODEL.md), [the prototype threat model](prototype/THREAT_MODEL.md), and [the evidence-based security review](docs/SECURITY_AUDIT.md) for component boundaries, assumptions, test evidence and remaining work.
