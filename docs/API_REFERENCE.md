# HTTP API reference

The running FastAPI application generates its OpenAPI document from the route declarations and Pydantic request/response models.

## Live schema and interactive documentation

When the API is running:

- OpenAPI JSON: `GET /openapi.json`
- Swagger UI: `GET /docs`
- ReDoc: `GET /redoc`

The API documentation endpoints are generated from the deployed application version. They do not by themselves document deployment-specific authorization roles, migration prerequisites, adapter effect guarantees or operational procedures; consult the linked guides below.

## Core authorization and execution endpoints

| Method | Path | Purpose |
|---|---|---|
| POST | `/v1/authorizations` | Authenticate, resolve trusted context, evaluate OPA and request a short-lived permit |
| POST | `/v1/executions` | Revalidate and claim the permit-bound effect, then dispatch through the configured adapter |
| GET | `/v1/executions/{execution_id}` | Read execution status for the authenticated principal |
| GET | `/healthz` | Process liveness |
| GET | `/readyz` | Dependency/policy readiness check |

## Other API areas

The service also exposes tenant-scoped routes for AI application registration/review, application policies and versions, policy assignments, tenant directory, risks and mitigations, evidence records/artifacts, security events, alerts, incidents, governance reports and the operator console. Consult the generated OpenAPI document for the exact deployed path, schema, status codes and response models.

## Authentication and authorization

Protected routes require a bearer access token accepted by the configured OIDC issuer/audience/JWKS profile. The token must include the required subject, tenant and token-purpose claims; scopes/roles/tools are issuer-controlled. OPA/Rego decides whether the principal may perform the requested action against the server-loaded resource and context. A caller-provided resource ID is not proof of ownership.

The two-phase client contract is documented in [the agent integration guide](../agent/README.md). The production deployment guide explains issuer setup, trusted resource provisioning, database roles/migrations, expected policy revision, staged registry/policy enablement and operational checks.

## Error and retry semantics

- A denied request is not an execution.
- Expired, revoked, mismatched or stale-context permits must not reach an adapter.
- Reuse the original permit ID and idempotency key when retrying the same execution request.
- A timeout or transport failure after dispatch may have an unknown outcome. Reconcile the downstream state before retrying or compensating; do not create a new logical operation to bypass uncertainty.

Useful references: [deployment guide](../production_service/DEPLOYMENT.md), [adapter contract](ADAPTER_DEVELOPMENT.md), [policy guide](POLICY_AUTHORING.md), [threat model](../production_service/THREAT_MODEL.md).
