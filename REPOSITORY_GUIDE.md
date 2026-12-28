# Repository guide and component lifecycle

This repository has one supported authorization enforcement implementation. Do not select a policy engine based on folder name or import experimental packages into the service.

## Supported runtime

| Path | Lifecycle | Use |
|---|---|---|
| `production_service/` | **Supported prototype gateway** | The only authoritative PACA++ authorization and protected-effect enforcement service. It validates OIDC access tokens, obtains trusted context, asks OPA/Rego, issues and checks permits, claims execution state, dispatches configured adapters and writes audit events. |
| `agent/` | **Supported integration components (bounded)** | Python HTTP client, LangGraph adapter, PostgreSQL operation ledger and host-isolation demonstrations. A host must implement authenticated identity/conversation ownership and remove all alternate protected-effect paths. |
| `production_service/paca_service/governance.html` | **Canonical connected operator console** | Same-origin `/governance` on the supported gateway; role-gated API reads and approved governance actions. No alternate authorization engine. |
| `production_service/paca_service/demo.html` | Optional execution diagnostic | Feature-flagged `/demo` on the same gateway, using its actual protected-operation APIs. It is not a second enterprise dashboard. |
| `demo_site/` | Local teaching fixture | Browser-local simulation only; no network or hosted service is required. Retain its isolation tests; do not use it as live evidence. |

## Experimental and historical components

| Path | Lifecycle | Rule |
|---|---|---|
| `prototype/` | Experimental reference implementation | Separate runtime, identity model, stores and threat model. Do not deploy it as a replacement for `production_service/`; its shared PostgreSQL store is not the production gateway's tenant-RLS boundary. |
| `compiler/` | Experimental policy-language subset | Not on the production authorization path. It does not compile full ALFA/UCON+ semantics and does not prove Cedar/ASP semantic equivalence. |
| `legacy_policy_engine/` | Experimental legacy package | Separately packaged and tested; not imported by the production gateway. Do not use it to make production authorization decisions. |
| `archive/paca-plus-plus-new/` | Historical text snapshot | Not executable source. The current separate `PACA-Plus-Plus-New` project lives in its own GitHub repository. |

## Architectural authority

The production request path is:

1. Verify the OIDC access token and obtain issuer-controlled tenant/principal claims.
2. Load resource ownership and other authorization facts from trusted server-side storage.
3. Evaluate the applicable Rego policy through OPA and require the configured policy revision.
4. Issue a short-lived permit bound to principal, tenant, action, resource, arguments, context and policy revision.
5. Re-check the permit, request binding, current context and current policy before execution.
6. Atomically claim local execution/idempotency state and dispatch through one server-configured adapter.
7. Persist the final or unknown outcome and the associated audit event.

OPA is the policy decision point. The FastAPI service is the policy enforcement point. Experimental engines are not alternate decision authorities.

## Where to start

- Runtime and deployment: [production service README](production_service/README.md) and [deployment guide](production_service/DEPLOYMENT.md)
- Architecture and limitations: [architecture and scope](docs/ARCHITECTURE_AND_SCOPE.md)
- Security: [production threat model](production_service/THREAT_MODEL.md) and [security audit](docs/SECURITY_AUDIT.md)
- Rego policy: [policy authoring guide](docs/POLICY_AUTHORING.md)
- Adapters: [adapter development guide](docs/ADAPTER_DEVELOPMENT.md)
- HTTP API: [API reference guide](docs/API_REFERENCE.md)
- Reproducible demonstration: [three-workload demo](docs/THREE_WORKLOAD_DEMO.md)

## Change-control rule

A change to authorization, trusted context, permit binding, execution state, database grants/RLS, adapter dispatch, or audit integrity must include focused regression tests and an updated threat-model/operations note where the trust boundary changes. Run all relevant GitHub Actions workflows on the exact commit. Read the active GitHub ruleset and exact required status checks before a merge. A successful CI run is not independent approval; retain the independent review and live release gates in [the integrated release checklist](production_service/INTEGRATED_RELEASE_GATE.md).

Do not move or delete experimental components as a cosmetic cleanup. Archive/removal requires a separately reviewed import/dependency check, migration note and compatibility decision.
