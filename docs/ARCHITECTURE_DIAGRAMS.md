# PACA++ architecture diagrams

These diagrams describe the production-service path. They do not imply that every agent framework, downstream connector or deployment environment has already been integrated.

## Authorization and effect lifecycle

```mermaid
sequenceDiagram
    autonumber
    participant H as Host / Agent
    participant I as OIDC Identity Provider
    participant G as PACA++ FastAPI Gateway (PEP)
    participant D as Trusted PostgreSQL Context
    participant O as OPA/Rego (PDP)
    participant A as Configured Effect Adapter
    participant L as Audit / Execution Ledger

    H->>G: POST /v1/authorizations
    G->>I: Verify access token via configured JWKS
    I-->>G: Signed identity claims
    G->>D: Load tenant/resource/ownership facts
    D-->>G: Trusted authorization context
    G->>O: Evaluate request + context
    O-->>G: Allow/deny + policy revision
    alt Denied or OPA unavailable
        G->>L: Persist denial/audit event
        G-->>H: Deny (fail closed)
    else Allowed
        G->>L: Persist short-lived request-bound permit
        G-->>H: Permit ID + request bindings
        H->>G: POST /v1/executions + same request + idempotency key
        G->>D: Re-fetch context and re-check current state
        G->>O: Re-evaluate current policy
        O-->>G: Current decision + revision
        G->>L: Atomically claim local execution/idempotency state
        G->>A: Dispatch configured protected effect
        A-->>G: Success / definite rejection / unknown
        G->>L: Persist outcome and audit event
        G-->>H: Execution result or unknown
    end
```

## Trust-boundary rules

- OIDC supplies verified identity; the host or model never supplies authoritative tenant identity.
- PostgreSQL supplies trusted resource ownership and state; caller-provided IDs are selectors, not proof of access.
- OPA decides; the FastAPI gateway enforces.
- The adapter is selected by server-side configuration and cannot select an arbitrary target from model/request input.
- A database transaction cannot make an arbitrary remote side effect exactly-once. Unknown outcomes require reconciliation.
- The experimental `prototype/`, `compiler/` and `legacy_policy_engine/` are not participants in this production request path.

## Deployment topology

```mermaid
flowchart LR
    C[Host / Agent] -->|OIDC bearer token| P[PACA++ FastAPI PEP]
    P -->|trusted context / permits / audit| DB[(PostgreSQL)]
    P -->|policy input| O[OPA / Rego PDP]
    P -->|fixed, authenticated route| X[Configured adapter / downstream]
    P -->|audit export, optional| S[(Independent Object Lock storage)]
    P -.-> M[Ingress controls / logs / metrics / recovery]
    subgraph Control plane
      DB
      O
    end
```

For implementation and residual risks see [architecture and scope](ARCHITECTURE_AND_SCOPE.md), [production threat model](../production_service/THREAT_MODEL.md) and [deployment guide](../production_service/DEPLOYMENT.md).
