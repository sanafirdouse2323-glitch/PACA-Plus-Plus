# Production adapter development guide

This guide applies only to `production_service/paca_service/`. It does not turn the experimental `prototype/` adapters into production adapters.

## Execution contract

Implement the `ExecutionAdapter` interface in `adapter_base.py`:

- `supports(action, arguments, context) -> bool` must make a deterministic decision using server-provided configuration and trusted context. It must not call a remote service or cause an effect.
- `execute(request: EffectRequest) -> dict` performs the effect. The request contains the gateway-generated execution ID, verified `Principal`, action, resource ID, validated arguments and server-loaded authorization context.
- `close()` is optional; `AdapterRouter.close()` calls it when available.

The router selects one adapter. Zero matches returns `AdapterNotFound`; multiple matches are a configuration error. Never use request/model fields to select an adapter URL, credentials, method, filesystem root or arbitrary callable.

## Outcome classification

| Result | Meaning | Required behavior |
|---|---|---|
| Return a JSON object | Adapter completed and can report a result | Gateway persists success |
| Raise `EffectRejected` | Adapter can prove the effect was not applied | Gateway persists a definite failure |
| Raise `EffectOutcomeUnknown` | The remote/local effect may have happened | Gateway records an unknown outcome; do not blindly retry |

A timeout, dropped connection or malformed response after sending a mutation is normally ambiguous. Do not convert it to a definite rejection unless the downstream contract proves that no effect occurred.

## Required adapter controls

1. Fixed server-side destination and operation mapping; never accept a caller-controlled URL or arbitrary method.
2. Authentication using a dedicated service identity. Do not forward the end-user PACA bearer token to the downstream service.
3. HTTPS for remote services, certificate verification, redirects disabled and explicit connect/read/overall timeouts.
4. Strict input and output schemas, finite JSON validation and bounded request/response sizes.
5. Stable downstream idempotency using the gateway execution ID for mutations. Document how the downstream deduplicates and reconciles unknown outcomes.
6. No secrets in exceptions, returned data, audit details or logs.
7. Explicit resource ownership and tenant checks at the downstream boundary where appropriate.
8. Concurrency and crash-after-commit tests, plus tests proving no direct route can bypass the gateway.
9. Register only one adapter for each supported action. A route collision must fail configuration rather than silently choose one.
10. Provide `close()` for owned network/database clients.

## Existing adapter choices

- `SandboxedFileAdapter`: POSIX no-follow filesystem operations below a configured root, driven by trusted resource metadata.
- `HttpAPIAdapter`: fixed base URL and route templates, HTTPS and a dedicated bearer or OAuth client-credentials identity for remote upstreams; mutation requests carry the execution ID as the idempotency key.
  - When a route contains `{resource_id}`, the value is one ASCII path segment matching `[A-Za-z0-9][A-Za-z0-9._~-]{0,255}`, except the exact values `.` and `..`. Slash, backslash, percent-encoding, controls and non-ASCII separators are rejected before token retrieval or network I/O. This is an HTTP-placeholder contract only; it does not constrain resource IDs used by other adapters.
- `ToolRegistryAdapter`: explicitly registered in-process handlers. A registered handler is privileged code and must be reviewed as part of the trusted computing base.

These are examples/contracts, not a generic connector collection. Email, payment, database and cloud-specific connectors must be developed and tested against their providers' documented effect/idempotency semantics before being advertised as supported.

## Development and acceptance

- Add unit tests under `production_service/tests/test_adapters.py` or a focused adapter test module.
- Add gateway integration tests proving authorization denial never invokes the adapter.
- Add PostgreSQL tests for duplicate claims, concurrent requests and restart/recovery behavior where the adapter's outcome requires durable coordination.
- Run `ruff check production_service` and `pytest production_service/tests -q`.
- Run the complete repository CI, including local integration, OPA and agent-host jobs, on the exact PR head.
- Update [the production threat model](../production_service/THREAT_MODEL.md) and this guide for every new trust boundary.

Do not call an adapter production-ready solely because its unit tests pass.
