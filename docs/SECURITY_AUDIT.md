# Security architecture review notes (internal, not independent)

**Status:** repository-maintainer review notes only. This file is not an external audit, penetration-test report, certification, or independent assessment. Do not attribute a reviewer identity, professional credentials, or completed external review to this document.

## Scope

These notes cover only code and documentation in this repository. Implementations are distinct: `production_service/`, `prototype/`, `agent/`, `compiler/`, and `legacy_policy_engine/` have different runtime paths, trust assumptions, maturity, and test coverage. The archived `PACA-Plus-Plus-New` snapshot is not current source and is not included as evidence.

## Correctly bounded controls

- `production_service/paca_service/app.py` implements the gateway authorization/execution flow. It authenticates according to configured issuer/audience/JWKS settings, consults OPA, binds permits to request and trusted-context digests, rechecks at execution, claims local execution state, and treats ambiguous external effects as unknown rather than retry-safe.
- The production PostgreSQL schema and grants implement tenant-scoped RLS using a signed context and a restricted runtime role. This is not a defense against compromise of the API/signing key, database owner/superuser, database server, or host. The database audit trigger is not immutable against a privileged administrator.
- `production_service/paca_service/adapters.py` contains a no-follow confined filesystem adapter and a fixed-route HTTP adapter. Remote HTTP effects still depend on the configured downstream's own authorization, idempotency contract, network controls, and reconciliation behavior.
- The production bootstrap uses `AdapterBoundContextProvider` to reject operations that do not map to exactly one configured adapter before permit issuance. This application-level guard does not prevent bypass through direct host access, alternate callbacks, raw sockets, subprocesses, or another executor.
- `agent/langgraph_adapter.py` is a reference integration. It protects only the operations routed through its configured PACA tools and durable operation ledger.
- `agent/security_harness/` is a container-boundary test against a deterministic mock gateway and mock protected services. Its result cannot be generalized to the production API, real OIDC, or a customer host.

## Explicit non-claims and documentation corrections

- `production_service/paca_service/dpop.py` is a standalone utility with unit tests. It is not called by the production API request path; it does not by itself establish RFC 9449 end-to-end sender-constrained token enforcement or replay prevention.
- `production_service/paca_service/telemetry.py` has unit tests, but repository search did not identify a production request-path integration. Do not claim end-to-end trace propagation or a verifiable causal audit trail from this module alone.
- `production_service/compose.sandbox.yaml` uses configuration and service wiring that do not match the current production bootstrap and is not a supported deployment profile. It is retained as a deprecated artifact; it must not be used as evidence of production isolation.
- The current `production_service/compose.yaml` has a general `outbound` bridge for the API. This does not implement a destination allowlist by itself. Configure external egress restrictions at the deployment boundary.
- A local audit append-only trigger is defense-in-depth, not tamper-proof audit storage. Independent retention-protected export must be provisioned and operated separately.
- Database transactions cannot atomically commit arbitrary external effects. `unknown` plus downstream reconciliation is the intended safe behavior for ambiguous outcomes, not exactly-once execution.
- Passing tests or CI is not a penetration test, independent review, formal proof, complete standards conformance, certification, benchmark, or approval for sensitive workloads.

## Review disposition

The repository is a research/controlled-evaluation foundation with meaningful authorization and persistence mechanisms. Before sensitive deployment, follow `production_service/DEPLOYMENT.md`, `production_service/THREAT_MODEL.md`, and `docs/SECURITY_BASELINE.md`; test the actual agent host and every effect path, use deployment-managed ingress/egress and secrets controls, perform operational recovery drills, and commission an independent assessment. Record exact commit, configuration, passed and skipped tests, findings, and residual risks.
