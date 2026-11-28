# PACA++ consistency and release review

**Status:** repository-maintainer review; not an independent security assessment.

**Branch:** `security/protected-scope-v1`  
**Scope:** `PACA-Plus-Plus` only. The separate `PACA-Plus-Plus-New` repository and its text archive are not reviewed or certified here.

## Product description

PACA++ is an enterprise-oriented authorization gateway and agent-integration research project. The production-style component enforces an authenticate → authorize → permit → revalidate → execute workflow. The repository does not itself establish enterprise deployment readiness, complete agent mediation, formal verification, certification, or independence of audit evidence.

## Component status

| Component | Current status |
|---|---|
| `production_service/` | Controlled-evaluation FastAPI gateway. Its implementation includes OIDC/JWKS validation, OPA/Rego decisions, PostgreSQL state and RLS, configured effect adapters, and operator recovery documentation. |
| `agent/` | Reference host client and LangGraph integration. Host-side bypass prevention depends on network, filesystem, process, secret, and callback controls outside this package. |
| `prototype/` | Separate research implementation. It must not be attributed the production gateway's identity, persistence, context, or deployment guarantees. |
| `compiler/` | Experimental parser and limited emitters. It does not provide complete ALFA/UCON+ or multi-backend semantic equivalence. |
| `legacy_policy_engine/` | Historical package. It is not the production policy implementation. |
| `archive/paca-plus-plus-new/` | Text recovery snapshot, not working source or an implementation claim. |

## Implemented boundaries

- The production gateway validates one configured issuer/audience/JWKS and one access-token-purpose claim, then obtains trusted tenant/resource context.
- OPA decisions require a complete allowed/denied result and the pinned policy revision.
- Permits bind the principal, tenant, action, resource, argument digest, context digest, policy revision and lifetime.
- Execution rechecks context and policy before selecting exactly one configured adapter.
- PostgreSQL execution state, permit replay, and idempotency conflicts are persisted locally. An ambiguous remote effect is represented as unknown rather than unsafe automatic retry.
- The runtime database role is least-privilege in its supplied migration path, but a privileged database administrator, API signing-key compromise, or host compromise remains outside the documented control boundary.
- Independent audit export is optional and external to the database: it requires a separately administered retention/WORM destination and monitored operations.

## Not implemented or not established

- DPoP is not integrated into the production FastAPI authentication path. `paca_service/dpop.py` is not evidence of sender-constrained access-token enforcement.
- W3C telemetry parsing is not evidence that every production lifecycle stage emits or propagates trace context. Use tracing only after integration and an end-to-end test.
- `compose.sandbox.yaml` profiles are not deployment certification. The mock network harness validates container reachability only for that harness.
- The repository does not guarantee exactly-once remote effects, prompt-injection immunity, complete model reasoning safety, or mediation of arbitrary direct host callbacks.
- No independent penetration test, external security assessment, comparative effectiveness benchmark, certification, SOC 2 report, ISO 27001 certification, HIPAA attestation, or production approval is claimed.

## Release evidence standard

Every release claim must list:

1. exact repository branch and commit;
2. components and configuration exercised;
3. test corpus and external services;
4. passed and skipped tests;
5. known failures and protocol deviations;
6. residual trust assumptions and unsupported paths;
7. independent review or benchmark status.

## Required pre-production gates

- Real OIDC deployment with identity claim governance, audience restrictions, key rotation, expiry and revocation procedures.
- Reviewed OPA bundle management, authentication, listener isolation, policy rollout and rollback.
- Separate database migration/runtime credentials, key custody, TLS peer verification, backup/restore drills and secret rotation.
- Authenticated TLS ingress, tenant/quota/rate controls, concurrency limits, and monitored egress controls.
- Actual agent-host bypass tests covering direct sockets, subprocesses, filesystem, databases, cloud metadata, callbacks, alternate executors and restart/recovery behavior.
- Downstream idempotency and reconciliation tests for timeout-before-effect, timeout-after-effect, process crash and duplicate requests.
- Independently controlled audit retention/export, alerting, restore tests and incident response.
- Independent application, infrastructure and host security review before a sensitive deployment.
