# PACA++ — policy-aware authorization for agent actions

PACA++ is a research and controlled-evaluation project exploring authorization at the protected-action boundary. Its production-service component is a FastAPI gateway that authenticates configured OIDC access tokens, evaluates OPA/Rego policy, binds short-lived permits to operation data and trusted resource context, and invokes configured adapters. It is not a complete agent runtime, universal prompt-injection defense, production certification, or proof that arbitrary host effects are mediated.

## Repository map

- `production_service/` — separate FastAPI gateway, OPA policies, PostgreSQL schema/RLS, adapters, deployment helper and tests. Status: controlled evaluation; see its [README](production_service/README.md), [threat model](production_service/THREAT_MODEL.md), and [deployment guide](production_service/DEPLOYMENT.md).
- `agent/` — standard-library PACA client, reference LangGraph integration, durable operation ledger and a Docker host-isolation test harness. The harness uses a mock gateway; it is not a test of the production service or a deployed customer agent.
- `prototype/` — separate research implementation with legacy and hardened paths. Its code, identity model, stores and threat model are not interchangeable with `production_service/`.
- `compiler/` and `legacy_policy_engine/` — experimental/historical policy-language work. They are not the production Rego path and do not implement complete ALFA/UCON+ semantics.
- `docs/` — repository architecture, security baseline, consistency findings and proposed independent-assessment/benchmark protocol.
- `archive/paca-plus-plus-new/` — text-only historical snapshot from a separate repository, not current source or an importable package. The separate `PACA-Plus-Plus-New` repository is out of scope here.

## Production-service request flow

The caller authenticates to `production_service/paca_service/app.py`; the service obtains tenant-scoped trusted resource context, evaluates the pinned OPA decision, and issues a short-lived permit. Execution rechecks the request/context/policy binding, claims durable idempotency state, and uses the configured adapter. If an external effect may have occurred but cannot be confirmed, the gateway records or returns `unknown`; it does not promise exactly-once remote effects. The production bootstrap also checks that the operation maps to exactly one configured adapter before context construction.

The `agent/langgraph_adapter.py` path is a separate host-side reference integration. It requires the host to route the actual effect through PACA; the gateway cannot prevent alternate host code paths without deployment-enforced isolation.

## Local checks

Production service, from `production_service/`:

```sh
python -m pip install -e ".[dev]"
pytest -q
ruff check .
```

PostgreSQL integration tests require disposable test database DSNs; see `production_service/README.md`. The live OIDC integration also needs the documented test OIDC and OPA services. From the repository root, the client tests are:

```sh
python -m unittest discover -s agent/tests -v
```

The Docker host-isolation harness is:

```sh
bash agent/security_harness/run.sh
```

It exercises network/container boundaries against a deterministic mock gateway. It does not establish production-service, real-host, real-identity-provider, or customer-environment security.

## Security and evidence status

The repository contains useful authorization, tenant-isolation, execution-state, adapter and research controls. Their coverage is component-specific. A green test run is not an independent assessment, penetration test, benchmark, formal proof, compliance report, or production approval. The production service README and threat model list deployment gates and residual risks. See [SECURITY_BASELINE.md](docs/SECURITY_BASELINE.md), [CONSISTENCY_REVIEW.md](docs/CONSISTENCY_REVIEW.md), and the [assessment/benchmark plan](docs/INDEPENDENT_ASSESSMENT_AND_BENCHMARK_PLAN.md).

Do not describe audit storage as tamper-proof against database owners/administrators, DPoP as integrated in the production API, or network isolation as guaranteed by `production_service/compose.sandbox.yaml`. That profile is retained as a deprecated historical artifact; use the test harness only for its documented test scope. Do not claim universal prompt-injection protection, exactly-once effects, certification, or that all effects of a deployed agent are mediated.
