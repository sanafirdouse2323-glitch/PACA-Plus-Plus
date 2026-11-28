# Product and status statement

PACA++ is a policy-aware authorization gateway and agent-integration research project. The production-service package authenticates callers, evaluates OPA/Rego policy, issues short-lived permits, revalidates operation context and policy at execution, and invokes explicitly configured effect adapters.

## Accurate status

- **Implemented:** component-specific authentication, policy, permit, execution-state and adapter controls.
- **Controlled evaluation:** the current deployment and test position.
- **Not established:** universal agent-security mediation, complete prompt-injection prevention, exactly-once remote effects, certification, independent assessment or production approval.

## Components

- `production_service/`: controlled-evaluation FastAPI gateway.
- `agent/`: reference PACA client and LangGraph integration.
- `prototype/`: separate research prototype; not interchangeable with the production gateway.
- `compiler/` and `legacy_policy_engine/`: experimental/historical policy work.
- `archive/paca-plus-plus-new/`: text-only historical archive, not live source.

## Security boundaries

The gateway removes broad credentials from model-visible tool code only when the surrounding host application, network and executor are integrated correctly. A model/tool allowlist does not prevent direct host bypass. Network isolation, secrets management, downstream authorization and reconciliation, database migration controls, audit retention and incident response remain deployment responsibilities.

The production service does not integrate DPoP or guarantee end-to-end distributed tracing. DPoP and telemetry modules are separate utilities unless an end-to-end implementation and test explicitly establish otherwise.

## Run the repository tests

```sh
cd production_service
python -m pip install -e ".[dev]"
pytest -q
ruff check .

cd ..
python -m unittest discover -s agent/tests -v
bash agent/security_harness/run.sh
```

PostgreSQL, real OPA/OIDC and benchmark tests require disposable external test environments and may be skipped. Passing unit tests or CI does not establish a penetration test or independent assessment.

## Documentation

- Repository architecture: `docs/ARCHITECTURE_AND_SCOPE.md`
- Security baseline: `docs/SECURITY_BASELINE.md`
- Consistency review: `docs/CONSISTENCY_REVIEW.md`
- Release review: `docs/RELEASE_REVIEW.md`
- Independent assessment plan: `docs/INDEPENDENT_ASSESSMENT_AND_BENCHMARK_PLAN.md`
- Production deployment: `production_service/DEPLOYMENT.md`
- Production threat model: `production_service/THREAT_MODEL.md`
