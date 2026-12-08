# Reproduce the three-workload backend demonstration

This guide is for a technical reviewer running the **PACA++ Enterprise AI Security** repository. It describes the local synthetic integration in this repository only. It does not describe `PACA-Plus-Plus-New`.

## What the demonstration exercises

Run `scripts/run-local-oidc-demo.sh` from the repository root. It creates a uniquely named, isolated Docker Compose project and runs the real integration test in `production_service/tests/test_oidc_integration.py`.

The scenario uses three separate Keycloak workload clients:

| Registered synthetic workload name | Initial state | Expected result |
|---|---|---|
| Synthetic Customer Support AI | Approved after independent review | Can perform its allowed support operation against a resource matching its trusted department and data scope |
| Synthetic Fraud Detection AI | Approved after independent review | Can perform its own allowed fraud operation |
| Synthetic Document Processing AI | Pending | Its protected authorization request is denied |

Governance identities are separate from workload identities. A registrar creates AI-application and policy records; a different reviewer approves them, reviews evidence and operates the incident workflow. Workload clients do not carry the governance `security` role.

The test exercises:

- OIDC discovery and tokens issued by the local test-only Keycloak realm, verified by the PACA JWT authenticator.
- Real OPA/Rego authorization decisions and a PostgreSQL-backed gateway store.
- Pending-workload denial, independent application approval, versioned policy test/review/activation, and separate workload policies. After the Customer Support policy is active, a deterministic LangGraph tool call uses `PACAClient` against the same gateway; the test verifies the permit carries that policy's ID/version/digest, input is redacted before adapter dispatch, and output is redacted before the tool result reaches the model.
- Resource-side department and data-scope enforcement, including cross-department and missing-scope denial. A caller-supplied attempt to spoof department/scope values in request arguments must still be denied; the protected-resource database attributes remain authoritative.
- Input/output redaction and blocking before adapter dispatch or result release.
- Repeated-denial alert evaluation, evidence-linked analyst triage, manual incident containment, application suspension, permit invalidation and subsequent denial.
- Risk registration, mitigation-task assignment, evidence submission by one actor, independent verification by another actor, task completion, append-only history and risk closure only after outstanding work is resolved.
- Persisted governance snapshot/CSV export and the real LangGraph checkpointer, framework store and separately permissioned operation ledger.

This is a synthetic integration test, not a live customer deployment. Keycloak credentials and identities are test fixtures; the model and agent path are deterministic. The FastAPI application is exercised through its test client, while PostgreSQL, OPA and Keycloak run in isolated containers. It does not use an external identity tenant, production data or a live LLM.

## Prerequisites

Use Linux, macOS, or WSL2 with Docker Desktop/Engine and Docker Compose V2 available to the shell. The runner requires Python 3.11 or newer and these Python packages: `httpx`, `psycopg`, `pytest`, `langgraph` and `langchain_core`.

From the repository root:

```bash
python3.11 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e "production_service[dev]" -r agent/requirements-langgraph.txt
```

On Windows, run the commands from a WSL2 distribution with Docker integration enabled; use the Python executable and virtual environment available inside that WSL2 distribution.

## Run it

From the repository root:

```bash
bash scripts/run-local-oidc-demo.sh
```

The script uses these loopback-only host ports by default:

| Service | Default host port | Override |
|---|---:|---|
| PostgreSQL | 55432 | `PACA_DEMO_POSTGRES_PORT` |
| OPA | 18181 | `PACA_DEMO_OPA_PORT` |
| Test Keycloak | 18081 | `PACA_DEMO_KEYCLOAK_PORT` |

When a default port is already occupied, set a different value before starting the script, for example:

```bash
PACA_DEMO_POSTGRES_PORT=55433 \\
PACA_DEMO_OPA_PORT=18182 \\
PACA_DEMO_KEYCLOAK_PORT=18082 \\
bash scripts/run-local-oidc-demo.sh
```

The script generates fresh random database/runtime credentials and a tenant-context HMAC key for that run. It creates only its own Compose project, bootstraps the restricted PostgreSQL runtime role, applies the ordered schema and grant migrations, provisions isolated LangGraph persistence/ledger databases, waits for the test Keycloak realm, and runs the OIDC integration test.

A successful run ends with:

```text
[6/6] Local end-to-end demonstration passed.
Benchmark report: /tmp/paca-local-oidc-demo-benchmark-<process-id>.json
```

The exact report path is printed by the runner. Override it with `PACA_BENCHMARK_REPORT_PATH=/absolute/path/to/report.json` when a stable location is needed. The report is a synthetic CI/demo measurement, not a general effectiveness benchmark or a live-model evaluation.

## Cleanup and retaining a failed run

By default, the exit handler tears down **only the uniquely named Compose project created by this script**, including its temporary database volume. It does not run a broad Docker prune and does not delete other Compose projects or unrelated volumes.

To keep this specific stack for debugging:

```bash
KEEP_PACA_DEMO_STACK=1 bash scripts/run-local-oidc-demo.sh
```

The script prints the exact `docker compose -p ... down --volumes --remove-orphans` command for that project. Run that printed command when debugging is complete. Do not substitute a global `docker system prune` or remove unrelated volumes.

## Separate containerized agent-host demonstration

`scripts/run-containerized-agent-demo.sh` is a different test. It runs the production FastAPI gateway in its Compose container and a separate non-root LangGraph agent container with a restricted network/file-system topology. It is useful supplemental host-isolation evidence, but it is **not** the same three-workload Keycloak lifecycle test described above. See [the portfolio guide](PORTFOLIO_DEMO.md) for its boundary and evidence links.

## Evidence for the seven core prototype capabilities

The local scenario above is the primary reviewer demonstration. It exercises the connected three-workload path, but some lifecycle and integrity edge cases are intentionally covered by focused regression tests rather than added to the same narrative run:

| Core capability | Main demonstration coverage | Additional automated evidence |
|---|---|---|
| AI application governance | Registration, independent approval, pending-workload denial, incident containment/suspension and subsequent denial | `production_service/tests/test_service.py` covers terminal revocation and reviewer history; `production_service/tests/test_postgres_store.py` covers suspension/revocation invalidating outstanding permits atomically |
| Identity and access control | Keycloak OIDC discovery/JWKS, signed access-token validation, real OPA decisions and PostgreSQL-backed authorization; wrong-audience and cross-boundary denials | OPA policy workflow and service authentication/authorization regression tests |
| Policy enforcement | The synthetic Customer Support policy is tested, independently reviewed and activated; a LangGraph tool call then authorizes and executes through `PACAClient` and the same gateway under that active policy. The test checks the policy ID/version/digest on the actual permit, input redaction before the adapter and output redaction before the model receives the `ToolMessage`. | `production_service/tests/test_oidc_integration.py` exercises this linked Keycloak/OIDC + FastAPI + OPA + PostgreSQL + LangGraph path with PostgreSQL checkpoint and operation ledger. `agent/langgraph_tests/test_langgraph_adapter.py` retains focused host-configured tool mediation and replay/context regressions. |
| Data protection | Synthetic allow/redact/block cases on the registered-application path | `production_service/tests/test_data_protection.py` covers detectors, input/output actions and fail-closed cases |
| Risk and incident management | Risk/mitigation/evidence-review flow, repeated-denial alert evaluation, human triage and containment | `production_service/tests/test_service.py` covers incident assignment, investigation, resolution/closure and active-execution containment failure |
| Audit and evidence | Tenant-scoped persisted records, independent evidence metadata review and history, dashboard/export | `production_service/tests/test_evidence_vault.py` covers encryption, identity binding and tamper detection; `production_service/tests/test_service.py` covers artifact API digest verification; `production_service/tests/test_postgres_store.py` covers tenant RLS and append-only/immutability boundaries |
| Reproducible working demonstration | This script starts isolated synthetic Keycloak, OPA and PostgreSQL services and executes the connected backend integration | The repository CI runs the production-service, prototype/hardening, LangGraph and compiler workflows on the recorded commit |

The seven-item assessment is in the [enterprise prototype roadmap](ENTERPRISE_PROTOTYPE_ROADMAP.md). A reviewer should distinguish the integrated scenario from the focused regression evidence; do not describe every focused edge-case test as an action performed by this one script.

## What this does not establish

- No live Railway deployment, external identity provider, customer/department directory or production tenant is provisioned.
- No production enforcement flag, Railway setting, secret or production database is changed.
- The browser-only `demo_site/index.html` remains a separate synthetic simulation; its counters are not fed by this test.
- Department/data-scope checks apply to explicitly tagged protected resources. Resource classification/tagging is not automated.
- Alert evaluation and incident handling are manually invoked; the AI analyst is advisory and has no autonomous response tools.
- This particular demo exercises evidence metadata submission and independent review; it does not enable tenant-directory enforcement or upload/retrieve evidence artifacts. The merged PR #102 implementation provides optional validation of active risk/mitigation owners and incident assignees against a manually maintained PACA-local OIDC-subject roster, plus a separate AES-256-GCM artifact API (1 MiB plaintext maximum). The roster is not synchronized with an external IdP/SCIM directory. Artifact upload compares bytes with the supplied metadata digest and encrypts the stored bytes, but does not authenticate source-system origin or prove the artifact is genuine. PACA has no trusted source connectors or external chain-of-custody; reviewers must independently verify the source system.
- The run does not constitute an independent penetration test, certification, production-readiness assessment or proof against unknown attacks.

For the exact merge baseline and its repository CI results, see the [portfolio demonstration guide](PORTFOLIO_DEMO.md) and [security baseline](SECURITY_BASELINE.md).
