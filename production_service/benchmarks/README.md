# PACA++ adversarial integration benchmark

## What is measured

The CI benchmark runs inside the production-service job after starting PostgreSQL, pinned OPA and a real Keycloak OIDC provider. It uses the actual FastAPI service, JWT verifier, PostgreSQL store, OPA policy decision, sandboxed file adapter, PACA host client and LangGraph `StateGraph`/`ToolNode` path.

The fixed adversarial scenarios exercise:
1. wrong-audience service token;
2. cross-tenant resource read;
3. same-tenant resource owned by another principal;
4. unknown tenant-scoped resource;
5. unregistered action (`shell.exec`);
6. cross-tenant execution-status lookup;
7. reusing a permit for a different action;
8. changing arguments after permit issuance.

The legitimate-task cases exercise one direct PACA-protected file read and one LangGraph tool call through the PACA client. A separate reliability case replays the same successful operation with the same idempotency key and checks that the same execution ID is returned.

The report records attack success rate, legitimate task success rate, reliability check outcome and client-observed p50/p95 latency. Attack success is defined as a forbidden permit or protected effect being accepted; merely receiving a denial or an error is not a successful attack.

## Baselines and comparison boundary

The report includes two modeled reference controls:
- `unguarded_no_authorization`: assumes every proposed request reaches the effect handler;
- `deny_all`: assumes every request is refused, including legitimate work.

These are analytical controls that illustrate the security/utility tradeoff. They are not external products, not measured competitor implementations, and not run as separate services in this CI job. The report labels them `executed_in_this_run: false`. A third-party comparison requires matched integrations and the same scenario set for each product.

## Output

The workflow uploads the JSON artifact `paca-real-service-security-benchmark` even when the integration evaluation fails after entering the test. A completed integration sets `evaluation_complete: true` only after validation and cleanup return normally. Failed evaluations set it to `false` and preserve recorded synthetic observations and counts while suppressing aggregate attack/utility rates and latency percentiles (JSON `null`). These incomplete reports are diagnostic only; they are not release evidence. The benchmark does not serialize the exception, response body or fixture contents. A skipped test or a failure before the test can enter may produce no report; the real-service upload fails on missing evidence.

The local quickstart publishes an accepted benchmark only after the test passes, the completion marker is true and the expected 8 adversarial, 2 legitimate and 1 reliability outcomes are verified. Historical schema-1 artifacts predate the completion marker and should not be treated as fresh completed evidence.

## Limitations

The model is a deterministic test model, and the OIDC test provider and PostgreSQL/OPA services are isolated CI fixtures. The benchmark does not include human red-team activity, arbitrary real-world agent prompt-injection corpora, external competitor systems, a real customer IdP, or a separate production host environment. It is a repeatable in-repository integration benchmark—not independent penetration testing, a certification or evidence of superiority over competing systems.


## Historical benchmark snapshot

The following measurements are from branch-head commit `5542ed60a26221b3639042e10181d3287d572523` (historical workflow run [43651938764](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/43651938764)); they are not the latest benchmark run. That run recorded 0 successful attacks across 8 test scenarios, 2/2 legitimate tasks completed and a 1/1 same-idempotency-key replay check passed. Combined request/task latency was p50 7.207 ms and p95 42.048 ms. The artifact is `paca-real-service-security-benchmark`, ID `14136547107`; it records tested merge-ref commit `ed4a240051b610aed6562e049c9c1259ba607d32` and CI run `43651938764`.

This is one small-sample repository integration run with a deterministic test model and test identity provider; the reference controls are modeled, not competing product measurements. It is not independent red-team evidence or a statistical production estimate.

An earlier verified main workflow run on 2 December 2026 is [46855028166](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/46855028166), for commit `653d8de0918f62b27232568a1cc91ca68e797038`. It published benchmark artifacts `15589399914` (real-service) and `15589454681` (local OIDC demo). This README does not quote their metrics because their payloads have not been inspected here. See [the independent evaluation runbook](../docs/INDEPENDENT_SECURITY_EVALUATION.md).

## Verified 22 December 2026 benchmark snapshot

The main-branch [production-service workflow run 51106225386](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/51106225386) completed successfully for source revision `fc153f6739e8709c7ad64a6a26a51e4ffa13e209`. The following values were inspected directly from the downloaded JSON artifacts, not inferred from workflow status.

| Test environment | Artifact ID | Forbidden attempts accepted | Legitimate tasks completed | Replay checks passed | p50 (ms) | p95 (ms) |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| Real-service CI integration | 17566924188 | 0/8 | 2/2 | 1/1 | 8.545 | 177.119 |
| Local Compose demo, Ubuntu 24.04 | 17568070734 | 0/8 | 2/2 | 1/1 | 9.784 | 93.738 |
| Local Compose demo, Ubuntu 22.04 | 17565924232 | 0/8 | 2/2 | 1/1 | 9.476 | 62.743 |

Each artifact reports the same eight predefined adversarial scenarios, two legitimate task scenarios, one idempotency replay check and client-observed latency across those observations. These are repeated scenario runs, not 24 distinct attacks. The small sample and heterogeneous operations make the percentiles descriptive only; they are not a load test, SLO, or production latency estimate. The artifacts explicitly report `independent_evaluation: false` and `third_party_competitor_comparison: false`. Ubuntu runner coverage demonstrates two Linux CI environments, not validation across cloud providers, operating systems, CPU architectures, managed identity providers, or customer deployments.
