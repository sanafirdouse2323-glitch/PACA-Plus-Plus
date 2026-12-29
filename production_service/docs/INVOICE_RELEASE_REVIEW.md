# Invoice enforcement and release review

The benchmark runs in the existing production-service OIDC job on an isolated
Keycloak realm, OPA and PostgreSQL. Use a clean database and realm per run.
It registers synthetic test clients in two different tenants. These identities
and fixture approvals must never be promoted to a hosted tenant.

## Measurement

Locate PACA_INVOICE_BENCHMARK in the completed python-and-postgres job.
Optionally set PACA_INVOICE_BENCHMARK_PATH to a fresh file path outside the
repository to retain aggregate JSON. Reject incomplete jobs and missing reports.
The 20 sequential samples measure authorization through successful execution
using FastAPI TestClient. They include token validation, PG, OPA, protected
retrieval and classification, excluding token issuance and public network
latency. Percentiles use nearest rank. A single runner and one vector cannot
establish production performance or classifier accuracy.

Both authenticated clients have the two required scopes and separate approved
applications. The signed inventory binds only the owner tenant. Check that the
other client cannot redeem its permit or read its execution. Confirm replay,
caller-provided inputs, document reads, exhausted budget and a permit issued
before suspension are denied. Inspect the separate mid-score revocation test.
It simulates an OPA decision change. No external tenant or live Auth0 credential
is involved.

## Deployment

For compatible API-only releases retain /readyz/enforcement as the health
check. Keep the current deployment serving while validating the replacement.
Do not enter maintenance just to wait for branch CI. For schema, identity or
incompatible policy changes keep the coordinated maintenance procedure.
Never reopen solely because a timer expired.

After the image contains this module, the candidate predeploy command is
`python -m paca_service.release_gate`. Preserve the same credential mode
and environment filtering as the gateway process. Run this as the restricted
runtime identity. The command uses the production bootstrap, validates the
signed inventory renewal window, checks real policy decisions and verifies
two-way audit isolation using rollback-only transactions. It retries transient
OPA startup failures and revision mismatch for up to 45 seconds between calls.
Use a separate platform predeploy timeout of 120 seconds to bound the whole
process. Keep the existing command until the new image is verified.
The module does not edit Railway settings, change approvals or switch traffic.

Before a coordinated window, record the prior commit, deployment IDs, commands,
expected OPA revision, schema compatibility and encrypted restore evidence.
Use a second operator with access to that record and a 10-minute decision point.
If the deployment coordinator disconnects, inspect actual patch and deployment
status before any retry. If no schema changed, restore the previous matched OPA
and gateway images, predeploy command and revision together when the new pair
cannot pass. For a potentially partial migration stay closed for recovery.
Require successful deployment, readiness, unauthenticated denial, monitor
heartbeat and proof the old deployment no longer receives traffic.

## Independent assessment handoff

An assessor independent of implementation should select the commit, reproduce
the checks on a clean runner, verify the deployed identity and policy evidence,
repeat with two separately provisioned approved test tenants, and report
exceptions and confidence limits. Compare with a conventional authorization
baseline on identical hardware and workloads before reporting improvement.
Record the assessor, date, conflicts, signed findings and retest disposition.
Keep application approval and external assurance separate. Neither is issued
by this benchmark.
