# Integrated release gate (GitHub / Railway / Auth0)

For [enterprise upstream integration](docs/ENTERPRISE_UPSTREAM_INTEGRATION.md), require independently reviewed real customer schema/function/role and tenant binding, authenticated ambiguous-outcome lookup (without automatic retries), native GitHub read-only response constraints, actual commit/failover evidence and operator separation. Source configuration alone does not close this gate.

The optional [multi-host HA and kernel boundary profile](docs/MULTI_HOST_HA.md) must not be marked accepted from configuration generation alone. Require four independent fenced clusters, actual failover and adversarial network tests, verified durable effects, and representative performance/recovery evidence.

This is a release checklist, not an attestation that live runtime controls passed. Do not deploy this candidate solely because GitHub checks are green.

## Blocking checks

1. Build all seven container images from the same candidate revision; critical findings and fixable high findings must fail CI. Retain the full vulnerability inventory and SBOM. Never bypass unavailable vendor fixes by installing packages from a different OS release or suppressing the scanner.
2. Verify Railway API, OPA, migration and backup service source revisions and intended entrypoints. Review every staged patch before applying. Do not mix control-plane revisions or allow an automatic migration. A successful platform deployment is not proof of database migration safety.
3. Before any production rollout, configure a separately provisioned production identity tenant, or explicitly classify the environment as a synthetic-data prototype. Verify issuer, JWKS, audience, claim namespace, exact client grants, token lifetimes and authentication profiles against the API and OPA runtime configuration. Never export secrets to CI artifacts. For the hosted Auth0 machine path, independently compare the deployed bound Credentials Exchange Action with the renderer, client grant/registry mappings and gateway `PACA_REVIEWED_CLIENT_BINDINGS`. Legacy and mismatched machine tokens must be denied; an empty binding denies Auth0 machines. Do not activate a mismatched Action/gateway or consume live tokens while the tenant reports quota denial.
4. Exercise real issued human and workload tokens against an isolated deployment: positive authorization, cross-tenant denial, revoked identity denial, wrong issuer and audience, missing claims, mismatched workload, missing/insufficient scope, and OPA authentication failure. Validate MFA for privileged humans, including enrollment and recovery; keep machine credentials separate. Do not enable sender-constraining until the HTTP resource server and clients verify bound proofs with shared atomic replay admission. A proof helper alone does not meet this gate.
5. Validate database access separation and backup-runner versus migration-runner credentials; verify a fresh encrypted backup restore in an isolated target, manifest integrity, RPO/RTO, and controlled rollback. No production database write as part of a read-only preflight audit.
6. Run synthetic adversarial evaluations (untrusted input, retrieved content, leakage, tool arguments, tenant and privilege inheritance), recording false positives and false negatives; run load, latency and failure tests against the same candidate image. Validate deployment portability on supported architectures/platforms rather than assuming it.
7. Verify alerts for identity failures, OPA failure, backup failure/stale restore evidence, database capacity and runtime availability. Require independent review and record evidence, exact revisions, time and rollback owner before release.

## Sequence

Candidate CI (including isolated local Compose with synthetic fixtures, vulnerability gate and adversarial tests) -> review the matched configuration and existing scheduled recovery evidence -> verified identity compatibility in the intended environment -> independent approval -> coordinated rollout -> one consolidated live health, authenticated acceptance, revision and rollback verification. Use the [canonical hosted prototype contract](docs/RAILWAY_GITHUB_RECONCILIATION.md#canonical-hosted-prototype-contract); do not provision a separate cloud service solely for a repeat of local tests. If actual provider or runtime verification cannot be performed within the existing prototype's cost ceiling, leave the relevant gate open. If any gate fails, retain the prior release and investigate; no weakening of auth, scanner, or migration guard to make a check green.

## Optional signed inventory for a single-tenant prototype

Pin PACA_INVENTORY_PUBLIC_KEY_B64 (standard base64 of the 32 raw Ed25519 public key bytes)
through independently controlled deployment configuration. Keep the private key outside the
service. The publisher signs the ASCII bytes PACA++/inventory/v1 followed by one zero byte
and the exact UTF-8 bytes of PACA_COMPONENT_INVENTORY, including any trailing newline.
Set PACA_INVENTORY_SIGNATURE_B64 to standard base64 of the detached signature. Supplying
either signature setting requires all three. Removing both returns to unsigned mode, so
protect the configuration and check it for drift. Signed mode denies unmatched tenants
at the inventory restriction check. Do not enable this mode for a shared tenant deployment.

From production_service in the service Python environment, run
`python -m paca_service.verify_inventory DIRECTORY TENANT` before promotion. Use a trusted
read-only directory with one regular file per component named by its lowercase SHA-256.
This streams local bytes without loading models or contacting providers. Record the result
and inventory digest with the release. Runtime checks the signature at startup and evaluates
declarations at authorization time. Neither check establishes which bytes a remote provider
actually serves, the quality of training data, independent approval or protection from replay
of an older unexpired declaration.

## Restricted PostgreSQL 18 login

Only a DBA on the confirmed primary may run ops/create_migrator_role.sql via interactive
psql -X -f with verify-full and a pinned CA. Never place DBA credentials on the runner.
After provisioning, run the migration script once with --migrator-preflight in preflight
mode with PACA_MIGRATOR_DATABASE_URL and DB_CA_PEM. The check uses only the restricted
login. Review PUBLIC privileges and other databases separately. This role cannot apply
schema changes. Keep the runtime audit and migration disablement in place. The backup
credential cutover and an isolated restore are separate gates.

The local production-gateway/agent-host acceptance harness includes an owner-released, challenge-bound single-launch host gate with bounded owner-side drift supervision, plus a database-backed synthetic HTTPS upstream mutation on its own local PostgreSQL instance and a durable encrypted receipt/replay check correlated to the gateway execution UUID. These are candidate acceptance requirements, not evidence of an executed test or of customer host/upstream deployment.
