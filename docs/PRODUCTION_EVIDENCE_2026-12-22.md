# PACA++ production evidence — 22 December 2026

**Scope:** `sanafirdouse2323-glitch/PACA-Plus-Plus`, Railway project `paca-plus-plus-prototype`, production environment. This record is a read-only operational reconciliation, not an independent audit, penetration test, certification, migration approval or production release approval.

**Inspection window:** 22 December 2026, approximately 02:23 UTC. The evidence was extended after the initial snapshot to include the actual Railway service-variable inventory, live entrypoint and pre-deploy checks. No Railway settings, variables, databases, backups, deployments or GitHub repository files were changed during the inspection.

## 1. Railway service and deployment state

The five expected services were present. Railway reported zero recent failed deployments, zero services with active issues, and no critical or warning notifications.

| Service | Latest deployment | Deployment commit | Observed state |
|---|---|---|---|
| `paca-api` | Current production deployment | `03229380b301880464895a0cfde6f22119fe7c4c` | Online; 1/1 replica running |
| `paca-opa` | Current production deployment | `03229380b301880464895a0cfde6f22119fe7c4c` | Online; 1/1 replica running |
| `Postgres` | Managed Railway deployment | Managed Railway database image | Online; 1/1 replica running |
| `paca-migration-runner` | Current production deployment | `03229380b301880464895a0cfde6f22119fe7c4c` | Online; one-shot runtime-audit process, no active runner process after completion |
| `paca-backup-runner` | Current production deployment | `03229380b301880464895a0cfde6f22119fe7c4c` | Cron last execution succeeded at `2026-12-21T20:32:10.524Z` |

The four application services are pinned to a source revision older than current GitHub `main`. Comparing production revision `03229380b301880464895a0cfde6f22119fe7c4c` to `main` `1fd65857ed8b4e3970d4655be839b17b290412cf` reports `main` seven commits ahead and zero behind. This is release drift, not evidence that the newer revision is safe to deploy.

## 2. Pending Railway patch — do not deploy as-is

A staged environment patch remains pending with five additions to `paca-migration-runner`:

- `AWS_ACCESS_KEY_ID`
- `AWS_DEFAULT_REGION`
- `AWS_SECRET_ACCESS_KEY`
- `S3_BUCKET`
- `S3_ENDPOINT`

Values were not inspected or recorded. A separate variable-name inventory also found these pre-existing backup-specific names on the migration service, outside the five-field staged patch: `PACA_BACKUP_AUDIT_ONLY`, `PACA_BACKUP_ENCRYPTION_KEY_HEX`, `PACA_BACKUP_ESCROW_CHALLENGE_HEX`, `PACA_BACKUP_ESCROW_ONLY`, `PACA_BACKUP_ESCROW_PUBLIC_KEY_PEM`, and `PACA_BACKUP_EXPORT_KEY_HEX`. No secret values were read or recorded.

The live Railway start command runs a Python wrapper in the migration service environment and then constructs a reduced environment for the isolated child process. The child allowlist therefore does not prove service-level secret isolation: the parent wrapper is still started with the service's original environment. The direct-script guard proposed in PR #220 cannot detect variables already stripped by this wrapper. The current entrypoint and variable assignments must be corrected together: remove all backup-specific variables from the migration service and replace the wrapper with a reviewed direct invocation of the guarded runtime-audit entrypoint. Do not deploy the staged five-variable patch or claim credential isolation until that has been verified.

Do not accept or deploy this patch as-is. Reconcile it through a separately reviewed change plan; do not silently overwrite or combine it with unrelated release changes.

## 3. PostgreSQL health and recovery topology

- Observed volume use: approximately 24.44%, far below the 80% threshold.
- Connections: 0.8% of the configured maximum in the database description snapshot; a separate audit sample read 0.6%. Both are far below the 80% threshold.
- Database topology: standalone, one node; no pooler.
- PITR: disabled.
- Railway volume backup schedules: none.
- Database audit: no critical or warning findings. Informational findings include two duplicate-index candidates and low-severity query observations. No index or database change was made.

The backup-runner cron schedule is separate from Railway database PITR/volume backup schedules.

## 4. Encrypted backup and verified restore

The newest structured `PACA_PROTOTYPE_BACKUP_RESTORE_PASS` record was emitted at `2026-12-21T20:32:12.674Z`. Its `verified_at` value is `2026-12-21T20:32:08.589067+00:00`.

- The matching encrypted backup object and encrypted evidence sidecar were both present under the `paca-prototype/` namespace in the configured backup bucket.
- The restore record reports successful download and decryption.
- Restored databases: `postgres` and `railway`.
- Both database entries report `data_integrity_verified: true` and verification level `snapshot_consistent_logical_data`.

This is a successful isolated logical restore for the recorded backup. It is not proof of PITR, managed failover, a complete disaster-recovery exercise, or a measured RTO/RPO guarantee.

The 8 December legacy archive without a sidecar remains the documented exception. It was preserved; it was not included as a verified recovery point and no change to its status was observed.

## 5. Runtime log review

- API: no new high-severity runtime error or exception records were found in the inspected 24-hour window. Lifecycle/shutdown messages were tagged as errors by the log source but their message content was informational.
- OPA: three isolated TLS handshake EOF records were observed, with no accompanying evidence of a high-severity runtime failure. Ordinary authorization denials are not escalated.

### Monitoring and alert delivery

The live Railway monitor inventory is empty and the project webhook inventory is empty. The dashboard contains 25 `RAILQL_ITEM` query panels, but none has an attached native monitor. Therefore the dashboards provide investigation visibility, not threshold-based alerting or tested notification delivery. The scheduled ChatGPT-side recovery watcher, if enabled, is not a substitute for a native Railway monitor and an independently tested on-call route.

### API and OPA pre-deploy evidence

The live API service's pre-deploy check emitted `PACA_CONFIG_OK True True`, confirming that AI application registry enforcement and enterprise-policy enforcement were enabled in that deployment's loaded settings. It also emitted `PACA_SYNTHETIC_OPA [True, False, False, False, False]` and `PACA_OPA_DENY_OK` for the named synthetic positive/negative policy probes. The same pre-deploy run emitted `PACA_COMPONENT_BOUNDARIES_OK` and `PACA_TWO_WAY_TENANT_ROLLBACK_OK`.

The live OPA service has no public service domain and is reached through Railway private networking. Its deployed image is the authenticated OPA Dockerfile, whose entrypoint configures TLS, token authentication and default-deny API authorization. The API service has OAuth client-credentials configuration names and a TLS CA setting. OPA logs show successful HTTP 200 decision requests from the private API service during the inspection.

These are meaningful deployment and synthetic pre-deploy checks. They do not prove an independently authenticated two-customer tenant test, live revocation latency, external adapter effect mediation, host-level no-bypass, or a negative anonymous OPA request from the public internet. The OPA handshake EOF records remain operational observations, not by themselves evidence of an authorization bypass.

## 6. GitHub release and governance evidence

- Current `main`: `1fd65857ed8b4e3970d4655be839b17b290412cf`.
- Six latest workflow runs reported success on that exact commit, including production-service, prototype/hardening, LangGraph, compiler, AI security crosswalk and security/supply-chain checks.
- No published GitHub releases were present at inspection time.
- Active default-branch ruleset: `Main release protection` (`29455873`). It requires 12 status checks and strict up-to-date checks, but requires zero approving reviews and no CODEOWNER approval. Governance issue [#207](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/issues/207) remains open. Passing CI therefore does not establish independent review.
- PRs #213–#218 are merged; the DLP and architecture documentation must still be read within their explicitly bounded claims.

## 7. Release decision

**Do not promote the current GitHub `main` revision to Railway production on the strength of green CI alone.** First resolve the staged migration-runner credential patch, complete a release-specific source/configuration diff, validate the exact candidate in an isolated environment, and obtain independent security review. Then run the approved deployment with pre-deployment and post-deployment checks, verify the actual deployed commit and policy revision, and rehearse rollback and recovery.

Open evidence gaps include production/main revision alignment, the unsafe staged credential additions, independent approving review, release artifact publication, and the disabled PITR/absent database backup schedule. The current backup runner and isolated restore evidence are positive operational evidence but do not close those gaps.


## Follow-up source-baseline and runtime-log reconciliation — 22 December 2026, 07:20 UTC

This follow-up supersedes the earlier main-branch source pin in Sections 1 and 6 above. Current GitHub `main` is `19a47e059ed57d56df08a4f5cf3fb80f826c8cd4`; the Railway application services remain on `03229380b301880464895a0cfde6f22119fe7c4c`. A fresh GitHub comparison reports main eight commits ahead and zero behind. This remains release drift, not a deployment approval. The earlier `1fd65857ed8b4e3970d4655be839b17b290412cf` / seven-commits-ahead values describe an earlier source snapshot and are superseded.

A one-hour read-only Railway log query ending 2026-12-22 07:20 UTC returned repeated OPA request/response records and API `policy_decision_denied` and `internal_monitor_ok` records. Exact-level error queries for API and OPA returned no rows in that one-hour window. These logs were not correlated into complete authorization traces; they do not establish that every denial was expected or that all protected actions were correctly authorized. Railway variable values were redacted, so the exact API expected-policy revision was not independently read back in this inspection.
