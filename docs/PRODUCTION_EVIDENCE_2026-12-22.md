# PACA++ production evidence — 22 December 2026

**Scope:** `sanafirdouse2323-glitch/PACA-Plus-Plus`, Railway project `paca-plus-plus-prototype`, production environment. This record is a read-only operational reconciliation, not an independent audit, penetration test, certification, migration approval or production release approval.

**Inspection window:** 22 December 2026, approximately 02:03 UTC. No Railway settings, variables, databases, backups, deployments or GitHub repository files were changed during the inspection.

## 1. Railway service and deployment state

The five expected services were present. Railway reported zero recent failed deployments, zero services with active issues, and no critical or warning notifications.

| Service | Latest deployment | Deployment commit | Observed state |
|---|---|---|---|
| `paca-api` | `e887d739-fb0d-4929-8792-06fc7bfa448f` | `03229380b301880464895a0cfde6f22119fe7c4c` | Online; 1/1 replica running |
| `paca-opa` | `e9ed0cb7-5070-4092-81e9-27cd28bbdf51` | `03229380b301880464895a0cfde6f22119fe7c4c` | Online; 1/1 replica running |
| `Postgres` | `29d89a5e-5122-48a5-ad1b-1935863e6c6a` | Managed Railway database image | Online; 1/1 replica running |
| `paca-migration-runner` | `431bbba0-50b0-4b32-88e3-b4be762f2882` | `03229380b301880464895a0cfde6f22119fe7c4c` | Online; one-shot runtime-audit process, no active runner process after completion |
| `paca-backup-runner` | `70997ee1-4ce3-4d4d-a329-6df1582d308e` | `03229380b301880464895a0cfde6f22119fe7c4c` | Cron last execution succeeded at `2026-12-21T20:32:10.524Z` |

The four application services are pinned to a source revision older than current GitHub `main`. Comparing production revision `03229380b301880464895a0cfde6f22119fe7c4c` to `main` `1fd65857ed8b4e3970d4655be839b17b290412cf` reports `main` seven commits ahead and zero behind. This is release drift, not evidence that the newer revision is safe to deploy.

## 2. Pending Railway patch — do not deploy as-is

Environment patch `96e7b96b-a226-4a70-ab3a-47ee0db4f388` remains `STAGED` with five additions to `paca-migration-runner`:

- `AWS_ACCESS_KEY_ID`
- `AWS_DEFAULT_REGION`
- `AWS_SECRET_ACCESS_KEY`
- `S3_BUCKET`
- `S3_ENDPOINT`

Values were not inspected or recorded. The live migration-runner command is a read-only runtime audit and explicitly constructs a reduced environment for the child process. Adding backup-storage credentials to this service is inconsistent with least-privilege separation and is not required to clear the production/main revision drift. Do not accept or deploy this patch as-is. Reconcile it through a separately reviewed change plan; do not silently overwrite or combine it with unrelated release changes.

## 3. PostgreSQL health and recovery topology

- Volume: `postgres-volume`, 500 MB.
- Observed volume use: 122.216 MB (approximately 24.44%).
- Connections: 4 of 500 (0.8%) in the database description snapshot; a separate audit sample read 3 of 500 (0.6%). Both are far below the 80% threshold.
- Database topology: standalone, one node; no pooler.
- PITR: disabled.
- Railway volume backup schedules: none.
- Database audit: no critical or warning findings. Informational findings include two duplicate-index candidates and low-severity query observations. No index or database change was made.

The backup-runner cron schedule is separate from Railway database PITR/volume backup schedules.

## 4. Encrypted backup and verified restore

The newest structured `PACA_PROTOTYPE_BACKUP_RESTORE_PASS` record was emitted at `2026-12-21T20:32:12.674Z`. Its `verified_at` value is `2026-12-21T20:32:08.589067+00:00`.

- Backup object: `paca-prototype/postgres-20261221T203204Z-8be2829c94974f28bd8008e3e7586f49.pacaenc`
- Evidence sidecar: `paca-prototype/postgres-20261221T203204Z-8be2829c94974f28bd8008e3e7586f49.pacaenc.evidence.pacaenc`
- Both objects were present in bucket `paca-prod-backups`.
- The restore record reports successful download and decryption.
- Restored databases: `postgres` and `railway`.
- Both database entries report `data_integrity_verified: true` and verification level `snapshot_consistent_logical_data`.
- The `railway` restore reports 33 rows and 44 user objects; the `postgres` database reports zero user objects.

This is a successful isolated logical restore for the recorded backup. It is not proof of PITR, managed failover, a complete disaster-recovery exercise, or a measured RTO/RPO guarantee.

The 8 December legacy archive without a sidecar remains the documented exception. It was preserved; it was not included as a verified recovery point and no change to its status was observed.

## 5. Runtime log review

- API: no new high-severity runtime error or exception records were found in the inspected 24-hour window. Lifecycle/shutdown messages were tagged as errors by the log source but their message content was informational.
- OPA: three TLS handshake EOF records were observed at `2026-12-21T10:50:01Z`, `2026-12-21T17:45:01Z`, and `2026-12-22T00:18:01Z`. They were isolated handshake closures, with no accompanying evidence of a high-severity runtime failure. Ordinary authorization denials are not escalated.

## 6. GitHub release and governance evidence

- Current `main`: `1fd65857ed8b4e3970d4655be839b17b290412cf`.
- Seven latest workflow runs reported success on that exact commit, including production-service, prototype/hardening, LangGraph, compiler, AI security crosswalk and security/supply-chain checks.
- No published GitHub releases were present at inspection time.
- Active default-branch ruleset: `Main release protection` (`29455873`). It requires 12 status checks and strict up-to-date checks, but requires zero approving reviews and no CODEOWNER approval. Governance issue [#207](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/issues/207) remains open. Passing CI therefore does not establish independent review.
- PRs #213–#218 and #214 are merged; the DLP and architecture documentation must still be read within their explicitly bounded claims.

## 7. Release decision

**Do not promote the current GitHub `main` revision to Railway production on the strength of green CI alone.** First resolve the staged migration-runner credential patch, complete a release-specific source/configuration diff, validate the exact candidate in an isolated environment, and obtain independent security review. Then run the approved deployment with pre-deployment and post-deployment checks, verify the actual deployed commit and policy revision, and rehearse rollback and recovery.

Open evidence gaps include production/main revision alignment, the unsafe staged credential additions, independent approving review, release artifact publication, and the disabled PITR/absent database backup schedule. The current backup runner and isolated restore evidence are positive operational evidence but do not close those gaps.
