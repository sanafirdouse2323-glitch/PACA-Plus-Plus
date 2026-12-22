# PACA++ current repository and production reconciliation — 22 December 2026

**Repository:** `sanafirdouse2323-glitch/PACA-Plus-Plus` (Enterprise AI Security)  
**Inspected main:** `0923ffde8476c901acd878d8b70e25872bb4843e`  
**Production source reported by Railway application services:** `03229380b301880464895a0cfde6f22119fe7c4c`  
**Scope:** read-only GitHub and Railway reconciliation after PR #228. This is not an independent audit, penetration test, certification, production approval, or authorization to change the live environment.

## 1. GitHub repository state

- `main` is `0923ffde8476c901acd878d8b70e25872bb4843e`.
- There are no open pull requests.
- PR #228 (production evidence follow-up) is merged at the current main commit. PR #227 (dot-segment resource-ID rejection) is merged at `e84f398b60e416af2810fc082a64a209dce76012`.
- The repository tree contains 395 entries: 347 files and 48 directories.
- The production service package contains 142 files. `app.py` is 2,439 lines and `store.py` is 2,423 lines. These are source-size observations, not measures of quality or runtime complexity.
- Comparing current main with the deployed application source reports 35 commits ahead, zero behind, across 34 changed files. This is a release-specific review obligation, not a recommendation to deploy the entire delta.

### Exact-main CI state at inspection

Five push-triggered workflow groups were associated with the exact main SHA:

| Workflow | State |
|---|---|
| LangGraph adapter checks | Completed — success |
| Compiler regression checks | Completed — success |
| Prototype and hardening checks | Completed — success |
| Production-service checks | Completed — success |
| Security and supply-chain analysis | In progress |

Within the security/supply-chain workflow, CodeQL, hash-locked dependency-manifest generation, and the five reported dependency-audit jobs had completed successfully. The container vulnerability inventory and SBOM job was still running. Therefore the exact-main full workflow set was **not yet fully complete** at this inspection. Recheck the exact SHA before using a later status statement.

The repository ruleset `Main release protection` (ID `29455873`) is active. It requires pull requests and 12 strict status-check contexts, and blocks deletion/non-fast-forward updates. It currently requires zero approving reviews and does not require CODEOWNER approval, approval of the latest push, or review-thread resolution. CI protection is present; independent human review is not enforced.

## 2. Source architecture and critical boundaries

The intended authoritative protected-action path remains:

`OIDC identity → FastAPI policy enforcement point → OPA/Rego decision → PostgreSQL tenant/RLS, permits, execution and evidence → configured protected effect`.

The source contains meaningful mechanisms: verified access-token checks, server-derived tenant context, OPA decision validation, short-lived request-bound permits, PostgreSQL execution/idempotency state, restricted effect adapters, audit events, bounded data-protection transforms, and governance/risk/incident workflows.

This is a bounded software prototype. The source does not establish universal host mediation, comprehensive prompt-injection prevention, semantic/multimodal DLP, general-purpose RAG isolation, or a fully integrated enterprise AI lifecycle.

The recent route and serializer extractions reduce `app.py` from its earlier size, but `app.py` and `store.py` remain large. Further extraction must be based on dependency and transaction maps. In particular, preserve transaction-scoped signed tenant context, RLS, execution-claim locking, policy/revocation checks, idempotency, unknown remote-effect outcomes, and connection-scoped audit writes. Do not split persistence methods into new pools or transactions as a line-count exercise.

## 3. Railway production state

Railway reported five services and zero recent failed deployments or active service warnings/criticals in the inspected 24-hour window:

- API: online.
- OPA: online.
- PostgreSQL: online.
- Migration runner: online; one-shot runner process.
- Backup runner: latest cron execution succeeded at `2026-12-22T11:58:15Z`.

The API, OPA, migration runner and backup runner latest successful deployments still report source `03229380b301880464895a0cfde6f22119fe7c4c`. PostgreSQL is a managed Railway database. Healthy service state does not establish that current GitHub source is deployed or that production controls are fully accepted.

### Migration-runner credential isolation — OPEN / release blocker

The live migration-service variable-name inventory contains six pre-existing backup-specific names:

- `PACA_BACKUP_AUDIT_ONLY`
- `PACA_BACKUP_ENCRYPTION_KEY_HEX`
- `PACA_BACKUP_ESCROW_CHALLENGE_HEX`
- `PACA_BACKUP_ESCROW_ONLY`
- `PACA_BACKUP_ESCROW_PUBLIC_KEY_PEM`
- `PACA_BACKUP_EXPORT_KEY_HEX`

A separate staged patch, `96e7b96b-a226-4a70-ab3a-47ee0db4f388`, remains `STAGED` and contains five additions to the migration runner: `AWS_ACCESS_KEY_ID`, `AWS_DEFAULT_REGION`, `AWS_SECRET_ACCESS_KEY`, `S3_BUCKET`, and `S3_ENDPOINT`. These five are staged additions, not evidence of live removal or remediation. **Do not accept or deploy this patch as-is.**

The currently configured migration start command runs a Python wrapper under the full service environment, then constructs a reduced environment for the child `railway_prototype_migrate.py --runtime-audit` process. The parent wrapper still receives the original service variables. A child-process allowlist therefore does not prove service-level credential isolation.

The current source has a direct `--runtime-audit` entrypoint guard that rejects `AWS_*`, `S3_*`, and `PACA_BACKUP_*` names, and tests exercise this rejection. That code guard does not fix the deployed wrapper or remove the live service variables.

The connected Railway tool surface available during this inspection supports variable listing and setting, but did not expose a variable-delete/unset operation or a safe discard operation for this staged patch. No blank-value workaround was used. No variables were read for their secret values, overwritten, deleted, or rotated. No Railway patch was accepted and no deployment was triggered.

Required acceptance evidence remains:
1. Remove the six pre-existing `PACA_BACKUP_*` assignments from the migration service through an authorized Railway variable-management path.
2. Withdraw the five-field staged AWS/S3 patch without accepting it.
3. Review and replace the live wrapper with the reviewed direct guarded entrypoint only after the forbidden variables have been removed.
4. Re-read both migration and backup service variable-name inventories; verify the backup runner retains only variables required for its duties.
5. Run the deployed read-only migration audit, then a fresh backup and isolated restore.
6. Preserve encryption-key continuity and existing archives; do not rotate keys or delete backup objects as part of this remediation.

### Source/deployment release alignment

The 35-commit/34-file delta must be reviewed by security boundary before rollout. At minimum, compare API behavior, OPA policy and expected policy revision, schema and migration SQL, runtime database grants, backup and migration runner images/commands, dependency locks, secrets, and rollback compatibility. Do not promote the entire delta as an undifferentiated release.

## 4. Database, backup and recovery evidence

The live PostgreSQL audit sample reported:
- PostgreSQL 18.7, primary (not in recovery).
- 3 connections out of a configured maximum of 500 in the sample; no blocked queries or long-running queries.
- 100% table cache hit and 99.88% index cache hit in that sample.
- No checksum failures, deadlocks, invalid indexes, or active vacuum-health findings in the returned report.
- Two duplicate-index candidates: `ai_application_policies_app_idx` duplicates the columns/order of a unique index; `ai_applications_legacy_workload_idx` duplicates the columns/order of a unique index. These are informational candidates only. No index was dropped; verify constraints, query plans and write impact before any DDL.

The 22 December backup run emitted a successful backup/restore event. The encrypted archive and evidence sidecar were downloaded, decrypted, and logically restored into an isolated local PostgreSQL instance; the reported database fingerprints matched the source snapshot. This is positive evidence for that specific encrypted logical backup.

It does **not** prove Railway volume restore, PITR, managed failover, cross-region recovery, full disaster recovery, or measured RTO/RPO. PITR remains disabled and no recurring Railway volume-backup schedule was observed. The 8 December legacy archive exception remains separate and unresolved; do not delete or overwrite it before a separately controlled reconciliation.

## 5. Monitoring and tracing

- Railway native monitor inventory: zero.
- Project webhook inventory: zero.
- API and OPA edge tracing: enabled.
- Migration runner, backup runner and PostgreSQL edge tracing: disabled.

Edge request tracing is not equivalent to application-level distributed tracing. There is no current evidence here of complete correlated API → OPA → PostgreSQL spans or tested alert delivery to an accountable responder. Dashboard query panels are useful for investigation but do not constitute actionable threshold monitoring.

## 6. AI security crosswalk

The repository pins its internal crosswalk to OWASP AISVS `v1.01`, including a manifest of upstream source requirements and source-line provenance. OWASP's official AISVS repository identifies v1.01 as the latest stable release at this inspection; the crosswalk's new or changed rows remain review items, not proof of implementation or conformance. AISVS is an AI-specific verification catalogue and is intended to complement application-security verification (ASVS), not replace it.

Reference: https://github.com/OWASP/AISVS

No AISVS conformance, certification, or independent security assessment is claimed.

## 7. Current release decision

**Do not deploy current main to production yet.**

The codebase has a substantial authorization and enterprise-governance foundation, and most exact-main CI groups have passed. However:
- one exact-main security/supply-chain workflow was still running at inspection;
- migration-service credential isolation remains unresolved;
- the unsafe five-variable Railway patch remains staged;
- production source is 35 commits behind current main;
- independent human review is not required by the active ruleset;
- native monitors and webhooks are absent;
- PITR and full disaster-recovery assurance are absent;
- independent host-bypass and AI-specific adversarial assessment have not been completed.

The safe order is: finish exact-SHA CI; resolve migration variables and staged patch through authorized Railway controls; review the source delta by security boundary; validate the candidate in an isolated production-equivalent environment; obtain independent human/security review; verify monitoring, recovery and rollback; then consider a controlled production rollout.

**No source, Railway configuration, service variables, database schema, indexes, backup objects, or deployments were changed while preparing this read-only reconciliation.**
