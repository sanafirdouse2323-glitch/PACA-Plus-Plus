# PACA++ production evidence follow-up — 22 December 2026

**Scope:** `sanafirdouse2323-glitch/PACA-Plus-Plus`, Railway project `paca-plus-plus-prototype`, production environment. This is a read-only operational and source-control reconciliation. It is not an independent audit, penetration test, certification, production approval or authorization to change the live environment.

This follow-up supersedes earlier source and deployment pins where it explicitly records newer observations. It does not erase historical evidence or close unresolved exceptions.

## 1. Source and release state

- GitHub `main`: `1283e30526c2a5448652787e78291794e4edb494`.
- PR #220, **security: reject backup credentials in migration runner**, is merged. Its merge commit is the current `main` head. Its exact-head required checks passed before merge. The guard rejects `AWS_*`, `S3_*` and `PACA_BACKUP_*` variables when they reach the guarded Python entrypoint.
- PR #223, **refactor: extract governance serialization helpers**, is merged. Its five reported workflow groups completed successfully on the exact PR head. It is a structural extraction of pure serializers and preserves compatibility imports; it does not change route registration, authorization, persistence or policy decisions.
- All five repository workflow groups on the current `main` push completed successfully: production-service checks, security and supply-chain analysis, LangGraph adapter checks, prototype and hardening checks, and compiler regression checks.
- No open pull requests were returned by the repository's open-PR listing at this inspection.
- Railway application services remain deployed from `03229380b301880464895a0cfde6f22119fe7c4c`. GitHub comparison reports current `main` is 33 commits ahead and zero behind that deployed source. This is release drift, not a deployment recommendation. Do not deploy the 33-commit delta as one unreviewed bundle.

## 2. Railway health and deployment alignment

Railway reported five expected production services, zero services with active issues, zero recent failed deployments in the 24-hour status window, and zero active warning or critical notifications. API, OPA, PostgreSQL and the migration runner were online; the backup runner's latest cron execution succeeded.

The API, OPA and migration runner latest successful deployments still point to source commit `03229380b301880464895a0cfde6f22119fe7c4c`. The backup runner's latest execution on 22 December completed successfully. Service health does not establish source alignment or complete security acceptance.

## 3. Migration-runner credential separation — OPEN

The migration service's variable-name inventory still includes six pre-existing backup-specific names:

- `PACA_BACKUP_AUDIT_ONLY`
- `PACA_BACKUP_ENCRYPTION_KEY_HEX`
- `PACA_BACKUP_ESCROW_CHALLENGE_HEX`
- `PACA_BACKUP_ESCROW_ONLY`
- `PACA_BACKUP_ESCROW_PUBLIC_KEY_PEM`
- `PACA_BACKUP_EXPORT_KEY_HEX`

The environment also has staged patch `96e7b96b-a226-4a70-ab3a-47ee0db4f388`, status `STAGED`, with five additions to the migration runner: `AWS_ACCESS_KEY_ID`, `AWS_DEFAULT_REGION`, `AWS_SECRET_ACCESS_KEY`, `S3_BUCKET` and `S3_ENDPOINT`. Staged values are redacted. The patch is not a remediation and must not be accepted or deployed as-is.

The live migration start command is still a Python wrapper that starts with the service environment and then creates a reduced child environment for `railway_prototype_migrate.py --runtime-audit`. Consequently, the child-process allowlist does not prove that the parent service is free of backup credentials. PR #220's direct-entrypoint guard is useful code hardening, but the live wrapper can filter these names before the child guard sees them.

Acceptance remains blocked until all of the following are evidenced:

1. Remove the six pre-existing `PACA_BACKUP_*` assignments from the migration service using a supported Railway deletion operation.
2. Withdraw the five-field staged AWS/S3 patch without accepting it.
3. Review and change the live start command so the guarded runtime-audit entrypoint receives the real service environment before any environment filtering.
4. Re-read migration and backup variable-name inventories; prove backup credentials remain only on the backup service where required.
5. Run the deployed read-only migration audit and a fresh backup plus isolated restore, retaining exact deployment and verification evidence.

No variable values were read or recorded. No variable was deleted, overwritten or rotated. No staged patch was accepted. No migration configuration or deployment was changed during this recheck.

## 4. Recovery evidence

The backup runner's 22 December execution completed successfully and emitted `PACA_PROTOTYPE_BACKUP_RESTORE_PASS`. The encrypted archive and encrypted evidence sidecar were present in the configured bucket. Download, decryption and isolated logical restore succeeded for both `postgres` and `railway`; restored fingerprints matched the source snapshot. The `railway` database contained 44 user objects and 33 rows in the verification snapshot; `postgres` contained zero user objects.

This is positive evidence for this specific encrypted snapshot and isolated logical restore. It is not a Railway volume restore, PITR exercise, managed failover, complete disaster-recovery exercise, or measured RTO/RPO guarantee. PITR remains disabled and no Railway volume backup schedule was observed. The historical 8 December archive exception remains separate and unresolved; a newer successful backup does not repair or authenticate that older ciphertext.

## 5. Monitoring and tracing

- Railway native monitor inventory: zero.
- Project webhook inventory: zero.
- API and OPA edge tracing settings: enabled.
- Backup runner, migration runner and PostgreSQL edge tracing settings: disabled.
- API application-exported tracing coverage for 22 December 00:00–12:30 UTC: zero spans, no instrumentation scopes and no remote systems reported.

Edge tracing being enabled is not proof of application instrumentation or end-to-end trace coverage. Dashboards and log queries provide investigation visibility but do not replace threshold-based monitors, tested alert delivery or a correlated API-to-OPA-to-PostgreSQL trace. No monitoring or tracing settings were changed.

## 6. GitHub governance

The active default-branch ruleset `Main release protection` (ID `29455873`) requires pull requests, blocks deletion and non-fast-forward updates, and requires 12 named status checks with strict up-to-date checks. It currently requires **zero approving reviews**, no CODEOWNER review, no last-push approval and no review-thread resolution. Thus CI gates are active, but independent human approval is not enforced by this ruleset. The rule should be strengthened through a separately reviewed governance change and an actual independent reviewer; do not count an automated check or the author's own review as independent assurance.

## 7. Current release decision

**Do not deploy current `main` to production yet.** The code baseline is advancing and CI is green, but production remains 33 commits behind; the migration credential boundary is unresolved; the unsafe staged patch remains pending; and independent review, monitoring/alert delivery, full tracing coverage and stronger recovery capabilities remain open.

The next safe sequence is:

1. Resolve the Railway migration credential and staged-patch blockers through an authorized variable/configuration interface.
2. Perform a release-specific diff and threat review of the 33-commit source delta, including schema/migration changes, OPA policy and image changes, API behavior, runner commands and secrets.
3. Validate the exact candidate in an isolated Railway environment and record negative authorization, tenant-isolation, revocation, migration read-only and recovery tests.
4. Obtain independent human review and enforce the approval requirement in the main-branch ruleset.
5. Define and test service-specific monitors, notification routing and application-level distributed tracing.
6. Only then execute a controlled deployment with pre/post checks, exact commit verification, rollback rehearsal and fresh isolated restore.

**No world-leading or production-grade claim is justified yet.** The current evidence supports a functional bounded enterprise AI security prototype with meaningful automated checks and selected live operational evidence, alongside explicit unresolved deployment and assurance gates.

## 22 December late live recheck — migration inventory correction

This section supersedes the variable-inventory statements in Section 3 above where they conflict with the later read-only Railway observation.

A fresh `list_variables` call and the service description both returned the following names, with values redacted:

- AWS/S3: `AWS_ACCESS_KEY_ID`, `AWS_DEFAULT_REGION`, `AWS_SECRET_ACCESS_KEY`, `S3_BUCKET`, `S3_ENDPOINT`.
- Backup-specific: `PACA_BACKUP_AUDIT_ONLY`, `PACA_BACKUP_ENCRYPTION_KEY_HEX`, `PACA_BACKUP_ESCROW_CHALLENGE_HEX`, `PACA_BACKUP_ESCROW_ONLY`, `PACA_BACKUP_ESCROW_PUBLIC_KEY_PEM`, `PACA_BACKUP_EXPORT_KEY_HEX`.

**Important reconciliation:** the service is reported as `live-with-staged-changes`. The explicit staged-change diff for patch `96e7b96b-a226-4a70-ab3a-47ee0db4f388` labels all five AWS/S3 entries as `added` with an empty `from` value and redacted `to` value. Therefore the returned name inventory does not, by itself, establish that those five AWS/S3 names exist in the live (pre-patch) service; the list may reflect the staged/effective service view. Treat the five AWS/S3 names as **unresolved live-versus-staged state**, not as confirmed live and not as confirmed absent, until a live-only inventory is obtained after the staged patch is safely withdrawn. The six `PACA_BACKUP_*` names are not among the five staged changes and remain present in the returned service inventory; their live presence should still be rechecked after patch withdrawal.

The staged patch remains `STAGED` and must not be accepted. It does not remediate credential isolation.

The live migration start command still runs a Python parent wrapper with the full service environment, then builds an allowlisted environment for the child process. The current `main` helper contains `_reject_backup_environment` and tests exercise direct entrypoint rejection, but the deployed service is still on source `03229380b301880464895a0cfde6f22119fe7c4c` and its wrapper filters forbidden names before the child receives them. Thus neither the merged code guard nor the child allowlist establishes service-level isolation for the current deployment.

No secret values were read, copied, logged or changed. No migration-service variable was deleted, blanked or overwritten. No staged patch was accepted or discarded, and no Railway service configuration, deployment, database, backup or object-storage state was changed. The available connected Railway variable actions expose listing and setting but no supported deletion/unset operation or staged-patch discard action. Credential isolation remains open pending an authorised Railway variable-management path and separately reviewed entrypoint change.
## 23 December 2026 live recheck — superseding migration inventory and staged configuration

This read-only check supersedes the 22 December late migration-inventory observations above where they conflict. It does not rewrite the historical record of what an earlier Railway query returned.

**Current production migration variable inventory (names only; values redacted):** a fresh Railway `list_variables` call and `describe_service` result show no `AWS_*`, `S3_*` or `PACA_BACKUP_*` names on `paca-migration-runner`. The separate `paca-backup-runner` retains its AWS/S3 and `PACA_BACKUP_*` variables. This is positive evidence of current name-level separation; it is not proof of IAM, bucket-policy, network, image, or credential-use isolation.

**Current pending patch:** Railway reports patch `6ca8f303-aa53-42eb-9d4a-4731fbe6932b`, status `STAGED`, five configuration changes. The migration service's staged diff contains source pinning to `fc153f6739e8709c7ad64a6a26a51e4ffa13e209` and replacement of the environment-filtering wrapper with direct invocation:

```sh
/opt/paca-venv/bin/python -I -B /app/railway_prototype_migrate.py --runtime-audit
```

The five staged changes are source/configuration fields only; the current staged diff contains no AWS/S3 variable additions. The live migration start command remains the wrapper until this patch is applied. **Do not describe the direct entrypoint as deployed.** No patch was accepted or discarded during this check.

**Migration variable hygiene:** the current migration inventory still contains migration/database and tenant-context settings, including `DATABASE_URL`, `PACA_RUNTIME_DATABASE_URL`, `PACA_RUNTIME_PASSWORD`, `PACA_TENANT_CONTEXT_HMAC_KEY` and `PACA_TENANT_CONTEXT_KEY_ID`. Source inspection confirms the migration script consumes these values for its admin/runtime connection and tenant-context migration work; they must not be removed merely because they are sensitive. Names `PACA_PATCH_SED_B64`, `PACA_RUNNER_SCRIPT`, `PACA_RUNNER_SCRIPT_B64`, `PACA_TEST_ADMIN_DATABASE_URL`, `PACA_TEST_DATABASE_URL`, and `PACA_DATABASE_AUDIT_ONLY` were not found in the inspected migration script or staged pre-deploy command. Their removal remains conditional on a complete image, entrypoint, pre-deploy and script-consumer review.

**Release alignment:** GitHub `main` is now `d352cdf005d9b4ffc710c6cc99c54870573a09c2`. It is one documentation-only commit ahead of the staged migration source `fc153f6739e8709c7ad64a6a26a51e4ffa13e209`. The live API, OPA and backup runner remain pinned to `03229380b301880464895a0cfde6f22119fe7c4c`; they are not aligned to current `main`. The migration service's latest successful live deployment is still the pre-patch deployment. This remains a release-reconciliation issue, not deployment approval.

No secret values were read, copied or recorded. No Railway variables, deployment, database, bucket, backup, or staged patch were changed. The next safe action is to validate the complete five-change patch and its exact image/runtime behavior in an isolated environment, then obtain the required independent review before any production acceptance.


## 23 December 2026 post-merge source-control update

The integrated hardening candidate was merged into protected GitHub `main` as commit `9a374f6f6b9cf118bf578c7b4ea8fe4995653ece` through PR #248. This is a code-integration event only. At the time of this update, Railway API, OPA and backup services remain pinned to `03229380b301880464895a0cfde6f22119fe7c4c`; the migration runner remains pinned to `fc153f6739e8709c7ad64a6a26a51e4ffa13e209`. No production deployment, database migration, database write, secret mutation, backup deletion or Railway plan change was made. Post-merge CI was still running for the production-service and security/supply-chain workflows at the recorded checkpoint. The independent-review, Auth0 live-token, OPA runtime, alert-delivery and measured recovery gates remain open.
