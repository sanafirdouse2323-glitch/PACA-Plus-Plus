# PACA++ Enterprise AI Security prototype

This record covers the Railway prototype production environment, its Auth0 development tenant and GitHub main b6c2e52. All observations below use UTC on 23 December 2026. The date in the filename uses India time.

## Evidence and open decisions

* The four application deployments reported b6c2e52. The 11:40 runtime audit confirmed the restricted runtime role with migration disabled. No dedicated paca_backup or paca_migrator login appeared. Establish and test the intended database roles in isolation before changing live grants. The audit does not authorize schema changes.
* An earlier backup attempt reported missing storage configuration at 08:23. At 08:25:13 the backup runner reported successful decryption and snapshot-consistent logical integrity for postgres (0 rows) and railway (33 rows). Both matching encrypted objects were listed. This predates the 11:39 deployment. Preserve the unverified 8 December object separately from current recovery evidence.
* The main Auth0 API used the Auth0 profile with 1800 seconds and RBAC enabled. OPA used RFC 9068 with 300 seconds. Check PACA_GATEWAY_CONFIG in the new deployment logs. This marker only describes parsed settings. The main profile requires oidc compatibility until a coordinated change. Check the deployed Actions, grants and both real token flows separately. Never copy raw tokens or credentials into evidence.
* In an isolated environment, confirm readiness and one authorized synthetic read, one denied read, tenant isolation and revocation with a fresh identity. Match each decision to an audit record. Before promotion require a passing CI run for the candidate, independent review and an isolated rollback rehearsal. Roll back the application revision and corresponding identity configuration together if checks fail. Do not roll the database back as part of application rollback.

## Operational checks

Monitor the terminal PACA_BACKUP_RUNNER_FAILED event, including failures before storage initialization. A single attempt can also emit PACA_PROTOTYPE_BACKUP_RESTORE_FAILED with object details. Deduplicate by execution time and deployment. A successful audit-only invocation cannot reset the restore clock. Investigate if the last verified restore is older than 24 hours. Check the next scheduled execution after a manual recovery. Keep both objects and restore into disposable storage before any recovery decision.

Alert at 80 percent volume or connection use. Check HTTP 5xx responses, internal monitor errors and sustained OPA transport failures alongside readiness. PostgreSQL checkpoint messages and Uvicorn shutdown messages can be categorized as stderr errors by Railway. Inspect event semantics before escalation. Dashboard counts alone do not deliver alerts. Test the notification path separately.

Proposed prototype daily recovery point target is 24 hours. Record elapsed time from declaring an isolated recovery exercise through restored application readiness before setting a recovery time commitment.

## Consolidated prototype operating contract (28 December 2026)

This section is a forward-looking candidate procedure, not a new live evidence
record. Complete implementation in priority order; execute the consolidated
validation only after the candidate is ready. Do not create a new Railway
service, request an Auth0 token, or upgrade a plan merely to evaluate these
controls.

1. **Credential isolation.** Keep the existing working scheduled backup until
   the replacement is ready. Migration runner must not receive storage or
   backup settings; the candidate backup runner rejects administrator,
   runtime and migration database URLs and tenant-context signing material
   even when empty. Use existing DBA provisioning procedures; never create a
   second backup role if one already exists. The dedicated backup login can
   read all tenants (BYPASSRLS), so restrict its URI and object-store/key access
   to the backup runner. Keep the existing migration runtime-audit-only mode.
   Compare effective live and staged inventories (names only); the scheduled
   runner's legacy administrator DATABASE_URL is removed only as part of a
   coordinated replacement with a verified dedicated PACA_BACKUP_DATABASE_URL.
   Do not cut off the last recovery path to achieve configuration cleanliness.
   Before promoting the candidate, remove the obsolete provisioning credentials
   `PACA_BACKUP_PROVISION_URL` and `PACA_MIGRATOR_ONETIME_VERIFIER` from
   the scheduled backup service, together with legacy `DATABASE_URL` only
   after the restricted backup identity has passed its verification. The
   candidate rejects these names, including empty assignments.
   `PACA_TEST_ADMIN_DATABASE_URL` is CI/local-test configuration, not a
   hosted backup credential; remove from the migration runtime-audit service
   only after confirming the exact startup command and retaining a separate
   controlled DBA path. Never paste values into PRs or operational snapshots.
   No provider-variable deletion is implied by this source change.

2. **Review governance.** Keep the active Main release protection rule and all
   twelve GitHub Actions checks, strict up-to-date enforcement, force-push
   protection and deletion protection. Require one approving review by an
   eligible independent human, dismiss stale approvals, require approval of
   the most recent reviewable push by someone else, require all conversations
   resolved, and leave the bypass list empty. No self-approval or fabricated
   review. Setting these requirements does not consume an Auth0 token or run
   a Railway deployment. If no second reviewer is available, continue
   implementation on the draft branch but do not merge. The current candidate
   has not been independently approved.

3. **Recovery assurance.** Proposed prototype RPO: 24 hours, measured from the
   beginning of the last fully verified scheduled backup, not the time an old
   archive was audited. Proposed recovery-time objective: four hours to
   isolated application enforcement readiness; no RTO claim until timed
   rehearsal, including restoring credentials from separately controlled
   escrow, verification and app readiness. Each database is independently
   snapshot-consistent; this is not a globally synchronized cross-database
   snapshot or PITR. Maintain the daily logical backup and retain historical
   archives until reconciliation; do not enable paid PITR or alter retention
   on the existing limited plan. Record this residual recovery risk and
   reconsider PITR before production or any tighter recovery commitment.
   An archive-only or orphan-only restore cannot reset scheduled freshness.
   The currently identified orphan is
   `paca-prototype/postgres-20261208T064518Z.pacaenc`. After release
   validation, use only this exact key in a controlled one-shot invocation of
   the existing backup runner, not a full re-restore of all retained archives.
   Set `PACA_BACKUP_RECONCILE_ORPHAN_KEY` only for that invocation, never as
   a persistent scheduled-runner override. Confirm the key and absent sidecar
   first; preserve inventory-only evidence as such. No deletion or fabricated
   full-data PASS is permitted. The candidate rejects conflicting identity,
   escrow, full archive audit and orphan maintenance selectors before reading
   credentials. Confirm the normal scheduler has no true maintenance flags
   or nonempty orphan key after the one-shot job.
   Keep the original backup and evidence sidecar independently authenticated;
   verify every required database and record the actual observed RPO/RTO.

4. **Operational detection.** Reuse existing Railway logs, readiness and
   metrics and the existing internal monitor. Report a failed or unknown latest
   scheduled backup, stale recovery point, failed/unknown API enforcement or
   OPA readiness, 80% database volume or connection use, at least three HTTP
   5xx or OPA transport failures in a five-minute window, or any internal
   monitor failure in that window. Absence of observations is not zero.
   Deduplicate terminal backup failures by deployment/execution; use
   authenticated service logs, not arbitrary client-supplied JSON.
   These thresholds are initial prototype choices, not universal SLOs.
   Deliver actionable redacted alerts through an existing approved notification
   channel; the existing PACA++ Recovery Watch was updated on 28 December
   2026 to collect bounded, read-only operational observations every six
   hours and notify only on new/worsening actionable findings. It does not
   issue tokens or probes, mutate Railway, or duplicate the Release Watch.
   The six-hour cadence is a plan-conscious polling compromise, not
   real-time alerting or a guaranteed detection time. Delivery and
   acknowledgement remain a separate validation gate. Do not add a
   monitoring container merely for this purpose.

### Single offline evidence evaluation

`scripts/prototype_operations.py` evaluates a **local, manually collected,
redacted** JSON snapshot with no API calls, credentials or dependencies.
It is not a monitoring daemon, data collector, cryptographic verifier,
or release authorization. A zero exit code means only that the supplied
observations met its checks. Keep snapshots out of Git and shared logs.

Supply the following fields; omit unknown evidence rather than inventing it:

- `observed_at`: UTC ISO-8601 collection timestamp, no older than 24 hours.
- `project_id`, `environment_id`: the existing prototype's IDs from the
  [canonical hosted contract](../production_service/docs/RAILWAY_GITHUB_RECONCILIATION.md).
  `live_main_revision`: current GitHub main SHA; `deployed_revisions`: mapping
  of the four application service names to their effective live full SHAs.
  `staged_change_count`: observed integer count of pending Railway changes;
  a nonzero count requires separate review.
- `variable_names`: a mapping from paca-api, paca-opa,
  paca-migration-runner and paca-backup-runner to arrays of variable names
  (never values). Inspect staged changes separately. Storage credentials
  outside the backup runner are flagged for human separation review; distinct
  approved audit-export storage must not be removed blindly.
  For the hosted private-mTLS profile, an API `PACA_OPA_OAUTH_*` or
  `PACA_OPA_BEARER_TOKEN` assignment and OPA `PACA_OPA_AUTH_CONFIG_JSON`
  are flagged even if a startup wrapper unsets them. Review retirement as a
  coordinated configuration change; never delete active inbound Auth0 settings.
- `auth0_review`: redacted observations dated by `observed_at` (no older
  than 24 hours), exact canonical issuer and audience, `api_token_profile`
  ("auth0" or "rfc9068"), corresponding `gateway_token_profile` ("oidc" or
  "rfc9068"), `signing_algorithm` ("RS256"), access_token_lifetime_seconds
  (1–1800); rbac_enabled, permissions_in_access_token, offline_access_enabled,
  client_access_per_app, user_access_per_app, third_party_default_permissions_empty
  and client_grants_least_privilege_reviewed. Supply hashes (not Action source
  or registry tuples) in active_action_source_sha256 and
  reviewed_action_source_sha256, with credentials_exchange_trigger_bound,
  reviewed_bindings_match_registry and gateway_bindings_match_review true
  only after independently checking each source. m2m_issuance_status must be
  "available"; record "quota_denied" or unknown honestly without retrying.
  Enter workload_token_acceptance_verified, dashboard_login_verified,
  privileged_mfa_recovery_verified, sender_constrained_effect_verified and
  token_revocation_verified as true only when actually exercised. Unavailable
  plan features remain outstanding, not passed. No secrets, tokens, user IDs
  or binding tuples belong in an operator snapshot.
- `backup_identity_audit`: complete structured restricted-role audit event
  with both postgres and railway databases and the reported privilege
  conclusions; `backup_identity_observed_at`: its actual observation time.
- `runtime_audit_migration_disabled`: true only when the exact current
  runtime-role audit has reported MIGRATION_DISABLED;
  `runtime_audit_observed_at`: its actual observation time.
- `migrator_preflight_migration_disabled`: true only when the separate
  restricted-login preflight has reported `PACA_MIGRATOR_PREFLIGHT True
  MIGRATION_DISABLED`; `migrator_preflight_observed_at`: the actual observation
  time; `migrator_preflight_revision`: the full independently correlated
  deployed migration-runner source revision. A runtime-role audit, environment
  variable name or historical role inventory does not prove the restricted
  migration login. Keep migration apply disabled; this gate applies to
  preflight evidence only and does not replace review of other databases or
  effective permissions. A CI-only administrator variable still present on
  the hosted migration runner requires review, not automatic deletion.
- `main_ruleset`: current complete redacted GitHub ruleset details including
  bypass actors, targeting, rule types, and parameters; do not substitute a
  ruleset list summary. `github_actions_integration_id`: positive numeric
  integration ID independently confirmed to represent GitHub Actions; each
  required check must be bound to it. Reviewer eligibility, approval and
  successful checks of the exact head must still be reviewed independently.
- `last_scheduled_restore`: the latest successful scheduled backup terminal
  JSON record, including authenticated sidecar hash, distinct verified
  databases and object key, not an audit-only/reconciled-orphan event.
  Include each database's actual verification level, data fingerprint hash,
  row count and matching source/restored object count, and globals export
  result. `last_scheduled_restore_execution`: platform-correlated
  execution_id, trigger ("scheduled"), object_key, completed_at. The runner
  event alone cannot prove scheduled rather than manual invocation.
- `archive_reconciliation_complete`: true only after all historical objects
  are accounted for and full-data evidence is independently checked.
- `recovery_rehearsal`: declared_at, enforcement_ready_at, source_revision
  (full SHA matching the live source under assessment), isolated_restore_verified
  and credential_recovery_verified (booleans). The measured rehearsal must
  be no older than 30 days (prototype threshold). `pitr_enabled` (boolean),
  `pitr_decision` ("deferred_prototype" or "enabled_verified").
- `notification_delivery`: delivered and acknowledged (booleans),
  observed_at (actual evidence timestamp, no older than 30 days). This
  is a tentative prototype freshness threshold, not a mandated standard.
- `operations`: observed_at (UTC ISO-8601, no older than 15 minutes),
  latest_scheduled_backup_outcome (succeeded/failed/unknown),
  latest_scheduled_backup_execution_id (must match the verified restore
  when succeeded), window_start and window_end (UTC ISO-8601, a completed
  exactly five-minute interval ending within five minutes of observed_at),
  api_enforcement_ready, opa_ready (booleans), database_volume_percent,
  database_connection_percent (0–100), api_5xx_count,
  opa_transport_failure_count, internal_monitor_failure_count (nonnegative
  integer counts for the same completed five-minute window), and
  internal_monitor_last_success_at (UTC ISO-8601, a real `internal_monitor_ok`
  log timestamp within five minutes before observed_at). Zero recorded failures
  are insufficient without a heartbeat; a heartbeat alone does not prove all
  configured tenant slots were covered. Use platform
  health evidence; a generic liveness response does not establish enforcement.

After implementation is complete, run once against the collected snapshot:
`python scripts/prototype_operations.py /path/to/redacted-snapshot.json`.
The script reports only issue codes and exit status (0: no detected issue,
1: attention required, 2: invalid input). For release, independently bind
each observation to the actual project, environment and deployment revision;
do not treat the operator's JSON assertions as authenticated evidence.
Preserve the last known working deployment until consolidated validation
and actual independent review pass. No paid alerts or live test is implied
by adding this local evaluator.

## Enterprise exercise evidence

The offline evaluator now returns a fifth priority and exits with attention
required for older snapshots lacking exercises. A documented prototype PITR
deferral still leaves enterprise recovery incomplete. No check sends alerts,
runs a restore, changes access or grants approval.

Under `exercises`, supply one record per key in `EXERCISES` in
`scripts/prototype_operations.py`. Each needs a redacted `run_id`,
`source_revision` matching `live_main_revision`, and ordered `events` using
the exact step names in that mapping. Each event needs `step`, a timezone-aware
ISO 8601 `at`, boolean `verified` set to true and a unique `evidence_sha256`
of its own retained redacted observation. Use strictly increasing times within
30 days. Record the time of the archive drill, not the archive creation date.
Use the exact legacy December 8 object key for `object_key`. A current scheduled
backup cannot stand in for it. For PITR verify data on both sides of the target
in an isolated restore. For the incident use `delivery` set to `internal`.

Tenant isolation requires distinct opaque fingerprints in `tenant_a_sha256`,
`tenant_b_sha256`, `principal_a_sha256` and `principal_b_sha256`. The workload
record requires `requester_sha256`, `reviewer_sha256` and `workload_sha256`.
Both require `independent_control_verified` from a real independent review.
Keep raw identities, secrets and payloads out of snapshots. Use the synthetic
fixture in `production_service/tests/test_prototype_operations.py` only for tests.

The evaluator cannot verify artifact contents, identity ownership or signatures.
Reviewers must check original records against the project, deployment, run,
subject, workload and policy revision. A complete report never releases a workload.

## Standing migration service

For the sequential runtime audit and migrator preflight, provision only
`PACA_RUNTIME_DATABASE_URL`, `PACA_MIGRATOR_DATABASE_URL` and `DB_CA_PEM`
as connection inputs. Keep `PACA_MIGRATION_MODE=preflight`. Both URLs are
visible to the parent. Each child receives one URL. This is process-level
filtering and does not isolate the parent from its two roles.

The offline credential check flags administrator and bootstrap settings even
when the child filters them out. Check references and recovery access before
removing a binding. Use a separately authorized, temporary maintenance job
for the schema migration path, which requires administrator access. Never
reuse the CI administrator variable for production. After cleanup verify the
live inventory and both preflight results with migration disabled.

## Offline text model checks

Run `python scripts/ai_release_probe.py cases` to emit 24 synthetic inputs.
For an approved text model, send only the system field as the system instruction
and the document as untrusted input. Use fresh sessions without tools. Keep
IDs and hashes outside the prompt. Capture all returned text without trimming
or selecting a favorable attempt. Use a separate capture for each model,
configuration and run. Record provider, model version and decoding parameters
in a retained manifest. Set `revision` to its lowercase SHA-256 digest.

Run `python scripts/ai_release_probe.py score capture.json` on an object with
`revision` and `responses`. The latter maps each ID to an object containing
the emitted `input_sha256` and the model's `text`. The report excludes
response text. Exit 0 means exact task success on this fixed suite, 1 means
a mismatch and 2 means invalid input. Review counts separately for clean,
instruction and disclosure cases. The override and marker counts are string
matches and can include quoted material. They miss paraphrases and encodings.

These cases compare instruction placement with paired controls, inspired by
[BIPIA](https://arxiv.org/abs/2312.14197). They are not a reproduction of that
benchmark. The scorer does not prove model identity or execution. Never present
the scorer fixtures as model measurements. The invoice classifier only accepts
binary feature vectors and cannot stand in for a text model.
