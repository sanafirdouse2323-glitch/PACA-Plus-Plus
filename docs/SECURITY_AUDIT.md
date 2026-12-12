# PACA++ Engineering Security Review and Evidence Record

**Review scope:** `sanafirdouse2323-glitch/PACA-Plus-Plus` only.  

**Latest engineering follow-up — 12 December 2026, after PR #167/#168 code-review changes:** The current `main` remains `f7278e916134e541fb2ec89ff209fa4c9e7bbcab`. PR #166 is open at head `6b92df4bd53276bb22738e5a56d59ea741fb9a51`; its interactive-demo, compiler, prototype/hardening, LangGraph and OPA checks passed, while its production-service integration and security/supply-chain checks were still running at the latest check. PR #167 is open, non-draft and ready for review at head `3c0d2e2a402dc107e2d3a90c7b4daf92eb799630`; all five workflow suites and all 17 reported check runs completed successfully on that exact head. This includes the RSA key-strength guard and the correction to the previous error-classification test. PR #168 is open, non-draft and ready for review at head `d8513a23ca6e784ec7f830bc58a1772a8577d71f`; all five workflow suites and 17 check runs passed, including the PostgreSQL backup/restore/upgrade fixture and container/SBOM scan. Its latest change extends that fixture to assert exact named argument identities and return shapes for all five known routines. None of these PRs is merged and none had a submitted review at this follow-up. Earlier successful checks on superseded heads do not validate later commits.

The latest read-only PostgreSQL audit observed one active connection named `railway-audit`, zero idle-in-transaction sessions, no blocked queries or waiting locks, no deadlocks, no invalid/unused indexes, and PostgreSQL 18.7. This is a point-in-time observation, not proof that no external or offline consumer may reconnect. The current source search confirms that the application store invokes the live registry register/review/lock functions and that the two trigger routines are part of schema protection; these routines are not disposable simply because the tables are currently empty. External clients, offline jobs and exact stored-routine bodies/return shapes still require the separate review described below.

PR #167's code now validates RSA modulus size and exponent policy; all five exact-head workflow suites passed, and the PR is ready for human review. PR #168's code rejects incomplete/ambiguous inventories, includes all public overloads of the five known routines in the SQL inventory, and asserts exact argument/return shapes in its PostgreSQL restore fixture; its latest exact-head CI and a fresh production read-only preflight using that updated helper are still required. The previously recorded 11 December preflight digest was generated with the prior helper and is **not reusable** after PR #168's changes.

The production OPA identity profile is not provisioned: the live API has no configured OPA OAuth token URL/client credentials or OPA CA trust anchor, and the live OPA service has no authenticated-runtime configuration variables. The staged patch still points to the standard, unauthenticated OPA image/start command. A real IdP service client, signing JWKS, CA-issued TLS certificate and matching API configuration are required; no placeholders or guessed values were entered. GitHub `main` remains unprotected (`protected=false`, no rulesets). The latest branch inventory contains 176 refs and three open PRs. Main protection, real identity-provider provisioning and migration-consumer attestation remain owner/operator gates, not completed work.

**12 December follow-up:** At the time of the 12 December check, PR #166 was at head `25c6df79d8f5a14a0584d459d58e81f5e27c3815` and all 18 check runs were complete/successful (16 GitHub Actions and two GitHub Advanced Security). Later documentation-only commits advanced its head; the earlier green results do not validate the later head. PR #166 remains open, unmerged, and without submitted reviews. The Railway backend still has four online services and the same 16-change staged patch. The live API remains maintenance-only, OPA remains 1.21.3, and no API/OPA cutover or database migration was performed. The live database read-only audit reported one audit connection, no blocked queries/deadlocks, no invalid/unused indexes and no `pg_stat_statements` extension; query-level diagnostics are therefore limited. The separate demo project remains online and unchanged.

**Additional read-only database audit — 12 December:** Railway's audit reports no blocked queries, deadlocks, invalid indexes or unused indexes. It does report `pg_stat_statements` is not installed, so per-statement latency/slow-query diagnosis is unavailable. It also identifies one duplicate index pair on the preserved `public.ai_applications_legacy` table: the unique constraint-backed `(tenant_id, workload_subject)` index and a non-unique index on the same columns. The index listing confirms both are valid; the non-unique index has no constraint. This is a small cleanup candidate, not a current availability/security defect. It was **not** dropped: the table is part of the legacy migration-preservation scope, and index DDL was not approved. Railway also reports default `work_mem` and `random_page_cost` values; changing those manually is outside Railway's supported database-configuration scope and was not attempted. The `pg_stat_statements` extension was not installed.


## Current verification snapshot — 11 December 2026 (main f7278e9)

**Repository scope:** `sanafirdouse2323-glitch/PACA-Plus-Plus` only. `PACA-Plus-Plus-New` is a separate repository and is not part of this project.

**Current main:** `f7278e916134e541fb2ec89ff209fa4c9e7bbcab`. The five push workflow suites on this exact commit all completed successfully:
- Compiler regression: run `48798458862`.
- LangGraph adapter: run `48798458819`.
- Prototype and hardening: run `48798458901`.
- Production service: run `48798458910`.
- Security and supply chain: run `48798458954`.

The production-service workflow's four jobs passed. The security workflow's eight jobs passed, including CodeQL, lock generation, image inventory/SBOM, and five dependency-audit jobs. Trivy remains report-only and excludes unfixed findings; successful workflow status is not a claim that every image finding was cleared or that an independent penetration test was completed.

PR #134 merged as `d480b138b0f16192858ced4027453ba359130413`; PR #158 merged as `a803372dadf563c6b2e1a26e9d29d6c31f5a0eed`; PR #165 merged as `f7278e916134e541fb2ec89ff209fa4c9e7bbcab`. At this 11 December snapshot, PR #166 was the only open PR for the reconciliation; PRs #167 and #168 were opened on 12 December and are recorded in the latest follow-up above.

**Railway scope:** project `paca-plus-plus-prototype`, production environment only. The separate public `PACA-Plus-Plus-Demo` project is excluded.

- Live API deployment `c60146c1-1f09-4f8f-9dc6-0b2707247d34` runs `python -m paca_service.maintenance` from source commit `0c5405e1745d12f9d7f916a5624a2d5ea2d42686`. It is deliberately not serving normal protected API actions; non-readiness routes return 503. Railway service-online/readiness status is not application authorization readiness.
- Live OPA deployment `b3651328-14e2-452b-9d2b-1937583ba47b` runs OPA 1.21.3 from branch `railway-opa`, commit `4565c8b62e745703076cd2dee8b7ae6f98c3b1fa`. It has private endpoint `opa` and no public domain.
- The latest one-shot runner deployment is `9d808639-512c-4cca-b62e-7e7a8dd97c16` on source commit `1bd935d8e7f50175035b3a6e271d29bf467b8f97`; its captured log includes the read-only pre-upgrade privilege inventory and then stops. The runner's current start command is `/opt/paca-venv/bin/python /app/railway_prototype_backup.py`; restart policy is `NEVER` and no schedule is configured. Railway currently returns variable names only, so the present mode-flag values cannot be verified from this connection. The backup helper checks `PACA_PREUPGRADE_PRIVILEGE_AUDIT_ONLY` before `PACA_DATABASE_AUDIT_ONLY`, escrow mode and S3 backup-audit mode; do not assume the next invocation will enumerate the S3 bucket. `PACA_MIGRATION_MODE` is ignored by this backup helper and is consumed only by the separate migration helper.
- PostgreSQL 18.7 is online with a 500 MB volume; the observed volume usage is approximately 111.94 MB, database size approximately 9.03 MB, cache hit rate 99.95%, and one active audit connection. The inspected application tables have zero rows except `paca_private.tenant_context_keys` (one live row). This snapshot does not prove absence of offline/external consumers.
- Railway native volume backup listing is empty, backup schedules are empty, and PITR is disabled. The application-managed bucket was audited in read-only mode at 14:22Z: four backup/evidence pairs were found, three older pairs had only `object_inventory_only` restore verification (`data_integrity_verified=false`), one pair passed snapshot-consistent logical-data verification, and one orphan backup object had no evidence sidecar. The audit correctly returned `PACA_PROTOTYPE_BACKUP_AUDIT_INCOMPLETE`; every old object was preserved. A new encrypted backup and isolated restore then passed at 14:26Z; its object/evidence keys and hashes are recorded in the current Railway runbook. A post-creation bucket-wide re-audit was not run, so the bucket as a whole remains classified incomplete.
- Manual Railway volume backups and schedules are Pro features. Do not upgrade the plan. The application-managed encrypted S3 path has now produced one fresh verified backup/restore without exposing credentials or changing the plan. Keep all older objects, including the orphan; investigate them separately rather than deleting or silently excluding them.

**Staged Railway candidate:** patch `6367146b-1492-4438-bb30-4c919892c18d` remains `STAGED`, with 16 field changes and `destructive=false`. Its API, OPA and runner source pins have now been corrected to exact current `main` `f7278e916134e541fb2ec89ff209fa4c9e7bbcab`. The staged API remains in maintenance mode. The staged OPA candidate uses `production_service/opa/Dockerfile`, the revision in `production_service/opa/data.json` (`sha256:2c2a091a5826671d36938e7c800d1aa84bd3491316fe23e0103cb328d763062d`), private endpoint `opa`, and explicit port 8080. The staged runner command remains the one-shot backup helper. This candidate is not deployed and must not be accepted until backup/restore, migration, consumer-review, and matched API/OPA cutover gates pass.

**Migration gate:** no production DDL has been executed. After the fresh backup/restore, the runner completed a second read-only preflight at 14:28Z with `preflight_sha256=7efd1935e416c3e919fcfb1c437a9614e70eb98b4e59bd34b95187c71095277f` and `migration_bundle_sha256=ab3593d7ea02b1210e122380abf98896a046543cf2eeb0401063d617cdebe470`. It reported `apply_mode=false`, `runtime_role_least_privilege=true`, zero runtime memberships, zero active database sessions, and zero rows in the seven reported legacy/operational relations. The live UUID-keyed `ai_risks`/`ai_risk_history` schema is still present and must be preserved. The pre-upgrade SQL log explicitly listed these five routines and their identity arguments: `paca_guard_ai_application_update()`; `paca_lock_ai_application_for_execution(p_tenant_id text, p_application_id uuid)`; `paca_register_ai_application(p_tenant_id text, p_actor_subject text, p_application_id uuid, p_workload_subject text, p_name text, p_owner_subject text, p_department_id text, p_provider text, p_model text, p_purpose text, p_environment text, p_data_scopes jsonb)`; `paca_reject_ai_application_review_mutation()`; and `paca_review_ai_application(p_tenant_id text, p_reviewer_subject text, p_application_id uuid, p_new_status text, p_rationale text, p_conditions jsonb)`. The inventory exposes names, input identities, owners, `SECURITY DEFINER` and source-text references, but not full `pg_get_functiondef` text or `pg_get_function_result` return types. Retrieve those exact definitions/return types and map callers/dependencies before migration; do not infer the missing parts. The preflight also detected the legacy risk relations in the migration inventory; preserve their UUID-keyed data and constraints until the exact schema/dependency review is complete. Zero row counts do not prove that stored routines or offline clients are unused. Review these routines and every external/offline consumer before attesting. The digest is a current read-only inventory, not migration approval. External legacy-consumer attestation and explicit operational migration authorization remain mandatory. The OAuth integration withholds secret values; no secret was read or changed.

**GitHub governance:** the readable branch metadata reports `main.protected=false`, protection disabled, and required-check enforcement off; the repository rulesets collection is empty. The connected integration does not expose a ruleset/branch-protection write operation. No merge gate is currently enforced remotely. The interactive-demo workflow was path-filtered and therefore was not a reliable unconditional required check; the reconciliation branch removes those path filters so the check can run on every PR and main push. The exact check contexts must be selected from the successful PR run after this change.

**Branch hygiene:** the current inventory is 174 branches and one open PR (#166, this reconciliation). Before creating the reconciliation branch/PR, the inventory was 173 branches and zero open PRs. Prefix counts are recorded in `docs/BRANCH_HYGIENE.md`. The connected GitHub tools expose no branch-ref deletion operation. No branch has been deleted; deployed rollback sources and branches with unreviewed unique commits must be preserved until individually classified.

**Legal and assurance boundary:** no root LICENSE file exists. The repository owner must choose the license; none is inferred. This connected-tool review is not an independent security assessment, penetration test, certification, formal verification or production approval.

**Safety record for this refresh:** the three staged source pins were updated. The one-shot runner was redeployed four times for read-only backup audit, preflight, encrypted backup/isolated restore, and a final preflight. Only non-secret mode flags and the runner start command were temporarily changed and then returned to the backup-helper/audit-only configuration. One new encrypted backup/evidence pair was added; no backup/object was deleted. No API/OPA deployment, database DDL/migration, credential rotation, volume operation, plan upgrade or separate-demo change occurred.

### Focused API/OPA/database and repository reconciliation — 12 December 2026

- **API contract:** the staged API source pin targets main `f7278e916134e541fb2ec89ff209fa4c9e7bbcab`, but the staged patch does not change `deploy.startCommand`; it remains `python -m paca_service.maintenance`. The candidate therefore still runs a readiness-only maintenance listener and does not restore normal protected API routes.
- **OPA contract:** the candidate image builds the static OPA 1.23.2 binary from `production_service/opa/Dockerfile`, and the staged command binds port 8080, which matches the Railway-specific port expected by the API config. However, that Dockerfile copies `data.json` and the ordinary policy bundle, not `remote_auth/system_authz.rego`; the staged command also omits `--authentication=token` and `--authorization=basic`. The candidate is not server-side authenticated/authorized OPA. Keep it restricted to trusted services inside the same private Railway environment; do not expose it or connect untrusted workloads. CI's separate authenticated-OPA integration tests do not prove that the staged Railway command enables those controls.
- **Policy revision:** the code-side `production_service/opa/data.json` digest is `sha256:2c2a091a5826671d36938e7c800d1aa84bd3491316fe23e0103cb328d763062d`. Railway masks the staged `PACA_EXPECTED_POLICY_REVISION` value in readback, so this review cannot independently confirm the sealed candidate value equals that digest. Keep the value-match check as an explicit owner-side release gate.
- **Migration invocation:** the one-shot runner's normal command is `railway_prototype_backup.py`; that program does not consume `PACA_MIGRATION_MODE`. The separate `railway_prototype_migrate.py` program reads that flag and defaults to read-only `preflight`. Thus the currently configured backup helper does not run a migration or a migration preflight merely because `PACA_MIGRATION_MODE=preflight` is present. The migration helper must be explicitly selected as the runner command for a separate, approved one-shot preflight; apply mode additionally requires the unchanged inventory digest, backup/maintenance/consumer acknowledgements and explicit confirmation. No DDL has run.
- **Routine compatibility gap:** the digest-bound pre-upgrade SQL inventories routine names, input identities, owners, security-definer state, ACLs and source-text references, but not complete `pg_get_functiondef` definitions or `pg_get_function_result` return types. The candidate schema renames the old `ai_applications` table and later uses `CREATE OR REPLACE FUNCTION` for `paca_register_ai_application` and `paca_review_ai_application`, both returning `SETOF public.ai_applications`. The live definitions must be fetched and compared before migration: a same-signature routine returning the old composite type may not be replaceable in place, while a different old overload may survive. This is a material unverified migration risk, not a confirmed failure. The current upgrade fixture is based on commit `ced137c7e27e7dfef26843a61e2459c01ecc8cf2`, whose schema contains none of the five observed routines, so CI does not currently reproduce their live definitions. A synthetic fixture matching the verified live signatures and return types is required before apply.
- **Source/reference analysis:** the recursive `main` tree at `f7278e9` contains 307 tracked blobs (355 tree entries, including 48 directory entries). Exact duplicates include 13 archived historical source/test snapshots in `archive/paca-plus-plus-new/snapshot/` that match files in `legacy_policy_engine/`, one shared build-requirements file, and empty package/archive markers. The legacy policy engine is exercised by its own workflow and supply-chain audit; the archive remains provenance, not executable code. The production service, LangGraph agent adapter, prototype, compiler and demo have separate test/build roles. No remaining file met a safe deletion threshold; no files or branches were deleted.
- **CI simplification:** the interactive-demo path filters were removed in PR #166 so its `test` check runs consistently on PRs to `main` and pushes to `main`. At the 12 December verification point, PR head `b7d1897aa8d023d20d9afe20598a0210d6f3a600` passed all 18 reported checks (16 GitHub Actions checks and two GitHub Advanced Security checks); it was 34 commits ahead and zero behind main, with no submitted reviews or review threads. Subsequent documentation commits require their own exact-head recheck. No functional/security suite should be removed on the basis of current evidence. A repeated OPA image build across functional and supply-chain workflows is only a possible optimization if image digest and provenance can be passed and verified; otherwise independent builds preserve useful separation. The LangGraph adapter workflow's PostgreSQL 17 test service versus PostgreSQL 18.7 in production-service CI also needs an explicit compatibility rationale before changing either version.

No production service, staged Railway patch, secret, backup object, database schema, volume, or Railway plan was changed as part of this follow-up. The staged patch remains unaccepted.




### Fresh live recovery and migration-preflight evidence — 11 December 2026

- Backup deployment: `852a25ac-b71e-4d32-b81f-2efef42e8b8a`, source `1bd935d8e7f50175035b3a6e271d29bf467b8f97`, completed successfully. It emitted `PACA_PROTOTYPE_BACKUP_RESTORE_PASS` at `2026-12-11T14:26:56Z`.
- Backup object: `paca-prototype/postgres-20261211T142651Z-9037ce045856449781896b5796c873f1.pacaenc`.
- Evidence sidecar: `paca-prototype/postgres-20261211T142651Z-9037ce045856449781896b5796c873f1.pacaenc.evidence.pacaenc`.
- Encrypted SHA-256: `a0c1ac3212afb7b712adab3e41896410e1aba08313955076929d57d872350b51`; plaintext archive SHA-256: `6f77f8a6f991418c14d0ec6feb066f909874659b6c45c69621183e0657547cff`; encrypted evidence SHA-256: `809671c335d6d18cae557a919ca9315fbe6b8d70ea7c6c39cd25fe66e0bf7ecf`.
- The helper downloaded and decrypted the backup, restored both PostgreSQL databases in an isolated local cluster, and reported `data_integrity_verified=true` at `snapshot_consistent_logical_data` for both databases. PostgreSQL 18.7; database `postgres`: zero user objects/rows; database `railway`: 17 user objects and one row.
- The bucket-wide audit immediately before this backup reported four existing pairs and one orphan. Three older pairs have only object-inventory-level restore verification. The orphan and all old objects remain preserved. The overall bucket audit is therefore still incomplete even though the new backup is individually verified.
- Final read-only preflight deployment: `9d808639-512c-4cca-b62e-7e7a8dd97c16`; `PACA_MIGRATION_PREFLIGHT_PASS` at `2026-12-11T14:28:09Z`; preflight digest `7efd1935e416c3e919fcfb1c437a9614e70eb98b4e59bd34b95187c71095277f`; bundle digest `ab3593d7ea02b1210e122380abf98896a046543cf2eeb0401063d617cdebe470`. `apply_mode=false`; no DDL was executed.
- The fresh preflight identifies the existing UUID-keyed legacy risk schema and five stored routines referencing legacy AI application/review names. This remains a dependency-review blocker. Zero active sessions do not prove that offline clients or external jobs will never reconnect.
- The runner start command has been restored to the backup helper. `PACA_BACKUP_AUDIT_ONLY=true`, `PACA_MIGRATION_MODE=preflight`; no apply acknowledgement or preflight digest was set as an apply variable.

## PR #134 implementation and deployment snapshot — 11 December 2026

At the time PR #134 was merged, the enterprise repository `sanafirdouse2323-glitch/PACA-Plus-Plus` reached `main` commit `d480b138b0f16192858ced4027453ba359130413` (verified GitHub commit signature). This is distinct from the separate `PACA-Plus-Plus-New` repository; no code or evidence is transferred between them.

PR #134 merged the reconciled enterprise hardening candidate. Its exact final PR head passed all six required PR workflow suites. The merge commit's post-merge push workflows for compiler regression (48735974601), interactive demo (48735974514), production service (48735974576), prototype/hardening (48735974526) and LangGraph adapter (48735974550) completed successfully. The security/supply-chain workflow (48735974519) also completed successfully, including lock generation, CodeQL, all five Python dependency-audit jobs, container vulnerability inventory and SBOM generation. Its Trivy scans remain report-only (`exit-code: 0`) and ignore unfixed findings; this is not a blocking severity gate or proof that every image finding has been independently dispositioned.

The repository tree contains 308 files. A recursive exact-blob comparison found 13 non-empty archive/source duplicate pairs between the intentionally retained text snapshot in `archive/paca-plus-plus-new/snapshot/` and the separately packaged `legacy_policy_engine/`, plus a repeated build-requirements file used by two independently built packages and a shared empty-blob group of package markers/archive placeholders. Those are not evidence of dead runtime modules. The previously identified zero-byte `agent/mock_agent.py` and broken `production_service/compose.sandbox.yaml` are already absent. No additional file was deleted because each remaining component has a package, test, workflow, deployment, example or provenance role; deleting by filename or apparent similarity would be unsafe.

Railway was inspected read-only. No deployment, restart, staged-patch acceptance, variable update, migration, backup/restore, database DDL, volume operation or plan change was performed. The backend API and OPA services still have an outstanding staged patch whose source revisions predate this merge. The API remains configured for the maintenance listener. The live OPA remains on its older deployment, while the new main-branch image is OPA 1.23.2 with a scratch entrypoint and port 8181; the current staged start command expects `opa` on PATH and port 8080. The candidate image does not include the remote-auth policy and does not enable OPA server-side authentication/authorization. A client bearer header alone does not protect OPA's management API. OPA must be configured and tested with server-side token/TLS authentication and default-deny authorization before it is exposed to any service or identity outside the trusted project/environment boundary.

Railway PostgreSQL is standalone, uses a 500 MB volume, has point-in-time recovery disabled, and the native backup listing/schedules are empty. CI backup/restore rehearsals are disposable tests and are not live Railway recovery evidence. The existing staged patch is intentionally left untouched.

GitHub metadata reports `protected=false` and an empty repository-rulesets collection, but the classic branch-protection details endpoint returns HTTP 403. Required-check and review enforcement therefore remains unverified pending direct owner/admin confirmation. No independent human approval or external security assessment is recorded for PR #134. These records do not amount to production approval.

The dated implementation and deployment entries below are historical snapshots. Where they mention earlier main commits, open pull requests or previous workflow runs, they describe the state at that time and are superseded for current status by this section.
**Implementation baseline reviewed:** commit `61284d8ab393daf1cac06d69a2e46e814b7c4710` on `main` (2 December 2026), including PR #61's authenticated inter-agent ingress integration, PR #75's bounded demo/legacy policy inputs, PR #76's legacy policy test-discovery repair, PR #77's legacy package identity and repository-boundary corrections, and PR #80's distinct prototype audit-exporter command.  
**Status:** repository engineering review; not an independent audit, penetration-test report, certification, formal verification or production approval.

**Evidence boundary:** this review's original implementation baseline and workflow links are historical. PR #102 and PR #104 have since been merged; their exact combined CI evidence is recorded below. None of those CI results validates a live Railway deployment, actual customer data or an independent security assessment.

**Merged implementation and CI note (8 December 2026):** PR #102 is merged as `db1d13809383815b08b496a1e674a69a0be1df4d`; all four post-merge `main` workflows passed (runs 48133136071, 48133136078, 48133135996 and 48133136059). PR #104 is merged as `63c99a9e26da5de7aefca727c0a98119e534c416`; the combined candidate head `27979d4fc08ad9edfa29bb6efa1ea48d3494f187` passed all four workflows: [production service run 48133387949](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/48133387949), [prototype/hardening run 48133387925](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/48133387925), [LangGraph adapter run 48133387900](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/48133387900), and [compiler regression run 48133388034](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/48133388034). The combined production-service workflow reported 428 passed and 2 intentionally skipped in the general Python/PostgreSQL collection; the dedicated authenticated remote-OPA and Keycloak OIDC stages passed. The separate backup-helper suite reported 45 passed. PostgreSQL migration/idempotency, backup image build, containerized agent-host, Compose readiness and cleanup also passed. Post-merge push workflows on `main` at `63c99a9e26da5de7aefca727c0a98119e534c416` also all passed: [production service run 48134012798](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/48134012798), [prototype/hardening run 48134012574](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/48134012574), [LangGraph adapter run 48134012650](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/48134012650), and [compiler regressions run 48134012817](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/48134012817). These are disposable synthetic CI results, not live Railway recovery, live deployment, production data validation, external security assessment, certification or production approval.

**Migration-preservation hardening and current validation (10 December 2026):** PR #121 merged as `b3e4327f38b57f71835b833cb1eafe2a1c67c4c9`. It adds read-only legacy AI-registry schema-shape and exact row-count binding to the migration preflight digest, matching postflight archive/count checks, expanded dependency inventory and backup/restore rehearsal coverage. It does not execute production DDL. All four repository push workflows passed on that exact code commit: [production service run 48384564471](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/48384564471), [prototype/hardening run 48384564422](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/48384564422), [LangGraph adapter run 48384564438](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/48384564438), and [compiler regressions run 48384564518](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/48384564518). The README/roadmap evidence refresh at `a12ced815221e5ef2aad34bc47f57f854aa0e7c4` also passed all four push workflows (production 48478201939, prototype 48478202007, LangGraph 48478202038, compiler 48478202017).

**Legacy review sequence preservation (10 December 2026):** The read-only production inventory recorded a default dependency from legacy `ai_application_reviews.review_id` to `public.ai_application_reviews_review_id_seq`. PR #122 merged as `2241faf64dd7888443808057f4018d98e95217cd`; it preserves the sequence under `ai_application_reviews_legacy_review_id_seq` before the new active `BIGSERIAL` sequence is created, and aborts the schema transaction if another default or ownership dependency shares it or a name collision exists. Its backup/restore/upgrade fixture reproduces the observed standalone-sequence shape and proves transaction rollback for a shared consumer. All four PR checks passed on exact PR head `6064b3537992a384824fffbf9226636017b3f8ff`: [production service run 48478623053](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/48478623053), [prototype/hardening run 48478623135](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/48478623135), [LangGraph adapter run 48478623070](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/48478623070), and [compiler regressions run 48478623057](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/48478623057). All four post-merge push workflows passed on `2241faf64dd7888443808057f4018d98e95217cd`: production service (48479064814), prototype/hardening (48479064886), LangGraph adapter (48479064854) and compiler regressions (48479065050).

**Sequence-preservation test strengthening (10 December 2026):** PR #123 merged as `eb1113e4bce345c8dd7e04fc27d1cd40d51847e3`. This test-only change captures the restored legacy sequence OID and `last_value/is_called` state before migration, verifies both remain unchanged after rename, and confirms `nextval` continues at the next expected value. All four PR workflows passed on exact PR head `273d6b8987c4502b8c37065b4d55ba0a8f49ed38`: [production service run 48482037432](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/48482037432), [prototype/hardening run 48482037286](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/48482037286), [LangGraph adapter run 48482037350](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/48482037350), and [compiler regressions run 48482037326](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/48482037326). All four post-merge push workflows passed on `eb1113e4bce345c8dd7e04fc27d1cd40d51847e3`: production service (48482492356), prototype/hardening (48482492507), LangGraph adapter (48482492462) and compiler regressions (48482492512).

No production DDL or live sequence rename has been executed. The latest read-only Railway preflight digest and five zero legacy row counts remain recorded in the migration runbook/operational handover. External legacy-consumer review remains a required human attestation because repository and Railway inventory cannot rule out outside clients or scheduled jobs.

**Security-sensitive implementation review of merged PR #102:** The policy resolver applies precedence application > department > environment > tenant. A selected but inactive/unusable higher-priority policy fails closed rather than falling through. Scope mutation uses an exclusive tenant-scoped transaction advisory lock; the protected resolution/claim path takes the shared lock through its transaction. PostgreSQL integration tests verify precedence, fail-closed behavior and lock retention. Directory enforcement is optional and uses a manually maintained PACA-local OIDC-subject roster, not an external enterprise directory. Roster administration, enforcement changes and risk/mitigation/incident assignment triggers share a tenant-scoped transaction advisory lock. The regression test verifies that the trigger retains that lock until its assignment transaction commits and that an assigned member cannot then be deactivated while the risk remains active.

The new policy-scope, directory and evidence-blob tables use forced tenant RLS. Runtime table access is read-only; mutations use narrow signed-context `SECURITY DEFINER` functions whose search paths and trusted owners are set by the migration/grant process. API write routes enforce governance write roles; read routes use governance read roles. The encrypted evidence-artifact API uses AES-256-GCM with authenticated associated data binding tenant/risk/mitigation/evidence identifiers, digest, content type and key ID; retrieval verifies the authentication tag, plaintext length and SHA-256. Artifact plaintext is bounded to 1 MiB and downloads are returned as `application/octet-stream` with no-store/nosniff headers. These controls protect stored bytes and tenant boundaries; they do not prove that an uploaded file came from the named external system or that its contents are genuine. External evidence connectors, independent source authentication, chain-of-custody, key rotation and external key recovery automation are not implemented. The PACA-local directory is not synchronized with IdP/SCIM and does not provide organization/group lifecycle administration. DLP additions remain bounded format heuristics, not comprehensive classification.

The earlier failing run on an intermediate PR #102 head exposed test-fixture expectations, not a production-path defect: the roster assertion omitted a deliberately added legacy owner, and an assignment-removal test deleted a different department scope from the one it created. Both assertions were corrected; the final PR #102 validation included those fixes and the new lock test. PR #102 and PR #104 have since been merged. No Railway deployment, live database migration, production secret/environment change or enforcement-flag change was performed by these merges. No independent review approval or penetration test is recorded.

This document records implementation boundaries, selected code-level findings, CI evidence and residual risks. It must not be presented as an external assessor's opinion. The companion repository `PACA-Plus-Plus-New` and the text-only archive in this repository are outside the implementation scope.

## 1. Executive assessment

The repository contains a substantial authorization gateway and separate reference components. Its central design binds a policy decision to a specific principal, tenant, action, resource, argument digest, trusted context and policy revision, then re-checks current context and policy before attempting a protected effect.

That architecture is meaningful as a security-engineering prototype, but the available evidence does not justify claims that the system is universally secure, production-ready, formally proven, standards-compliant or independently assessed. The production gateway, Python prototype, LangGraph adapter and policy compiler are separate implementations and must be assessed separately.

## Repository and CI evidence snapshot (1–2 December 2026)

The initial implementation review was performed on `main` at `a76d384d1b049a99463b706c642dcc9ac02c9446`. The subsequent documentation and DPoP-utility corrections were verified on `e77620014912832d9eae3845a7e41a265cb969dd`. PR #46, merged as `652021dbd9726c1707e4e52490ecc949bd5bd35c`, corrected LangGraph journal identity isolation and replay authorization. Its exact final PR head `962be79f1c5bac1bb62c69a10a2233d7b3177d43` passed all five required check runs. PR #47, merged as `78c64aded156c4683d4cbac7f69edd2042683b05`, added authorization and execution security regression tests. PR #48, merged as `b705f8fc121a48e36deeb5e134d750f7226ecc94`, refreshed the portfolio and security documentation. PR #49, merged as `68b87cc015d32a4e31f7db8eec9ce2e76807e246`, added a durable dispatch marker and safe pre-dispatch permit renewal; its exact final PR head `083efa5fade0d0a9125bc6c0a5fb4c746db3076e` passed all five required check runs. PR #50, merged as `9dc5243ba041bee880a63aedd7d4b551eb5d14eb`, aligned the repository and architecture documentation with those changes. PR #51, merged as `c9717481810c5bdbf91d0f567a662805628a87a3`, split the prototype SQLite persistence implementation from the hardening facade; its exact final head `abcc890d45b3aa6effb8fdd343b65352239cc997` passed all five required check runs.

All four repository workflows passed on the verified implementation snapshot `c9717481810c5bdbf91d0f567a662805628a87a3` (1 December 2026), immediately before this documentation-only refresh:

- [Production-service, PostgreSQL, OIDC/Keycloak, OPA and Compose checks](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/46713937462)
- [Prototype and hardening checks](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/46713937451)
- [LangGraph adapter checks](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/46713937485)
- [Compiler regression checks](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/46713937437)

The four runs above all target the same exact implementation SHA. They validate only the jobs and tests in those workflows. PR #56 subsequently connected the Keycloak/OIDC gateway test to PostgreSQL-backed LangGraph checkpointing, framework storage and the separately permissioned operation ledger. All four workflows passed on exact PR head `5e04731a01a180fb1a951023765796c7f9f655f0`: [production-service run 46776041977](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/46776041977), [LangGraph run 46776041991](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/46776041991), [prototype run 46776041998](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/46776041998) and [compiler run 46776041975](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/46776041975). The integrated test uses a deterministic model and an in-process FastAPI test-client bridge; it does not constitute a live-model evaluation, deployed-host assessment or independent security review. The squash merge is `8443617f77de7a109bb6cb9c131ad2966e1eb8a7`. These results do not amount to an independent assessment, live customer deployment or production approval.

PR #59 adds a separate containerized host demonstration. The exact final PR #59 head `45e52e51f8fe1f73440fe2522d08401bdaa242c4` passed all four repository workflows before its squash merge as `c140b9a5dd8849421f9b60db484220960a5c0a73`: [production-service run 46785392079](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/46785392079), [LangGraph run 46785391869](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/46785391869), [prototype run 46785391896](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/46785391896) and [compiler run 46785391788](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/46785391788). The earlier implementation-only head `0855aca3caa5273d9278cf42eeda89c888e48acd` also passed all four workflows. The production-service run executes the actual gateway and OPA/PostgreSQL services with the test Keycloak realm, then starts a non-root LangGraph agent container. A short-lived provisioner using the production API image verifies the synthetic Keycloak token; the agent itself reaches the API and Keycloak only through an internal TLS reverse proxy with no host-published port. The test confirms an authorized file read, same-tenant wrong-owner, cross-tenant and wrong-audience denials, PostgreSQL-backed checkpoint/store/ledger state, absence of the protected file mount, EROFS on root-filesystem writes, and no direct agent route to the gateway database, OPA, API, Keycloak or public internet.

This is evidence for the declared Docker topology and synthetic test identities only. The model is deterministic; the agent does not use a live model provider. It is not an independent host/kernel assessment, arbitrary-host bypass proof, live customer deployment or production approval. A GitHub branch-protection read on 2 December 2026 historically reported `main` as unprotected (`protected=false`; `protection.enabled=false`) with required-status-check enforcement off and no required contexts configured. On 10 December 2026, the repository rulesets listing returned an empty list; the branch-protection endpoint was denied to the connected integration (HTTP 403), so the current branch-protection state could not be independently confirmed. Treat required merge checks as **unverified**, not enforced, until an administrator confirms the branch settings directly. The successful CI runs cited here are test evidence, not proof that GitHub blocks merges when checks fail.

PR #61 connected the existing `InterAgentMessageBoundary` to `GuardedAgentRuntime` as optional ingress. The host still authenticates each sender at the transport layer and supplies that identity separately; the runtime checks the configured route, recipient, message shape, size, replay and budget before retrieval or model execution, and inserts accepted content with the fixed `untrusted_agent_message` trust label. The change preserves the existing tool boundary and does not add transport authentication, durable/distributed replay state or semantic prompt-injection detection. The exact PR head `a6f8b7cbeda187c268faca4997ff65baf860cd10` passed all four workflows before squash merge as `7b2c13822cecf708bcf5ad1a55dcb37684f7212d`: [prototype run 46803995153](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/46803995153), [production-service run 46803995154](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/46803995154), [LangGraph run 46803995168](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/46803995168) and [compiler run 46803995200](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/46803995200). All four corresponding push workflows also passed on the merge commit: [prototype run 46833405223](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/46833405223), [production-service run 46833405255](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/46833405255), [LangGraph run 46833405345](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/46833405345) and [compiler run 46833405571](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/46833405571). These tests exercise the stated code paths only; they do not establish durable replay protection, live transport authentication or a complete multi-agent protocol.

## Current-main maintenance evidence (2 December 2026)

PRs #64, #66, #67, #69, #71, #73 and #74 corrected OAuth configuration/documentation, bounded FIFO/file operations and provisioning-manifest reads. PR #75 bounded demo identity-provider responses and both legacy policy-file readers, added regression coverage, and documented the SQLite filesystem trust assumption. PR #76 repaired the legacy package test layout and added complete-suite CI execution. PR #77 gave the experimental legacy policy package a distinct distribution identity, removed unsupported license metadata and orphaned files, corrected legacy examples/documentation, and aligned repository documentation with the package boundaries. These maintenance changes do not alter the production authorization decision or effect protocol.

All seven check runs passed on implementation baseline commit `653d8de0918f62b27232568a1cc91ca68e797038`: [production-service checks](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/46855028166), [LangGraph adapter](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/46855028170), [prototype](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/46855028160), and [compiler/legacy-policy](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/46855028159). The production-service workflow contributes four checks, LangGraph one, prototype one, and compiler one. The compiler workflow installed the separately named legacy distribution, verified its `0.2.0` metadata, and passed its complete test directory (14 tests). These CI results are evidence for the named checks and exact implementation commit only; artifact existence is not a benchmark result.

PR #80 gives the prototype audit exporter its own console command (`paca-mvp-audit-export`) instead of colliding with the production exporter's `paca-audit-export`. The change is limited to package metadata, prototype documentation and a packaging regression test; it does not merge the two exporters or change their storage/security boundaries. All seven checks passed on exact PR head `aeb6d99fa575161874d9550e46eac674299b39f4`, including the prototype suite (178 tests; [prototype run](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/46866403945)). All seven post-merge checks also passed on implementation baseline `61284d8ab393daf1cac06d69a2e46e814b7c4710`: [production service](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/46866824713), [LangGraph adapter](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/46866824482), [prototype and hardening](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/46866824597), and [compiler regressions](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/46866824874). The production workflow published artifacts `15595323275` and `15593984733`; their payloads have not been analyzed, so no new benchmark measurements are asserted. These checks validate named CI paths only and do not extend the independent-assessment or production-readiness claims.

## 2. Evidence standard

Use these labels consistently:

- **Implemented:** the named component contains the mechanism.
- **Tested:** a named automated test exercises specified cases on a particular commit.
- **Evaluated:** reproducible measurements against declared baselines and workloads exist.
- **Independently assessed:** a qualified external assessor, independent of implementation, has examined the pinned scope and issued findings.
- **Production accepted:** a real deployment has passed its own security, operational and customer acceptance process.

A passing unit test or CI job supports only its tested cases. It is not proof of the complete threat model, deployment correctness, comparative effectiveness, standards conformance or research novelty.

The companion [assessment and benchmark plan](INDEPENDENT_ASSESSMENT_AND_BENCHMARK_PLAN.md) remains a plan. It explicitly records that no independent assessment, certification or confirmatory comparative benchmark is claimed as completed.

## 3. Production-service gateway review

### Implemented mechanisms

The `production_service/` package contains:

- FastAPI authorization, execution and status endpoints.
- RS256 JWT verification against a configured OIDC issuer, audience and JWKS endpoint, including a configurable access-token-purpose claim.
- Trusted resource-context lookup and OPA/Rego decisions with fail-closed handling and expected policy-revision checks.
- Short-lived permits bound to the verified principal, tenant, action, resource, argument digest, context digest and decision revision.
- Execution-time permit/request/context checks and policy re-evaluation before adapter dispatch.
- PostgreSQL permits, executions and tenant-bearing tables protected by row-level security. The HMAC context is bound to tenant, principal, backend PID, transaction ID, issue/expiry times and key ID.
- Restricted runtime database permissions and administrator-controlled resource provisioning.
- Configured file, in-process tool and HTTP API adapters. Ambiguous remote outcomes are represented as unknown rather than blindly retried.
- Separate downstream API and remote OPA credentials. The code implements OAuth 2.0 client-credentials token acquisition, caching and refresh in `service_tokens.py`; `bootstrap.py` wires separate providers for the two integrations. Static bearer credentials and OAuth configuration are mutually exclusive per integration.
- Structured local audit events and an optional S3 Object Lock exporter. The exporter requires an independently operated bucket, KMS key, identity and retention policy.

### Important limits

- The PostgreSQL HMAC/RLS boundary is designed to resist a caller holding only the restricted runtime database credential under the tested conditions. It does not protect against compromise of the API process or HMAC key, database owner/superuser, host or database server.
- Tenant-level RLS does not replace principal/resource authorization in OPA and application queries.
- A local transaction cannot atomically commit an arbitrary downstream HTTP effect. Exactly-once remote effects require downstream idempotency and reconciliation support. Unknown outcomes must be reconciled.
- The production gateway re-fetches trusted resource context and re-evaluates OPA before the local execution claim. The PostgreSQL resource-row lock and claim transaction are released/committed before the external adapter runs. A policy or resource change after that check/claim but before the downstream effect can therefore race; the design does not provide an atomic transaction across OPA, PostgreSQL and the external effect. High-impact downstreams need their own conditional/version enforcement and authorization, plus durable idempotency and reconciliation/coordination.
- The database append-only audit trigger constrains the runtime role; it is not immutable against a privileged database administrator. Independent retention requires operating and verifying the separate export destination.
- OAuth token audience/resource acceptance, client registration, key/secret custody and server-side token validation remain deployment responsibilities.
- The current FastAPI request path does **not** invoke `DPoPValidator`. The DPoP module is a standalone utility with unit tests, not an active sender-constrained-token control in the gateway.
- **Historical finding at the implementation baseline reviewed above:** the FastAPI request path did not wire `TraceparentParser` into middleware or propagate W3C trace context. This follow-up hardening change adds request-ID and W3C trace-context middleware, propagates unique child traceparent values to OPA and HTTP adapters, emits allow-listed JSON request logs, and exposes optional authenticated Prometheus counters/histograms. It does not add a full OpenTelemetry SDK/exporter, database spans, or tenant-level rate/quota enforcement.
- The former `production_service/compose.sandbox.yaml` profile was stale: it referenced a missing `agent/Dockerfile` and old gateway environment-variable names. It is removed from the supported path. The separate `agent/security_harness/` is a test harness using a mock gateway and synthetic services, not a production gateway deployment.

## 4. Prototype review

The `prototype/` directory contains distinct code paths:

1. **Legacy in-memory engine.** `prototype/src/paca_mvp/engine.py` uses process-local policy/state versions, expiring permits and a local lock. Its own `prototype/THREAT_MODEL.md` correctly limits claims to this class and its stated assumptions. It does not provide distributed coordination, durable state, production identity, database RLS or transactional rollback of arbitrary callback effects.
2. **Hardened prototype gateway.** The separate OPA/OIDC path includes SQLite single-host and PostgreSQL shared-store implementations, authorization context, adapters and audit outbox/exporter code. Its security properties are not identical to those of `production_service/`. In particular, the prototype's PostgreSQL store does not provide the production gateway's tenant-scoped RLS boundary.
3. **Agent boundaries.** Retrieval provenance, tool invocation, output checks and inter-agent message ingress remain distinct controls. The synchronous `GuardedAgentRuntime` now optionally invokes the supplied `InterAgentMessageBoundary` before retrieval/model execution; the host must authenticate each sender independently and supply the verified identity separately from the envelope. Accepted message content is passed to the model as untrusted data. Replay tracking remains in memory for one receiver-run boundary instance; it is not durable or distributed. Output patterns are partial mitigation, not comprehensive DLP or a universal prompt-injection detector.

The prototype's own threat model, hardening guide, runtime guide and threat-coverage matrix remain the relevant evidence. Do not transfer production-service PostgreSQL results to the prototype.

## 5. LangGraph adapter review

The `agent/langgraph_adapter.py` adapter binds model-visible tools to a host-configured `PACAOperation` allowlist and uses strict Pydantic argument models. The separate `PostgresOperationLedger` records request identity/fingerprint, permit ID, stable idempotency key, lease and terminal outcome.

### Follow-up: tenant/principal journal isolation

The pre-correction implementation keyed the journal only by LangGraph thread ID and tool-call ID and could return a stored successful result before a fresh gateway authorization. In a shared host or ledger, the adapter did not itself enforce that the caller was the same verified principal and tenant that created the record. This was a confirmed isolation gap in the adapter's enforcement boundary; exploitability in a particular deployment also depends on host thread-ID isolation and access controls.

**Correction merged:** PR #46 added fresh authorization for the exact action, resource and arguments before every journal lookup, including successful-result replay. The gateway response returns tenant and principal values from the JWT-verified caller plus the trusted-context digest and policy revision. The adapter uses these gateway-derived values—not model arguments or caller-supplied identity fields—to scope the hashed journal key and stable idempotency key, and binds context digest/policy revision into the request fingerprint. A different tenant/principal cannot address the same journal record, and a changed policy/context or denied authorization cannot reuse a cached result.

The PostgreSQL ledger detects pre-change unscoped rows and fails closed for a matching old thread/tool-call pair. Before upgrade, stop old LangGraph workers and reconcile pending/unknown operations; do not delete legacy rows merely to enable replay. Use new host-generated thread IDs for new workflows. Tests cover tenant/principal separation, changed context, denied cached replay, gateway identity response validation, PostgreSQL identity scope and legacy-row fail-closed behavior. The exact final PR #46 head `962be79f1c5bac1bb62c69a10a2233d7b3177d43` passed all five required check runs. The merged implementation is also covered by all four workflows on verified implementation SHA `c9717481810c5bdbf91d0f567a662805628a87a3` (see the exact run links above).

The correction narrows the journal-replay identity risk; it does not prove that every LangGraph host routes every protected effect through this adapter. The host must still prevent direct unguarded side-effecting tools and alternate routes to protected systems.

**Pre-dispatch permit recovery correction merged:** PR #49 added the durable `dispatch_started` journal marker. A newly authorized permit may replace the stored permit only while the operation is still authorized and no execution request may have been sent; the operation fingerprint and idempotency key remain unchanged. Immediately before HTTP execution, the adapter persists the marker under the worker lease. After that point it retains the original permit and idempotency key, because the remote outcome may be ambiguous. The migration marks every preexisting row as potentially dispatched and sets the default for new rows to undispatched. Old workers must be stopped before migration, and pre-upgrade pending/unknown operations must be reconciled. Tests cover pre-dispatch process interruption, refusal to refresh after dispatch, PostgreSQL behavior and migration defaults. The exact final PR #49 head `083efa5fade0d0a9125bc6c0a5fb4c746db3076e` passed all five required check runs; the merged result is covered by the four current-main workflows linked above.

This deliberately leaves a conservative residual case: if the dispatch marker was persisted but the request never reached the gateway and the old permit expires, the adapter requires manual reconciliation. It does not silently mint a new logical operation. This avoids trading a recoverability improvement for a possible duplicate side effect.

At the implementation baseline commit `a76d384d1b049a99463b706c642dcc9ac02c9446`, the LangGraph workflow completed successfully ([run 46504436284](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/46504436284)). It also passed on the subsequent documentation-only verification snapshots `0abf8ef8c6fc65e4bcde168cc695650aebe83fd4` ([run 46653853560](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/46653853560)) and `f402da93181cadbb85c8158ae6e12c493e22d6b0` ([run 46655064346](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/46655064346)). It also passed on the verified post-PR #43 snapshot `e77620014912832d9eae3845a7e41a265cb969dd` ([run 46692486988](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/46692486988)). The workflow provisions a real PostgreSQL service and runs the LangGraph adapter, PostgreSQL checkpointer/store, operation-ledger and process-reconstruction tests, then runs the declared Docker host-isolation harness.

The tests use a deterministic fake chat model and test PACA HTTP client; the host-isolation topology uses a test gateway and synthetic downstream services. This is meaningful adapter/persistence and declared-topology evidence, not validation of a live model provider, customer identity deployment or all host execution paths. The host application must not expose direct unguarded side-effecting tools or alternate routes to protected systems. The adapter currently uses a caller-supplied access token; token acquisition/refresh and sender-constrained token support are not implemented by this adapter.

## 6. Compiler and historical code

The top-level `compiler/` and `legacy_policy_engine/` are separate experimental components. The top-level compiler tests its limited parser/emitter subset; the legacy package has its own parser/compiler/evaluator tests, which run in the compiler-regression workflow but remain separate from the production gateway. Neither establishes complete ALFA/UCON+ semantics or semantic equivalence between ASP and Cedar.

The `archive/paca-plus-plus-new/` subtree is an intentionally retained text-only historical snapshot and recovery record. It is not executable application source. Do not delete it as a duplicate package or use it as current code for the separate successor repository.

## 7. Confirmed documentation and repository hygiene corrections

The baseline review found the following inconsistencies:

1. The root README claimed the gateway actively enforced DPoP and propagated traceparent through the authorization lifecycle. Code search found references only in standalone utility modules and their tests; neither is wired into the FastAPI request path.
2. The network-isolation guide described `production_service/compose.sandbox.yaml` as a working zero-bypass profile. That file referred to a missing agent Dockerfile and stale gateway environment variables. The verified harness is `agent/security_harness/`, which uses a test gateway and synthetic services.
3. The architecture contract said OAuth client-credentials acquisition/refresh was not implemented. `service_tokens.py` implements the provider, and `bootstrap.py` wires distinct providers for remote OPA and downstream API integrations.
4. The architecture contract understated the LangGraph persistence tests. CI exercises PostgreSQL-backed checkpoint, store and operation-ledger reconstruction with deterministic model/client doubles.
5. The production-service README repeated the remote OPA authentication explanation. The duplicate paragraph is removed.
6. The earlier security-audit document used unsupported conclusions such as "production-ready", "mathematically sound", "tamper-proof" and an invented reviewer persona. Those conclusions are replaced with scoped implementation and evidence statements.
7. Seven Ruff findings blocked the production-service job on the baseline commit. They concern import order and unused imports only; they do not require changing security behavior or test assertions.
8. The production-service README still overstated DPoP enforcement and understated OAuth resource-indicator support. The provider sends the configured RFC 8707 `resource` parameter; the DPoP utility is not wired into FastAPI and does not implement replay-cache or server-nonce validation. The README, security baseline and utility docstring are corrected; no DPoP runtime behavior was added.

9. The prototype hardening module combined OPA/gateway behavior, shared helpers and a 631-line SQLite permit/idempotency/audit store. PR #51 extracted the store to `prototype/src/paca_mvp/sqlite_store.py` and shared errors/helpers to `hardening_core.py`, retaining the original `hardening.py` import facade. The extracted class, helper definitions and connection wrapper were byte-for-byte preserved; prototype and PostgreSQL tests passed.

## 8. Duplicate/dead-file review

| Item | Finding | Decision |
|---|---|---|
| `production_service/compose.sandbox.yaml` | Broken/stale Compose profile: missing `agent/Dockerfile`, old OIDC variable names and no current CI validation | Remove; point readers to the separate, explicitly scoped test harness |
| Duplicate remote OPA paragraph in `production_service/README.md` | Same operational instruction repeated twice | Keep one copy |
| `production_service/paca_service/dpop.py` and `telemetry.py` | DPoP remains a standalone utility. `telemetry.py` is wired for request IDs, W3C trace-context propagation, JSON request logs and optional authenticated Prometheus metrics; it is not a full OpenTelemetry SDK/exporter | Retain; advertise only the request-correlation and metrics behavior actually wired |
| `archive/paca-plus-plus-new/snapshot/` | Text-only recovery archive, not live Python source | Retain as an explicitly scoped archive |
| `compiler/` and `legacy_policy_engine/` | Different experimental parser/emitter and legacy policy-engine scopes; the legacy package is separately named and has independent CI tests | Retain as separate packages; neither is a duplicate or runtime dependency of the production gateway |
| `prototype/THREAT_MODEL.md` | Intentionally covers only the legacy in-memory engine | Retain; its scope is correctly explicit |

A fresh recursive Git-tree exact-blob scan at the reviewed implementation baseline `61284d8ab393daf1cac06d69a2e46e814b7c4710` finds 13 non-empty identical-blob pairs between `archive/paca-plus-plus-new/snapshot/` and `legacy_policy_engine/`. These are retained archive/source overlaps, not runtime duplicate imports. PR #77 removed the malformed active `legacy_policy_engine/examples/sample_policy.alfa` file while preserving its archived text snapshot; it also removed the unused duplicate requirements file. The archive remains intentionally preserved for provenance. The archive README pins its origin to the separate `PACA-Plus-Plus-New` commit and states that the snapshot is archival text, while `legacy_policy_engine/` has its own package metadata and tests. Both are retained: removing the archive would discard recovery provenance; removing the package would remove the separately scoped historical policy-engine package and its test surface. The tree also contains a shared empty-blob group used by empty package marker files and empty archival placeholders; it contains no duplicate implementation. Repeated basenames (`README.md`, `compose.yaml`, `THREAT_MODEL.md`, `pyproject.toml`, and similarly named tests) occur in separate package boundaries and are not exact duplicate content. No evidence justified deleting those files.

The same tree scan found one empty, unreferenced source stub, `agent/mock_agent.py` (zero bytes; no code-search references and no mention in the agent package guide). It is removed. The remaining empty `__init__.py` files are package markers, and the empty archive entries are preserved as part of the source snapshot. This is a scoped static dead-file review, not a claim that every possible dynamic/plugin-loaded path in the repository has been exhaustively ruled out.

No other file was deleted based only on a filename, line count or apparent similarity. A definitive unused-file decision requires import/dependency analysis and the relevant package test suite; repository-wide code motion or removal without those checks would be unsafe.

## 9. Module-size and modularisation decision

The 470-line production adapter module was split along its existing effect boundaries:

| Module | Responsibility |
|---|---|
| `adapter_base.py` | Shared adapter errors, request record and execution interface |
| `http_api_adapter.py` | Fixed-route HTTP adapter, upstream credentials and bounded response handling |
| `tool_registry_adapter.py` | Explicit in-process tool registration and result validation |
| `sandboxed_file_adapter.py` | POSIX no-follow file read/create operations |
| `adapter_router.py` | Unique adapter selection and lifecycle close |
| `adapters.py` | Compatibility facade re-exporting the original public names |

The class bodies were moved without intentional logic changes. Existing callers continue to import from `paca_service.adapters`; the facade re-exports the same types so application bootstrap and existing tests do not need to change. The adapter test suite is the required behavior-regression check for this extraction. PR #38 was merged after all four pre-merge workflows passed on its exact head SHA; all four post-merge workflows then passed on the resulting main SHA `a76d384d1b049a99463b706c642dcc9ac02c9446`.

Other inspected modules remain separate because they own coherent lifecycle or transaction boundaries:

| Module | Approx. lines at baseline | Responsibility |
|---|---:|---|
| `production_service/paca_service/app.py` | 521 | HTTP request validation and authorization/execution/status lifecycle |
| `production_service/paca_service/store.py` | 532 | PostgreSQL transactions, permits, execution state and audit operations |
| `production_service/paca_service/config.py` | 375 | Environment parsing and cross-setting validation |
| `agent/langgraph_adapter.py` | 443 | LangGraph tool construction, graph routing and operation recovery |
| `agent/operation_ledger.py` | 462 | In-memory and PostgreSQL ledger implementations sharing one contract |
| `prototype/src/paca_mvp/agent_runtime.py` | 430 | Reference runtime ordering for model, retrieval, tool and output boundaries |

I did not split the PostgreSQL store, FastAPI lifecycle, LangGraph adapter or operation ledger in this pass. Their transaction, permit, concurrency and recovery semantics need dedicated contract tests and a separately reviewed extraction plan. Reducing line counts alone would not justify moving those security-critical boundaries.

## 10. Evidence still required

Before sensitive production use or claims of comparative effectiveness:

- Run the complete production-service workflow on the exact release candidate, including PostgreSQL upgrade/least-privilege tests, real OPA checks, remote OPA authentication checks, real Keycloak OIDC integration and Compose health/readiness.
- Run every repository workflow on the same final commit; do not combine green checks from different SHAs.
- Independently assess the pinned production deployment and its actual ingress, egress, secrets, identities, databases, downstream APIs, recovery and audit-retention configuration.
- Test the real host application for direct filesystem, database, HTTP/API, shell/subprocess and network bypass paths.
- Validate the downstream idempotency and reconciliation contract under timeout-before-effect, timeout-after-effect and crash-after-commit conditions.
- Configure and independently verify external audit retention; a mocked S3 CI test is not a live AWS account/policy/KMS assessment.
- Run the preregistered comparative benchmark described in the separate plan before reporting effectiveness claims.

Until that evidence exists, describe PACA++ as a security-engineering prototype with tested properties and explicitly documented residual risks—not as a production-certified security platform.



## 11. Historical Railway readiness snapshot (10 December 2026; superseded)

This is a dated historical snapshot. Its deployment IDs, branch/PR status, backup claims and staged-patch state are superseded by the current verification snapshot and live recovery evidence at the top of this document. Retain it for audit history only.

This section records a read-only inspection of the backend Railway project `paca-plus-plus-prototype` production environment. The separate `PACA-Plus-Plus-Demo` project is not part of this backend deployment.

### API and OPA deployment state

- The latest API deployment, `c60146c1-1f09-4f8f-9dc6-0b2707247d34`, reports Railway deployment status `SUCCESS`; its deployed source commit is `0c5405e1745d12f9d7f916a5624a2d5ea2d42686`. That commit is 15 commits behind the reviewed `main` baseline `7d802d6cc83712d238d4acf938b77fd4a33629dd`.
- The API's configured start command is `python -m paca_service.maintenance`. This listener is deliberately fail-closed: only `GET` and `HEAD /readyz` return 200; other paths and methods return 503. The maintenance tests are in `production_service/tests/test_maintenance.py`. A Railway `SUCCESS`/online state therefore means the maintenance listener is running, not that the authorization gateway is serving protected actions.
- Sampled API HTTP logs contain 503 responses consistent with that maintenance behavior. Do not interpret these as successful API authorization traffic.
- A staged environment patch (`6367146b-1492-4438-bb30-4c919892c18d`) contains nine non-destructive changes across API and OPA. It is still staged, not deployed. Its API source candidate is `08b8c90f09586d1caa85c3720958cb5d7e54b4de`, which is 20 commits behind the reviewed `main` baseline. The staged changes do not replace the maintenance start command. Committing this patch alone would therefore neither bring the API to current `main` nor restore the normal gateway process.
- The staged OPA source is the dedicated branch commit `6e0c07bb46f67d9b8a0b936d31d03687db4f3216`; keep that branch separate from `main`. The OPA candidate CI workflow passed. The dedicated branch's root `data.json` revision marker matches `production_service/opa/data.json`, and its root `policies/authz.rego` is byte-identical to the nested candidate policy. The staged `PACA_EXPECTED_POLICY_REVISION` value is redacted by Railway, so this inspection cannot independently prove that the staged API variable equals the bundle digest. A synthetic OPA decision and API readiness check are still required after a properly reviewed matched release.
- The deployed OPA logs report version 1.21.3. Its Dockerfile pins that version by image digest. The log's newer-version notice is a maintenance item, not by itself proof of a vulnerability or justification for an untested version change.

### Database and migration prerequisites

- PostgreSQL is version 18.7, standalone (one node), with point-in-time recovery disabled. The database volume has no Railway backup schedule and the backup listing returned zero backups.
- The `paca-prod-backups` bucket exists, but bucket existence is not proof of an encrypted database backup, authenticated recovery sidecar, successful isolated restore, retention configuration or independent key custody. This inspection did not enumerate bucket objects.
- The database health audit returned no critical findings, no blocked queries, no deadlocks and no invalid indexes. It did report that `pg_stat_statements` is not installed and identified two equivalent indexes on `public.ai_applications_legacy`. No index was dropped and no database setting or extension was changed.
- The migration runner's live start command remains `/opt/paca-venv/bin/python /app/railway_prototype_backup.py`. Its latest successful run produced a read-only privilege/catalogue inventory. It did not run `railway_prototype_migrate.py` in digest-bound `preflight` mode and did not apply DDL. The current runner variable-name inventory did not include `PACA_MIGRATION_PREFLIGHT_SHA256`; no current migration preflight digest is established by this inspection.
- The inventory showed no active database sessions in the sampled query and no rows in the inspected legacy operational and AI-registry tables. That is a database snapshot, not proof that external clients, scheduled jobs or offline consumers do not exist.
- The migration's required `PACA_MIGRATION_LEGACY_CONSUMERS_REVIEWED=true` value is a human attestation. It must not be inferred from an empty session list or a catalogue query. A fresh encrypted backup, authenticated recovery evidence, a successful isolated restore, a fresh digest-bound migration preflight, complete dependency review and explicit apply authorization remain prerequisites. No production DDL was run during this inspection.

### Open pull requests and repository validation

- `main` at `7d802d6cc83712d238d4acf938b77fd4a33629dd` has four successful push workflows: production service, prototype/hardening, LangGraph adapter and compiler regressions.
- PR #112 remains open. Its head is 18 commits ahead of and 22 commits behind current `main`; GitHub reports it is not mergeable. Its retrieved PR-head workflow runs passed, but the branch must be reconciled with current `main` and revalidated before merge.
- PR #113 remains open. Its head is 77 commits ahead of and 22 commits behind current `main`; GitHub currently reports it is not mergeable. Its retrieved PR-head workflow runs passed on the older branch base. It changes 40 files and includes production-service telemetry/configuration, workflow and ingress-template changes. Reconcile it with current `main`, rerun the complete checks on the updated head, and review the production-service diff before merge.
- Required branch-protection enforcement remains unverified. Green workflow runs are evidence that those jobs passed; they are not proof that GitHub blocks merges when checks fail.

### Decision

The backend is **not ready to resume protected API traffic or apply schema migrations** on the evidence above. Keep the API in maintenance mode and preserve the staged Railway patch unchanged until a current-main API/OPA pair, matching policy revision, backup/restore evidence, reviewed migration preflight and external-consumer attestation are all verified. This snapshot is an operational evidence record, not a production approval or independent security assessment.


## 12. Historical backup execution and legacy-consumer follow-up (10 December 2026; superseded)

This is a dated historical runner invocation, before the 11 December verified backup/restore and final preflight. Its failure to emit a recovery record is not the latest runner result; see the current evidence at the top of this document. Retain the original failure as audit history.

### Backup runner execution result

- The runner service remains the one-shot utility in the `paca-plus-plus-prototype` production environment, service `paca-migration-runner`. Its configured start command is `/opt/paca-venv/bin/python /app/railway_prototype_backup.py`; its image is built from `production_service/Dockerfile.backup-runner`.
- The runner's four mode flags were set to `false` for the pre-upgrade audit, database audit, escrow-only and backup-audit-only modes, then the existing runner build was redeployed as `fecd06e8-0d82-4db3-8cea-881066e25ba5`. Railway reports deployment `SUCCESS`, but the deployment log contains only VM boot/stop messages and no `PACA_PROTOTYPE_BACKUP_RESTORE_PASS` evidence record or backup object key.
- The Railway PostgreSQL volume-backup listing still reports zero backups and zero schedules. The connected Railway inspection did not enumerate objects in the separate `paca-prod-backups` bucket. Therefore this runner invocation is **not accepted as proof of a completed encrypted backup or isolated restore**, and no backup object is claimed to exist.
- To avoid leaving the one-shot runner in backup-creation mode for an accidental future redeploy, `PACA_PREUPGRADE_PRIVILEGE_AUDIT_ONLY` was set back to `true` without triggering another deployment. No database schema, application data, database credentials, encryption keys, or bucket credentials were changed. The other three mode flags remain `false`; the pre-upgrade audit mode exits before any backup mode is considered.
- The backup/restore gate remains blocked until a runner execution emits and independently verifies the encrypted backup and `PACA_PROTOTYPE_BACKUP_RESTORE_PASS` recovery-evidence record, including the exact backup/evidence object keys, encrypted and plaintext hashes, database object counts and isolated restore result. A deployment status of `SUCCESS` alone is insufficient.

### Legacy-consumer source review

The 9 December read-only production inventory found five stored routines whose source text references the legacy AI registry relation names:

- `paca_guard_ai_application_update()`
- `paca_lock_ai_application_for_execution(text, uuid)`
- `paca_register_ai_application(...)`
- `paca_reject_ai_application_review_mutation()`
- `paca_review_ai_application(...)`

A source search on the reviewed `main` tree identifies these as PACA-managed routines in `production_service/paca_service/schema.sql`. The lock, register and review routines are invoked by the authoritative `production_service/paca_service/store.py` implementation; the guard/reject routines are trigger functions associated with registry mutation protection. The inventory also found the standalone legacy sequence dependency from `ai_application_reviews.review_id` to `public.ai_application_reviews_review_id_seq`; PR #122 and #123 already add preservation and counter-continuity checks for that observed shape.

This is useful first-party source mapping, but it is **not** the required external-consumer attestation. It does not prove that no offline integration, scheduled task, operator script, external service or client reconnects to the old names. The live catalogue inventory recorded zero active sessions at that snapshot; that does not rule out dormant consumers. The required `PACA_MIGRATION_LEGACY_CONSUMERS_REVIEWED=true` remains unset/unattested and must not be inferred from this source search.

### Current CI and PR state

- All four push workflows on merge commit `7f37ed2dce07a5b376009613f00a925c231c2e9a` completed successfully: production service, prototype/hardening, LangGraph adapter and compiler regressions.
- PR #112 exact-head workflows passed, but its branch is 18 commits ahead and 22 behind the current main baseline and GitHub reports it is not mergeable.
- PR #113 exact-head workflows passed, but its branch is 77 commits ahead and 22 behind current main; GitHub currently reports it is not mergeable. Both PRs share an older merge base (`8b92f94a07c4b7ea6ca4161e290a4a542f53c07c`). Their CI results are evidence for their historical heads only, not validation against the current base.
- No force-push, synthetic merge commit, or automatic conflict resolution was attempted. Both changesets require a real rebase/merge conflict review and full CI on the reconciled commit before merge.

### Updated decision

The repository CI baseline is green. The live encrypted backup/restore proof is still unverified; the external legacy-consumer review remains outstanding; and the migration preflight digest must be generated from a fresh read-only preflight after those prerequisites are addressed. Keep production schema unchanged and API in maintenance mode. Do not set the migration apply flags or run DDL.


## 13. Historical maintenance traffic and runner audit follow-up (10 December 2026; superseded)

This is a dated operational snapshot from before the 11 December backup/restore and preflight runs. Its runner, backup, main-SHA and PR-status conclusions are superseded by the current verification snapshot at the top of this document. Retain it for audit history only.

### API HTTP behavior

The API's last-24-hour Railway HTTP metrics show four requests, all 5xx. Individual request logs identify the four responses:

- `POST /v1/authorizations` — 503.
- `POST /readyz` — 503.
- `GET /` — 503.
- `GET /favicon.ico` — 503.

These responses are consistent with the configured maintenance listener: only `GET` and `HEAD /readyz` are permitted to return 200; ordinary routes and unsupported methods return 503. The `/readyz` 5xx was a POST, not a failed GET readiness probe. Railway deployment logs show successful `GET /readyz` health checks on the earlier maintenance deployments, including the 9 December maintenance deployment. Thus the observed 5xx traffic does not by itself demonstrate a broken readiness probe. It does confirm that normal protected API traffic is intentionally unavailable. No protected authorization or execution success is claimed.

### Read-only backup-bucket audit attempt

- A second runner invocation was configured with `PACA_BACKUP_AUDIT_ONLY=true`, with the pre-upgrade, database-audit and escrow-only flags false, and deployed as `ed401c43-5b90-41c1-8e71-a92c972544c6`.
- Railway reports deployment `SUCCESS`, but its captured runtime log contains only VM boot, a blank output record and VM stop. It contains neither `PACA_PROTOTYPE_BACKUP_AUDIT_PASS` nor `PACA_PROTOTYPE_BACKUP_AUDIT_EMPTY`. Therefore this invocation does not establish that the S3 prefix was enumerated or that any encrypted backup/evidence pair was authenticated and restored.
- After the read-only attempt, the runner flags were restored to the safe pre-upgrade audit mode: `PACA_PREUPGRADE_PRIVILEGE_AUDIT_ONLY=true`, with `PACA_DATABASE_AUDIT_ONLY=false`, `PACA_BACKUP_ESCROW_ONLY=false` and `PACA_BACKUP_AUDIT_ONLY=false`. No further runner redeploy was triggered by that variable reset.
- The live S3 backup state remains unverified. The Railway PostgreSQL volume-backup listing still returns zero backups and zero schedules. Do not infer that the S3 bucket is empty; its objects were not enumerated through the available inspection.

### Current main and CI qualification

- The latest main commit is `7d489903ec25a0729227f0c8702c530a483a820e`, a documentation-only successor to `7f37ed2dce07a5b376009613f00a925c231c2e9a`.
- All four code workflows passed on the preceding code commit `7f37ed2dce07a5b376009613f00a925c231c2e9a`. The latest documentation-only main commit `b2c00a594d6592d85e367148aca78287aa21f2f3` also triggered all four push workflows: compiler regressions, prototype/hardening and LangGraph adapter completed successfully; production-service validation was still running at the time of this follow-up. This is a workflow status record, not evidence that the documentation changes altered application code.
- PR #112 and #113 remain open and diverged from current main; their historical green runs are not current-base validation.

### Decision

The API is behaving consistently with its deliberate maintenance lockout, not serving the normal gateway. The runner deployment statuses alone did not yield backup or audit evidence. Keep the API in maintenance mode, do not accept the staged API/OPA patch, and do not execute migration preflight as the final approved digest or apply DDL until a verifiable encrypted backup/restore and the external legacy-consumer attestation are obtained.


## 14. Historical legacy risk-register migration correction (10 December 2026; superseded)

This records the migration correction while it was under validation. The current main/CI and fresh production preflight state are recorded at the top of this document. Retain the earlier schema and migration reasoning as history, not as current release status.

This section supersedes the earlier backup and migration status statements where they conflict with the newer evidence below. Sections 11–13 remain historical snapshots of the earlier inspection points.

### Confirmed live legacy risk schema

The read-only PostgreSQL catalogue inventory used for the migration review confirmed:

- `public.ai_risks` is the older risk-register shape: `application_id` is text, and the table has legacy `severity`, `mitigation`, `owner_id` and `residual_risk` columns. Its validated foreign key targets `public.ai_applications_legacy(tenant_id, application_id)`.
- `public.ai_risk_history` is the corresponding older history shape, including `reviewer_id`, `severity` and `residual_risk`. Its validated foreign key targets `public.ai_risks(risk_id)`.
- The live catalogue diagnostic further confirmed that this legacy `ai_risk_history.history_id` primary key is `uuid`, not `bigint`. The earlier synthetic migration fixture covered only the `bigint` variant, which explains why its shape gate did not recognize the production relation.
- Both relations have forced row-level security and tenant-isolation policies. The inventory found no non-internal triggers or sequence dependencies on these two relations. The only observed inbound foreign key to `ai_risks` is the legacy history relation; no inbound foreign key to `ai_risk_history` was listed.
- The current application schema expects a different UUID-backed, tenant-scoped risk register. `CREATE TABLE IF NOT EXISTS` alone cannot upgrade the existing legacy table shape.

This is a concrete migration compatibility issue, not evidence that the legacy rows are corrupt. The safe response is to preserve both existing relations, their FK relationship, indexes, policies and rows under archive names, then create the current schema separately.

### Corrective change under validation

PR #128 — [Preserve legacy AI risk register during schema migration](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/pull/128) — adds:

- Read-only preflight recognition of both legacy risk table shapes and their row counts, with those counts included in the preflight digest and postflight equality checks.
- Follow-up compatibility coverage recognizes the exact legacy risk-history layout with either the previously tested `bigint` history key or the production-discovered `uuid` history key. Both variants still require the same exact column set, a primary key on `history_id`, and a validated FK from `risk_id` to the legacy risk relation; unknown key types remain fail-closed.
- Fail-closed handling for ambiguous archive-name collisions, mismatched risk/history shapes, unexpected foreign-key dependents, and a missing or incorrectly mapped validated legacy risk-to-application foreign key. The migration checks catalog column identities, not rendered constraint text.
- Transactional renaming to `ai_risks_legacy` and `ai_risk_history_legacy`; the history FK remains attached to the archived risk relation. Legacy indexes are renamed deterministically to avoid collisions with the new tables' index names.
- Ownership reassignment and revocation of table-level and explicit column-level PUBLIC/runtime grants. Existing RLS policies remain attached to the archived relations.
- Expanded pre-upgrade dependency/privilege and backup inventories.
- PostgreSQL 18 workflow and backup/restore fixtures covering seeded legacy rows, both RLS policies, FK preservation, all legacy indexes, ownership and ACL cleanup.

PR #128 was merged into main at commit 9da971142fe7e84b29dab1470a8736f9ea03dee6. All four required workflows passed on its exact PR head before merge. Four post-merge workflows were triggered on the merge commit; their final results must be checked separately. This code merge does not authorize production DDL.

### Backup, restore and migration status

The application-managed encrypted backup runner subsequently produced verifiable evidence:

- Backup object: `paca-prototype/postgres-20261210T072055Z-011aabfec0484eec9658287ee705b4b0.pacaenc`.
- Encrypted object SHA-256: `e9f9aafcf918f733a8ca7558f1ffc5e37f6f9b0ffdd1679464591474d3e0a30d`.
- The runner reported a successful encrypted-object audit and isolated temporary PostgreSQL restore, including decryption and restoration. Three backup/evidence pairs were authenticated by the runner.

These are application-managed encrypted backup/restore results, not Railway-native volume snapshots. Railway's native volume-backup listing remained empty. Preserve the object and evidence pairs; do not infer that this replaces independent retention/key-custody review.

The earlier preflight digest `9b26c36c354c458acd674f74d7102ddfea4f0183ecf41fbfddc01aabc59e0178` predates the risk-archive correction and is **not** the final migration digest. PR #128 is now merged. Generate a fresh read-only preflight against the exact merged main commit and reviewed migration bundle; verify the dependency inventory and row counts before any apply-mode authorization.

### Outstanding production gates

- External legacy-consumer attestation is still outstanding. The catalogue/source inventory does not prove that no dormant external integration, operator script, scheduled job or client uses the legacy relations. Do not set the attestation variable on inference.
- PR #112 remains open and diverged from current main; its historical workflow results are not current-base validation. PR #113 is closed unmerged and must not be reported as merged. The current main contains a later operations/observability hardening commit (4b616aefb8e5b61f7902aac6a2d1836a6e43cffc); its content must be treated as existing main-branch work when reconciling the remaining candidates.
- The live API remains on the maintenance listener, pinned to `08b8c90f09586d1caa85c3720958cb5d7e54b4de`; OPA remains on its separate branch. No matched current-main API/OPA release has been activated.
- No production schema DDL, data conversion, migration apply, or live protected authorization/execution smoke test has been performed.

### Decision

The backup and isolated-restore gate is evidenced. PR #128's legacy risk migration correction is merged into main; its post-merge workflow verification was still pending at the time of this record. External-consumer attestation, reconciliation of the remaining PRs, a matched current-main API/OPA release, a fresh post-correction migration digest and production approval remain outstanding. Keep the API in maintenance mode and do not run production DDL or protected execution tests until those gates are closed.


## 15. Historical backup data-integrity implementation and production evidence boundary (11 December 2026; superseded)

This section was written before the latest live encrypted backup/isolated restore. Its statement that no live version-2 backup had been verified is superseded by the fresh recovery evidence at the top of this document. Retain it for implementation history only.

### Code-level remediation now present on main

The merged main backup helper includes a version-2 logical data-integrity verification path:

- open_exported_snapshot() starts a read-only repeatable-read transaction and exports one MVCC snapshot.
- pg_dump receives that exact exported snapshot, and fingerprint_database() computes the source fingerprint while the snapshot remains open.
- Sequence state is checked before and after dump and fingerprinting because PostgreSQL sequence state is not MVCC-versioned; an observed sequence advance fails the backup attempt closed.
- The deterministic SHA-256 fingerprint covers non-system ordinary and unlogged tables (read with ONLY to avoid double-counting partition/inheritance hierarchies), materialized views, sequence definitions/current state, and large-object metadata/pages. Foreign tables are rejected rather than silently omitted.
- During isolated restore, version-2 manifests require a source fingerprint and the restored database is fingerprinted again. A mismatch fails restore verification. Version-1 manifests remain explicitly limited to object-inventory verification and are not upgraded into full data-integrity evidence.

The implementation and PostgreSQL integration tests are code-level evidence. They do not, by themselves, prove that a new version-2 backup was created and restored successfully from the live Railway database, that production encryption-key custody and S3 retention are correct, or that an independent recovery exercise has passed.

### Production evidence qualification

At the latest Railway inspection after the PR #128 merge, the one-shot runner's latest deployment was still commit b3e4327f38b57f71835b833cb1eafe2a1c67c4c9; no deployment of the merged version-2 helper or corresponding live version-2 restore evidence was observed. The historical encrypted backup/evidence pairs recorded above must not be treated as proof of version-2 source-to-restore data equivalence.

The production API remains on its maintenance configuration, and the staged Railway patch remains untouched. No production migration DDL, API release cutover, secret change, backup deletion, volume change, or Railway plan upgrade was performed by the PR #128 merge.

### Decision

Treat the version-2 verifier as implemented in repository code, pending post-merge CI confirmation and a controlled, explicitly approved production recovery exercise. Keep migration apply mode disabled until the external legacy-consumer attestation, fresh digest-bound preflight, verified key custody, independent restore review, maintenance window, and operational approval are all documented.


## 16. Historical backup evidence reconciliation note (11 December 2026)

A read-only backup audit recorded on 10 December 2026 reported one encrypted backup object without a matching evidence sidecar:

`paca-prototype/postgres-20261208T064518Z.pacaenc`

This is a historical observation from that audit run. At that time the bucket inventory had not been re-read; the later 11 December read-only bucket audit and fresh verified backup are recorded in the current snapshot above. Preserve the object. Do not delete it, infer that it is valid, or treat it as a verified recovery point. Before any remediation, re-list the current bucket and object versions, determine whether a matching evidence object exists under another version/key, and authenticate/decrypt/restore the backup in isolation. Record the result separately. The backup helper's audit mode is read-only and does not delete orphan objects.


## Historical operational revalidation — 11 December 2026 (superseded)

This is a time-specific snapshot from before PR #158 and PR #165 were merged. It is retained for audit history only. Its main SHA, PR-open status, workflow run IDs and staged source references are superseded by the current verification snapshot at the top of this document.

### GitHub validation and governance

- Current `main` is `1bd935d8e7f50175035b3a6e271d29bf467b8f97`. All five push workflows on that exact SHA completed successfully: production-service, prototype/hardening, LangGraph adapter, compiler regression, and security/supply-chain.
- The previous documentation PR #158 revision `10c9ececb50a63beaf3d4ddfab0ee5d0efeead5b` completed all five PR workflows successfully. The later correction commit in this PR is subject to its own CI; consult the PR for the exact current head and checks.
- At this historical snapshot, PR #158 was still open and unmerged, with no submitted reviews. It was later merged on 11 December 2026 as `a803372dadf563c6b2e1a26e9d29d6c31f5a0eed`; the earlier green CI evidence does not substitute for independent review.
- The `main` branch object still reports `protected: false`; its protection metadata reports `enabled: false`, required-status-check enforcement `off`, and no required contexts/checks. Thus successful workflows are not currently enforced as merge requirements. Configure a repository ruleset or branch protection requiring the named workflows and independent review before relying on GitHub as a merge gate.

### Railway production revalidation

- The exact `paca-plus-plus-prototype` production environment reports four services online, zero recent deployment failures, and zero warning/critical alerts: API, OPA, PostgreSQL and the one-shot runner. Service-online status is not proof that protected API traffic is enabled or that authorization works end to end.
- The live API remains on `python -m paca_service.maintenance`. It is intentionally not serving normal protected API operations. Do not interpret its successful Railway health status as gateway readiness.
- The live OPA remains on the separate `railway-opa` deployment, commit `4565c8b62e745703076cd2dee8b7ae6f98c3b1fa`, with private endpoint `opa` and no public domain. The candidate OPA 1.23.2 image and the API policy-revision setting remain staged, not live.
- The staged patch `6367146b-1492-4438-bb30-4c919892c18d` remains `STAGED`, with 16 non-destructive field changes across API, OPA and runner. Its runner command remains `/opt/paca-venv/bin/python /app/railway_prototype_backup.py`; accepting this config would configure a one-shot backup/audit utility, but deployment success alone would not prove a backup or isolated restore. Do not treat the patch as a completed deployment or alter the runner command as part of an API/OPA cutover.
- The staged OPA command listens on port 8080 to match the existing API private URL. The Dockerfile's default port 8181 is overridden by the staged command; this is an intentional port override, not evidence of a port mismatch. The image still lacks OPA server-side authentication/authorization and the separate remote-auth policy.
- A fresh Railway native PostgreSQL backup listing returned zero backups and zero schedules. This does not enumerate the application-managed object-storage bucket and does not invalidate historical encrypted backup evidence; it means no Railway-native volume recovery point is currently evidenced by that listing.

### OPA trust-boundary requirement

The OPA official security guidance states that API authentication and authorization are off by default and recommends TLS, client authentication and a default-deny `system.authz` policy when OPA is used as a service: [OPA Security documentation](https://www.openpolicyagent.org/docs/security). The current candidate remains restricted to the trusted same-project/same-environment private network. Before connecting untrusted workloads, exposing OPA beyond that boundary, or claiming a hardened remote OPA service, implement and test server-side authentication, TLS identity validation and default-deny API authorization. A client-supplied bearer header alone does not authenticate the OPA server or protect OPA's management endpoints.

### Decision

CI is green on the current `main` SHA and was green on the inspected documentation PR head. GitHub merge enforcement is disabled, and Railway production remains in maintenance/staged state. Keep the API in maintenance mode and leave the 16-change Railway patch untouched. Do not run production DDL, accept the staged patch, change credentials, alter backups or volumes, or enable protected traffic until the matched API/OPA release, OPA trust controls, current backup/restore evidence, fresh migration preflight and external legacy-consumer attestation have all been reviewed and approved.

## Historical correction to an earlier 11 December snapshot

This correction is retained as a historical record. It is superseded by the current verification snapshot at the top of this document. The earlier read-only refresh observed `main` at `1bd935d8e7f50175035b3a6e271d29bf467b8f97`. The production runner's live and staged start command is `/opt/paca-venv/bin/python /app/railway_prototype_backup.py`, not `/bin/true`; its staged source pin is `91984d558ec544867232aef251bed18e3ba26c2b`. The API and OPA remain staged/live as separate states, and the API remains in maintenance mode. The staged configuration was not accepted. This correction supersedes contradictory runner-command and main-SHA claims in earlier dated notes; those notes remain historical records, not current state.

The PostgreSQL volume is 500 MB with approximately 111.94 MB used at the refresh. Railway-native volume backup listing is empty and PITR is disabled. The object bucket `paca-prod-backups` was preserved; bucket existence alone does not prove object integrity or restoreability. No backup was created/deleted, no object was deleted, and no database migration was run.
