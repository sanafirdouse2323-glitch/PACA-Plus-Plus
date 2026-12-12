# PACA++ Railway prototype runbook

This runbook is for the Railway prototype project only. It does not turn the
prototype into a production deployment and it never replaces the separate
database administrator, identity-provider, or incident-response controls.

## Current services

The backend Railway project `paca-plus-plus-prototype` has four services:

| Service | Live state | Current boundary |
|---|---|---|
| `paca-api` | Online, maintenance mode | `python -m paca_service.maintenance`; normal protected-action routes return 503. |
| `paca-opa` | Online, OPA 1.21.3 | Private endpoint `opa`, no public domain; deployed from `railway-opa`. |
| `Postgres` | Online, PostgreSQL 18.7 | Standalone 500 MB volume; no Railway volume backups/schedules; PITR disabled. |
| `paca-migration-runner` | One-shot utility | Backup/audit helper; restart policy `NEVER`; not a continuous worker or scheduled job. |

The separate public `PACA-Plus-Plus-Demo` website belongs to another Railway project and is not part of this backend request path.

### Current staged candidate — 11 December 2026
**Recheck — 12 December 2026:** Railway still reports all four backend services online with zero recent failures or active warnings, but the API remains in maintenance mode and OPA remains 1.21.3. The API deployment is `c60146c1-1f09-4f8f-9dc6-0b2707247d34`, OPA deployment is `b3651328-14e2-452b-9d2b-1937583ba47b`, and runner deployment is `9d808639-512c-4cca-b62e-7e7a8dd97c16`. The 16-change patch remains staged. The latest database read-only audit shows PostgreSQL 18.7, 112.03 MB of 500 MB volume used, one `railway-audit` connection, 99.95% cache hit rate, no blocked queries/deadlocks, and no invalid/unused indexes reported. `pg_stat_statements` is not installed, so query-level performance diagnosis remains limited.


Patch `6367146b-1492-4438-bb30-4c919892c18d` is still `STAGED`, 16 field changes, non-destructive according to Railway's patch metadata. The source pins for API, OPA and runner have been corrected to exact current repository `main` commit `f7278e916134e541fb2ec89ff209fa4c9e7bbcab`. This updates source references only; it does not deploy.

- API remains explicitly in maintenance mode. The staged expected policy revision is intended to match `production_service/opa/data.json`: `sha256:2c2a091a5826671d36938e7c800d1aa84bd3491316fe23e0103cb328d763062d`.
- OPA's staged Dockerfile is `production_service/opa/Dockerfile`, which copies the nested `data.json` and policy bundle, pins the static OPA 1.23.2 binary by SHA-256, and uses `/opa` as ENTRYPOINT. The staged Railway start command explicitly invokes `/opa run --server --addr=0.0.0.0:8080 --log-format=json /bundle`; Railway documents that a Dockerfile/image start command overrides the image ENTRYPOINT in exec form. Port 8080 is intended to match the API's private OPA URL. This command/config still requires a deployed smoke test before cutover.
- OPA has no server-side token authentication or `system.authz` API authorization in this candidate. Keep it private and restricted to trusted services in this same project/environment. Do not expose it publicly or connect untrusted services.
- Runner keeps `/opt/paca-venv/bin/python /app/railway_prototype_backup.py` and restart policy `NEVER`. It is not scheduled. Railway variable readback currently returns names only and withholds values, so the present values of `PACA_BACKUP_AUDIT_ONLY`, `PACA_PREUPGRADE_PRIVILEGE_AUDIT_ONLY`, `PACA_DATABASE_AUDIT_ONLY`, `PACA_BACKUP_ESCROW_ONLY` and `PACA_MIGRATION_MODE` cannot be independently confirmed here. The latest runner log contains the read-only pre-upgrade privilege inventory and then stops; that proves this invocation reached the inventory path, not that a later invocation will use the S3 backup-audit path. In `railway_prototype_backup.py`, `PACA_PREUPGRADE_PRIVILEGE_AUDIT_ONLY` is evaluated first and returns before the database-audit, escrow or S3 backup-audit modes; `PACA_BACKUP_AUDIT_ONLY` is evaluated only after those earlier modes. Do not describe the next manual invocation as configured for S3 audit until the actual values and precedence are checked in Railway. The backup helper does not read `PACA_MIGRATION_MODE`; that variable is dormant while this command is active. It is consumed only when the separate `railway_prototype_migrate.py` command is explicitly selected.
- The live services remain on different revisions: API `0c5405e1745d12f9d7f916a5624a2d5ea2d42686`, OPA `4565c8b62e745703076cd2dee8b7ae6f98c3b1fa`, runner `1bd935d8e7f50175035b3a6e271d29bf467b8f97`. This is not a matched release.

The staged candidate is not accepted. Do not deploy it as a cutover until recovery evidence, migration prerequisites, OPA trust-boundary review, exact policy-revision smoke tests, and the matched API/OPA release/rollback plan are complete.

## Authenticated OPA runtime — deployment prerequisites (12 December 2026)

PR #167's authenticated runtime is a separate image: `production_service/opa/Dockerfile.railway-authenticated`. It must not be combined with the standard `production_service/opa/Dockerfile` or a direct `/opa run` start command. The current 16-change Railway patch still uses the standard image and has no authenticated OPA entrypoint.

The authenticated OPA service requires all of these service variables, sourced from a real identity provider and certificate authority:
- `PACA_OPA_AUTH_CONFIG_JSON`: exact issuer, OPA audience/resource URI, client ID, `opa.decide` scope and the provider's public RSA/RS256 signing JWKS.
- `PACA_OPA_TLS_CERT_PEM_B64`: base64-encoded server certificate with DNS SAN `opa.railway.internal`.
- `PACA_OPA_TLS_KEY_PEM_B64`: matching private key, injected securely and never committed or logged.

The API requires a matching HTTPS client configuration:
- `PACA_OPA_URL=https://opa.railway.internal:8080`
- `PACA_OPA_TLS_CA_PEM`: the public CA certificate that validates the OPA certificate and hostname.
- `PACA_OPA_OAUTH_TOKEN_URL`, `PACA_OPA_OAUTH_CLIENT_ID`, `PACA_OPA_OAUTH_CLIENT_SECRET`, `PACA_OPA_OAUTH_SCOPE=opa.decide`, and `PACA_OPA_OAUTH_RESOURCE`.

The API OAuth client ID must match OPA's configured client ID; the OAuth resource must exactly match OPA's expected audience; the token endpoint must issue an RS256 JWT access token with the required issuer, audience, client identity, subject, scope, issued-at and expiry claims. The certificate and CA must form a valid chain for the private service hostname. Provision and review these values in the actual IdP/CA first. Existing end-user `PACA_JWT_*` settings are not sufficient proof that a machine-to-machine client exists.

At the 12 December inspection the live API variable inventory contained only the existing `PACA_OPA_URL`, decision path and timeout settings; it did not contain the new OAuth client settings or `PACA_OPA_TLS_CA_PEM`. The live OPA service had no authenticated-runtime variables. Railway returned variable names only, so no secret values were read. Do not add placeholders, use a self-signed untrusted certificate, or apply the staged standard-image patch as though it were authenticated. Keep the API in maintenance mode and OPA private until the real identity inputs are provisioned, the matched image/start-command/service variables are reviewed together, and the policy-revision/authenticated-decision smoke tests pass.

## Migration-consumer attestation — not inferred from an empty session list
Use the blank [migration consumer and stored-routine review template](MIGRATION_CONSUMER_REVIEW_TEMPLATE.md) to record the exact preflight digest, deployed/offline consumer inventory, all five routine definitions and return shapes, dependencies, object preservation checks, and independent owner sign-offs. The template must remain `NOT ATTESTED` until those reviews are completed; it is not permission to set the runner flags by itself.


The latest database audit saw only the audit connection at that instant. That is not the same as proving all database consumers are known. The migration's `PACA_MIGRATION_LEGACY_CONSUMERS_REVIEWED=true` and `PACA_MIGRATION_STORED_ROUTINES_REVIEWED=true` settings are human attestations. Do not set either until the exact live routine definitions, return types, owners, ACLs, dependencies and source references have been reviewed, and every deployed/offline job, external integration and operator script has been checked for old relation names. The PR #168 inventory helper improves the preflight but its new code has not yet been run against Railway. The 11 December digest predates that code and is not reusable. No apply digest or operator acknowledgement is currently authorized.

### Historical dedicated-branch OPA layout

The former `railway-opa` and `codex/paca-plus-plus-opa-ai-security` branches used a root-level `Dockerfile`, `data.json` and `policies/` bundle. Do not merge those dedicated branches into `main`; they are historical deployment sources, not the source for the current staged candidate. Their root-level policy files are not used by the current nested Dockerfile at `production_service/opa/Dockerfile`. The current candidate builds the bundle from `production_service/opa/data.json` and `production_service/opa/policies/` on the exact reviewed `main` commit.

## Observed Railway state and staged candidate — 11 December 2026

This is the current read-only operational snapshot. It supersedes earlier dated state claims in this runbook.

- API deployment `c60146c1-1f09-4f8f-9dc6-0b2707247d34`, source `0c5405e1745d12f9d7f916a5624a2d5ea2d42686`, remains in maintenance mode. Only `GET/HEAD /readyz` is designed to return 200; other routes/methods return 503. Do not call this an operational authorization gateway.
- OPA deployment `b3651328-14e2-452b-9d2b-1937583ba47b`, source `railway-opa@4565c8b62e745703076cd2dee8b7ae6f98c3b1fa`, runs OPA 1.21.3 on private endpoint `opa` with no public domain.
- Latest runner deployment `9d808639-512c-4cca-b62e-7e7a8dd97c16` completed a read-only preflight; the preceding backup deployment `852a25ac-b71e-4d32-b81f-2efef42e8b8a` emitted `PACA_PROTOTYPE_BACKUP_RESTORE_PASS`. The runner is one-shot, not a worker or schedule.
- PostgreSQL 18.7 has one active audit connection, 99.95% cache hit rate, approximately 9.03 MB database size, and approximately 111.94 MB of 500 MB volume used. Railway reports no native backups or schedules; PITR is disabled.
- The `paca-prod-backups` object inventory was inspected through the runner's read-only audit. Before the latest backup it contained four backup/evidence pairs and one orphan object. Three older pairs were only object-inventory verified; one passed full snapshot-consistent logical-data verification. The bucket-wide audit was incomplete. A new encrypted backup and isolated restore passed at 14:26Z; all old objects, including the orphan, were retained.
- Patch `6367146b-1492-4438-bb30-4c919892c18d` remains staged, non-destructive, 16 changes. All three staged source pins now target `f7278e916134e541fb2ec89ff209fa4c9e7bbcab`. It has not been accepted or deployed.
- Manual Railway volume backup and schedule controls are Pro features. Do not upgrade the plan. The existing encrypted S3 helper created a fresh verified backup/restore without a plan change. Secret values and mode-variable values remain withheld. The next runner mode is not asserted; inspect the non-secret mode flags in Railway before any manual invocation.
- No API/OPA deployment, production DDL, schema migration, backup deletion, volume change, credential rotation or plan change was performed. The one-shot runner was redeployed for read-only audit/preflight and one encrypted backup/restore; the start command was restored afterward.

A fresh encrypted backup and isolated restore have passed, and a final read-only preflight has emitted digest `7efd1935e416c3e919fcfb1c437a9614e70eb98b4e59bd34b95187c71095277f`. The bucket-wide audit remains incomplete because three older pairs lack full data-integrity fingerprints and one orphan object has no evidence sidecar. Preserve them. The five database routines referencing old AI application/review names and all offline/external consumers still require review. Keep the API in maintenance mode until those dependencies are attested, the incomplete bucket history is dispositioned, and a matched API/OPA release passes smoke tests.

### Live recovery evidence — 11 December 2026

The one-shot runner created and verified this fresh backup after the earlier read-only bucket audit:

- Deployment: `852a25ac-b71e-4d32-b81f-2efef42e8b8a`.
- Backup object: `paca-prototype/postgres-20261211T142651Z-9037ce045856449781896b5796c873f1.pacaenc`.
- Evidence sidecar: `paca-prototype/postgres-20261211T142651Z-9037ce045856449781896b5796c873f1.pacaenc.evidence.pacaenc`.
- Encrypted SHA-256: `a0c1ac3212afb7b712adab3e41896410e1aba08313955076929d57d872350b51`.
- Plaintext archive SHA-256: `6f77f8a6f991418c14d0ec6feb066f909874659b6c45c69621183e0657547cff`.
- Evidence SHA-256: `809671c335d6d18cae557a919ca9315fbe6b8d70ea7c6c39cd25fe66e0bf7ecf`.
- Event: `PACA_PROTOTYPE_BACKUP_RESTORE_PASS`; download/decryption and isolated restore succeeded; both `postgres` and `railway` databases reported `data_integrity_verified=true` at `snapshot_consistent_logical_data`.

The pre-backup bucket audit found four pairs and one orphan. Three older pairs had only object-inventory verification and one passed full data-integrity verification. The orphan and older backups remain untouched. A bucket-wide audit after the new backup has not been run; do not call the bucket fully clean or fully verified.

The final read-only migration preflight ran after the new backup and emitted `PACA_MIGRATION_PREFLIGHT_PASS` with digest `7efd1935e416c3e919fcfb1c437a9614e70eb98b4e59bd34b95187c71095277f` and migration-bundle digest `ab3593d7ea02b1210e122380abf98896a046543cf2eeb0401063d617cdebe470`. It reported zero active sessions, zero runtime memberships, least-privilege runtime role, and zero rows in the seven reported legacy/operational tables. It also identified the live UUID-keyed legacy risk tables and five stored routines. The pre-upgrade SQL log explicitly listed these five routines and their identity arguments: `paca_guard_ai_application_update()`; `paca_lock_ai_application_for_execution(p_tenant_id text, p_application_id uuid)`; `paca_register_ai_application(p_tenant_id text, p_actor_subject text, p_application_id uuid, p_workload_subject text, p_name text, p_owner_subject text, p_department_id text, p_provider text, p_model text, p_purpose text, p_environment text, p_data_scopes jsonb)`; `paca_reject_ai_application_review_mutation()`; and `paca_review_ai_application(p_tenant_id text, p_reviewer_subject text, p_application_id uuid, p_new_status text, p_rationale text, p_conditions jsonb)`. The inventory exposes names, input identities, owners, `SECURITY DEFINER` and source-text references, but not full `pg_get_functiondef` text or `pg_get_function_result` return types. Retrieve those exact definitions/return types and map callers/dependencies before migration; do not infer the missing parts. The preflight also detected the legacy risk relations in the migration inventory; preserve their UUID-keyed data and constraints until the exact schema/dependency review is complete. Zero row counts do not prove that stored routines or offline clients are unused. All external/offline consumers require review before any apply-mode attestation. No DDL was executed.

The runner's start command is restored to the backup helper. Mode-variable names are present, but current values are withheld by the connected Railway integration; do not assume which read-only mode the next invocation will select. The migration helper's apply acknowledgement variables are not set. The backup helper ignores `PACA_MIGRATION_MODE`.

The 11 December preflight digest must not be treated as a standing approval. The migration bundle consists of 14 exact files (helper, runner Dockerfile, inventory SQL, two bootstrap scripts and nine migrations). Their Git blob SHAs were compared between the runner's deployed source `1bd935d8e7f50175035b3a6e271d29bf467b8f97` and staged source `f7278e916134e541fb2ec89ff209fa4c9e7bbcab`; all 14 files are byte-identical across those revisions. Therefore, the source-commit change alone does not alter the migration-bundle manifest. The database inventory component is separate and can change; apply mode recomputes it and must stop before DDL if the supplied preflight digest no longer matches. No apply acknowledgement or operational approval exists.

## OPA bundle and API revision must match

The API and OPA are deployed as separate Railway services. The API checks the policy revision returned by OPA against `PACA_EXPECTED_POLICY_REVISION`. For each release, run `python paca_deploy.py policy-check` from the exact candidate `production_service/` tree and record the digest. Build the OPA bundle from `production_service/opa/data.json` and `production_service/opa/policies/` in that same commit. Stage the API source, OPA source/Dockerfile/start command and expected-revision value together; never update the API or its expected-revision value independently. Verify OPA returns the exact digest with a synthetic decision before treating the pair as compatible.

For the current staged candidate, the exact-main CI policy job verified `sha256:2c2a091a5826671d36938e7c800d1aa84bd3491316fe23e0103cb328d763062d`. The candidate keeps OPA on the private `opa` endpoint at port 8080, with the explicit `/opa` executable path. This image does not enable OPA server-side token authentication; its trust model is limited to trusted services in the same Railway project/environment. Do not expose it publicly or connect untrusted services. The API remains in maintenance mode until the separately gated database migration and recovery requirements have passed. After a controlled cutover, verify the OPA decision/revision, API `/readyz`, and documented synthetic authorization/execution checks. Keep a known-good, mutually compatible API/OPA pair for rollback; do not roll back only one side.

## Controlled existing-volume migration using the one-shot runner

The helper `production_service/scripts/railway_prototype_migrate.py` is packaged in the runner image. Its default mode is `preflight`; it performs only read-only identity, catalogue inventory, and legacy row-count queries. It captures exact counts for `incidents`, `policy_assignments`, and `policy_versions`, and uses live column shapes to detect the old AI application/review registry and old risk register/history tables. It snapshots and hashes the exact migration helper, runner Dockerfile (with its PostgreSQL 18.7-bookworm base pinned by a multi-platform digest), privilege-inventory SQL, bootstrap scripts and all nine migration SQL files before the inventory query; the same snapshotted SQL and bootstrap bytes are executed during apply, and the manifest is included in the reviewed preflight digest. The expected archives are `ai_applications_legacy`, `ai_application_reviews_legacy`, `ai_risks_legacy`, and `ai_risk_history_legacy`. For every existing or soon-to-be-renamed archive, the exact source row count is captured before DDL and included in the digest. Archive-name collisions, mismatched risk/history shapes and unrecognized table shapes fail closed for manual review. It does not execute any DDL unless `PACA_MIGRATION_MODE=apply` is explicitly set.

Use this procedure only after a new encrypted backup and authenticated recovery-evidence sidecar have been verified by a successful isolated restore. Retain older backups; do not delete an orphaned or unverified historical object to make the inventory look clean.

1. Keep OPA on its currently working deployment and do not apply the separate staged API/OPA release patch as part of this migration. After this workflow is merged and CI passes on the updated base, build the API image from that exact approved commit, set its start command temporarily to `python -m paca_service.maintenance`, and redeploy it. The listener permits only `GET`/`HEAD /readyz` (HTTP 200); every other path, method or malformed request returns HTTP 503, and `HEAD` responses have no body. Verify both behaviors through the API domain. The maintenance process itself does not connect to PostgreSQL. Stop every other service, worker, scheduled job and external client using `paca_runtime`; the migration preflight also rejects any remaining `paca_runtime` database session.
2. Temporarily change the runner start command to `/opt/paca-venv/bin/python /app/railway_prototype_migrate.py`, set `PACA_MIGRATION_MODE=preflight`, and redeploy it. The helper uses the trusted administrator `DATABASE_URL` plus `DB_CA_PEM`; each `psql` process is forced to `sslmode=verify-full` and never receives a database URL or password in its command arguments. The preflight requires a direct PostgreSQL superuser session, verifies restricted `paca_runtime` attributes and memberships, rejects any remaining runtime session, and prints a digest-bound inventory of table/column/routine grants, owners, RLS policies, constraints, non-internal triggers, sequence ownership/default dependencies, view dependencies, catalogue dependency edges and routine source-name references for the legacy relations. Its shape-gated row-count report includes operational tables and any existing or soon-to-be-renamed legacy AI registry tables.
3. Review every PUBLIC and `paca_runtime` table/column/sequence/routine grant, schema ACL, relation/routine owner, membership, RLS policy, constraint, trigger, inbound/outbound dependency edge, sequence default dependency, view/materialized-view dependency and stored-routine source reference to legacy table or sequence names. Search every deployed API/worker source revision, service configuration, scheduled task, integration script and operator job for direct SQL use of all relations that may be renamed or quarantined: `ai_applications`, `ai_application_reviews`, `ai_applications_legacy`, `ai_application_reviews_legacy`, `ai_risks`, `ai_risk_history`, `ai_risks_legacy`, `ai_risk_history_legacy`, `incidents`, `policy_assignments`, and `policy_versions`. Inspect active database sessions by role and application name; an unset application name is unresolved, not proof of an unrelated client. The database catalogue cannot enumerate external application source or prove that an offline client will never reconnect. The required `PACA_MIGRATION_LEGACY_CONSUMERS_REVIEWED=true` setting is a human operator attestation after this separate review, not an automated result or proof generated by preflight. Do not set it while any consumer or dependency is unknown. The quarantine preserves the legacy table names and rows, removes PUBLIC/runtime table and column privileges, and revokes privileges on sequences that are either owned by a legacy relation or referenced by a legacy column default. It transfers those legacy relations and sequences to the migration administrator. A sequence also owned by or referenced from a non-legacy relation causes the grants migration to fail transactionally for operator review; it is not silently reassigned or revoked. The same quarantine applies to `ai_applications_legacy`, `ai_application_reviews_legacy`, `ai_risks_legacy`, and `ai_risk_history_legacy`. The risk-history foreign key must remain attached to `ai_risks_legacy`; the migration preserves both legacy tables and their RLS policies rather than converting or deleting legacy risk rows. If any consumer, dependency or owner is unknown, stop and resolve it before applying.
Before treating step 3's routine review as complete, inspect the exact live definitions and return types of every affected stored routine. The digest-bound privilege inventory records routine names, identity arguments, owners, `SECURITY DEFINER`, ACL entries and source-text references; it does **not** include the full `pg_get_functiondef` text or `pg_get_function_result`. That inventory alone therefore cannot prove that a live routine can be replaced safely. In particular, the current `schema.sql` renames the old `ai_applications` relation, creates the new active relation, then uses `CREATE OR REPLACE FUNCTION` for `paca_register_ai_application` and `paca_review_ai_application`, each returning `SETOF public.ai_applications`. If a live routine with the same input signature returns the old table's composite type, PostgreSQL may reject the replacement; if its input signature differs, an old overload may remain. This is a **potential compatibility failure, not a confirmed live failure**: retrieve the exact live OIDs, identity arguments, return types, definitions, owners, grants, triggers and dependencies before setting the human consumer-review acknowledgement.

The current backup/restore/upgrade CI fixture starts from `PACA_UPGRADE_BASE_SHA=ced137c7e27e7dfef26843a61e2459c01ecc8cf2`; that historical base schema contains none of the five routines identified by the production inventory. It therefore does not reproduce those live routine definitions or prove their replacement/quarantine behavior. Once the exact live shapes are known, add a synthetic upgrade fixture for those definitions and verify the intended replacement or preservation path before any production apply.

4. Only after the fresh backup/restore check, inventory review and maintenance checks are complete, set all of these on the runner: `PACA_MIGRATION_MODE=apply`, `PACA_MIGRATION_BACKUP_VERIFIED=true`, `PACA_MIGRATION_MAINTENANCE_CONFIRMED=true`, `PACA_MIGRATION_LEGACY_CONSUMERS_REVIEWED=true`, `PACA_MIGRATION_APPLY_CONFIRMATION=APPLY_PACA_SCHEMA_MIGRATIONS`, and `PACA_MIGRATION_PREFLIGHT_SHA256` to the exact 64-character `preflight_sha256` value printed by the reviewed preflight (not the separate informational `migration_bundle_sha256`). The helper recomputes both the database inventory and the exact migration-bundle manifest, and stops before DDL if either differs; when they match, it executes the exact bundle bytes represented by that manifest. These are deliberate gates, not values to leave enabled by default.
5. Run the one-shot migration. It bootstraps the restricted runtime role as the database administrator, applies the nine SQL files in the order below, provisions the configured tenant-context HMAC key, then verifies every required table exists, every tenant table has RLS enabled, the configured HMAC key is the only enabled key, each legacy registry/risk archive expected from preflight exists with its exact preflight row count, the three operational legacy relations retain exact counts, and the three operational relations plus every registry/risk archive present after migration have no effective PUBLIC/`paca_runtime` table or column privileges or privileges on owned/default-referenced sequences. The counts are bound into the preflight digest and compared again after migration. A new runtime-role connection must also remain least-privileged and unable to access `paca_private` or the key table.
6. If any step fails, leave the API in maintenance mode. Do not start the API against a partially upgraded schema. Preserve the failed run logs and use the verified backup/recovery procedure to plan repair or restore. After the helper emits `PACA_SCHEMA_MIGRATION_PASS`, verify the required-table/RLS/key/role report, restore the API's normal Uvicorn start command, deploy a matched API/OPA release whose policy revision is identical, and verify `/readyz` plus the synthetic authorization/execution smoke tests.
7. Restore the runner's normal backup/audit start command, `/opt/paca-venv/bin/python /app/railway_prototype_backup.py`, and its normal backup-audit mode. Clear the migration apply/confirmation variables after the operation; never leave `PACA_MIGRATION_MODE=apply` configured for future redeploys.

The runner's `000-runtime-role.sh` and `003-tenant-context-key.sh` bootstrap scripts read credentials through the psql process environment (`\\getenv`), rather than putting the runtime password or HMAC material in process arguments or shell-expanded SQL. The migration helper's subprocess environment is allow-listed and excludes AWS, backup-encryption, escrow and unrelated application secrets.

The nine migration files and their order are defined in `MIGRATIONS` in the helper and match the Compose mounts: `schema.sql`, `security_monitoring.sql`, `incident_management.sql`, `enterprise_policy.sql`, `policy_inheritance.sql`, `risk_mitigation.sql`, `tenant_directory.sql`, `evidence_vault.sql`, then `runtime_grants.sql`. The helper stops on the first SQL failure; already committed earlier migration files are idempotent, but the API must remain offline until the entire sequence and postflight pass. The preflight digest covers grants, owners, RLS policies, constraints, triggers, owned and default-referenced sequences, view dependencies, current sessions, exact operational legacy row counts, registry table shape, exact counts for legacy registry rows that will be archived, and a SHA-256 manifest of the migration helper, runner Dockerfile, inventory SQL, bootstrap scripts and all nine migration SQL files. The AI review-registry upgrade also preserves a legacy `ai_application_reviews.review_id` sequence: if the canonical sequence name is attached to the archived table's default, `schema.sql` renames that sequence to `ai_application_reviews_legacy_review_id_seq` before creating the new active `BIGSERIAL` sequence. Its OID and legacy default binding are retained. Shared default/ownership dependencies and ambiguous sequence-name collisions abort the schema transaction; they are not silently renamed or reassigned. The backup/restore/upgrade CI fixture covers this standalone-sequence shape and verifies rollback when a second table consumes the sequence. This is synthetic CI evidence, not a live Railway migration. Any change between reviewed preflight and apply stops execution before DDL and requires a fresh review.

## Safe bootstrap order

1. Create a development OIDC tenant (Auth0 or a development Keycloak realm)
   and configure RS256 access tokens with the claims described in
   [`IDENTITY_PROVIDER.md`](../IDENTITY_PROVIDER.md). Use synthetic users and
   synthetic tenant/resource identifiers only.
2. Obtain the provider's exact HTTPS issuer, audience, and JWKS URL from its
   discovery document. Do not derive or guess these values.
3. Obtain the Railway PostgreSQL administrator connection details and the
   provider CA certificate. Keep the DSN and certificate out of GitHub, chat,
   logs, and command history.
4. Take a verified PostgreSQL backup. Stop `paca-api` and every other
   service or worker using the `paca_runtime` database credentials. Keep them
   stopped throughout role bootstrap, all nine SQL migrations and HMAC-key provisioning.
   From a trusted migration host, run
   `production_service/db-init/000-runtime-role.sh` as the database
   administrator before any of the nine SQL migration files. Set `PACA_RUNTIME_PASSWORD` to the
   exact password currently configured in the API's `PACA_DATABASE_URL`;
   do not rotate it unless the API secret is coordinated before restart. The
   bootstrap resets the role's elevated attributes, removes its direct role
   memberships, and removes database-level `CREATE` from `paca_runtime`
   and `PUBLIC`. Verify the restricted role state before continuing.
   Then apply, as the same trusted database administrator identity throughout, `paca_service/schema.sql`,
   `paca_service/security_monitoring.sql`,
   `paca_service/incident_management.sql`,
   `paca_service/enterprise_policy.sql`, then
   `paca_service/policy_inheritance.sql`, then
   `paca_service/risk_mitigation.sql`, then
   `paca_service/tenant_directory.sql`, then
   `paca_service/evidence_vault.sql`, and finally
   `paca_service/runtime_grants.sql`. The schema, monitoring, incident,
   enterprise-policy, policy-inheritance and risk-mitigation migrations create tenant-scoped
   application/risk/alert/
   incident/policy objects and restore trusted ownership; the grants migration
   restores only the reviewed runtime capabilities. If role
   bootstrap, any migration or key provisioning fails, leave runtime
   services stopped until repaired. These migrations include tenant-isolated
   AI application inventory, append-only reviewer/risk/alert history, and a
   manually evaluated repeated-authorization-denial alert rule. Provision the
   tenant-context HMAC key that matches the API's
   `PACA_TENANT_CONTEXT_HMAC_KEY` and key ID. Never run these files as
   `paca_runtime` and never put administrator credentials in the API service.
5. Configure `paca-api` with:
   - `PACA_DATABASE_URL` using the restricted runtime role and
     `sslmode=verify-full`;
   - `PACA_JWT_ISSUER`, `PACA_JWT_AUDIENCE`, and `PACA_JWT_JWKS_URL` from the
     verified discovery document;
   - the already-generated OPA URL, policy revision, tenant-context key, and
     short permit/execution TTL settings;
   - `PACA_ENFORCE_AI_APPLICATION_REGISTRY=false` during workload onboarding;
   - `PACA_ENFORCE_ENTERPRISE_POLICY=false` until application policies have
     been tested, independently reviewed and activated.
6. Provision one non-sensitive protected resource with
   `paca_provision.py resources` using the trusted tenant and subject claims.
7. Register every synthetic AI workload through `POST /v1/applications`.
   Registration starts as `pending`. The workload subject must match the
   verified access-token `workload_id` claim, or `sub` when that claim is
   absent. Have a different `admin` or `security` reviewer approve it through
   `POST /v1/applications/{application_id}/reviews`; a registrant or declared
   owner cannot approve their own application. Verify the inventory and
   append-only review history.
8. Only after every workload expected to perform protected operations is
   registered and approved, set `PACA_ENFORCE_AI_APPLICATION_REGISTRY=true`
   and deploy. Run the authorization scenario with short-lived synthetic
   access tokens: approved owner workload, pending/unregistered workload,
   same-tenant non-owner, and different-tenant caller. Verify allow/deny,
   tenant isolation, execution persistence, permit revocation after suspension
   or revocation, and audit events.
9. Before enabling mandatory enterprise-policy enforcement, create a policy
   for every registered workload that must remain able to perform protected
   operations. Use `POST /v1/policies`, run allow/redact/block test cases,
   obtain independent approval, and activate the reviewed version for each
   such workload. Only then set `PACA_ENFORCE_ENTERPRISE_POLICY=true` and
   deploy. The flag denies every approved registered workload that has no
   active policy; there is no per-workload opt-out while the global flag is
   enabled. Verify stale-permit rejection after policy changes, input/output
   redaction and blocking, and safe audit metadata using synthetic data.

The API must not be redeployed as “ready” before steps 4 and 5 are complete.
The registry API must not be deployed against a database until its schema and
runtime grants have been applied. Never enable registry enforcement until
intended workloads are onboarded and independently approved. An online
Railway container without a schema and verified OIDC configuration is not an
end-to-end PACA deployment.

## Review, suspension and revocation during execution

The registry review procedure serializes workload status changes with linked
authorization executions. If a linked `authz_executions` row is still
`executing`, both suspension and revocation are rejected by the database
review function with SQLSTATE `55006`. `PostgresStore` maps this condition to
`active_execution_in_progress`; the review endpoint returns HTTP `409` with
`detail.code = invalid_application_transition` and
`detail.reason = active_execution_in_progress`. The failed transaction does
not apply the requested status transition or append a review decision.

The reviewer should retry the status change only after the linked execution
has reached a terminal database state (`succeeded`, `failed`, or
`unknown`). An `unknown` execution outcome is not evidence that an external
effect did not occur. After terminal finalization, suspension or terminal
revocation can proceed; revocation prevents future permits and execution
claims. It does **not** cancel, undo, or reliably interrupt an external effect
that has already been dispatched. Cancellation or compensation requires
explicit support and separate guarantees from the relevant effect adapter.

## Railway private OPA trust boundary

For this Railway prototype profile, the API calls OPA only through
`http://opa.railway.internal:8080`. Keep the OPA service's private endpoint
named `opa` and do not attach a public `*.up.railway.app` domain to it.
Railway private networking encrypts same-environment service traffic over
WireGuard and isolates the network by project and environment.

This is an infrastructure-bound trust decision, not per-service application
authentication: any service admitted to this same project environment may be
able to reach the private OPA endpoint. Keep only trusted services in this
environment, review service additions and deployment permissions, and do not
connect untrusted workloads to this private network. If OPA must be reachable
from outside this private trust boundary, use a separate HTTPS deployment with
OPA token authentication and a default-deny `system.authz` policy; do not
expand this HTTP hostname allowlist or expose the current unauthenticated OPA
listener publicly.

The API service must define `PORT=8000`, matching its Uvicorn listener and
Railway domain target port. In the normal FastAPI application (`uvicorn
paca_service.app:create_app --factory`), `/healthz` reports process liveness
and `/readyz` calls both `store.ping()` and `opa.health()`, returning 503 if
either dependency check fails. The separate maintenance listener deliberately
returns 200 for `GET`/`HEAD /readyz` without connecting to PostgreSQL or OPA,
so Railway's current `/readyz` health check proves only that the maintenance
process is running. Do not interpret the current Railway `Online` state or
maintenance `/readyz` response as application readiness. After the normal
FastAPI command is restored, verify dependency-backed `/readyz` and the
synthetic authorization/execution smoke tests.

## Required acceptance evidence

Record the following for the prototype demonstration:

- Railway deployment IDs for the API and OPA services;
- schema/bootstrap completion output from the administrator session;
- OIDC discovery URL and provider configuration review (never the secret);
- smoke-test request IDs, permit IDs, execution IDs, and audit correlation IDs;
- application registration IDs, reviewer identities, rationale and lifecycle transitions;
- expected allow/deny results, including denial after suspension/revocation;
- permit IDs, execution IDs and audit correlation IDs for the tested operations;
- the repository test command and its unmodified output.

Historical Railway deployment failures may remain visible in the dashboard.
They are not current failures when the latest deployment is successful and the
service has a running replica. Do not delete that history to make the report
look cleaner.

## Prototype limits

The repository implements partial tenant-scoped registry and approval, risk
records, manual alert evaluation, manual incident workflows, transactional
containment and a read-only governance console. PR #102 is merged and adds application/department/environment/tenant policy assignment, optional PACA-local roster validation for active risk/mitigation/incident assignments, expanded bounded DLP heuristics and a separate AES-256-GCM evidence-artifact API (1 MiB plaintext maximum). PR #104 is merged and adds a one-shot encrypted PostgreSQL backup and isolated restore-verification helper at `production_service/scripts/railway_prototype_backup.py`, built by `production_service/Dockerfile.backup-runner`. Neither helper nor its CI evidence proves live Railway backup/restore, external object-store retention, independently held key custody or production readiness. These remain limited prototype capabilities and require the documented ordered migrations, grants, configuration, workload onboarding and verification before use. The evidence vault does not establish external source authenticity or provide key rotation; the roster is not an external IdP/SCIM directory.

This is not a complete enterprise governance product. It does not provide
workload credential issuance/rotation, full IAM/department administration,
general-purpose data-scope enforcement, automated discovery, continuous alert
analytics or notification, automated alert-to-incident creation, a policy/DLP
authoring dashboard, SIEM integration, external identity or evidence-source
connectors, a complete enterprise user/department lifecycle, independent
security assessment, or production certification. The separate synthetic
three-workload reviewer demonstration is documented in
[THREE_WORKLOAD_DEMO.md](../../docs/THREE_WORKLOAD_DEMO.md) and is exercised in
CI; it is not a live Railway deployment. See the
[enterprise prototype roadmap](../../docs/ENTERPRISE_PROTOTYPE_ROADMAP.md) for
the 14 acceptance gates and their current partial status.
