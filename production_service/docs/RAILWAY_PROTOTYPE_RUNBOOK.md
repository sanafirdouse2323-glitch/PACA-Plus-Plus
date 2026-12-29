# PACA++ Railway prototype runbook

> Dates, commit IDs and deployment observations below describe historical checks. Before applying changes, compare the saved source pins and active deployments for the API, OPA, migration runner and backup runner with the approved release. Check the backup schedule and restore evidence separately.

This runbook is for the Railway prototype project only. It does not turn the
prototype into a production deployment and it never replaces separate
database-administrator, identity-provider, or incident-response controls.

> **Configuration authority:** use the [canonical hosted prototype contract](RAILWAY_GITHUB_RECONCILIATION.md#canonical-hosted-prototype-contract) for private mTLS, identity, credential separation and release sequencing. The dated snapshots below are historical evidence, not current setup instructions. The 24 December snapshot supersedes older dated observations. Historical verifier results remain historical; do not treat them as
> current production evidence. The current release-assurance blockers are
> tracked in [issue #250](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/issues/250)
> and the dedicated-backup-principal draft [PR #259](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/pull/259).

## Historical verified snapshot — 24 December 2026

This snapshot was read from GitHub and the connected Railway production
environment. It is an observation, not authorization to change production.

- **GitHub main:** `b6c2e52c6a4d2921135882814e359f2b92276ee9`.
- **Railway source alignment:** API, OPA, migration runner and backup runner
  deployment metadata all report that exact commit SHA. Their latest
  deployments are successful.
- **API:** live source is `sanafirdouse2323-glitch/PACA-Plus-Plus`, branch
  `main`, root `production_service`; start command runs
  `uvicorn paca_service.bootstrap:app`. Its configured pre-deploy command
  exercises synthetic OPA allow/deny, component restrictions and two-way
  PostgreSQL tenant isolation checks. A passing pre-deploy check is not a
  substitute for external production authorization testing.
- **OPA:** live source uses
  `production_service/opa/Dockerfile.railway-authenticated`. The repository
  entrypoint configures HTTPS/TLS, OPA token authentication and basic
  authorization. Actual Production token acceptance, key rotation and Auth0
  tenant configuration have not been independently verified.
- **Migration runner:** live start command is the isolated direct guarded
  entrypoint
  `/opt/paca-venv/bin/python -I -B /app/railway_prototype_migrate.py --runtime-audit`.
  Its live variable-name inventory contains no `AWS_*`, `S3_*` or
  `PACA_BACKUP_*` names. This is a read-only runtime audit; it does not
  demonstrate a dedicated migration login or authorize migration apply.
- **Backup runner:** live command is
  `/opt/paca-venv/bin/python /app/railway_prototype_backup.py`, scheduled at
  `30 20 * * *`. The current normal backup path uses `DATABASE_URL`;
  the live variable-name inventory does not include
  `PACA_BACKUP_DATABASE_URL`. The read-only identity-audit mode expects that
  dedicated DSN, but the production backup principal has not been verified.
  Draft PR #259 changes the normal backup path to require the dedicated
  `paca_backup` login and intentionally fails closed without it. Do not merge
  or deploy that PR until the DBA and authorized Railway configuration
  prerequisites are complete.
- **Staged Railway configuration:** patch
  `85e2bcf4-0cc8-49bb-9884-6ef807849aa3` remains staged with four changes,
  each changing `source.checkSuites` from `false` to `true` on API, OPA,
  migration and backup services. It has not been accepted or deployed.
- **Encrypted object backup/restore evidence:** the live
  `paca-prod-backups/paca-prototype/` bucket contains 45 encrypted archive
  objects and 44 encrypted evidence sidecars. The latest archive was uploaded
  at 23 December 2026 20:33:53 UTC (43,959 bytes) with its paired encrypted
  evidence sidecar at 20:33:56 UTC (1,147 bytes). The deployed backup source
  uploads that sidecar only after downloading and decrypting the archive,
  completing an isolated local PostgreSQL restore, verifying the v2
  snapshot-consistent logical-data fingerprint for each database, and
  downloading/decrypting the sidecar to verify its authentication. This is
  strong code-path-correlated evidence of the latest encrypted backup/restore
  completing; the encrypted evidence payload itself was not decrypted or
  inspected in this read-only check.
- **Orphan backup:** the archive
  `paca-prototype/postgres-20261208T064518Z.pacaenc` remains present
  (14,093 bytes) with no paired `.evidence.pacaenc` sidecar. It is the only
  one of 45 archives missing a sidecar. The checked-in reconciliation path is
  non-destructive and can attempt authenticated decrypt/restore and evidence
  creation; this run did not invoke it. Do not delete, overwrite or silently
  classify the orphan as recovered.
- **PostgreSQL native recovery:** the live PostgreSQL volume has one manual
  Railway backup from 18 December 2026; no native backup schedule is
  configured and PITR is disabled. This native volume backup is separate
  from the application-managed encrypted S3 archive chain.
- **Monitoring:** the current Railway inventory reports zero native monitors
  and zero project webhooks. A dashboard query is not alert delivery.
- **Recent log window:** the latest inspected one-hour window returned no
  matching API `internal_monitor_failed`, PostgreSQL invalid signed tenant
  context, or API/OPA HTTP 5xx rows. This is a limited observation window,
  not a 24-hour or long-duration reliability certification.
- **Auth0:** no connected Auth0 Production management source is available.
  Production tenant, Action, client, token, audience, scope and policy
  settings remain unverified.

No production variables, database roles, migrations, backups, plans, monitors,
webhooks or deployments were changed as part of this snapshot.

## Historical service snapshot — 13 December 2026 (superseded)

The following is the latest read-only live snapshot for the
`paca-plus-plus-prototype` production environment.

- `paca-api`: the live start command remains
  `python -m paca_service.maintenance`, with `/readyz` as Railway healthcheck.
  `/readyz` returned 200, while `/healthz` and business/API requests returned
  503. The listener is intentionally fail-closed and does not serve business
  operations. Do not describe it as a functioning authenticated business API.
- `paca-opa`: the live deployment remains OPA 1.21.3 on branch `railway-opa`,
  commit `4565c8b62e745703076cd2dee8b7ae6f98c3b1fa`, with the standard
  unauthenticated HTTP server on private endpoint `opa:8080`. Recent runtime
  logs repeat the warning `OPA is out of date.` The authenticated HTTPS image
  in PR #171 is not live; real M2M identity, JWKS and TLS values are not
  provisioned/verified. Keep this endpoint private and do not route normal API
  business traffic through it.
- `paca-migration-runner`: the live source is PR #171 branch
  `security/railway-opa-migration-runner-reconciliation`, commit
  `4b376735669c8acbaa6fe6fa38447c081de69287`, with
  `production_service/Dockerfile.migration-runner` and start command
  `/opt/paca-venv/bin/python /app/railway_prototype_migrate.py`.
  It is a one-shot service with restart policy `NEVER`; a successful
  deployment does not mean a long-running replica is expected. The migration
  image is now separate from the backup helper, but backup-related variable
  names are still present on this service. Do not assume the secret boundary
  has been completed.
- `Postgres`: the Railway-managed PostgreSQL 18.7 service remains online.
  The application-level encrypted backup and isolated restore completed on
  13 December 2026. Railway-managed backups/schedules are still empty and
  PITR is disabled; the application-level restore does not enable those
  Railway features.

### Current backup and migration evidence

On 13 December 2026, the existing encrypted backup utility exported the
`postgres` and `railway` databases, verified the encrypted/plaintext digests,
and restored both into an isolated temporary PostgreSQL instance. Integrity
verification passed. This is verified application-level backup/restore
evidence; no older object was deleted. It does not provide Railway-managed
volume backups, schedules or PITR.

The migration-only image was deployed from the PR's code-bearing commit
`4b376735669c8acbaa6fe6fa38447c081de69287`; the live runner remains pinned
to that commit while the latest PR branch commits update documentation only.
A fresh read-only preflight completed on deployment
`613f3e52-ece1-48e4-b3be-aedf5a1b2a3c` and emitted
`PACA_MIGRATION_PREFLIGHT_PASS` with `apply_mode=false`. It targeted
database `railway` as `postgres`; reported five stored routines,
zero runtime-role memberships, least-privilege status `true`, and zero
rows in each of the seven legacy/operational relations. The preflight digest
is `f60ad4db13c65a219863bc0af5372785b45fac056e0ea7b4d4ba903294f466c7`;
the separate migration-bundle digest is
`b679e7960727b7dd7e357f4fa68d446571147a1daf2db315a5f29c8b4105d98b`.
The bundle hash is not the apply-mode preflight acknowledgement.

The same deployment diagnosed the existing legacy risk shape: the text
`ai_risks.application_id` is linked to
`ai_applications_legacy(tenant_id, application_id)`, and
`ai_risk_history` retains its FK to `ai_risks(risk_id)`; both constraints
were validated. The migration source checks this legacy shape and is designed
to preserve both tables under their `*_legacy` names. This diagnostic does
not approve migration apply.

The preflight run is complete, but source-level review of the five exact live
stored-routine definitions and external legacy-consumer/dependency review
remain outstanding. The helper intentionally omits routine source text from
Railway logs; an authorized DBA must retrieve it securely and match its
definition hashes to this preflight before review acknowledgements can be set.

The staged Railway patch
`6367146b-1492-4438-bb30-4c919892c18d` remains **STAGED and unaccepted** with
16 changes. Its runner start command switches the migration service to the
backup helper, and its OPA selection is the standard unauthenticated image.
Do not accept it as a release or use it as the deployment plan.

The public `PACA-Plus-Plus-Demo` website is in a different Railway project. It
is intentionally isolated and is not part of this backend project or its live
request path.

### Historical dedicated-branch OPA layout

The former `railway-opa` and `codex/paca-plus-plus-opa-ai-security` branches
used a root-level `Dockerfile`, `data.json` and `policies/` bundle. Do not
merge those dedicated branches into `main`; they are historical deployment
sources. The standard nested `production_service/opa/Dockerfile` remains the
unauthenticated local/development image. The Stage 1 authenticated Railway
target is `production_service/opa/Dockerfile.railway-authenticated`, which
uses the TLS/token-authenticated entrypoint and requires the real OPA M2M,
JWKS and certificate/key configuration before deployment.

## Historical Railway state snapshot — 11 December 2026 (superseded)

This is a read-only operational snapshot plus a **staged, not deployed** configuration candidate. It supersedes older staged-patch details elsewhere in this runbook.

- The live API deployment is the currently observed successful deployment `c60146c1-1f09-4f8f-9dc6-0b2707247d34`. Its configured start command remains `python -m paca_service.maintenance`; only `GET/HEAD /readyz` is designed to return 200. Other routes and methods return 503 by design. Railway HTTP logs include 503 responses for authorization and ordinary application routes; do not describe the live API as serving protected actions.
- The live OPA deployment remains OPA 1.21.3 on `railway-opa` at `4565c8b62e745703076cd2dee8b7ae6f98c3b1fa`. It has no public domain and retains the private endpoint `opa`.
- The latest live one-shot runner deployment ID is `1a54eb8a-eed4-4cea-a9a2-97e41687625f`; its deployment metadata records source commit `1bd935d8e7f50175035b3a6e271d29bf467b8f97` on branch `main`. Its 10 December preflight emitted digest `9b26c36c354c458acd674f74d7102ddfea4f0183ecf41fbfddc01aabc59e0178` and zero counts for the reported legacy/operational tables. That digest predates the current source commit and is not a current migration approval; deployment from the current main commit does not retroactively validate the earlier preflight digest.
- PostgreSQL is a standalone 18.7 service with a 500 MB volume. The latest observed volume usage was about 111.5 MB. PITR is disabled and Railway returned no volume backups or backup schedules. The `paca-prod-backups` object-storage bucket exists, but its object inventory was not available in this inspection; bucket existence does not prove a verified backup exists or that the bucket is empty.
- The staged patch `6367146b-1492-4438-bb30-4c919892c18d` is marked non-destructive and contains 16 field changes across the API, OPA and one-shot runner. All three staged source pins are `91984d558ec544867232aef251bed18e3ba26c2b`, not current main `1bd935d8e7f50175035b3a6e271d29bf467b8f97`. The API remains in maintenance mode. OPA is configured for the new 1.23.2 Dockerfile and the existing private port 8080. The API policy-revision variable is staged to the exact CI-verified digest above. The runner's staged start command is `/opt/paca-venv/bin/python /app/railway_prototype_backup.py`, the same backup/audit entrypoint as the live runner. It is a one-shot service with no schedule; deployment success alone does not prove a backup or isolated restore completed.
- This patch has **not** been applied. Do not apply it as a production cutover until the current encrypted backup and isolated restore are verified, the fresh migration preflight is reviewed, external legacy consumers are attested, and the API/OPA deployment plan is approved. No Railway deployment, database DDL, migration, backup creation/deletion, volume change or plan upgrade is implied by this snapshot.

## OPA bundle and API revision must match

The API and OPA are deployed as separate Railway services. The API checks the
policy revision returned by OPA against `PACA_EXPECTED_POLICY_REVISION`. For
each release, run `python production_service/paca_deploy.py policy-check`
from the exact reviewed candidate commit and build the OPA bundle from
`production_service/opa/data.json` and `production_service/opa/policies/`
from that same commit. Stage the API source, OPA source/Dockerfile/start
command and expected-revision value together; never update the API or its
expected-revision value independently.

The digest
`sha256:ee60217da68229ea92b4572fab8de73bfc886bf18b31fee3c506ff14e5835d61`
is a historical baseline value from an earlier main-branch check, not proof
that the current PR-head API and authenticated OPA image are a matched live
release. Re-run the policy check on the exact reviewed candidate and record
that result before configuring the paired release. Do not copy the old digest
into Railway or promote the API and OPA independently.

The live OPA remains the unauthenticated HTTP runtime. The Stage 1 target is
the separate authenticated HTTPS image, which requires real OPA M2M identity,
JWKS, certificate/key and API trust configuration. Keep the API in maintenance
mode until database, caller identity, OPA M2M/TLS and policy-revision checks
all pass. After separately authorized cutover, verify OPA HTTPS
authentication, policy revision, API readiness, business endpoints, tenant
isolation and allow/deny cases. Keep a known-good, mutually compatible API/OPA
pair for rollback; do not roll back only one side.

## Controlled existing-volume migration using the one-shot runner

The helper `production_service/scripts/railway_prototype_migrate.py` is packaged in the runner image. Its default mode is `preflight`; it performs only read-only identity, catalogue inventory, and legacy row-count queries. It captures exact counts for `incidents`, `policy_assignments`, and `policy_versions`, and uses live column shapes to detect the old AI application/review registry and old risk register/history tables. It snapshots and hashes the exact 15-file migration bundle: migration helper, dedicated migration-runner Dockerfile (with its PostgreSQL 18.7-bookworm base pinned by a multi-platform digest), both read-only privilege and stored-routine inventory SQL files, bootstrap scripts and all nine migration SQL files; the same snapshotted SQL and bootstrap bytes are executed during apply, and the manifest is included in the reviewed preflight digest. The expected archives are `ai_applications_legacy`, `ai_application_reviews_legacy`, `ai_risks_legacy`, and `ai_risk_history_legacy`. For every existing or soon-to-be-renamed archive, the exact source row count is captured before DDL and included in the digest. Archive-name collisions, mismatched risk/history shapes and unrecognized table shapes fail closed for manual review. It does not execute any DDL unless `PACA_MIGRATION_MODE=apply` is explicitly set.

**Stored-routine compatibility gate:** the read-only preflight captures each non-system routine definition in process memory, computes a SHA-256 digest, and emits only the signature, return type, return-type relation, owner, security-definer flag, dependencies, definition byte length and definition digest. It does not print routine source text to Railway logs. The routine metadata and definition digests are included in `preflight_sha256`; any change between review and apply invalidates the digest. Apply additionally requires `PACA_MIGRATION_STORED_ROUTINES_REVIEWED=true`. The helper validates the known registry routine signatures and blocks if the three routines being replaced have dependent database objects. The schema transaction drops `paca_register_ai_application`, `paca_review_ai_application` and `paca_lock_ai_application_for_execution` with default RESTRICT behaviour before renaming the old registry table, then recreates them against the new UUID-backed schema. No `CASCADE` is used. A dependency causes the entire schema transaction to roll back.

The digest-only preflight output is not a substitute for reviewing routine source. Before setting the stored-routine review acknowledgement, retrieve the complete definitions through a separate trusted administrator session and save them to a locally encrypted file (not terminal scrollback, Railway logs, GitHub issues or chat). Use an unaligned, tuples-only JSON result so the exact function text can be hashed without table-formatting changes:

```sql
SELECT COALESCE(
    jsonb_agg(
        jsonb_build_object(
            'routine_schema', ns.nspname,
            'routine_name', proc.proname,
            'identity_arguments', pg_get_function_identity_arguments(proc.oid),
            'return_type', pg_get_function_result(proc.oid),
            'definition', pg_get_functiondef(proc.oid)
        )
        ORDER BY ns.nspname, proc.proname,
                 pg_get_function_identity_arguments(proc.oid)
    ),
    '[]'::jsonb
)::text
FROM pg_proc AS proc
JOIN pg_namespace AS ns ON ns.oid = proc.pronamespace
WHERE ns.nspname = 'public'
  AND proc.proname IN (
      'paca_guard_ai_application_update',
      'paca_lock_ai_application_for_execution',
      'paca_register_ai_application',
      'paca_reject_ai_application_review_mutation',
      'paca_review_ai_application'
  );
```

Run that query with `psql -X -A -t -v ON_ERROR_STOP=1` and redirect standard output to a file on encrypted local storage; do not tee it to a terminal or log. Include any additional routine names reported by preflight. Compute the hashes from the JSON file without printing the definitions:

```python
import hashlib
import json
import sys

with open(sys.argv[1], encoding="utf-8") as report_file:
    rows = json.load(report_file)
for row in rows:
    digest = hashlib.sha256(row["definition"].encode("utf-8")).hexdigest()
    print(row["routine_schema"], row["routine_name"], digest)
```

Compare each exact definition's SHA-256 digest with the corresponding
`definition_sha256` values in the same preflight report. Review return types,
SECURITY DEFINER/search-path behaviour, trigger bindings and dependent objects.
Include any additional routine names reported by preflight. The review
acknowledgement is valid only after source-level review and the legacy/offline
consumer review are complete.

Use this procedure only after a new encrypted backup and authenticated recovery-evidence sidecar have been verified by a successful isolated restore. Retain older backups; do not delete an orphaned or unverified historical object to make the inventory look clean.

1. Keep the API in maintenance mode and keep the current OPA private while the database work is separately reviewed; the current OPA is unauthenticated HTTP and must not be treated as the Stage 1 authenticated decision service. Do not start the normal API against it. The authenticated HTTPS OPA image and API must later be promoted as a matched, separately authorized release after real M2M/JWKS/TLS values and policy-revision coupling are verified. Confirm that every API/worker, scheduled job and external client using `paca_runtime` is stopped before migration; the preflight also rejects any remaining `paca_runtime` database session.
2. Temporarily change the runner start command to `/opt/paca-venv/bin/python /app/railway_prototype_migrate.py`, set `PACA_MIGRATION_MODE=preflight`, and redeploy it. The helper uses the trusted administrator `DATABASE_URL` plus `DB_CA_PEM`; each `psql` process is forced to `sslmode=verify-full` and never receives a database URL or password in its command arguments. The preflight requires a direct PostgreSQL superuser session, verifies restricted `paca_runtime` attributes and memberships, rejects any remaining runtime session, and prints a digest-bound inventory of table/column/routine grants, owners, RLS policies, constraints, non-internal triggers, sequence ownership/default dependencies, view dependencies, catalogue dependency edges and routine source-name references for the legacy relations. It also emits stored-routine signatures, exact result types, dependent database objects and SHA-256 digests of the complete live routine definitions (never source text). Its shape-gated row-count report includes operational tables and any existing or soon-to-be-renamed legacy AI registry tables.
3. Review every PUBLIC and `paca_runtime` table/column/sequence/routine grant, schema ACL, relation/routine owner, membership, RLS policy, constraint, trigger, inbound/outbound dependency edge, sequence default dependency, view/materialized-view dependency and stored-routine source reference to legacy table or sequence names. Search every deployed API/worker source revision, service configuration, scheduled task, integration script and operator job for direct SQL use of all relations that may be renamed or quarantined: `ai_applications`, `ai_application_reviews`, `ai_applications_legacy`, `ai_application_reviews_legacy`, `ai_risks`, `ai_risk_history`, `ai_risks_legacy`, `ai_risk_history_legacy`, `incidents`, `policy_assignments`, and `policy_versions`. Inspect active database sessions by role and application name; an unset application name is unresolved, not proof of an unrelated client. The database catalogue cannot enumerate external application source or prove that an offline client will never reconnect. The required `PACA_MIGRATION_LEGACY_CONSUMERS_REVIEWED=true` setting is a human operator attestation after this separate review, not an automated result or proof generated by preflight. Do not set it while any consumer or dependency is unknown. The separate `PACA_MIGRATION_STORED_ROUTINES_REVIEWED=true` attestation confirms that the operator reviewed the exact routine source definitions out of band, matched their SHA-256 digests to the exact preflight output, and checked return types and dependencies. It is not inferred from a successful CI test. The quarantine preserves the legacy table names and rows, removes PUBLIC/runtime table and column privileges, and revokes privileges on sequences that are either owned by a legacy relation or referenced by a legacy column default. It transfers those legacy relations and sequences to the migration administrator. A sequence also owned by or referenced from a non-legacy relation causes the grants migration to fail transactionally for operator review; it is not silently reassigned or revoked. The same quarantine applies to `ai_applications_legacy`, `ai_application_reviews_legacy`, `ai_risks_legacy`, and `ai_risk_history_legacy`. The risk-history foreign key must remain attached to `ai_risks_legacy`; the migration preserves both legacy tables and their RLS policies rather than converting or deleting legacy risk rows. If any consumer, dependency or owner is unknown, stop and resolve it before applying.
4. Only after the fresh backup/restore check, inventory review and maintenance checks are complete, set all of these on the runner: `PACA_MIGRATION_MODE=apply`, `PACA_MIGRATION_BACKUP_VERIFIED=true`, `PACA_MIGRATION_MAINTENANCE_CONFIRMED=true`, `PACA_MIGRATION_LEGACY_CONSUMERS_REVIEWED=true`, `PACA_MIGRATION_STORED_ROUTINES_REVIEWED=true`, `PACA_MIGRATION_APPLY_CONFIRMATION=APPLY_PACA_SCHEMA_MIGRATIONS`, and `PACA_MIGRATION_PREFLIGHT_SHA256` to the exact 64-character `preflight_sha256` value printed by the reviewed preflight (not the separate informational `migration_bundle_sha256`). The helper recomputes both the database inventory and the exact migration-bundle manifest, and stops before DDL if either differs; when they match, it executes the exact bundle bytes represented by that manifest. These are deliberate gates, not values to leave enabled by default.
5. Run the one-shot migration. It bootstraps the restricted runtime role as the database administrator, applies the nine SQL files in the order below, provisions the configured tenant-context HMAC key, then verifies every required table exists, every tenant table has RLS enabled, the configured HMAC key is the only enabled key, each legacy registry/risk archive expected from preflight exists with its exact preflight row count, the three operational legacy relations retain exact counts, and the three operational relations plus every registry/risk archive present after migration have no effective PUBLIC/`paca_runtime` table or column privileges or privileges on owned/default-referenced sequences. The counts are bound into the preflight digest and compared again after migration. A new runtime-role connection must also remain least-privileged and unable to access `paca_private` or the key table.
6. If any step fails, leave the API in maintenance mode. Do not start the API against a partially upgraded schema. Preserve the failed run logs and use the verified backup/recovery procedure to plan repair or restore. After the helper emits `PACA_SCHEMA_MIGRATION_PASS`, verify the required-table/RLS/key/role report, restore the API's normal Uvicorn start command, deploy a matched API/OPA release whose policy revision is identical, and verify `/readyz` plus the synthetic authorization/execution smoke tests.
7. Keep `paca-migration-runner` dedicated to migration/preflight execution. After any approved apply operation, return it to `PACA_MIGRATION_MODE=preflight`, clear all apply/confirmation acknowledgements, and retain the migration helper start command. Run backups only through a separately provisioned backup-only service using `Dockerfile.backup-runner`; never repurpose the migration service for backup work.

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
   manual or background repeated-authorization-denial alert rule. Provision the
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

**Observed live state:** the current API/OPA pairing uses the private
`http://opa.railway.internal:8080` endpoint and the live OPA listener has no
per-service token authentication or TLS. Private networking is not a
substitute for application-layer authentication. Keep the endpoint private,
limit project/environment membership and deployment permissions, and do not
route ordinary business traffic through the current OPA deployment. The API
remains in maintenance mode.

**Stage 1 target:** the authenticated Railway OPA image listens over HTTPS at
`https://opa.railway.internal:8080`, validates the short-lived OAuth access
token against the administrator-configured RS256 JWKS, and applies the
default-deny `system.authz` policy. The API uses a separate M2M client and
verifies the OPA certificate chain/hostname. The TLS certificate SAN must
match `opa.railway.internal`. Do not deploy that image until real IdP
issuer/audience/client/JWKS data, TLS certificate/private key and API CA trust
are provisioned and independently checked. Keep the service private and do
not attach a public `*.up.railway.app` domain.

The API service must define `PORT=8000`, matching its Uvicorn listener and
Railway domain target port. Its `/healthz` health check confirms process
availability; `/readyz` must additionally prove PostgreSQL and OPA are
reachable before the prototype is considered ready.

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
records, optional background denial checks, manual incident workflows, transactional
containment and a [governance console with limited writes](../README.md#governance-access-and-monitoring). PR #102 is merged and adds application/department/environment/tenant policy assignment, optional PACA-local roster validation for active risk/mitigation/incident assignments, expanded bounded DLP heuristics and a separate AES-256-GCM evidence-artifact API (1 MiB plaintext maximum). PR #104 is merged and adds a one-shot encrypted PostgreSQL backup and isolated restore-verification helper at `production_service/scripts/railway_prototype_backup.py`, built by `production_service/Dockerfile.backup-runner`. Neither helper nor its CI evidence proves live Railway backup/restore, external object-store retention, independently held key custody or production readiness. These remain limited prototype capabilities and require the documented ordered migrations, grants, configuration, workload onboarding and verification before use. The evidence vault does not establish external source authenticity or provide key rotation; the roster is not an external IdP/SCIM directory.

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



### Snapshot correction — 11 December 2026

A newer read-only check observed current `main` at `1bd935d8e7f50175035b3a6e271d29bf467b8f97`, API deployment `c60146c1-1f09-4f8f-9dc6-0b2707247d34`, and runner deployment `1a54eb8a-eed4-4cea-a9a2-97e41687625f`. The live and staged runner command is `/opt/paca-venv/bin/python /app/railway_prototype_backup.py`, not `/bin/true`. Its staged source pin is `91984d558ec544867232aef251bed18e3ba26c2b`. These precise observations supersede the earlier values in this snapshot. The staged patch remains unaccepted; the API stays in maintenance mode. No database DDL, backup, object-store cleanup, service restart or Railway deployment was performed.

## Reconcile a retained orphan backup object

The backup runner supports one explicit, additive reconciliation operation through
`PACA_BACKUP_RECONCILE_ORPHAN_KEY`. Set `PACA_BACKUP_AUDIT_ONLY=false` and set the
reconciliation variable to the exact object key reported by the latest audit, then
run the dedicated backup runner once. The helper refuses to run reconciliation
while audit-only mode is true. It confirms
that the backup exists and that its evidence sidecar does not already exist,
verifies the encrypted object and archive, restores every database into a temporary
isolated PostgreSQL instance, and writes an encrypted evidence sidecar. It reads
the object back and authenticates the sidecar before reporting success. It never
deletes or overwrites either object. Clear the variable after the one-shot run,
then execute the read-only audit again.

A legacy v1 archive has no source logical-data fingerprint. Its sidecar is
therefore explicitly marked `PACA_PROTOTYPE_BACKUP_RESTORE_INVENTORY_ONLY`;
the successful restore proves archive readability and object inventory, not
full row-level data integrity. Do not relabel it as a full integrity PASS.
The audit reports `current_recovery_points_verified` separately from
`full_data_integrity_verified`: the former is true only when every v2
fingerprint-bearing recovery point passes isolated restore and no orphan
remains. Historical inventory-only archives remain visible and retained;
they keep `full_data_integrity_verified=false`. This is intentional evidence
preservation, not an audit failure to hide or a reason to delete old objects.

## Production operations snapshot — 15 December 2026

### Recovery point verified

A fresh encrypted backup was created by the dedicated Railway backup runner and
restored into an isolated temporary PostgreSQL instance. The verified object is
`paca-prototype/postgres-20261214T235012Z-69914bf129844e948666fff239be12a2.pacaenc`.
Its encrypted SHA-256 is
`e553eeacf4731576b0ceb903a78aaa0e332c0e977cfb07b3b85391bc71ed54f7`; its encrypted
evidence sidecar SHA-256 is
`d8e5387196f211e8e96b06a6de27a94d18d092d45c642b34a3144d404962c293`.
Both `postgres` and `railway` restored successfully at
`snapshot_consistent_logical_data` level, with matching source/restore fingerprints.
The backup deployment was
`fb9481f7-c892-4164-9a59-40788abf877c`.

The subsequent audit found eight paired backup/evidence objects, one retained
orphan object (`paca-prototype/postgres-20261208T064518Z.pacaenc`), and three
older v1 backups whose restores can only be checked at `object_inventory_only`
level. The new v2 recovery points passed logical-data integrity validation, but
the overall audit correctly remains incomplete until the orphan has an
authenticated sidecar and the historical v1 scope is explicitly accounted for.
Do not delete or relabel the older objects. Use the explicit orphan-reconciliation
procedure above after its code change has passed review and is deployed.

### Database migration gate

The candidate migration runner was executed in `preflight` mode against the
production database. No DDL migration was applied. The read-only inventory
identified five stored routines, including three `SECURITY DEFINER` routines
owned by `postgres`. The catalog also reported a default dependency from
`public.ai_application_reviews.review_id` to
`public.ai_application_reviews_review_id_seq`; the sequence is owned by
`postgres` and the dependency type is `n` (normal), not an ownership dependency.
The inventory separately shows the archived `ai_applications_legacy` and
`ai_application_reviews_legacy` tables, with `ai_risks` and archived review
foreign keys referencing `ai_applications_legacy`. Do not classify the active
review sequence as a legacy sequence or rename it by name alone. Before DDL,
verify the active and archived table shapes, exact sequence ACLs, ownership
and default dependencies, and any external consumers against the migration's
conditional sequence-rename guard.
Routine signatures and definition hashes are not a substitute for reviewing
the exact live `pg_get_functiondef` source. Before applying DDL, a trusted DBA
must export and review the exact stored-routine definitions, inspect all
external legacy consumers and sequence dependencies, and approve the
migration/rollback plan. Keep the migration apply acknowledgements false until
those reviews are signed off.

### Authentication and controlled rollout gate

The production API service is intentionally started with
`python -m paca_service.maintenance`; it is not yet running the protected-action
gateway. The production OPA service has no configured authentication variables
in its live variable inventory. The 20-change Railway patch remains staged.
The candidate's authenticated OPA TLS material is staged, but the live TLS
handshake and a dedicated production Auth0 API-to-OPA machine-client exchange
have not been verified. Do not accept the staged patch or remove maintenance
mode until production issuer, audience, JWKS, machine identity, OPA authorization,
policy revision and rollback have been tested together.

CI on the enterprise candidate runs disposable PostgreSQL, authenticated remote
OPA and a real Keycloak OIDC provider. It verifies signed-token discovery and
audience rejection, cross-tenant and cross-department denial, application
registration/review, pending-workload denial, incident containment/suspension,
permit rejection after suspension, and the protected execution path. This is
strong isolated integration evidence, not a live Auth0 tenant test or a
production rollback rehearsal.

### Railway observability

The production Observability dashboard is available at:
https://railway.com/project/27fec568-776a-44aa-b58f-2f1c6f12f9f1/observability?environmentId=067db31f-f9bc-4266-88aa-f3b0f22c42b1
It contains seven panels: API HTTP status, CPU by service, memory by
service, volume usage, API error logs, OPA error logs and PostgreSQL error logs.
Railway edge tracing is enabled for both `paca-api` and `paca-opa`. In the
inspected 60-minute window (23:20–00:20 UTC on 15 December), both services
reported zero spans; API HTTP and error-log rows were also zero. The API is
still running `python -m paca_service.maintenance`, so there was no live
protected-action traffic to exercise the API-to-OPA trace path. This is
configuration readiness only, not evidence of end-to-end trace propagation.
Recheck span arrival after a controlled authenticated request is enabled.

No Railway monitors are configured. Railway's native monitors require a Pro
workspace; do not upgrade the plan as part of this runbook. No project webhook
has been configured because no approved alert destination/URL was supplied.
Application logs remain available in Railway, and the dashboard includes an
error-log panel. Alert delivery and end-to-end distributed tracing remain open
operational gates. A recurring backup cadence and object-retention/lifecycle
policy also require an explicit RPO, retention and cost decision; the verified
backup above was a one-shot run, not a scheduled backup service.

## 15 December 2026 — live backup and migration follow-up

### Backup key and orphan reconciliation status

A fresh v2 encrypted recovery point was successfully created and restored on
14 December. Both `postgres` and `railway` passed isolated
`snapshot_consistent_logical_data` verification, with matching logical-data
fingerprints. Its encrypted object is
`paca-prototype/postgres-20261214T235012Z-69914bf129844e948666fff239be12a2.pacaenc`
and its evidence sidecar is paired. The successful deployment was
`fb9481f7-c892-4164-9a59-40788abf877c`.

The retained orphan remains
`paca-prototype/postgres-20261208T064518Z.pacaenc`. PR #182 adds an additive
reconciliation path and its CI passed, but the 15 December one-off runner
deployment (`45156e5d-a83b-40ca-bf23-a13ede91f3cc`) stopped before bucket access
because `PACA_BACKUP_ENCRYPTION_KEY_HEX` was missing at runtime. A subsequent
attempt to reference the same-named variable from `paca-migration-runner` also
resolved as missing (`7e9c81f6-13eb-4c28-bc0d-a7b820821192`). Neither attempt
read or changed the orphan object or wrote a sidecar. No replacement key was
generated. The connector exposes variable names, not secret values, so it
cannot establish whether the original secret is blank, unavailable or not
being injected into this deployment.

Before another backup operation, restore the original encryption key value
from the operator's secret vault directly into the Railway
`paca-backup-runner` service. Do not generate or rotate a replacement key:
existing encrypted recovery points depend on the original key. The runner is
left in audit-only mode, the orphan-reconciliation key is blank, and the
pre-upgrade audit-only flag is false. After the original key is restored, run
a read-only audit first; only then run the explicit one-object reconciliation
and repeat the audit. The orphan is a v1 archive, so its sidecar must remain
`object_inventory_only`; it cannot be promoted to full row-level integrity.

### Fresh production migration evidence

A fresh read-only preflight ran on 15 December against database `railway`
using the `postgres` administrator. It emitted
`PACA_MIGRATION_PREFLIGHT_PASS`, with `apply_mode=false`, five stored routines
inventoried, and zero rows in each of the seven legacy/operational tables:
`ai_applications_legacy`, `ai_application_reviews_legacy`,
`ai_risks_legacy`, `ai_risk_history_legacy`, `incidents`,
`policy_assignments` and `policy_versions`. The logical count labels `ai_risks_legacy` and `ai_risk_history_legacy`
are sourced from the live `public.ai_risks` and `public.ai_risk_history` relations
when their catalogued column shapes are legacy; their zero counts therefore
confirm that those current legacy-shaped risk tables were empty at preflight,
not merely that separately named archive tables were empty.

The preflight digest is
`c4383e7fd07138f516e5a2c59ffe31d4047efd90ff4346f7b2744a1fde6d493d`; the
migration bundle digest is
`7c0a1b50b6223a34aec4892b82d7d6c837fb8f8382523f25587735c611bfc066`.
The preflight deployment is
`7b98851e-98a3-40bb-a711-44743524d149`. No DDL was applied.

A separate read-only privilege inventory ran as `postgres` and reported
`changes_applied=false`, `sensitive_key_material_returned=false`, and output
SHA-256 `8c840283ccb308c2516349642a1b45380f5e084f4bd0b0402d8fe3863eb2cbfd`.
`paca_runtime` has no superuser, CREATEDB, CREATEROLE or BYPASSRLS attributes
and no direct role memberships. However, the live object ACLs still grant
direct DML to `paca_runtime` on legacy `ai_risks`, `ai_risk_history`,
`security_alerts`, `incidents`, `policy_assignments` and `policy_versions`
(in addition to the intended DML on `authz_permits`, `authz_executions` and
`audit_events`). The candidate `runtime_grants.sql` explicitly revokes the
legacy direct grants and limits mutations to reviewed SECURITY DEFINER
transitions. The preflight field `runtime_role_least_privilege=true` refers
to role attributes and memberships only; it does not mean the current
object-level ACLs already satisfy the candidate grants.

The active default dependency from
`public.ai_application_reviews.review_id` to
`public.ai_application_reviews_review_id_seq` is `deptype='n'` (a normal
default dependency), not an ownership dependency. Preserve and explicitly
review it; do not drop or reassign the sequence based only on its name.
The current audit also finds five legacy routines owned by `postgres`:
`paca_guard_ai_application_update`,
`paca_lock_ai_application_for_execution`,
`paca_register_ai_application`,
`paca_reject_ai_application_review_mutation` and
`paca_review_ai_application`. Three are SECURITY DEFINER. The live preflight
records signatures and definition hashes, but it does not expose the full
routine bodies for review.

### Required migration approval sequence

1. Restore the original backup encryption key and verify the fresh v2 backup
   again; reconcile the retained v1 orphan with inventory-only evidence.
2. In a trusted DBA session, run
   `scripts/audit_legacy_routine_definitions.sql` read-only. Save its complete
   output, including `pg_get_functiondef` and dependent objects, in an
   encrypted operator-controlled file, not Railway logs. Review every body,
   owner, SECURITY DEFINER setting, fixed `search_path`, overload and EXECUTE
   ACL against the candidate migration. Reconcile the definition hashes to
   the preflight evidence.
3. Obtain explicit confirmation from owners of any external consumers of
   legacy tables, views, routines or sequences. Zero database sessions at
   audit time does not prove that scheduled jobs, reporting systems or
   off-platform clients do not depend on them.
4. Approve a change window with the API held in maintenance mode, no runtime
   sessions, a verified pre-migration recovery point, and a tested restore
   procedure. The nine migration files execute sequentially; the runner does
   not wrap the whole bundle in one transaction. If a later file fails,
   earlier committed files may remain applied. Keep the API blocked and use
   the approved restore/forward-repair decision; do not reopen traffic on a
   partially migrated schema.
5. After an authorized apply, verify the postflight schema and row counts,
   tenant RLS and policies, sequence/default dependencies, routine owners and
   definitions, `paca_runtime` ACLs, protected-action tests and application
   health before considering the API for release.

Until steps 1–4 are signed off, migration apply acknowledgements must remain
false and production DDL must not run. The successful isolated CI migration
and PostgreSQL 18 restore/upgrade rehearsals are not a substitute for the
live routine review, external-consumer attestation or production rollback
rehearsal.
