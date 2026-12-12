# Production migration consumer and stored-routine review record

**Purpose:** collect the independent evidence needed before a production schema migration can be authorized. This is a blank template, not an attestation. A successful CI run, an empty table, or a point-in-time session listing does not complete it.

**Repository:** `sanafirdouse2323-glitch/PACA-Plus-Plus` (PACA++ Enterprise AI Security only).  
**Railway target:** project `paca-plus-plus-prototype`, environment `production`.  
**Database:** PostgreSQL 18.7.

## 1. Review identity and exact preflight

| Field | Operator entry |
|---|---|
| Review status | `NOT STARTED` |
| Review date/time (UTC) | |
| Database/platform owner | |
| Application/service owner | |
| Migration operator | |
| Independent reviewer | |
| Exact runner source commit | |
| Exact migration helper SHA-256 | |
| Exact routine-inventory SQL SHA-256 | |
| Exact preflight SHA-256 | |
| Exact migration-bundle SHA-256 | |
| Backup object/evidence reference | |
| Isolated restore report reference | |

Re-run the read-only migration preflight only after the final migration code has passed exact-head CI and is deployed to the runner under an approved read-only preflight command. The historical 11 December digest is obsolete after the PR #168 helper changes. Do not reuse it.

## 2. Deployed and offline consumer inventory

### Preliminary in-repository reference scan (not an attestation)

A static search of GitHub `main` at `f7278e916134e541fb2ec89ff209fa4c9e7bbcab` found the following references. These are **review leads**, not proof that this is the full production consumer set or that the live database objects have the same definitions:

| Component | Observed reference | Why it matters |
|---|---|---|
| `production_service/paca_service/store.py` | Calls `paca_register_ai_application`, `paca_review_ai_application`, and `paca_lock_ai_application_for_execution` | Active gateway store code uses all three routines for registration, review, execution-time approval locks and workload status checks. |
| `production_service/paca_service/schema.sql` | Defines `paca_guard_ai_application_update` and `paca_reject_ai_application_review_mutation`, and binds them to registry triggers | These are database enforcement hooks, not optional helpers. Review trigger bindings and all dependents before replacement. |
| `production_service/paca_service/incident_management.sql` | Calls `paca_review_ai_application` during incident containment | Review routine replacement must remain compatible with the incident transaction and owner guard. |
| `production_service/paca_service/runtime_grants.sql` | Sets owners, revokes PUBLIC/runtime execution, then grants only the reviewed runtime calls | Owner identity and exact ACLs must be compared with the live preflight and postflight, not inferred from source alone. |
| `production_service/tests/test_postgres_store.py` | Asserts the three routines' privileges, SECURITY DEFINER status, ownership, search path and trigger-function exposure | CI is a useful contract test, but it is synthetic and does not attest the production catalogue. |
| `production_service/scripts/railway_prototype_migrate.py`, `production_service/scripts/railway_prototype_backup.py`, `production_service/scripts/test_backup_restore_upgrade.sh` | Inventory, backup and migration code references legacy registry/risk and operational relation names | These are migration/backup implementation paths; verify the exact deployed runner revision and every operator invocation. |

The GitHub search also surfaced `incidents`, `policy_assignments` and `policy_versions` in the migration/backup inventory and preservation tests. Do not treat the absence of an ordinary API query in this static scan as proof that no external or offline client uses them. Search every deployed service image, scheduled job, integration and operator tool, and record the exact revisions in the table below.

Inspect the complete Railway project/environment inventory, not just the API and runner. Include the API, OPA, migration/backup runner, database-side jobs, any additional worker service, external systems and integration scripts.

| Consumer / system | Owner | Source revision or artifact | Connection identity / application_name | Uses legacy relation or routine? | Evidence checked | Disposition |
|---|---|---|---|---|---|---|
| `paca-api` | | | | | | |
| `paca-migration-runner` | | | | | | |
| Other Railway services | | | | | | |
| Scheduled / cron jobs | | | | | | |
| External integrations / workers | | | | | | |
| Operator scripts / manual jobs | | | | | | |
| Offline clients / disaster-recovery jobs | | | | | | |

Search all deployed source revisions, container images, scheduled task definitions, CI workflows, backup/export tools, manual scripts and integration repositories for direct SQL or routine calls to:

- `ai_applications`, `ai_application_reviews`
- `ai_applications_legacy`, `ai_application_reviews_legacy`
- `ai_risks`, `ai_risk_history`
- `ai_risks_legacy`, `ai_risk_history_legacy`
- `incidents`, `policy_assignments`, `policy_versions`
- all five routines listed in section 3.

A session with no `application_name` is **unclassified**, not an unrelated client. An empty session list is only a point-in-time observation and does not prove that offline or disconnected consumers cannot reconnect. Any unknown owner, source revision, job, integration, routine reference or reconnect path means **STOP**.

## 3. Exact live stored-routine review

Match the routine name, schema, identity arguments, return shape, definition SHA-256, owner, `SECURITY DEFINER` status, language and complete dependent-object list to the same exact preflight output. Review the definition text in a controlled database-owner process; do not paste secrets or private application data into the repository.

| Routine | Exact OID | Identity arguments | Return type / set flag | Owner / SECURITY DEFINER | Definition SHA-256 | Dependencies reviewed | Disposition |
|---|---|---|---|---|---|---|---|
| `paca_register_ai_application` | | | | | | | |
| `paca_review_ai_application` | | | | | | | |
| `paca_lock_ai_application_for_execution` | | | | | | | |
| `paca_guard_ai_application_update` | | | | | | | |
| `paca_reject_ai_application_review_mutation` | | | | | | | |

For the three result-shape-sensitive routines, verify that no dependent database object remains before a non-`CASCADE` drop/recreate. Review trigger bindings for the two trigger routines. Review dynamic SQL and constructed relation names separately; catalog dependency edges and literal source-name matching do not prove the absence of all dynamic references.

## 4. Legacy object and data disposition

Record the exact preflight row counts, object ownership, constraints, RLS policies, grants, sequence ownership/default consumers and foreign-key relationships for every legacy relation and sequence that will be archived or quarantined. Specifically verify that the UUID-keyed risk-history relationship remains attached to the corresponding legacy risk table.

| Object / relation | Exact row count | Owner | ACL/RLS reviewed | Constraints / sequences / FKs reviewed | Consumer disposition |
|---|---:|---|---|---|---|
| `ai_applications` / archive | | | | | |
| `ai_application_reviews` / archive | | | | | |
| `ai_risks` / archive | | | | | |
| `ai_risk_history` / archive | | | | | |
| `incidents` | | | | | |
| `policy_assignments` | | | | | |
| `policy_versions` | | | | | |
| Legacy review sequences | | | | | |

## 5. Attestation decision

Do not mark these true until sections 1–4 are complete, all evidence references are attached to the controlled review record, and any unknown consumer/dependency has been resolved.

- [ ] The complete deployed and offline consumer inventory has been reviewed by its owners.
- [ ] Every database session was classified; unlabelled sessions were resolved.
- [ ] Exact routine definitions, signatures, return types, owners, ACLs and dependencies were independently reviewed against the exact preflight digest.
- [ ] All dynamic SQL, external integrations, scheduled tasks and operator jobs were checked.
- [ ] Legacy row preservation, sequence ownership/defaults, foreign keys, RLS and ACL disposition are accepted.
- [ ] Fresh encrypted backup and successful isolated restore evidence match the reviewed migration candidate.
- [ ] The final read-only preflight was run from the exact approved migration helper and its digest matches the intended apply bundle.

**Consumer-review outcome:** `NOT ATTESTED` / `APPROVED` / `REJECTED`  
**Stored-routine-review outcome:** `NOT ATTESTED` / `APPROVED` / `REJECTED`  
**Outstanding exceptions / remediation references:**

**Database owner name and sign-off:**  
**Application owner name and sign-off:**  
**Independent reviewer name and sign-off:**  
**Migration operator name and sign-off:**  
**Approval timestamp (UTC):**

A blank or incomplete record must leave `PACA_MIGRATION_LEGACY_CONSUMERS_REVIEWED` and `PACA_MIGRATION_STORED_ROUTINES_REVIEWED` unset/false. This record does not itself authorize production DDL; a separate explicit migration authorization and exact matching preflight digest are still required.
