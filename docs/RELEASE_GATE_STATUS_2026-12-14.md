# PACA-Plus-Plus — six-stage release gate status

> **Historical snapshot:** this records the 14 December 2026 pre-ruleset release-gate state and the candidate/production evidence available at that time. GitHub later created the active `Main release protection` ruleset (ID `29455873`) on 14 December, and PR #180 subsequently integrated the release-candidate changes into `main` on 15 December. The latest 15 December status is maintained in [SECURITY_AUDIT.md](SECURITY_AUDIT.md); do not use this dated snapshot as the current service/PR inventory or as release approval.

**Snapshot date:** 14 December 2026 (Asia/Kolkata)  
**Repository:** `sanafirdouse2323-glitch/PACA-Plus-Plus`  
**Reviewed main commit:** `4c5dc86acc70f000fbefac8771d1695d7ae42328`  
**Candidate PR:** [#175 — Validate integrated PACA++ enterprise security release candidate](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/pull/175)  
**Candidate commit:** `1bd83a8de9cc2aaa1958445440742f2d6180f342`  
**Railway project:** `paca-plus-plus-prototype` (`27fec568-776a-44aa-b58f-2f1c6f12f9f1`)  
**Railway environment:** `production` (`067db31f-f9bc-4266-88aa-f3b0f22c42b1`)

This is a read-only operational snapshot and gate record. It does not authorize a Railway deployment, staged-patch acceptance, identity-provider secret change, database DDL, migration, backup deletion, volume change, or rollback operation. The separate `PACA-Plus-Plus-New` repository and the separate `PACA-Plus-Plus-Demo` Railway project are outside scope.

## Executive status

The candidate source has five successful GitHub Actions workflows on its exact head commit. The live Railway services report online, but the API is intentionally in maintenance mode and the live OPA is still the older unauthenticated runtime. The proposed matched API/OPA/migration configuration remains staged and unaccepted.

**The six-stage programme is not complete.** The defensible status is pre-production prototype with multiple external and production-verification gates open.

## Current GitHub state

- `main` is `4c5dc86acc70f000fbefac8771d1695d7ae42328`.
- PR #175 is open, draft, mergeable and unmerged. Its head is `release/enterprise-prototype-validation` at `1bd83a8de9cc2aaa1958445440742f2d6180f342`; its base is `main`.
- Five Actions workflows completed successfully on the exact PR head: production-service, prototype/hardening, LangGraph adapter, compiler regression and security/supply-chain.
- PR #175 has one submitted `COMMENTED` review, authored by the repository owner. It records an AI-assisted technical review requested by the owner. It is not an independent human approval. There are no inline review threads.
- The `main` branch API reports `protected=false`, required-status-check enforcement off and no required contexts. The repository rulesets endpoint returned an empty list. `.github/CODEOWNERS` assigns all paths only to the repository owner.

**Stage 1 is incomplete.** The code-level review and CI evidence are recorded, but independent human review and enforced branch governance are not. Required review rules must be configured through an authorized GitHub owner/admin path, with a real collaborator or team as reviewer. Do not represent the owner-authored AI-assisted comment as an independent approval.

## Current Railway production state

All five services were observed online. Latest deployments reported by Railway:

| Service | Latest deployment | Current live contract |
|---|---|---|
| `paca-api` | `c60146c1-1f09-4f8f-9dc6-0b2707247d34` — SUCCESS | Maintenance listener: `python -m paca_service.maintenance` |
| `paca-opa` | `b3651328-14e2-452b-9d2b-1937583ba47b` — SUCCESS | Older OPA 1.21.3 deployment on private HTTP endpoint `opa:8080`; not the authenticated candidate |
| `paca-migration-runner` | `65a5ce8e-26db-4a27-bb92-f64998876f44` — SUCCESS | One-shot migration image/command; restart policy NEVER |
| `paca-backup-runner` | `d16d944a-0ad7-4349-a582-ca2b15f29eaf` — SUCCESS | Separate one-shot backup image/command; no schedule |
| `Postgres` | `29d89a5e-5122-48a5-ad1b-1935863e6c6a` — SUCCESS | PostgreSQL 18.7, standalone, 500 MB volume |

Railway's environment status reported no current service warnings or recent failed deployments. This is service/platform state, not application readiness certification.

The API HTTP evidence includes `GET /readyz = 200` and `GET /healthz = 503`; a business authorization request to `POST /v1/authorizations` returned 503. The API is not currently serving protected authorization operations. Keep that distinction explicit.

## Stage 1 — review and governance

**Status: PARTIALLY COMPLETE — BLOCKED on independent human approval and branch protection.**

Evidence:
- Candidate PR #175, exact head SHA and five passing workflow runs above.
- Owner-authored AI-assisted review has GitHub state `COMMENTED`, not `APPROVED`.
- No review threads.
- `main` unprotected; no rulesets; required status checks off; owner-only CODEOWNERS.

Required closure:
1. A real independent collaborator/team reviews the exact candidate head.
2. Configure a ruleset/branch protection requiring at least one approval from someone other than the PR author, dismissing stale approvals or requiring approval of the latest push, and requiring the intended CI checks.
3. Re-read GitHub metadata after the change and confirm protection and required checks are enabled.

The available connected GitHub integration could read governance metadata but did not expose a branch-protection/ruleset write operation. Do not claim governance is closed until GitHub reports the settings active.

## Stage 2 — real identity and authenticated OPA

**Status: NOT COMPLETE — BLOCKED on real identity-provider and secret/certificate provisioning.**

The candidate source includes an authenticated OPA runtime:
- dedicated M2M identity and OAuth client-credentials flow;
- OPA HTTPS on port 8080;
- public RS256 JWKS, issuer, audience, client identity and `opa.decide` scope checks;
- RFC 9068 access-token validation and a short maximum token lifetime;
- default-deny OPA authorization limited to the decision endpoint.

The live Railway variable-name inventory does not show the required OPA service variables:
- `PACA_OPA_AUTH_CONFIG_JSON`
- `PACA_OPA_TLS_CERT_PEM_B64`
- `PACA_OPA_TLS_KEY_PEM_B64`

The live API inventory does not show its OPA OAuth client settings (`PACA_OPA_OAUTH_*`) or `PACA_OPA_TLS_CA_PEM`. Its inbound JWT variable names exist, but their values are redacted in the connected view and the live identity-provider contract has not been verified. The currently deployed OPA remains the older private unauthenticated HTTP deployment.

Required closure:
1. Confirm and administer the authoritative production IdP tenant.
2. Provision a dedicated OPA M2M client with the exact issuer, audience/resource, client ID, subject, `opa.decide` scope and token lifetime contract.
3. Issue and safely distribute the OPA TLS certificate/key and CA chain. The certificate SAN must match the private OPA hostname used by the API.
4. Store values directly in the appropriate Railway secret fields/secret manager; do not put secrets in Git, issue comments, logs or chat.
5. Verify valid and invalid tokens, expired tokens, wrong issuer/audience/client/subject/scope, invalid signature, TLS hostname/CA validation and denial of OPA administrative routes against the actual hosted OPA.

CI-generated keys, local Keycloak and deterministic token fixtures do not prove the real production IdP or Railway credentials work.

## Stage 3 — stored-routine and legacy-consumer review

**Status: PARTIALLY COMPLETE — INVENTORY EVIDENCE EXISTS; DBA SOURCE REVIEW AND EXTERNAL CONSUMER ATTESTATION REMAIN OPEN.**

The deployed read-only inventory log exposed signatures, result types, owners, `SECURITY DEFINER` flags, catalog dependency entries and definition hashes for five routines:

| Routine | Definition SHA-256 |
|---|---|
| `paca_guard_ai_application_update()` | `1a71ff6696574cfbff95990ddb1ae01ec1f91b55a9ba3ea2d7a169b8b955fc19` |
| `paca_lock_ai_application_for_execution(text, uuid)` | `2b1ed89f357d115fb8428b79850db6ce9a5461f0f2c5b8e208d5e059f514cb73` |
| `paca_register_ai_application(...)` | `7ad9f5d6f2cca65c583951f34f597bbf4b605d2042c1d45c72318cff470c1b76` |
| `paca_reject_ai_application_review_mutation()` | `5ebd258b91afe29ac6b3de28a77d28753eb8e9ceb6725ca25955699e2a3be91a` |
| `paca_review_ai_application(...)` | `39a11d2d3ab563eabd2926323cc08b3d54a01c02daf7533b234246b85c93da57` |

The two trigger routines list their attached trigger dependencies. The three `SECURITY DEFINER` routines have no inbound dependencies reported by this particular catalog query. This does not prove that dynamic SQL, offline applications or external consumers do not call them.

Important evidence limitation: the read-only inventory deliberately does not print stored-routine source text to Railway logs. The available connected tools returned metadata and hashes, not the full live function bodies. The routine source must be retrieved securely by an authorized DBA, reviewed, and matched to these exact hashes. External legacy consumers must be separately searched across deployed services, workers, scheduled jobs, scripts, dashboards, reports and third-party integrations.

The PR #175 description records a fresh `PACA_MIGRATION_PREFLIGHT_PASS` and digest prefix `c4383e7fd071` for migration-runner deployment `65a5ce8e-26db-4a27-bb92-f64998876f44`. During this audit, filtered log retrieval for `PACA_MIGRATION_PREFLIGHT_PASS`, `PREFLIGHT_REPORT` and `PACA_MIGRATION` returned no matching event for that deployment; the fetched log ended with the read-only privilege inventory. The event/digest claim therefore remains **not independently reproduced from the available deployment log retrieval** and must be confirmed with a fresh, complete preflight record before using it as migration evidence.

Do not set `PACA_MIGRATION_STORED_ROUTINES_REVIEWED=true` or `PACA_MIGRATION_LEGACY_CONSUMERS_REVIEWED=true` until actual independent review is complete. No schema migration was performed.

## Stage 4 — backup-only service and credential boundary

**Status: PARTIALLY COMPLETE — SERVICE EXISTS; SECRET BOUNDARY AND INDEPENDENT RESTORE NOT VERIFIED.**

A separate `paca-backup-runner` service exists and uses `Dockerfile.backup-runner`. The migration and backup images have distinct code responsibilities.

The current Railway variable-name inventories show:
- backup runner has backup object-store credentials, bucket/endpoint and encryption key, but no database URL or DB CA variable in the inventory; it therefore has not been shown ready to take a new database backup independently;
- migration runner still has the same backup-related variable names alongside migration-only settings. Dockerfile separation alone did not separate Railway environment variables.

The latest backup-runner deployment log retrieved for `d16d944a-0ad7-4349-a582-ca2b15f29eaf` contains VM boot, an empty log record and VM stop only. It does not expose the PR-described `PACA_PROTOTYPE_BACKUP_AUDIT_INCOMPLETE` event or a passing recovery record. The PR description reports seven backup pairs restored, four with data-fingerprint comparison and three with object-inventory verification only, but the fetched deployment log did not reproduce that evidence. Treat the claim as not independently verified from this runtime log retrieval.

The backup Dockerfile currently runs as root for its isolated PostgreSQL restore-cluster lifecycle. This is a known privilege-review/hardening item; do not change it without testing the restore implementation under a narrower user.

Railway PostgreSQL reports no native volume backups or schedules and PITR disabled. No Railway Pro upgrade is part of this plan. Existing backup objects must not be deleted.

Required closure:
1. Provide the backup runner a least-privileged backup DB identity and verified DB CA using the intended secure configuration path.
2. Move backup-only secrets off the migration runner only after confirming no migration/preflight operation still depends on them. The variable-name-only connector cannot delete or unset existing variables; use the Railway dashboard/authorized configuration interface for removal.
3. Run a fresh backup and isolated restore from the dedicated backup runner, with complete evidence: object keys, integrity hashes, database object counts/fingerprints and restored database verification.
4. Review whether the restore process can run as non-root; keep root only with a documented tested necessity and least capability boundary.

## Stage 5 — docs and exact staged configuration

**Status: STAGED AND MORE COHERENT; NOT ACCEPTED OR DEPLOYED.**

Railway patch:
- ID `6367146b-1492-4438-bb30-4c919892c18d`
- status `STAGED`
- current change count `23`
- Railway marks it non-destructive.

Inspected staging aligns API, OPA and migration runner to candidate commit `1bd83a8de9cc2aaa1958445440742f2d6180f342`. It selects the authenticated OPA Dockerfile and OPA entrypoint, the dedicated migration Dockerfile and migration helper, and sets migration mode to preflight. It preserves the API maintenance start command and stages the OPA URL, policy revision and enterprise enforcement variables.

This is more coherent than the earlier 16-change version, but is not a deployable cutover: required production OPA credentials/certificates are absent/unverified, API still runs maintenance mode, DBA review is open, and backup isolation/restore is incomplete. Do not accept the patch. No deployment or migration is authorized by this record.

The older runbook and security audit retain dated snapshots for historical traceability. This file is the current 14 December status reference; older contradictory values should be treated as historical, not current.

## Stage 6 — hosted E2E and rollback

**Status: NOT STARTED.**

Do not begin Stage 6 until Stages 1–5 have been closed with recorded evidence. Even after those gates pass, Stage 6 needs separate explicit production-deployment authorization.

The authorized test plan should cover:
- authenticated API requests with valid, invalid, expired, wrong-issuer and wrong-audience caller tokens;
- OPA M2M authentication, TLS hostname/CA validation, default-deny and administrative endpoint denial;
- PostgreSQL TLS, runtime-role privileges and cross-tenant read/write isolation;
- allow/deny/default-deny decisions with expected policy revision;
- audit integrity, event correlation and absence of secrets in logs;
- a controlled rollback to the matched prior API/OPA configuration and documented database recovery decision.

No hosted E2E or production rollback test is claimed by this snapshot.

## Actions not performed during this audit

No Railway staged patch was accepted; no API/OPA deployment or restart was triggered; no production secrets were set, changed or rotated; no DB DDL, migration, role/grant/index/extension change or row mutation was performed; no backup object or database volume was deleted; no Railway plan upgrade was made. Documentation is being prepared on a separate GitHub branch, not on the Railway-connected release branch.
