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
