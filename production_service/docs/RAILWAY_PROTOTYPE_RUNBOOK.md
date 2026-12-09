# PACA++ Railway prototype runbook

This runbook is for the Railway prototype project only. It does not turn the
prototype into a production deployment and it never replaces the separate
database administrator, identity-provider, or incident-response controls.

## Current services

The backend Railway project has three core runtime services:

- `paca-api`: PACA FastAPI authorization and protected-action gateway, rooted at `production_service/`.
- `paca-opa`: pinned OPA 1.21.3 policy decision service, built from the dedicated `codex/paca-plus-plus-opa-ai-security` branch's root `Dockerfile`. It listens on Railway's HTTP port (`8080`) and is reachable privately as `opa.railway.internal:8080`.
- `Postgres`: Railway PostgreSQL with the persistent application data volume.

The Railway project also has a separate one-shot utility service currently named `paca-migration-runner`. Its configured entrypoint runs `production_service/scripts/railway_prototype_backup.py` for database/backup audits, encrypted backups and isolated restore verification. **It does not apply SQL schema migrations and it is not a continuously running API service.** Its service name is historical and should not be interpreted as a migration capability. It has no scheduled execution unless a schedule is explicitly configured.

The public `PACA-Plus-Plus-Demo` website is in a different Railway project. It is intentionally isolated and is not part of this backend project or its live request path.

Do not merge the dedicated OPA branch into `main`; it is intentionally isolated
so the policy service cannot accidentally build the API image.

**The OPA Dockerfile copies the branch-root `data.json` and `policies/` directory.**
Those root-level files are the deployed policy bundle. Keep them byte-for-byte
synchronized with the reviewed candidate files
`production_service/opa/data.json` and
`production_service/opa/policies/authz.rego` in the same `main` candidate.
Changing only the nested `production_service/opa/` copy does not change the
bundle that this dedicated OPA Dockerfile builds.

## OPA bundle and API revision must match

The API and OPA are deployed from separate sources in this Railway project. The API checks the policy revision returned by OPA against its configured `PACA_EXPECTED_POLICY_REVISION`. Before an API release, run `python paca_deploy.py policy-check` from the exact candidate `production_service/` tree and record the resulting digest. Update the dedicated OPA branch's root `data.json` and `policies/authz.rego` from that same candidate, then verify that the root-level content matches exactly. The OPA service must return that revision marker before the API/OPA pair is considered compatible. A mismatch is fail-closed and can make the API unready.

Do not update the API source or expected-revision variable by itself. A revision mismatch makes policy decisions fail closed and can make the API unready. Stage and review a matched API/OPA release, verify OPA returns the candidate digest using a synthetic decision, then verify API `/readyz` and the documented synthetic authorization/execution smoke checks. Coordinate the API and OPA cutover with the database migration and maintenance window. Keep a known-good, mutually compatible API/OPA pair available for rollback; do not roll back only one side.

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

