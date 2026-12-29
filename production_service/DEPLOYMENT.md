# PACA++ production-service deployment guide

## What this deployment profile does

This guide and `paca_deploy.py` provide one repeatable setup and operating path for the existing production-service gateway. They do **not** replace or weaken the authorization architecture.

The database schema migration restores the canonical RLS policy and trigger set on the four authorization tables. Existing custom policies and non-internal triggers on those tables are removed during schema reapplication; these tables do not support operator-added policies or triggers.

The Compose stack still includes:

- the FastAPI gateway and verified access-token checks;
- OPA policy decisions on a private control-plane network;
- PostgreSQL permits, execution records, audit events and tenant RLS;
- the short-lived HMAC-signed tenant context;
- the configured protected-action adapters.

The helper automates local configuration generation, verifies that the checked-in application authorization policy revision is the deterministic SHA-256 digest of all files beneath `opa/policies/` plus canonical `opa/data.json` (excluding only `paca.meta.revision`), validates the Compose configuration, and provides consistent start/status/log/stop commands. This digest is a source identity, not a signature, image-provenance attestation, or proof that a separately managed remote OPA is running the same bundle. It does not provision an identity-provider tenant, create user claims or roles, configure external TLS/network infrastructure, migrate an existing database volume, or certify a deployment.

## Prerequisites

- Python 3.11 or newer. The helper uses only the Python standard library.
- Docker Engine or Docker Desktop with Docker Compose v2 supporting `up --wait`.
- An OIDC identity provider reachable over HTTPS.
- An access-token audience configured for this API (the default example is `paca-api`).

## First installation

The bundled Compose API always requires registration and an active enterprise policy for protected operations. Its health check uses `/readyz/enforcement`. This checks enforcement settings, the database and OPA. It cannot attest to issuer configuration, workload approval or data quality.

**Existing installations** — Before upgrading, back up and rehearse restoring the database. Apply the ordered schema and grants with protected traffic stopped. Set both enforcement flags to `true` in the existing `.env` without regenerating secrets. The CLI refuses a missing or disabled flag before launch. Direct Compose uses fixed values even if the shell or `.env` says `false`. Inventory and approve workloads and their policies before routing traffic. Old clients may receive denials until onboarding is complete.

Run these commands from the `production_service/` directory:

```sh
python paca_deploy.py policy-check
python paca_deploy.py init
python paca_deploy.py check
python paca_deploy.py up
python paca_deploy.py status
```

During `init`, provide the HTTPS OIDC discovery document address, usually ending in `/.well-known/openid-configuration`, and the audience that the identity provider will place in PACA access tokens. The helper retrieves the issuer and JWKS URI from that document, without following redirects.

The helper then creates `.env` with:
- independent random 32-byte values for the PostgreSQL administrator password, restricted runtime password and tenant-context HMAC key;
- the verified SHA-256 revision of the application authorization Rego sources and policy data from `opa/data.json`;
- the discovered issuer and JWKS URI;
- the audience and access-token purpose-claim defaults.

On POSIX systems the file is created with owner-only permissions (`0600`). The repository ignores `production_service/.env`; never commit this file or copy its secrets into prompts, logs, issue reports or source control. The helper refuses to overwrite an existing `.env` file.

For non-interactive setup:

```sh
python paca_deploy.py init \
  --discovery-url https://identity.example.org/realms/example/.well-known/openid-configuration \
  --audience paca-api
```

Replace the example address and audience with values from your own identity-provider configuration.

The `policy-check` command does not require `.env` or Docker. It normalizes text-file line endings before hashing, so a Windows CRLF checkout and a Unix LF checkout of the same policy sources produce the same revision. When an authorization Rego source or application policy-data value changes, run it first. It fails when `paca.meta.revision` is stale and reports the digest to record in `opa/data.json`; then rerun `policy-check` and regenerate or update `PACA_EXPECTED_POLICY_REVISION` before deployment. The gateway compares OPA's returned revision with that configured value and fails closed on mismatch.

This check covers the application decision policy under `opa/policies/` and `opa/data.json`. The separate `opa/remote_auth/` system policy, OPA container image, deployment configuration, and live remote bundle are not part of this digest. It does not implement signed policy promotion, approvals, policy administration, rollback, or runtime source attestation; keep OPA management interfaces restricted and use a separately reviewed release process.

## Identity-provider configuration is still required

The helper reads public OIDC metadata; it does not create or configure an identity tenant. Before issuing PACA tokens, configure the provider to issue **RS256-signed access tokens** with:

- `sub`, `iss`, `aud`, `exp` and `iat`;
- an administrator-controlled `tenant_id`;
- the configured access-only purpose marker, by default `token_use=access`, present in access tokens and absent from ID tokens;
- administrator-controlled roles, tools and scopes required by the checked-in Rego policy.

The audience must match the value used with `init`. Never map tenant membership, scopes or privileged roles from user-editable profile fields. The current policy permits the `admin` role to bypass resource-owner matching, so grant that role only through an administrator-controlled identity assignment.

See [IDENTITY_PROVIDER.md](IDENTITY_PROVIDER.md) for the generic claim contract and Keycloak test-provider example. See [AUTH0_INTEGRATION.md](AUTH0_INTEGRATION.md) for the supplied UK Development tenant's Auth0 configuration.

## Provision trusted tenant resources

PACA++ currently has no separate tenant registry table. The identity provider supplies the trusted `tenant_id` claim; each provisioned protected resource stores that exact tenant ID and the owner's exact access-token `sub`. Creating an identity-provider tenant, assigning users, and issuing trusted claims remain identity-administration tasks. The tool below creates only `protected_resources` rows; it does not create users, roles, scopes, API clients, files or external resources.

Install the service dependencies from this directory:

```sh
python -m pip install -e .
```

Create a reviewed JSON manifest outside source control. For example:

```json
{
  "resources": [
    {
      "tenant_id": "tenant-issued-by-your-idp",
      "resource_id": "smoke-file-001",
      "owner_id": "exact-sub-claim-of-the-owner",
      "kind": "file",
      "status": "active",
      "attributes": {
        "relative_path": "smoke/owner-check.txt"
      }
    }
  ]
}
```

The sample values are placeholders. Replace them with the exact trusted tenant ID and subject from your identity-provider configuration. For a `file` resource, place a non-sensitive test file at that relative path under the configured `PACA_FILE_ROOT` before running the smoke check. The path is trusted metadata, not a caller-supplied path.

Provision from `production_service/`:

```sh
python paca_provision.py resources \
  --manifest ./resources.json \
  --actor "operator@example.org"
```

With the local Compose deployment, the tool uses `docker compose exec` to connect to the database container over its local socket as the bootstrap database administrator; it does not publish a database port or put the administrator password in the API container. For a separately managed PostgreSQL deployment, set `PACA_ADMIN_DATABASE_URL` in the process environment to a dedicated administrative connection string containing `sslmode=verify-full`. That role must have `BYPASSRLS` (or superuser), INSERT privileges on `public.protected_resources` and `public.audit_events`, and `USAGE` on `public.audit_events_event_id_seq`. The tool explicitly rejects `paca_runtime` and roles without those privileges.

The provisioning operation is intentionally create-only. The manifest is limited to 500 resources, each attributes object is limited to 64 KiB, only `active` or `inactive` initial states are accepted, and duplicate tenant/resource identities fail rather than changing an existing owner or authorization context. The whole manifest and its audit rows are committed in one database transaction; any insert failure rolls the full batch back. Each resource receives an append-only `resource_provisioned` audit event containing the operator label and provisioning source. The `--actor` value is an operator-supplied audit label, not cryptographic proof of the person's identity; protect the host, shell access and administrative credential accordingly.

Do not add a provisioning API route or grant INSERT/UPDATE on `protected_resources` to the application role. Trusted resource ownership, status, kind and attributes are authorization inputs.

## Verify a live deployment end to end

After the API is ready and a non-sensitive smoke-test file has been provisioned, obtain three short-lived access tokens from your real identity provider:

- an owner token whose `sub` and `tenant_id` match the provisioned resource;
- a different subject in the same tenant with the same `file:read` scope, without the privileged `admin` role;
- a token for a different tenant.

All three tokens must otherwise satisfy the configured RS256, issuer, audience, expiry and `token_use=access` contract. Use dedicated test identities and never use real customer content. The verifier decodes the JWT claims payload only to validate the test scenario: the owner and same-tenant non-owner must both have `file:read`, neither may have the privileged `admin` role, their `tenant_id` values must match, and their `sub` values must differ. The cross-tenant token must have a different tenant. This local payload inspection is not authentication; the API remains responsible for validating each token's RS256 signature and claims. The verifier checks the API's specific `authorization_denied`, `resource_not_found` and `execution_not_found` response codes.

Set the values in the shell environment, not as command-line arguments:

```sh
export PACA_VERIFY_OWNER_TOKEN='<short-lived owner access token>'
export PACA_VERIFY_SAME_TENANT_NONOWNER_TOKEN='<short-lived same-tenant non-owner token>'
export PACA_VERIFY_OTHER_TENANT_TOKEN='<short-lived other-tenant access token>'
export PACA_VERIFY_RESOURCE_ID='smoke-file-001'
# Optional when .env is not available to this command:
export PACA_VERIFY_EXPECTED_POLICY_REVISION='sha256:ee60217da68229ea92b4572fab8de73bfc886bf18b31fee3c506ff14e5835d61'
# Optional; non-loopback HTTP is rejected:
export PACA_VERIFY_API_URL='http://127.0.0.1:8000'

python paca_deploy.py verify

unset PACA_VERIFY_OWNER_TOKEN PACA_VERIFY_SAME_TENANT_NONOWNER_TOKEN \
  PACA_VERIFY_OTHER_TENANT_TOKEN
```

The verifier sends a real `file.read` authorization request with the owner token, executes the resulting short-lived permit with a fresh idempotency key, and checks the persisted execution status. It then expects a 403 for the same-tenant non-owner and 404 for the other tenant attempting to access both the resource and the owner's execution. It checks the policy revision returned by the authorization response against the configured revision when that value is available. File contents are checked for a successful response but are never printed.

For a remote API URL, use HTTPS. The command does not mint tokens, configure the identity provider or provision the resource/file for you. It also does not exercise every protected action, every downstream adapter, remote OPA authentication, host-level bypass, backup/restore or operational controls. It is a deployment smoke check for one real file-read route, not a penetration test or production certification. Always use dedicated synthetic identities and data; avoid running it against customer resources. Treat the tokens as secrets and unset them after the check.

## AI application registry and approval enforcement

This revision adds a tenant-scoped AI application registry to the active gateway.
It is separate from the protected-resource inventory: a registered workload is
not trusted merely because it can present a valid token.

The registry API requires an administrator-controlled role claim:

- `admin` or `security`: register applications and submit lifecycle reviews;
- `admin`, `security` or `auditor`: read the application inventory and review history.

The identity provider must issue a verified `workload_id` claim for agent
workloads. If that claim is absent, the gateway uses the verified token
`sub` as the workload identity. The registered `workload_subject` must match
that value exactly. Do not accept a workload identity or approval status from
operation JSON, model output or an untrusted profile field.

### Database migration and safe enablement

The application registry, risk, monitoring, incident, enterprise-policy,
policy-inheritance and risk-mitigation/evidence tables plus restricted grants
are installed by the ordered SQL files:

1. `paca_service/schema.sql`
2. `paca_service/security_monitoring.sql`
3. `paca_service/incident_management.sql`
4. `paca_service/enterprise_policy.sql`
5. `paca_service/policy_inheritance.sql`
6. `paca_service/risk_mitigation.sql`
7. `paca_service/tenant_directory.sql`
8. `paca_service/evidence_vault.sql`
9. `paca_service/runtime_grants.sql`

Apply every file using the trusted database migration administrator, in that
order, before deploying this code to an existing database. Stop the existing
API and every worker using the `paca_runtime` database credentials before
starting role bootstrap or any migration, and keep them stopped until role
hardening, all migrations and HMAC-key provisioning have completed and been
verified. Before `schema.sql`, run
`production_service/db-init/000-runtime-role.sh` from a trusted migration
host as the database administrator. This idempotent bootstrap must use
`PACA_RUNTIME_PASSWORD` equal to the password currently configured for the
API's `PACA_DATABASE_URL`; do not unintentionally rotate it, and coordinate
any deliberate rotation with the API secret before restart. It resets runtime
role attributes, removes direct role memberships, and revokes database-level
`CREATE` from `paca_runtime` and `PUBLIC`. The schema expects the
`paca_runtime` role to exist and then restores trusted ownership and removes
runtime access to authorization tables, the private signing-key store and
security-definer entry points; the grants transaction restores only the
reviewed runtime capabilities. If the grants
migration or key provisioning fails, leave runtime services stopped until the
migration is repaired. Take and verify a backup first, follow the existing
volume-upgrade procedure, and never run these SQL files as `paca_runtime`. The schema migration detects the older text-ID enterprise registry
layout and preserves it by renaming the existing tables to
`ai_applications_legacy` and `ai_application_reviews_legacy`. It does not
cast legacy text IDs to UUIDs or discard legacy review records. Existing
constraints, indexes, inbound foreign keys and tenant RLS policies remain with
the renamed archive tables. The new gateway uses fresh UUID-backed
`ai_applications` and `ai_application_reviews` tables. The runtime grants
migration reclaims ownership of the legacy tables and removes all
`paca_runtime` access to them; they remain available to trusted database
administrators for historical review or a separately planned data migration.

The schema migration resets the canonical policies/triggers for the existing
authorization tables; do not add operator policies or triggers to those tables.

Keep protected traffic stopped during migration and onboarding. The
registry, risk-treatment and policy APIs require their tables even when enforcement is
disabled, so all nine SQL files must be applied before deploying this package.
After migration, provision each intended workload through the registry API.
Registration always creates a `pending` record; a separate `admin` or
`security` reviewer must approve it. The registrant and declared owner cannot
approve their own application. A revoked application is terminal.

Example registration request (use synthetic values and a short-lived
administrator access token):

```sh
curl --fail-with-body -X POST "$PACA_API_URL/v1/applications" \
  -H "Authorization: Bearer $PACA_ADMIN_ACCESS_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "workload_subject": "demo-customer-support-agent",
    "name": "Customer Support AI",
    "owner_subject": "demo-owner-subject",
    "department_id": "customer-service",
    "provider": "demo-provider",
    "model": "demo-model",
    "purpose": "Answer synthetic customer support questions",
    "environment": "demo",
    "data_scopes": ["support-records"]
  }'
```

The response contains the generated `application_id` and starts with
`status=pending`. A separate reviewer then submits:

```sh
curl --fail-with-body -X POST \
  "$PACA_API_URL/v1/applications/$PACA_APPLICATION_ID/reviews" \
  -H "Authorization: Bearer $PACA_REVIEWER_ACCESS_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "new_status": "approved",
    "rationale": "Independent reviewer approved the synthetic workload.",
    "conditions": {"ticket": "DEMO-001"}
  }'
```

Verify the inventory and review history through
`GET /v1/applications` and
`GET /v1/applications/{application_id}/reviews`. Confirm that the registered
workload subject exactly matches the value in a short-lived workload token.

Before admitting protected traffic, verify independent approvals. With enforcement
enabled, an unknown, pending, suspended or revoked workload is denied before
OPA evaluation; the registry is checked again when a permit is created and
again during execution. Permit creation checks approval under a row lock in the
same transaction that inserts the permit, so a suspension committed while OPA
is evaluating cannot leave a newly issued permit. The PostgreSQL execution-claim
transaction locks the registry row and checks its current state
before it creates a claim or returns an idempotently replayed result. A suspension
or revocation that commits before the claim is therefore observed and denied.
If the execution claim obtains the row lock first, the reviewer waits. While
the execution remains `executing`, suspension/revocation returns a conflict
instead of implying that an external effect can be cancelled. Once the adapter
outcome is finalized (or recovered as `unknown`), the reviewer can proceed.
Suspension/revocation then invalidates all still-issued permits for the workload
in the same transaction as the status and review-history update. An arbitrary
external effect already dispatched by an adapter is not claimed to be cancelled.

Execution records retain the workload identity that was authorized for that
claim. When enforcement is enabled, execution-status lookup requires both a
currently approved workload and a match with the recorded workload identity.
This prevents another workload sharing the same human `sub` from reading the
first workload's execution status. Older execution records without a workload
identity are not returned through the workload-filtered status route. Registry
database failures fail closed.

This is a deliberately small approval lifecycle, not a complete workforce IAM,
credential issuance, risk-management, policy-authoring or incident-management
system. Workload data scopes are recorded as inventory metadata in this
increment; they are not yet a general-purpose data-scope policy engine.

## Enterprise policy lifecycle and data protection

The enterprise-policy migration adds one tenant-scoped policy assignment per
registered AI application. Each policy has immutable, numbered versions and
append-only history. An initial version starts as `draft`; a policy version
must pass the policy test endpoint, then be reviewed by a different
`admin` or `security` subject before it can be activated. The policy author
cannot approve their own version. Activation replaces the prior active version;
activating a previously approved version is the rollback operation. Deactivation
removes the active version and leaves protected calls denied when mandatory
enterprise-policy enforcement is enabled.

The policy definition is deliberately narrow and validated by the API:

- `allowed_actions` contains the exact protected action identifiers allowed
  for that registered application.
- `data_protection` requires exactly one rule for each baseline detector:
  `email`, `phone`, `payment_card`, `credential` and `pan`. Optional
  `iban`, `ssn`, `cloud_key` and `private_key` detectors may be added once.
- Each detector has separate `input_action` and `output_action` values:
  `allow`, `redact` or `block`. Detectors classified as `restricted`
  (`payment_card`, `credential`, `pan`, `iban`, `ssn`, `cloud_key`
  and `private_key`) cannot be configured to `allow` on either channel;
  they must be redacted or blocked. `allow` remains available for the
  `confidential` email and phone detectors.

The deterministic detectors are regular-expression/format heuristics. Payment
card candidates are checked with Luhn; the credential detector recognizes
common secret-bearing JSON field names, labelled secrets, bearer tokens,
JWT-shaped values, common GitHub/Slack/Google/OpenAI token formats and
credential-bearing database URLs; PAN detection uses a fixed format. These
patterns can produce false positives and do not reliably detect encoded,
split, obfuscated, binary, image or document-embedded secrets. This is not an
exhaustive detector for all personal, financial, health, confidential or
credential data, and must not be represented as a general-purpose DLP engine.

Governance API lifecycle:

1. Create a policy with `POST /v1/policies`.
2. Run allow, redact and block cases for every configured detector on both input and output channels using
   `POST /v1/policies/{policy_id}/versions/{version_number}/test`.
3. Obtain independent review using
   `POST /v1/policies/{policy_id}/versions/{version_number}/review`.
4. Activate using
   `POST /v1/policies/{policy_id}/versions/{version_number}/activate`.
5. Inspect current policy versions using `GET /v1/policies` and
   `GET /v1/policies/{policy_id}/versions`; inspect append-only lifecycle events
   using `GET /v1/policies/{policy_id}/history`; rollback by activating a prior
   approved version; deactivate using `POST /v1/policies/{policy_id}/deactivate`.

The policy definition and its digest are loaded from tenant-scoped PostgreSQL,
bound into the authorization context and included in permit validation. The
gateway checks the active policy again at execution; the database execution
claim takes a shared lock on the active policy rows using a signed-context
`SECURITY DEFINER` function, so activation, rollback and deactivation
serialize against the final local claim. Policy activation and deactivation are
also refused while a protected effect for that application remains in the
`executing` state, keeping the selected version stable through output inspection
and durable result finalization. If the version changes between
authorization and claim, the old permit is revoked and no adapter is called.

For input, PACA++ applies allow/redact/block before OPA and before a permit is
issued. If redaction is required, only the redacted arguments are sent to OPA
and the adapter; the original request digest remains bound to the permit.
For adapter output, PACA++ applies the policy before persisting/releasing the
result. Redacted data is replaced with deterministic placeholders; blocked
output is not returned and only a safe block marker is retained for idempotent
replay. Audit events record policy/version/digest, direction, outcome, reason,
detector, classification, action and count; they do not record matched values.
If output inspection or its durable audit fails after the external effect, the
execution is classified as unknown and the raw result is not released.

`PACA_ENFORCE_ENTERPRISE_POLICY=true` requires
`PACA_ENFORCE_AI_APPLICATION_REGISTRY=true`. Both are mandatory in bundled Compose. Complete the ordered migrations and runtime grants first.
Use authorized governance identities to register workloads, obtain independent reviews and
activate policies while protected traffic remains stopped. An approved workload without
an active policy is denied. For other deployment methods, explicitly configure both flags
and check enforcement readiness before exposing the service. A generic readiness response
alone does not establish policy enforcement.

## Daily operation

Run these commands from `production_service/`:

| Command | Purpose |
|---|---|
| `python paca_deploy.py check` | Validate required settings, independent secrets, HTTPS identity URLs, policy revision and rendered Compose configuration. Does not start services. |
| `python paca_deploy.py up` | Recheck configuration, build images, start the stack and wait for the API readiness check. |
| `python paca_deploy.py status` | Show Compose container status and API liveness/readiness. |
| `python paca_deploy.py logs` | Follow the last 100 lines of Compose logs. |
| `python paca_deploy.py down` | Stop services while preserving database and file volumes. |

The API is bound to `127.0.0.1:8000`. It is not exposed directly to the public internet. `/healthz` checks process liveness; `/readyz` checks PostgreSQL signed-context verification and a real OPA deny-by-default decision with the expected policy revision.

The readiness check does not prove that an external identity provider will issue a suitable token, that a particular user/tenant/resource has been provisioned, or that every configured downstream effect works. Test those flows with synthetic identities and resources before use.

## Database initialization and existing data

On a **new empty PostgreSQL volume**, the official PostgreSQL image runs the mounted initialization scripts. They create the restricted runtime role, schema and grants, and provision the tenant-context HMAC key.

Initialization scripts do not run again for an existing database volume. The helper deliberately does not run schema migrations automatically during every start. This avoids silently changing an established database or running privileged migrations with the application runtime identity.

For an existing installation:
1. take a backup and verify that it can be restored;
2. follow the backup-first, administrator-only upgrade procedure in [the production-service README](README.md#upgrading-an-existing-volume-safely);
3. confirm the schema, grants and key provisioning completed before starting the API.

Do not use `docker compose down -v` or delete the named volumes to solve an upgrade problem. The `down` command above intentionally does not use `-v`.

## Railway production verification status — 15 December 2026

This section records the observed Railway environment for this repository; it is a dated operational snapshot, not a deployment promise. The project is `paca-plus-plus-prototype`, environment `production`, region `iad`. The separate `PACA-Plus-Plus-Demo` project is not this backend.

- The live `paca-api` service's start command is `python -m paca_service.maintenance`. It is intentionally in maintenance mode and is not an operational protected-action gateway, even though its latest deployment is marked successful.
- The latest `paca-opa` deployment failed during container creation because the live Dockerfile placed the binary at `/opa` while the then-live Railway start command called `opa` by PATH name. The service is private (no public domain). A Railway patch is staged to use `production_service/opa/Dockerfile.railway-authenticated`, whose Python entrypoint executes `/usr/local/bin/opa` by absolute path, and to remove the conflicting explicit start command. This is a plausible correction but is not live or verified. The candidate entrypoint also requires `PACA_OPA_AUTH_CONFIG_JSON`; that variable is absent from the currently reported OPA variable names. The API service's current variable-name list also does not show its OPA OAuth client-credentials settings. Complete the reviewed OIDC auth config and secret provisioning before deployment, then verify startup, listener address/port, health, certificate/key pairing, API trust, token issuance/claims, policy authorization and fail-closed behavior.
- The API patch stages the OPA endpoint, expected policy revision and CA certificate. Staging these variables does not prove that the API has loaded them or completed a verified TLS handshake. A complete acceptance test must run from the API network identity to the OPA private endpoint and verify server certificate chain/name, mutual trust expectations where applicable, OAuth client-credentials exchange, audience/resource, issuer, client identity and required scope, OPA default-deny policy, expected policy revision, allow and deny decisions, timeout behavior and fail-closed behavior. Capture redacted request IDs, status and certificate metadata; never publish tokens or private keys.
- The PostgreSQL service is standalone with one 500 MB volume. PITR is disabled and no Railway backup schedule is configured. The latest 15 December 08:33 UTC backup-runner log records `PACA_PROTOTYPE_BACKUP_RESTORE_PASS`: a 14,594-byte encrypted archive was downloaded/decrypted and both `postgres` and `railway` databases passed `snapshot_consistent_logical_data` integrity checks in that run. This is a successful test of that specific archive, not a recurring schedule, PITR, or proof that older orphan evidence has been reconciled. The object-storage bucket exists, but its existence is not proof of complete inventory, retention lock, or restore. The backup and migration runners are separate one-shot services; the migration runner's latest preflight succeeded but did not apply DDL or approve privileges.
- The 20-field Railway patch remains staged. Review all staged changes together against the exact branch/commit and live values before considering deployment. Do not accept a patch that changes API/OPA/runner configuration as a blind bundle.
- The dashboard has seven panels. No monitors or project webhooks were configured at the inspection time. Railway edge tracing is enabled for API and OPA, but full application/DB OpenTelemetry export and alerting remain unverified.

**Historical operational gate (dated snapshot only):** the maintenance-mode and schema-change restrictions below describe that earlier inspection. Follow the [canonical hosted prototype contract](docs/RAILWAY_GITHUB_RECONCILIATION.md#canonical-hosted-prototype-contract) and independently verify current state before any release. At that checkpoint: keep the API in maintenance mode and do not apply schema changes. First resolve the OPA executable/entrypoint failure; verify the authenticated TLS/token path from API to OPA; complete DB ACL and SECURITY DEFINER routine review; reconcile and restore a historical encrypted backup in isolation; configure and test recurring recovery evidence and alert delivery; then run controlled synthetic authorization, tenant-isolation, revocation and bypass tests. Independent assessment and preregistered benchmark evidence are separate gates. See [the engineering security evidence record](../docs/SECURITY_AUDIT.md).

## Remote services and protected effects

The supplied Compose stack runs OPA privately and uses the private Compose network for database/control-plane traffic. For a remote OPA endpoint, PACA requires HTTPS and one dedicated service-credential mode:

- **Private mutual TLS (hosted prototype):** use the [reviewed API/OPA certificate contract](docs/RAILWAY_GITHUB_RECONCILIATION.md#canonical-hosted-prototype-contract). Do not enable OPA OAuth or bearer settings.
- **Static bearer token:** set `PACA_OPA_BEARER_TOKEN` to a pre-provisioned service token.
- **OAuth 2.0 client credentials:** set `PACA_OPA_OAUTH_TOKEN_URL`, `PACA_OPA_OAUTH_CLIENT_ID`, and `PACA_OPA_OAUTH_CLIENT_SECRET`; set `PACA_OPA_OAUTH_SCOPE` as needed, and configure exactly one audience selector: `PACA_OPA_OAUTH_AUDIENCE` for Auth0's `audience` parameter or `PACA_OPA_OAUTH_RESOURCE` for an RFC 8707 `resource` parameter. Remote OAuth configuration requires an audience selector.

Select exactly one mode for the same service. OAuth token endpoints must use HTTPS (HTTP is accepted only for loopback development endpoints). The OAuth client uses `client_secret_basic`, obtains and caches a bearer token, and refreshes it before expiry. If refresh fails, a still-valid cached token may be used only until its expiry; after expiry, requests fail closed. Supply client secrets through a secrets manager. Use a dedicated least-privilege OAuth client for OPA, not an end-user token or the downstream API client.

The remote OPA operator must separately enable the matching authentication mode and a reviewed default-deny authorization policy. For private mTLS, require and verify client certificates and apply the mTLS-specific decision-surface authorization policy. For bearer modes, enable token authentication. In OAuth mode, that policy must validate the signed service token's audience/resource, issuer, client identity and required scope; in static-token mode, configure a separate administrator-managed policy that securely validates the static credential. In either mode, restrict access to the decision endpoint and explicitly required operational endpoints. Sending a bearer header from PACA does not enable authentication or authorization on OPA. Keep the OPA listener behind HTTPS with certificate verification and network restrictions.

Configured remote effect routes also require HTTPS and a separate service-credential mode:

- **Static bearer token:** set `PACA_API_BEARER_TOKEN`.
- **OAuth 2.0 client credentials:** set `PACA_API_OAUTH_TOKEN_URL`, `PACA_API_OAUTH_CLIENT_ID`, and `PACA_API_OAUTH_CLIENT_SECRET`; optionally set `PACA_API_OAUTH_SCOPE`, and set `PACA_API_OAUTH_RESOURCE` to the downstream API resource URI. Remote OAuth configuration requires this resource indicator.

Do not configure both modes for the downstream API. OAuth settings require `PACA_API_BASE_URL` and configured `PACA_API_ROUTES_JSON` routes. OAuth credentials and token caches are separate from OPA's; configuration rejects reuse of the OPA OAuth client ID, client secret, or resource indicator, and also rejects reuse of the same static bearer token across OPA and downstream API. The downstream service must validate the issued token's audience and scope. PACA does not use an end-user access token for service-to-service calls. Keep all routes administrator-configured; never accept endpoint URLs or credentials from model output or API callers.

Keep `PACA_API_ROUTES_JSON={}` until you have reviewed and tested a specific downstream adapter contract. In particular, test idempotency, timeout-after-commit, redirects, error semantics and reconciliation. An ambiguous outcome is recorded as `unknown`; PACA cannot make an arbitrary remote effect exactly-once.

## Ingress request and connection limits

The Compose stack binds the API to loopback and does not include a public ingress controller. For a single-host deployment, `ingress/nginx-paca.conf` is an example Nginx server configuration with per-source-IP request-rate, concurrent-connection, body-size and upstream-timeout limits. It is a template and must be installed/configured separately; it does not create tenant quotas or replace provider/WAF-level controls. If Nginx is behind another proxy, configure trusted proxy CIDRs before relying on client IP-based limits. Never trust arbitrary `X-Forwarded-For` input.

The application emits JSON request-completion logs with request ID, route template, status and duration, and propagates W3C trace context to OPA and the configured HTTP adapter. Uvicorn raw access logging and HTTPX informational request logging are suppressed so raw request targets and resource identifiers are not duplicated into generic logs; the middleware records route templates instead. The sample Nginx edge log also omits the request path and query string. An optional authenticated `/metrics` endpoint exposes request counters and duration histograms; it is disabled by default. Set `PACA_METRICS_ENABLED=true` and a unique `PACA_METRICS_BEARER_TOKEN` of at least 32 characters only when a private scraper is configured. The sample Nginx config allows `/metrics` only from loopback, and the endpoint independently checks the bearer token. A full OpenTelemetry SDK/exporter, database span instrumentation, dashboards and alert rules remain external.

## Requirements before sensitive enterprise workloads

The Compose helper is a controlled deployment path, not a complete production platform. Before exposing sensitive workloads, the operating organization must also provide:

- authenticated TLS ingress and certificate management;
- network segmentation and outbound egress allowlists;
- rate, request-size, tenant and concurrency limits at the trusted ingress;
- a secrets manager and reviewed credential/key rotation and revocation procedures;
- backup retention, restore drills, migration approvals and disaster-recovery procedures;
- monitoring, alerting, incident response and security log review;
- independently controlled, retention-protected audit export;
- downstream-specific idempotency and reconciliation testing;
- actual host integration and adversarial no-bypass tests for every protected effect path;
- deployment-specific threat modelling and independent security assessment.

A green readiness check or CI workflow is not a penetration test, formal verification, certification, production approval or benchmark result. See [the repository security baseline](../docs/SECURITY_BASELINE.md) for the implemented controls and remaining gates.

### Verify a release with enterprise controls enabled

After onboarding the synthetic fixtures, monitor GET /readyz/enforcement from a trusted network. HTTP 200 requires both workload registry and enterprise policy enforcement plus the existing database and OPA readiness checks. During maintenance this endpoint returns 503. Keep /readyz for the deployment controller during planned migrations. An enforcement readiness check does not exercise a downstream tool.

Run the existing three-identity file.read verification against the staging candidate with the three test workloads approved in their respective tenants and assigned applicable policies. Give the owner a synthetic file whose content the policy allows. Additionally set PACA_VERIFY_UNAPPROVED_WORKLOAD_TOKEN to a same-tenant short-lived token for a distinct unapproved workload with file:read scope and no admin role. Provide PACA_VERIFY_UNASSIGNED_POLICY_TOKEN for a separate approved workload in the same tenant with file:read, no admin role and no effective policy, including inherited assignments. Set PACA_VERIFY_ENTERPRISE_POLICY_DIGEST to the reviewed definition's lowercase 64-character SHA-256 digest. Supply the expected OPA revision as described above. Use synthetic fixtures and keep tokens in environment variables.

    python paca_deploy.py verify --enterprise

The check requires the distinct API denial codes for an unapproved workload and a missing policy and checks the approved owner's permit against the expected OPA revision and enterprise policy digest before executing the read. It then checks owner retrieval, same-tenant non-owner denial and cross-tenant isolation. Record the result alongside the deployed image and schema revisions. Recovery and audit delivery require separate operating evidence.


### Emergency subject suspension and token invalidation

The API reads the optional `PACA_SUBJECT_CUTOFFS_JSON` on process startup.
For the local Compose helper, `.env` is the canonical PACA settings source;
ambient PACA variables and `POSTGRES_PASSWORD` cannot override it at launch.
Use literal single-quoted values for JSON containing interpolation characters or
multiline public CA PEM. The helper rejects ambiguous interpolation and validates
the cutoff list before starting containers. Compose forwards the cutoff list,
private OPA CA, and evidence encryption key/id to the API, not the database or OPA.
The bundled database remains a private local Docker service; external PostgreSQL
TLS configuration belongs to the separately managed deployment profile.
Use a private configuration value containing an array of triples. Each triple
contains the exact verified tenant ID, JWT subject and either a UTC Unix second
or JSON null. For example, `[["test-tenant","test-subject",null]]` suspends
that subject. An integer rejects tokens issued at or before that second.
The default empty array adds no restrictions. Invalid configurations stop startup.

Disable the identity and revoke refresh access at the provider first. Roll out
the setting to every API replica and verify rejection of a previously valid
token, including after rollback. Until replacement finishes, old workers may
still authorize requests. Preserve cutoffs until old tokens expire. Removing
one early can restore access. This check covers the signed subject for the
configured issuer, not other actor claims, in-flight work or the OPA service
credential. It does not replace provider lifecycle controls.

### Governance export correlation

JSON includes `export_authorization`. CSV appends export_request_id,
export_policy_revision, event_request_id, event_policy_revision and
event_resource_id to the original columns. Parse by header. Compare the export
ID with the response X-Request-ID and the corresponding authorization event.
A limited snapshot may omit that event. Authorization does not establish client
receipt or cryptographic authenticity. Preserve reports privately.

## Migration runner: mandatory direct guarded entrypoint

The Railway migration service must invoke the guarded migration script directly. Do not place a shell or Python wrapper in front of it that filters, renames, or drops environment variables before the script starts. The guard must inspect the original service environment, including names that a wrapper might otherwise hide from the child process.

Use this exact Railway start command for the read-only runtime audit:

```sh
/opt/paca-venv/bin/python -I -B /app/railway_prototype_migrate.py --runtime-audit
```

The `--runtime-audit` entrypoint must fail closed if any `AWS_*`, `S3_*`, or `PACA_BACKUP_*` variable is present. Do not work around that rejection by clearing variables in a wrapper or passing a reduced environment. Remove backup-only assignments from the migration service using a supported Railway variable-deletion operation, and verify the migration and backup service variable-name inventories independently before running the audit.

This repository instruction does not itself change Railway configuration or delete existing variables. A staged Railway patch containing AWS/S3 variable additions must not be accepted as a credential-isolation fix. After correcting the live service configuration, verify the exact deployed start command, run the read-only audit, and retain redacted deployment evidence. Do not run schema-apply mode as part of this credential-boundary check.
