# PACA++ Railway prototype runbook

This runbook is for the Railway prototype project only. It does not turn the
prototype into a production deployment and it never replaces the separate
database administrator, identity-provider, or incident-response controls.

## Current services

The prototype uses three separate Railway services:

- `paca-api`: PACA FastAPI gateway from the repository `main` branch.
- `paca-opa`: pinned OPA image and reviewed bundle from the `railway-opa`
  branch. The service listens on Railway's HTTP port (`8080`).
- `Postgres`: Railway PostgreSQL with a persistent volume.

Do not merge the `railway-opa` branch into `main`; it is intentionally isolated
so the policy service cannot accidentally build the API image.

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
4. Apply, as the administrator only, `paca_service/schema.sql` followed by
   `paca_service/runtime_grants.sql`. Provision the tenant-context HMAC key
   that matches the API's `PACA_TENANT_CONTEXT_HMAC_KEY` and key ID. Never run
   these files as `paca_runtime` and never put administrator credentials in
   the API service.
5. Configure `paca-api` with:
   - `PACA_DATABASE_URL` using the restricted runtime role and
     `sslmode=verify-full`;
   - `PACA_JWT_ISSUER`, `PACA_JWT_AUDIENCE`, and `PACA_JWT_JWKS_URL` from the
     verified discovery document;
   - the already-generated OPA URL, policy revision, tenant-context key, and
     short permit/execution TTL settings.
6. Provision one non-sensitive protected resource with
   `paca_provision.py resources` using the trusted tenant and subject claims.
7. Run the end-to-end smoke scenario with three short-lived synthetic access
   tokens: owner, same-tenant non-owner, and different-tenant. Verify allow,
   deny, tenant isolation, execution persistence, revocation, containment,
   audit events, and JSON/CSV reports.

The API must not be redeployed as “ready” before steps 4 and 5 are complete.
An online Railway container without a schema or OIDC configuration is not an
end-to-end PACA deployment.

## Required acceptance evidence

Record the following for the prototype demonstration:

- Railway deployment IDs for the API and OPA services;
- schema/bootstrap completion output from the administrator session;
- OIDC discovery URL and provider configuration review (never the secret);
- smoke-test request IDs, permit IDs, execution IDs, and audit correlation IDs;
- expected allow/deny/redact/block/revocation/containment results;
- the repository test command and its unmodified output.

Historical Railway deployment failures may remain visible in the dashboard.
They are not current failures when the latest deployment is successful and the
service has a running replica. Do not delete that history to make the report
look cleaner.

## Prototype limits

This runbook does not claim workload credential issuance/rotation, full IAM
administration, signed OPA bundle promotion, SIEM integration, backup/restore
rehearsal, penetration testing, or production certification. Those are separate
acceptance gates and require external systems and independent evidence.

