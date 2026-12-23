# OIDC identity-provider configuration

This service is an OAuth 2.0 resource server: a caller obtains an **access token** from an identity provider and presents it as a bearer token. The optional [console login](README.md#governance-access-and-monitoring) redirects authentication to Auth0. The resource server never exchanges user passwords. It verifies access-token signatures using the configured JWKS endpoint and checks issuer, audience, time claims, and required claims.

The runtime configuration is explicit: `PACA_JWT_ISSUER`, `PACA_JWT_AUDIENCE`, `PACA_JWT_JWKS_URL`, and `PACA_JWT_TOKEN_PROFILE`. The bootstrap does not dynamically discover or replace these values. Obtain issuer/JWKS values from the provider's discovery document, review them, and pin the expected values and one token profile in deployment configuration. Supported profiles are `oidc` (the compatibility default for Keycloak/general OIDC) and `rfc9068` (strict RFC 9068 access-token typing and required `client_id`/`jti` claims). The selected profile is fixed at process startup; a token rejected under one profile is never retried under another. Use `rfc9068` only after the issuer is configured for that profile and an actual access token has been inspected.

## 1. Discover and configure a real provider

For a Keycloak realm named `paca`, request:

```text
https://YOUR-KEYCLOAK-HOST/realms/paca/.well-known/openid-configuration
```

From the returned JSON, copy the `issuer` and `jwks_uri` values **verbatim**. Do not derive the issuer by guessing URL path or trailing-slash rules. Configure:

```dotenv
PACA_JWT_ISSUER=<exact issuer value from discovery>
PACA_JWT_AUDIENCE=paca-api
PACA_JWT_JWKS_URL=<exact jwks_uri value from discovery>
PACA_JWT_TOKEN_USE_CLAIM=token_use
PACA_JWT_EXPECTED_TOKEN_USE=access
PACA_JWT_TIMEOUT_SECONDS=5
```

The angle-bracket values above are instructions, not valid dotenv values; replace them with values from your own identity-provider environment. Keep all production identity endpoints HTTPS. An external issuer using a different audience or token shape will be rejected, intentionally.

## 2. Required and optional access-token claims

The authenticator pins the signature algorithm to **RS256**. It requires `sub`, `iss`, `aud`, `exp`, `iat`, `tenant_id`, and the configured access-token purpose claim (default `token_use=access`). The token-purpose claim must be issued in access tokens only, not ID tokens. This creates an explicit token-use boundary for this service; it is a provider claim contract and is not a claim that every OIDC provider emits it by default. The authenticator verifies issuer, audience, expiry, issue time and the access-token marker before using the identity. It reads:
- `tenant_id`: a non-empty trusted string identifying the tenant; include it in access tokens only.
- `token_use` (or the configured claim name): the exact configured value `access`; never include the access marker in ID tokens.
- `roles`: optional list of strings, such as `["admin"]`.
- `tools`: optional list of strings identifying tools available to the principal.
- `scopes`: preferably a list of strings; otherwise the standard `scope` string is split on spaces.

For the checked-in Rego policy, `file.read` requires `file:read`, `file.create` requires `file:create`, and document operations use their corresponding document scopes. The `admin` role bypasses resource-owner matching in the current policy, so grant it only through an administrator-controlled role assignment and a trusted top-level `roles` claim. Never let users self-assign tenant IDs, application scopes, roles, or tools from profile fields.

## 3. Keycloak mapper design for an organization

Configure the **API audience** as `paca-api` and ensure it is present in the access token's `aud` claim; the verified `azp` claim alone does not satisfy this service's audience check. Configure a user-attribute mapper for `tenant_id` with access-token inclusion enabled. Map only trusted administrator-provisioned tenant membership. Map `token_use=access` to access tokens only (`access.token.claim=true`, `id.token.claim=false`); this marker is required by PACA to reject ID-token substitution.

Map application permissions to the claim contract used by the API and Rego policy. Suitable designs include:
- client scopes/roles assigned and controlled by administrators, emitted into a space-delimited `scope` claim; or
- an explicitly configured mapper that emits a top-level `scopes` array.

If the policy uses administrative privileges, map only approved server-side realm/client roles into the top-level `roles` list. Keycloak's default nested `realm_access.roles` object is not automatically interpreted by this application; either configure a mapper to the documented top-level claim or change and test the application/policy contract deliberately. Map `tools` only if the selected action needs the tool registry, and treat that mapping as authorization data.

For an interactive application, use Authorization Code with PKCE and have that client obtain an access token intended for `paca-api`. Do not use the committed test realm's direct password grant or hard-coded scope values in production. Prefer the organization's normal authentication, MFA, user lifecycle, client scope, and role-assignment controls.

## 4. Signing-key rotation and JWKS caching

The service requires PyJWT 2.15.1 or newer (below 3.0) and uses `PyJWKClient` with a 300-second JWKS-set cache and an explicit 30-second cooldown between forced refreshes prompted by unknown key IDs. The regression test exercises the real PyJWT client against a changing JWKS response: it first accepts a token signed by `key-1`, then publishes `key-2` and confirms that a token carrying the new `kid` triggers a JWKS refresh and is accepted.

For an identity-provider key rotation:
1. Publish the new public signing key with a **new, unique `kid`**. Do not replace key material while reusing an existing `kid`.
2. Verify the provider's JWKS endpoint actually publishes the new key and issue a test access token signed by it.
3. Roll the change through staging and confirm that the service accepts the new-key token and still enforces issuer, audience, expiry, tenant, and authorization claims.
4. Retire the old key only after the provider's intended overlap period and token lifetime have been considered.

A token with an unknown `kid` can cause PyJWT to refresh the JWKS set, subject to the 30-second forced-refresh cooldown. Repeated unknown-key IDs cannot force an unbounded stream of JWKS fetches. A newly rotated key may not be accepted until the refresh cooldown permits another fetch; publish the new public key alongside the current key well before issuing tokens with the new key ID. The cached JWKS may continue to supply a previously known key for up to the configured cache lifespan (300 seconds); this is an explicit rotation/revocation latency to include in the deployment threat model. Do not treat removal of a key from the provider as immediate revocation of all tokens already verifiable with a cached key. For emergency key compromise, follow a tested provider-and-service incident procedure that accounts for cache lifetime, outstanding access-token lifetime, and any process/cache restart needed. The automated test simulates JWKS rotation; it does not rotate keys in your external organization’s identity tenant or prove its operational procedures.

## 5. What the live integration test proves

The CI integration does not generate an RSA key and sign a token in the test process. It starts the versioned Keycloak server with the test-only realm export at `tests/identity/keycloak-realm.json`, calls the live OIDC discovery endpoint, obtains signed access tokens from the live token endpoint, and validates them against the live JWKS URI through the production `JWTAuthenticator`. It then uses the actual FastAPI routes, OPA HTTP client/policy, least-privilege PostgreSQL runtime store, and sandboxed filesystem adapter.

The expected behaviors include:
1. correct issuer/audience/tenant claims authenticate, and a token from a client with the wrong audience is rejected;
2. a valid token obtains a permit and executes a read through PostgreSQL and OPA;
3. the resulting execution status is accessible to the same identity;
4. a second tenant cannot discover or inspect the first tenant's resource/execution;
5. a same-tenant user who is not the resource owner is denied by the real OPA policy.

The focused authenticator tests additionally verify rejection of missing or malformed subject, tenant, role, tool, and scope claims, and exercise JWKS refresh when the provider publishes a new signing-key ID.

The test realm's HTTP endpoint, test-only confidential client secrets, service-account identities, and demonstration claim mappers are intentionally for automated local/CI testing only. The test obtains tokens with the OAuth client-credentials grant; it does not use the deprecated Resource Owner Password Credentials grant. These credentials and claims are not production configuration. The test does not create or configure an external identity-provider tenant on your behalf. Production must use your actual HTTPS issuer, audience, JWKS endpoint, access-token-only purpose marker, identity lifecycle and trusted claim-mapping setup.

## References

- [Keycloak: Get started with Docker](https://www.keycloak.org/getting-started/getting-started-docker)
- [Keycloak: OIDC protocol mappers](https://www.keycloak.org/admin-api/protocol-mappers)
