# Remote OPA authentication with Auth0 Machine-to-Machine

This deployment uses a dedicated Auth0 Machine-to-Machine (M2M) application to authenticate the PACA API service to OPA. It is not the end-user JWT configuration (`PACA_JWT_*`) and must not reuse an end-user token or a downstream API credential.

## 1. Auth0 API (OPA resource server)

In Auth0 Dashboard:

1. Open **Applications → APIs** and create a custom API for the OPA decision service.
2. Use the exact HTTPS API Identifier you created for this tenant: `https://paca-plus-plus-prototype/api` (no trailing slash). This exact string becomes both the OAuth `audience` request parameter and the JWT `aud` value; do not add or remove characters. Do not use the Auth0 Management API as this audience.
3. Add the least-privilege permission/scope `opa.decide`; do not grant management or administrative scopes.
4. Configure the API signing algorithm as **RS256**.
5. Set the API's access-token profile to **IETF RFC 9068**. The default Auth0 token profile emits `azp` instead of `client_id`; this OPA policy requires the RFC 9068 `client_id` claim.
6. In the API Settings, set **Token Expiration (Seconds)** to **600** (10 minutes) as the starting lifetime for this service token; the client refreshes before expiry. Do not leave an unnecessarily long default lifetime for a bearer token.
7. Do not associate this dedicated M2M client with an Auth0 Agent for the current integration. Auth0's Agents as Principal flow gives an agent-linked client an agent subject in Client Credentials tokens; the current OPA policy deliberately requires the standard, unassociated M2M subject `<client_id>@clients`. Auth0 states that existing clients are unaffected unless explicitly associated with an Agent. The separate resource-server `agent_subject_claims: auth0-v1` option adds `sub_profile` and `client_profile` claims; leave this optional feature unset unless PACA deliberately adopts Agents as Principal and updates/retests the token contract. See [Auth0's Agents as Principal documentation](https://auth0.com/docs/ai-agents-mcp/agents-as-principal), [Access Token Profiles](https://auth0.com/docs/secure/tokens/access-tokens/access-token-profiles), and [Client Credentials token documentation](https://auth0.com/docs/api/authentication/client-credential-flow/get-token#agent-access-tokens).
8. Save the API and record its exact Identifier.

Auth0 supports the RFC 9068 access-token profile per API. Use the profile on this OPA API only; changing a tenant-wide profile can affect unrelated applications. See [Auth0's RFC 9068 profile guide](https://auth0.com/blog/jwt-access-tokens-profiles-now-in-ga/).

## 2. Auth0 Machine-to-Machine application

1. Create a dedicated **Machine to Machine Application** for the PACA API → OPA connection.
2. Authorize it to call only the OPA custom API and grant only `opa.decide`.
3. Under the M2M application's Credentials settings, select **Client Secret (Basic)** so it matches the PACA token client. Do not use a public/SPA application or the Management API client.
4. Record the Client ID. Inject its Client Secret directly into the production secret manager/Railway API service variable. Never commit it or paste it into chat.

For a tenant domain such as `tenant.eu.auth0.com`, the expected issuer is exactly `https://tenant.eu.auth0.com/`, the token endpoint is `https://tenant.eu.auth0.com/oauth/token`, and the public JWKS endpoint is `https://tenant.eu.auth0.com/.well-known/jwks.json`. Use the exact issuer returned by the tenant's OpenID Connect discovery metadata; preserve its trailing slash.

## 3. Auth0 token request from PACA

The PACA token provider sends an OAuth 2.0 client-credentials request using HTTP Basic client authentication and form fields:

```text
grant_type=client_credentials
scope=opa.decide
audience=<exact OPA Auth0 API Identifier>
```

Configure the API service with:

```dotenv
PACA_OPA_URL=https://opa.railway.internal:8080
PACA_OPA_TLS_CA_PEM=<public-CA-certificate-PEM>
PACA_OPA_OAUTH_TOKEN_URL=https://<auth0-tenant-domain>/oauth/token
PACA_OPA_OAUTH_CLIENT_ID=<dedicated-m2m-client-id>
PACA_OPA_OAUTH_CLIENT_SECRET=<secret-injected-from-secret-manager>
PACA_OPA_OAUTH_SCOPE=opa.decide
PACA_OPA_OAUTH_AUDIENCE=https://paca-plus-plus-prototype/api
```

The Auth0 API identifier is an audience, not an RFC 8707 `resource` parameter. The downstream HTTP API integration remains separate and continues to use `PACA_API_OAUTH_RESOURCE`. Do not set both an audience and a resource on a single service-token provider.

## 4. OPA validation profile

The OPA runtime receives a reviewed, public-key-only authentication configuration in `PACA_OPA_AUTH_CONFIG_JSON`:

```json
{
  "issuer": "https://<auth0-tenant-domain>/",
  "audience": "https://paca-plus-plus-prototype/api",
  "client_id": "<dedicated-m2m-client-id>",
  "required_scope": "opa.decide",
  "jwks": {
    "keys": [
      {
        "kty": "RSA",
        "kid": "<Auth0-signing-key-id>",
        "alg": "RS256",
        "use": "sig",
        "n": "<public-RSA-modulus>",
        "e": "AQAB"
      }
    ]
  }
}
```

Copy only public signing keys from the tenant's JWKS endpoint. Never include private JWK members or signing secrets. The runtime validates a configured JWKS snapshot; key rotation therefore requires a reviewed bundle/configuration update before the old signing key is retired. Keep all identity settings administrator-controlled and outside model-visible input.

The authorization policy checks all of the following before permitting the OPA Data API decision path:

- JWT signature verified against the configured RSA JWKS, with RS256 only.
- Exact Auth0 issuer and the configured OPA API audience. The audience check accepts either a string or an array containing the exact API identifier.
- RFC 9068 access-token type: `at+jwt` or `application/at+jwt` (case-insensitive media-type comparison). A normal ID token or an Auth0-profile token is not accepted.
- `client_id` exactly matches the dedicated M2M application's Client ID.
- `sub` exactly matches the standard, unassociated Auth0 M2M subject form `<client_id>@clients`; the dedicated M2M client must not be associated with an Auth0 Agent under this contract.
- Required RFC 9068 `jti` is present and non-empty.
- `iat` and `exp` time checks pass; an optional `nbf` must also pass.
- The space-delimited `scope` claim contains `opa.decide`.
- The HTTP request is `POST /v1/data/paca/authz/decision`. Every other OPA API route is denied by default.

Auth0's RFC 9068 profile provides the standard `client_id` claim; its default Auth0 token profile uses `azp` instead. RFC 9068 also specifies the access-token type and required claims. See [Auth0's profile comparison](https://auth0.com/blog/jwt-access-tokens-profiles-now-in-ga/) and [RFC 9068](https://www.rfc-editor.org/rfc/rfc9068.html).

## 5. OPA TLS identity

The OPA service certificate must contain DNS SAN `opa.railway.internal` and chain to the CA configured in `PACA_OPA_TLS_CA_PEM` on the API service. The authenticated OPA runtime receives:

- `PACA_OPA_AUTH_CONFIG_JSON`: exact issuer, audience, client ID, `opa.decide` scope and public RSA/RS256 JWKS.
- `PACA_OPA_TLS_CERT_PEM_B64`: base64-encoded OPA server certificate.
- `PACA_OPA_TLS_KEY_PEM_B64`: base64-encoded matching private key, delivered only via the secret manager.

The runtime writes the private key with restrictive file permissions, verifies that the certificate and key form a valid pair, binds the private service port 8080, enables OPA token authentication and API authorization, and does not expose an unauthenticated listener. Do not stage the authenticated image until the Auth0 API/M2M app, JWKS, OPA certificate/CA and API client settings have all been independently verified.

## 6. Verification and rollout gates

Before production rollout, obtain an access token from the actual Auth0 tenant without copying the token into logs or chat. Verify locally in a protected environment that it has the expected issuer, API audience, `at+jwt` type, RS256 key ID, `client_id`, `sub=<client_id>@clients`, `iat`, `exp`, and `opa.decide` scope. Do not publish the token or client secret.

Then run the authenticated OPA container tests and a private-network integration test using the real tenant's public JWKS and a test M2M application. Verify anonymous, wrong-audience, wrong-client, wrong-scope, wrong-subject, wrong-token-type and forbidden-path requests are rejected. Verify the valid token reaches only the expected decision endpoint and that the returned application policy revision matches the API's pinned revision.

The automated CI integration uses ephemeral test keys and a deterministic token-endpoint fixture. It proves the local OPA enforcement path, not connectivity to the customer's Auth0 tenant or correctness of production credentials.

This document does not provision an Auth0 tenant/application, set Railway variables, change Railway service configuration, accept a staged Railway patch, deploy services, rotate certificates, or run database migrations.
