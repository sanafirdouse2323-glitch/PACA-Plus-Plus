# Remote OPA authentication and audience enforcement

The PACA service's `OPAClient` sends its service credential in an HTTP Bearer header. That header alone does **not** authenticate a remote caller: the OPA server must enable token authentication and API authorization, and its `system.authz` policy must validate the token and restrict the API surface.

## Required OPA-side controls

Deploy `remote_auth/system_authz.rego` in the same OPA bundle as `policies/authz.rego`. Start remote OPA with:

```sh
opa run --server \
  --addr=https://0.0.0.0:8181 \
  --tls-cert-file=/run/opa/tls/server.crt \
  --tls-private-key-file=/run/opa/tls/server.key \
  --authentication=token \
  --authorization=basic \
  /srv/opa/bundle
```

Do not expose a parallel unauthenticated HTTP listener. OPA's `system.authz` policy validates the token extracted by OPA into `input.identity`: signature, RS256 algorithm, exact issuer and audience, `exp`/ `nbf` time validity, access-token type, client identity, subject and the `opa.decide` scope. It permits only `POST /v1/data/paca/authz/decision`. All other APIs are denied by default. OPA's authorization hook receives the authenticated bearer token in `input.identity`; it does not accept a JWT found only in the JSON request body.

The bundle's `data.json` must include:

```json
{
  "paca_opa_auth": {
    "issuer": "https://identity.example.org/",
    "audience": "https://opa.example.org/",
    "client_id": "paca-opa-client",
    "required_scope": "opa.decide",
    "jwks": { "keys": [] }
  }
}
```

Use the identity provider's public signing JWKS, not private keys. Distribute and rotate the JWKS through the normal reviewed OPA bundle process. Keep the issuer, audience, client ID and JWKS under administrator control, never in model-visible input.

## PACA service configuration

For OAuth client-credentials mode, configure the dedicated OPA service identity:

```dotenv
PACA_OPA_URL=https://opa.example.org
PACA_OPA_OAUTH_TOKEN_URL=https://identity.example.org/oauth/token
PACA_OPA_OAUTH_CLIENT_ID=paca-opa-client
PACA_OPA_OAUTH_CLIENT_SECRET=<injected-from-secret-manager>
PACA_OPA_OAUTH_SCOPE=opa.decide
# Auth0: configure the OPA API Identifier as audience; leave RESOURCE unset.
PACA_OPA_OAUTH_AUDIENCE=https://paca-opa-api.example/
# Alternative for an RFC 8707 authorization server: use RESOURCE and leave AUDIENCE unset.
# PACA_OPA_OAUTH_RESOURCE=https://opa.example.org/
# Optional only for a private CA-signed OPA endpoint; public CA trust is used otherwise.
# Paste the PEM-encoded CA certificate bundle, never a private key.
PACA_OPA_TLS_CA_PEM=<PEM-encoded-CA-certificate-bundle>
```

The API client keeps TLS hostname and certificate verification enabled. When
`PACA_OPA_TLS_CA_PEM` is set, its public CA certificates are added to the
system trust store for this OPA client; environment-provided CA overrides are
not read. The certificate presented by OPA must contain the exact hostname in
`PACA_OPA_URL` in its Subject Alternative Name (SAN). The CA setting alone establishes server trust; it does not enable
client-certificate authentication. For mTLS, use the separate configuration
below (which trusts only the supplied CA). Do not include a private key in this variable.

The OAuth client sends exactly one audience selector: `PACA_OPA_OAUTH_AUDIENCE` is transmitted as the OAuth `audience` form parameter (Auth0's client-credentials convention), while `PACA_OPA_OAUTH_RESOURCE` is transmitted as the RFC 8707 `resource` parameter. They are mutually exclusive. The authorization server must issue a JWT access token whose signed `aud` matches the selected value; OPA validates the token itself rather than trusting the request parameter. Configure a separate client ID, client secret, scope and audience/resource indicator for downstream APIs (`PACA_API_OAUTH_*`).

For the supplied UK Development tenant, see [AUTH0_INTEGRATION.md](../AUTH0_INTEGRATION.md). Its RFC 9068 profile and inbound API claim mapping requirements are separate from the OPA M2M integration.

Use one resource indicator per token. This example expects an RFC 9068-style JWT access token with `typ=at+jwt` (or `application/at+jwt`), RS256, issuer, audience, `client_id`, `sub`, `iat`, `exp` and a space-delimited `scope` claim. Opaque access tokens and providers that do not issue this profile need a separately reviewed introspection-based policy; do not silently decode an unverified JWT or accept a missing audience.

This example does not implement token introspection/revocation, DPoP, mTLS-bound OAuth tokens or automatic JWKS retrieval. TLS protects the OPA endpoint; the OAuth/JWT policy authenticates the caller. A static `PACA_OPA_BEARER_TOKEN` requires a separate administrator-managed static-token policy and is not validated by this JWT profile example.

## Alternative: dedicated mutual TLS for API-to-OPA (prototype)

Use this mode for a private OPA deployment if recurring OAuth token issuance
is an operational or quota dependency. Auth0 continues to authenticate human
and application callers to the PACA API; it is not involved in this internal
TLS handshake. OAuth and mTLS modes are mutually exclusive, with no
anonymous or bearer fallback in mTLS mode.

Provision **separate, environment-specific server and client issuing CAs**.
Keep both signing keys offline in a controlled credential store; neither CA
private key belongs in Railway, GitHub, a container image, or logs. Issue a
server certificate with serverAuth usage and an exact OPA hostname SAN.
Issue a client certificate with clientAuth usage and subject exactly
`CN=paca-api` (no other RDNs); the client CA must be dedicated to this one
gateway/environment. Use short-lived leaves (for example 30 days), schedule
rotation and alert before expiration. Certificate revocation is not provided
by OPA's TLS authenticator; retire compromised trust promptly by replacing
the dedicated client CA and restarting the boundary. Do not share that CA
with unrelated clients.

OPA service only:

```dotenv
PACA_OPA_AUTH_MODE=mtls
PACA_OPA_CLIENT_CA_PEM_B64=<base64-public-client-CA-PEM>
PACA_OPA_TLS_CERT_PEM_B64=<base64-server-certificate-PEM>
PACA_OPA_TLS_KEY_PEM_B64=<base64-server-private-key-PEM>
```

Remove `PACA_OPA_AUTH_CONFIG_JSON` for this mode. The runtime uses only
HTTPS, native TLS client authentication and default-deny OPA authorization.
Only the exact gateway subject may POST the decision path; all other APIs
remain denied.

Gateway service only:

```dotenv
PACA_OPA_URL=https://opa.example.org:8080
PACA_OPA_TLS_CA_PEM=<public-server-CA-PEM>
PACA_OPA_TLS_CLIENT_CERT_PEM_B64=<base64-client-certificate-PEM>
PACA_OPA_TLS_CLIENT_KEY_PEM_B64=<base64-unencrypted-PKCS8-client-private-key-PEM>
```

Replace the hostname with the actual private endpoint matching the
certificate SAN. Remove the OPA bearer and all `PACA_OPA_OAUTH_*` settings.
The client restricts trust to the specified server CA, checks the server
hostname, and uses a temporary private directory for OpenSSL key loading.
Credential variables must not be inherited by the migration/backup services.
Keep the existing inbound Auth0 JWT and downstream API settings unchanged.

**Release gate:** first validate both images together on a separate
environment using disposable certificates, observe allowed decisions and
denied unauthorized clients/management paths, and verify tenant isolation
and actual enforcement readiness. Test certificate expiry, replacement
and fail-closed behavior. Keep the previous revision and token-mode config
available for rollback; token issuance must be confirmed before depending
on that rollback path. Apply a coordinated configuration change, not an
independent restart of one side. A mismatched rollout fails closed and may
interrupt requests. Do not deactivate the old Auth0 service grant until the
new path and rollback are verified. The existing local Compose OPA continues
to use its isolated development network; it does not pretend to enable mTLS.

This mode is an implementation candidate until the real container tests
and a deployment-specific certificate lifecycle test pass.

## Tests

```sh
opa test --bundle production_service/opa/remote_auth -v
pytest production_service/tests/test_service_tokens.py production_service/tests/test_config.py -q
```

The production-service CI starts a real OPA server with `--authentication=token --authorization=basic` over verified HTTPS. It exercises signed JWT acceptance, wrong-audience/client/scope rejection, default-deny API path restrictions and the PACA `OPAClient` over its actual HTTP endpoint. The token endpoint is a deterministic test fixture; the customer's identity provider and production OPA deployment still require deployment-specific configuration and verification.
