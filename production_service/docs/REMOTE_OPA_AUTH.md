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

Do not expose a parallel unauthenticated HTTP listener. OPA's `system.authz` policy validates the token extracted by OPA into `input.identity`: signature, RS256 algorithm, exact issuer and audience, `exp`/`nbf` time validity, access-token type, client identity, subject and the `opa.decide` scope. It permits only `POST /v1/data/paca/authz/decision`. All other APIs are denied by default. OPA's authorization hook receives the authenticated bearer token in `input.identity`; it does not accept a JWT found only in the JSON request body.

The bundle's `data.json` must include:

```json
{
  "paca": {"meta": {"revision": "sha256:<64-hex-policy-digest>"}},
  "paca_opa_auth": {
    "issuer": "https://identity.example.org/",
    "audience": "https://opa.example.org/",
    "client_id": "paca-opa-client",
    "required_scope": "opa.decide",
    "jwks": {"keys": []}
  }
}
```

Use the identity provider's public signing JWKS, not private keys. Distribute and rotate the JWKS through the normal reviewed OPA bundle process. Keep the issuer, audience, client ID and JWKS under administrator control, never in model-visible input.

## Railway authenticated runtime

The default `production_service/opa/Dockerfile` remains the local/CI OPA image on port 8181. It does not enable server-side authentication and is **not** the Railway production runtime.

The separate `production_service/opa/Dockerfile.railway-authenticated` builds the pinned OPA 1.23.2 binary into a non-root runtime image. Its entrypoint requires all three runtime inputs and exits with a configuration error if any is absent or invalid:

- `PACA_OPA_AUTH_CONFIG_JSON`: JSON object with exactly `issuer`, `audience`, `client_id`, `required_scope` (must be `opa.decide`) and a non-empty public RSA/RS256 JWKS. Private JWK members are rejected.
- `PACA_OPA_TLS_CERT_PEM_B64`: base64-encoded PEM server certificate.
- `PACA_OPA_TLS_KEY_PEM_B64`: base64-encoded PEM private key. The entrypoint writes it with mode 0600 and verifies that it matches the certificate before starting OPA.

The server certificate must have the DNS SAN `opa.railway.internal` and be signed by a CA trusted by the PACA API. The runtime binds only the private service port 8080, enables `--authentication=token` and `--authorization=basic`, loads the default application policy and the `system.authz` policy, and denies unauthenticated requests. The generated runtime data file adds authentication configuration without changing the content-addressed application policy revision. Runtime secrets are never printed.

Configure the API with:

```dotenv
PACA_OPA_URL=https://opa.railway.internal:8080
PACA_OPA_TLS_CA_PEM=<public-CA-certificate-PEM>
PACA_OPA_OAUTH_TOKEN_URL=https://identity.example.org/oauth/token
PACA_OPA_OAUTH_CLIENT_ID=paca-opa-client
PACA_OPA_OAUTH_CLIENT_SECRET=<injected-from-secret-manager>
PACA_OPA_OAUTH_SCOPE=opa.decide
PACA_OPA_OAUTH_RESOURCE=https://opa.example.org/
```

The API's `PACA_OPA_OAUTH_CLIENT_ID` must match the OPA `client_id`; `PACA_OPA_OAUTH_RESOURCE` must exactly match the OPA `audience`; and the token endpoint must issue an RS256 JWT access token containing `typ=at+JWT`, the exact issuer/audience, `client_id`, `sub`, `iat`, `exp` and the `opa.decide` scope. The OPA TLS CA must validate the certificate hostname. Static `PACA_OPA_BEARER_TOKEN` is not accepted for this Railway JWT profile.

Do not point the live Railway service at this image until the identity provider, signing JWKS, TLS certificate/CA and matching API OAuth settings have been provisioned and independently reviewed. This code change does not modify Railway service configuration, variables, domains or deployments.

## PACA service configuration

For OAuth client-credentials mode, configure the dedicated OPA service identity:

```dotenv
PACA_OPA_URL=https://opa.example.org
PACA_OPA_OAUTH_TOKEN_URL=https://identity.example.org/oauth/token
PACA_OPA_OAUTH_CLIENT_ID=paca-opa-client
PACA_OPA_OAUTH_CLIENT_SECRET=<injected-from-secret-manager>
PACA_OPA_OAUTH_SCOPE=opa.decide
PACA_OPA_OAUTH_RESOURCE=https://opa.example.org/
```

The OAuth client sends the RFC 8707 `resource` parameter to the token endpoint. The authorization server must be configured to issue a JWT access token whose `aud` matches the resource indicator; the OPA policy validates the actual signed token claims rather than trusting the request parameter. Configure a separate client ID, client secret, scope and resource indicator for downstream APIs (`PACA_API_OAUTH_*`).

Use one resource indicator per token. This example expects an RFC 9068-style JWT access token with `typ=at+JWT` (or `application/at+JWT`), RS256, issuer, audience, `client_id`, `sub`, `iat`, `exp` and a space-delimited `scope` claim. Opaque access tokens and providers that do not issue this profile need a separately reviewed introspection-based policy; do not silently decode an unverified JWT or accept a missing audience.

This example does not implement token introspection/revocation, DPoP, mTLS-bound OAuth tokens or automatic JWKS retrieval. TLS protects the OPA endpoint; the OAuth/JWT policy authenticates the caller. A static `PACA_OPA_BEARER_TOKEN` requires a separate administrator-managed static-token policy and is not validated by this JWT profile example.

## Tests

```sh
opa test --bundle production_service/opa/remote_auth -v
pytest production_service/tests/test_opa_railway_entrypoint.py production_service/tests/test_config.py -q
python production_service/scripts/test_authenticated_opa_container.py
```

The production-service CI builds the separate authenticated Railway image and starts it with ephemeral test-only TLS and RSA signing keys. It asserts anonymous and wrong-audience requests are rejected, a valid resource-bound JWT reaches the application decision endpoint, and other OPA API paths remain denied. The token endpoint is a deterministic test fixture; the customer's identity provider and production OPA deployment still require deployment-specific configuration and verification.
