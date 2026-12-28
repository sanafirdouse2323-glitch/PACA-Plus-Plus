# Enterprise AI Security prototype

## One-command isolated demonstration

From a clean checkout with local Docker Compose and uv, run the existing synthetic demonstration.

```sh
./scripts/run-local-oidc-demo.sh --quickstart
```

This exercises Keycloak, OPA, PostgreSQL and the protected gateway, including a read through the MCP handler and a different-tenant denial. It does not require production credentials. Do not point this demonstration at a live database. See [the deployment guide](../production_service/DEPLOYMENT.md) for persistent environments.

## Read-only MCP host

Use a separate stdio process per authenticated workload. Launch `python -m agent.mcp_stdio` from the trusted checkout. Supply PACA_MCP_ORIGIN (the reviewed HTTPS gateway origin), PACA_MCP_TOKEN (a short-lived workload access token from the host secret store) and PACA_MCP_RESOURCE (one approved file resource ID) in that process environment. Never place tokens in tool arguments, command lines or tracked client settings. Restart with a fresh token after expiry. Keep process environments isolated from untrusted code.

The client negotiates MCP 2025-11-25, 2025-06-18 or 2025-03-26. Only paca_read is exposed. It accepts an empty object, obtains a new permit and performs one read. No writes, directory enumeration, automatic retries or model-selected destinations. Treat returned text as untrusted data. The wrapper does not classify prompt injection. The host must isolate instructions from content and enforce approval for any subsequent side effects. Test interoperability with the intended MCP host before use.

## Railway API and Auth0 preflight

Inside the API image with its normal settings, compare against public values independently verified in the Auth0 dashboard. Use the reviewed inbound token profile: `auth0` for compatibility mode or `rfc9068` for strict RFC 9068 mode.

The hosted private-mTLS profile does not require any OPA OAuth review inputs:

```sh
python -m paca_service.auth0_preflight \
  --issuer "$REVIEWED_ISSUER" --profile "$REVIEWED_TOKEN_PROFILE" \
  --audience "$REVIEWED_GATEWAY_AUDIENCE" --opa-mode mtls
```

This verifies the configured client certificate/key and CA, rejects retained OPA OAuth or bearer settings, and retains all inbound Auth0 and enforcement checks. It makes no handshake or token request.

For the optional OAuth deployment profile only, explicitly select OAuth. The client ID belongs to the dedicated OPA client; never provide its secret on the command line:

```sh
python -m paca_service.auth0_preflight \
  --issuer "$REVIEWED_ISSUER" --profile "$REVIEWED_TOKEN_PROFILE" \
  --audience "$REVIEWED_GATEWAY_AUDIENCE" --opa-mode oauth \
  --opa-audience "$REVIEWED_OPA_AUDIENCE" --client-id "$REVIEWED_OPA_CLIENT_ID"
```

Use rfc9068 only for a main API actually configured for that profile. This checks the prototype's single issuer, conventional Auth0 JWKS and token endpoints, private TLS, registry and policy settings offline. A zero exit does not validate tokens, grants, MFA, certificate rotation or tenant membership. Validate these in an isolated deployment using [the release checklist](../production_service/INTEGRATED_RELEASE_GATE.md) and the existing `python production_service/paca_deploy.py verify --enterprise` procedure with synthetic identities.

## Evidence and release

Run `python scripts/prototype_evidence.py` from a clean checkout. The CI artifact paca-prototype-evidence identifies selected sources and tests. Read actual job outcomes and benchmark reports separately. This is neither signed build provenance nor proof of deployment. Reconcile the selected Git revision against all four Railway application services. Keep migrations, identity enrollment and recovery actions separate from deployment.
