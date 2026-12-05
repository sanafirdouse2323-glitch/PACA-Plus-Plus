# PACA++ Gateway Console

## What this module is

The Gateway Console is a small, same-origin browser client for the existing PACA++ authorization gateway. It exercises the existing two-stage flow:

1. Check API liveness and readiness.
2. Submit a protected-action request to `POST /v1/authorizations`.
3. Display the actual permit returned by the API when OPA allows the request.
4. Execute the exact bound action/resource/arguments with `POST /v1/executions`.
5. Query the resulting execution with `GET /v1/executions/{execution_id}`.

It is deliberately named **Gateway Console**. It is **not** the Enterprise AI Security governance dashboard. It does not implement application inventory, risk management, monitoring, incident response, policy lifecycle administration, or governance reporting. Those capabilities need their own persistent backend modules, API contracts, integration tests and UI modules; they must not be represented by sample counters or fabricated events.

## Enablement

The route is disabled by default and returns `404` unless the operator explicitly sets:

```env
PACA_DEMO_CONSOLE_ENABLED=true
```

Keep it disabled on production deployments. Enabling the page does not enable anonymous API access: the existing authorization and execution routes still require valid RS256 OIDC access tokens, server-provisioned resources, trusted tenant claims, a live OPA decision and the normal permit checks.

## Browser security

- The page is served by the same FastAPI origin; it does not accept an arbitrary API base URL.
- The bearer access token is entered by the tester and kept in page memory only. The page does not write it to browser storage, URL parameters or logs.
- The page uses per-response CSP nonces, `connect-src 'self'`, `Cache-Control: no-store`, `Referrer-Policy: no-referrer`, and restrictive framing/resource headers.
- The page does not mint tokens, provision resources, assign roles/scopes, or modify trusted resource metadata.
- The console does not automatically retry uncertain remote effects. An `unknown` outcome needs reconciliation using the same execution identity; it must not be retried with a new permit/idempotency key.
- After an execution attempt, the console locks the action/resource/arguments and disables local-session clearing while the outcome is unresolved. It warns before page navigation and allows a refreshed access token for the same principal to be used for retry/status reconciliation.
- The token, permit, execution ID and idempotency key remain in page memory only. A forced close, refresh or confirmed navigation can still discard them; do not reload an unresolved session. The navigation warning is a usability safeguard, not durable recovery.

## Requirements before a public demo

**Do not enable this console on the current Railway production API as a public playground.** The current production API is attached to the existing production database and its configured OIDC issuer. A publicly accessible UI does not create an isolated test identity or data boundary.

Before external testers are invited, provision and validate a distinct demo deployment boundary:

1. A dedicated OIDC test realm/tenant and non-privileged, short-lived test identities. No CI-only Keycloak credentials, production tokens, shared administrator credentials or user-editable role/tenant claims.
2. A separate disposable PostgreSQL database/volume and isolated file root containing only synthetic records. Apply migrations with an administrator credential, then use the documented create-only resource provisioning path.
3. A demo-specific OPA policy bundle and private OPA endpoint. Do not publish OPA or PostgreSQL domains.
4. Ingress-level request-rate, concurrency and connection limits, plus abuse monitoring and a defined shutdown/reset procedure. The API request-size boundary is not a substitute for rate limiting.
5. Verified tests for an allowed owner operation, same-tenant non-owner denial, cross-tenant denial, policy deny, execution status, revoked/expired permit handling and uncertain outcome behaviour.
6. A tested database backup/restore procedure and a disposable-data reset procedure before opening the demo.

The current Railway project has three existing services (API, OPA and PostgreSQL). This module adds no Railway service, volume or paid hosting tier. It is packaged with the API so the same container can run on Railway or another Docker-compatible provider. The console remains disabled until the separate demo identity/data/environment requirements are satisfied.

## Module boundaries

- `demo_console.py` owns the optional HTTP route and response security headers.
- `demo.html` owns the browser interface and client-side interaction.
- `config.py` owns the strict opt-in feature flag.
- `app.py` only mounts the router; gateway authentication, policy, database and execution responsibilities stay in their existing modules.

Replacing the page or hosting provider should not require rewriting the authorization gateway. Any new API functionality must be added behind explicit backend contracts and independently tested.
