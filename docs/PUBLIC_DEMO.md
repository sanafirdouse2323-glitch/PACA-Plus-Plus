# Public PACA++ interactive demo

The public interactive walkthrough is a synthetic, browser-local demonstration of the **PACA++ Enterprise AI Security** prototype.

## Public link

**Railway URL:** [https://paca-ai-security-demo-production.up.railway.app](https://paca-ai-security-demo-production.up.railway.app)

The demo is hosted by the existing Railway project `PACA-Plus-Plus-Demo`, in the separate `paca-ai-security-demo` service. The service deploys the `demo_site/` directory from the `main` branch using `demo_site/Dockerfile`. Railway reports the deployment as successful and the service as online. Its health check uses `/healthz`.

This is a separate demo service. It is not the PACA++ API service and does not connect to the production API, OPA, PostgreSQL, Keycloak, an identity provider or an LLM. It has no attached database or persistent volume. It does not require or justify a Railway plan upgrade.

## What visitors can explore

- Dashboard overview with synthetic workload, alert, policy and session-activity counts.
- Synthetic threat-alert investigation with illustrative rules-based triage.
- AI workload inventory, pending registration, independent reviewer approval, suspension, restoration and revocation.
- Versioned policy walkthrough: draft creation, local tests, separate reviewer approval, activation and rollback.
- Protected-action simulator covering synthetic identity, workload approval, tenant/resource scope, action allowlists and a simulated permit/execution trace.
- Data-protection lab for selected email, phone, Luhn-valid test-card, labelled-credential and PAN-like patterns, with allow, redact and block choices.
- Human-reviewed incident creation, simulated containment and resolution.
- A filtered audit timeline populated by the visitor's interactions.

The guided walkthrough exercises an allow, a cross-tenant denial, a redaction and an incident-review example. Reset returns the browser session to its initial synthetic state.

## Important security and evidence boundaries

This public page is intentionally isolated:

- It uses synthetic identities, workloads, records, alerts and audit events only.
- It does not call the PACA API, PostgreSQL, OPA, an identity provider, an LLM or any external telemetry service.
- It does not mint or validate access tokens, issue actual permits, execute tools, suspend real workloads or create real incidents.
- Policy and containment buttons change only this page's local in-memory simulation.
- The browser DLP examples are simplified pattern demonstrations, not the production detector implementation or comprehensive DLP.
- Dashboard counts are illustrative, not measured detection rates, attack-block rates, performance metrics, ROI or proof of effectiveness.
- The public demo is not the authenticated governance console and must not be used to display live tenant data.

The real same-origin `/governance` console is served by the FastAPI application and requires a short-lived access token for an authorised `admin`, `security` or `auditor` principal. It is intentionally not linked as a public unauthenticated dashboard. See [the production-service documentation](../production_service/README.md#governance-dashboard-and-reporting) for that separate boundary.

## Local run

From the repository root:

```sh
python -m demo_site.server
```

Open http://127.0.0.1:8080/. The server exposes only `/`, `/index.html`, `/app.js` and `/healthz`. It rejects other paths, uses a restrictive Content Security Policy with `connect-src 'none'`, and does not persist demo state.

The Docker image in `demo_site/Dockerfile` includes only the static page, its same-origin JavaScript client and the minimal HTTP server. It runs as a non-root user and listens on Railway's assigned `PORT` (default `8080`).

## Publishing

The Railway service is connected to `sanafirdouse2323-glitch/PACA-Plus-Plus` on `main`, with `demo_site` as its root directory. The container is built from `demo_site/Dockerfile`, and Railway routes the generated public domain to container port `8080`. The GitHub Actions interactive-demo workflow validates HTML/JavaScript bindings, JavaScript syntax, static-server headers and path handling.

The demo service is kept separate from the backend service and has no database, persistent volume or production credentials. Do not add API/OPA/database connectivity or real tenant data to this public synthetic walkthrough.
