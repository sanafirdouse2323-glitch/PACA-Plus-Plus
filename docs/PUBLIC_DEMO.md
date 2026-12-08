# Public PACA++ interactive demo

The public interactive walkthrough is a static, browser-local demonstration of the **PACA++ Enterprise AI Security** prototype.

## Public link

Target GitHub Pages URL: https://sanafirdouse2323-glitch.github.io/PACA-Plus-Plus/

Share the URL only after the **Publish public interactive demo** workflow has completed successfully on `main`. The static site is published independently from the API, OPA and PostgreSQL services.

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
- It does not call the PACA API, PostgreSQL, OPA, an identity provider, a model or any external telemetry service.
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

The Docker image in `demo_site/Dockerfile` includes only the static page, its same-origin JavaScript client and the minimal HTTP server. It runs as a non-root user.

## Publishing

The `Publish public interactive demo` workflow runs after changes to the static page or client are pushed to `main`. It re-runs the HTML/JavaScript checks and static-server tests, then uploads only `index.html` and `app.js` to GitHub Pages. It does not deploy the FastAPI application or change Railway services, variables, databases, volumes or paid plans.
