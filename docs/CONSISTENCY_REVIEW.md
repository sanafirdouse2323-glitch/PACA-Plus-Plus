# Repository consistency review

**Review scope:** `sanafirdouse2323-glitch/PACA-Plus-Plus`, branch `security/protected-scope-v1`. This is a source/documentation consistency review, not a complete code audit, test run, penetration test, or independent assessment.

## Corrections made in this pass

1. Replaced root README claims of universal/guaranteed protection, compliance audit evidence, tamper-proof audit, and integrated DPoP/trace propagation with bounded component descriptions and the repository's controlled-evaluation status.
2. Rewrote `docs/SECURITY_AUDIT.md` as internal review notes. The prior version presented an unsubstantiated reviewer identity and overstated sandbox/DPoP/audit protections as completed controls.
3. Rewrote `production_service/docs/AGENT_NETWORK_ISOLATION.md` to distinguish the test harness from real deployment enforcement and to list the deployment boundary assumptions.
4. Replaced the stale `production_service/compose.sandbox.yaml` contents with a deprecation notice. The previous profile did not match the current service configuration; it is not evidence or a supported deployment recipe.
5. Added `PACA_OPA_OAUTH_RESOURCE` and `PACA_API_OAUTH_RESOURCE` to `production_service/compose.yaml`, so deployments using OAuth resource indicators can pass those configured settings into the service container.

## Confirmed consistency findings / remaining issues

- **Production service vs. prototype:** These are separate implementations and must retain separate setup, identity/context, persistence, and evidence claims. The root README now calls this out.
- **DPoP:** `production_service/paca_service/dpop.py` is not wired into the production request path. It must not be advertised as protection on gateway requests. A standalone validator also does not provide a persistent proof replay cache or establish authorization-server token binding on its own.
- **Tracing:** `production_service/paca_service/telemetry.py` has a unit test, but repository lexical search did not show it used by the production request path. Do not claim end-to-end trace propagation until integrated and tested.
- **Outbound controls:** `production_service/compose.yaml` attaches the API to a general outbound bridge; it does not express a destination allowlist. Production egress restriction is an external deployment requirement.
- **Adapter scope:** The `AdapterBoundContextProvider` check is app-level and applies to the production bootstrap. The direct host bypass problem is not solved by this change. The scope test exercises the provider in isolation; a full app-level regression proving no permit is issued for unsupported/ambiguous actions should be added.
- **Original README claims:** Claims about “guarantees,” “eliminates” authority, “tamper-proof” audit, compliance requirements, zero bypass, and comprehensive audit evidence exceeded the implementation and/or repository evidence. The root README was replaced with scoped wording. Review other marketing material before reuse.
- **Duplicate text:** `production_service/README.md` contains a repeated remote-OPA server-authentication paragraph. This review records it; it has not been removed in this pass because the file was not safely rewritten from a complete, lossless source copy. Other duplicated descriptions may exist.
- **Dead files:** No source file was deleted merely because it was not found on a production call path. `dpop.py` and `telemetry.py` have dedicated tests and may be retained as unintegrated utilities; prototype, compiler, legacy and archive content are explicitly scoped historical/research components, not dead production code. Delete only after a repository-wide reference/packaging review.
- **CI status:** The latest previously inspected commit had no check runs or commit statuses. No claim is made here that CI or tests pass; the changes in this review have not been executed in a local test environment.

## Next verification steps

- Run production-service unit, PostgreSQL, OPA and OIDC workflows against the updated branch; inspect and resolve failures.
- Run `docker compose --env-file production_service/.env.example -f production_service/compose.yaml config -q` and verify OAuth resource variables with a remote OAuth configuration fixture.
- Add an API-level test proving the scope check prevents permit issuance and adapter execution for no-match and ambiguous-match cases.
- Either integrate DPoP and telemetry end-to-end with robust replay/binding tests, or keep them explicitly documented as standalone/unintegrated modules.
- Remove or revise the duplicated paragraph in `production_service/README.md` and search all documentation for stale claims before release.
- Run reference and package/build checks before deleting any file; archive historical/research components rather than silently deleting needed provenance.
