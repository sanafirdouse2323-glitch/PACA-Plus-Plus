# OPA/Rego policy authoring and rollout

## Authoritative policy engine

The active gateway policy decision point is OPA/Rego under `production_service/opa/`. The FastAPI service is the enforcement point. `prototype/policies/`, `compiler/` and `legacy_policy_engine/` are separate experimental components and must not be used as alternate production policy engines.

## Decision contract

The production service expects the OPA Data API response to contain a boolean `result.allow`, a non-empty `result.policy_revision` exactly matching `PACA_EXPECTED_POLICY_REVISION`, and a safe reason string. Undefined, malformed, unavailable or stale-revision decisions fail closed.

The active Rego policy evaluates supported actions against verified principal claims and trusted resource facts. Never treat a model-provided field, request-body tenant ID, arbitrary resource attribute, user prompt or retrieved document as trusted authorization context.

## Safe authoring workflow

1. Change only the intended files under `production_service/opa/policies/` and, when required, trusted static policy data under `production_service/opa/data.json`.
2. Keep default-deny behavior. Add both allow and deny regression cases for every changed rule.
3. Run `python production_service/paca_deploy.py policy-check` from the repository root (or follow the command path in the production deployment guide if running from `production_service/`). Use the calculated revision exactly; do not hand-edit the digest.
4. Update `paca.meta.revision` in `opa/data.json` to the reported canonical digest, then rerun the check and ensure it passes.
5. Update `PACA_EXPECTED_POLICY_REVISION` in the protected deployment configuration as part of the same reviewed release. A mismatch intentionally makes policy evaluation/readiness fail closed.
6. Run the pinned OPA syntax check, the OPA/Rego tests, the production service tests and the full integration workflow.
7. Deploy the matching OPA bundle and API revision as one coordinated rollout. Verify the live OPA revision before enabling protected workloads.

The checked-in policy digest covers the application policy files and canonical `opa/data.json` according to the deployment helper. It is not a signature, provenance attestation or proof that an independently deployed remote OPA is serving those bytes.

## Enterprise application policies

The gateway also supports its tenant-scoped, versioned per-application policy lifecycle. A policy version must be tested, independently reviewed and explicitly activated. Optional application/department/environment/tenant scope assignments have deterministic precedence. Enforcement flags are staged and default to disabled; do not enable them until the relevant database migrations/grants are applied, workloads are registered and independently approved, and the deployment runbook's verification steps pass.

Enterprise application policy definitions are a separate layer from the static OPA/Rego decision bundle. Do not describe the experimental compiler as compiling or deploying those application policies.

## Prohibited rollout shortcuts

- Never change default deny to default allow to make a test pass.
- Never skip the expected-revision check.
- Never deploy an API with a revision different from the OPA bundle.
- Never enable registry or enterprise-policy enforcement before its schema, grants and workload approvals exist.
- Never copy policy changes from the experimental compiler into production without an explicit, tested, reviewed translation.
- Never claim Cedar/ASP semantic equivalence or complete ALFA/UCON+ support.
