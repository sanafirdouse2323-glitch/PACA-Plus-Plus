# Integrated Enterprise Hardening Release Gates

**Scope:** PACA++ Enterprise AI Security in this repository only. This document does not apply to `PACA-Plus-Plus-New`.

**Status:** Engineering candidate. This document is not a production-readiness declaration, certification, deployment approval, database-migration approval, or authorization to change Railway.

## Authoritative enforcement boundary

The production FastAPI gateway remains the authoritative protected-action path:

1. OIDC/JWT identity validation.
2. Trusted resource and tenant context.
3. OPA/Rego policy decision.
4. Permit binding to the action, resource, arguments/context digests and policy revision.
5. Gateway-mediated execution with durable idempotency and ambiguous-outcome handling.
6. Tenant-scoped persistence and audit evidence.

A LangGraph adapter is an integration boundary, not a second policy engine. Every protected action must still pass through the gateway. Untrusted model output, user-selected thread IDs, tool arguments, and caller-supplied namespaces are not trusted identity or authorization facts.

## Integrated release-candidate gates

### Gate A — OPA runtime

- The integrated draft candidate builds OPA 1.23.2 from official static release assets with BuildKit SHA-256 verification for amd64 and arm64. It is not yet merged or deployed.
- The exact final image must report OPA 1.23.2.
- **Open network-authentication blocker:** the current OPA Docker image starts the server on `0.0.0.0:8181` without `--authentication` or `--authorization`; OPA defaults both controls to off. Its Policy API includes create/update/delete operations. The `remote_auth/system_authz.rego` policy is CI-tested but is not included in the runtime image. This candidate is therefore acceptable only on a genuinely isolated control-plane network with no untrusted peer. It is not acceptable on a shared Railway project network or any network containing untrusted services. Before that deployment, include a reviewed `system.authz` policy and runtime trust configuration, enable token or mutual-TLS authentication plus `--authorization=basic`, and test that anonymous policy/data/query/compile management requests are denied while only the API service identity can call the intended decision endpoint.
- Run the repository's complete Rego unit/policy suite against the final image.
- Run OPA allow, default-deny, remote JWT authentication, readiness, and API-to-OPA integration checks against that same image.
- Confirm the application policy digest remains exactly the expected revision. Do not recalculate or silently change it to make tests pass.
- Ensure production contains only intended policy/data bundle files, not test or remote-auth helper fixtures.
- Treat OPA 1.23.2 as an upstream security maintenance update. Do not claim the current policy was exploitable unless the triggering rule pattern is demonstrated.

### Gate B — LangGraph identity and checkpoint isolation

- Resolve and authenticate the host session before every checkpoint operation.
- Verify tenant, principal and conversation ownership using a trusted host resolver.
- Derive server-controlled checkpoint keys from the resolved identity.
- Strip caller-controlled checkpoint selectors and namespaces.
- Apply the same identity boundary to invoke/ainvoke, stream/astream, state reads, history and updates.
- Verify gateway identity agrees with the host-resolved owner before any protected operation-journal access.
- Run shared-checkpointer adversarial tests with colliding caller-visible thread identifiers across tenants.
- Explicitly document that custom `BaseStore` operations and arbitrary custom host nodes require their own tenant/principal namespace enforcement. A graph wrapper cannot protect against malicious code in the trusted host process that can directly access the underlying checkpointer/store.

### Gate C — S3 audit evidence

- Verify the server-returned SHA-256 checksum for the stored object, not merely caller-writable user metadata.
- Verify SSE-KMS and the exact configured customer-managed KMS key ARN.
- Verify Object Lock COMPLIANCE mode and retention from server-returned object timestamps.
- Document and test required IAM/KMS permissions, including checksum retrieval permissions.
- Test retry/idempotent export and mismatched checksum, encryption, key, lock mode and retention cases.
- Test that a current S3 delete marker is not treated as an absent key and cannot trigger recreation of an audit object over a hidden retained version.
- CI fakes do not prove live AWS bucket policy, KMS custody or Object Lock configuration.

### Gate D — enterprise policy test evidence

Policy activation evidence must distinguish policy-action authorization from data-protection transformation.

A complete activation suite must include:
- At least one input and one output test case for every detector configured in the policy definition; the test endpoint must reject incomplete detector/channel coverage.
- At least one action in the explicit allowed-action set.
- At least one action not in the allowed-action set, expected to be denied specifically by action authorization.
- Input redaction.
- Input blocking.
- Output redaction.
- Output blocking.
- Relevant tenant/application/department/environment scope-precedence and conflict cases.

The report must identify the enforcement layer and reason code for each result. A DLP block must not be counted as proof that an unlisted action is denied. Runtime action authorization remains mandatory independently of test evidence.

### Gate E — database migration integrity

- Keep PR #128 migration-preservation and migration-bundle-integrity changes separate from this runtime hardening integration until independently reviewed.
- Preflight must bind evidence to the exact migration runner, manifest and SQL bundle bytes.
- Apply only the exact immutable bundle whose digest was approved during preflight.
- Preserve incompatible legacy relations and records; reject unknown consumers, ambiguous archive collisions, unexpected constraints, or signature drift.
- Postflight must verify the exact current schema, constraints, grants, ownership, RLS and policy state.
- Validate backup/restore in an isolated environment before any production change.
- Production requires external consumer attestation, fresh read-only preflight, a verified recoverable backup, maintenance window, and explicit operational approval. Passing synthetic CI fixtures does not authorize production DDL.

### Gate F — GitHub and supply-chain controls

- Pin GitHub Actions to verified full commit SHAs.
- Pin base images by immutable digest and validate the exact final runtime image.
- Use a hash-locked Python dependency set for release builds.
- Use deny-by-default `.dockerignore` allowlists for every Docker build context (repository root, `production_service/`, `agent/`, and `demo_site/`); allowlist only the files each image needs, and exclude secret, backup, local state and credential files.
- Run CodeQL, pip-audit across production-service, agent-runtime, prototype, backup-runner and legacy-policy-engine dependencies, Trivy image inventory and SPDX SBOM generation for both the Railway root Dockerfile and the Compose API Dockerfile, plus OPA, backup-runner and production-agent images and Dependabot updates. Trivy is initially report-only; its findings must be triaged before a blocking threshold is adopted.
- Require review and CI checks on the exact commit before merging. CODEOWNERS text alone does not enforce branch protection.
- The repository owner must enable and verify main-branch rules; a code change cannot configure remote repository protection automatically.

### Gate G — Railway deployment contract

The currently live and staged Railway configurations are distinct states. Never assume that source, Dockerfile, start command, ports, private networking and policy digest are independently interchangeable.

Before a future controlled OPA cutover, verify as one reviewed change:
- Exact repository, branch and commit.
- Dockerfile path and build context.
- Image entrypoint and any Railway start-command override.
- Listener address and port.
- Private-network endpoint and API OPA URL.
- Expected policy revision in API configuration.
- Health/readiness checks and rollback path.

The candidate OPA image uses `/opa` as its executable. A Railway start-command override using bare `opa` is not compatible unless the executable is explicitly added to PATH. The current backend Railway environment contains a pre-existing staged patch; it must be reviewed as a whole and must not be overwritten or accepted as part of this repository-only engineering candidate.

### Gate H — verification and reporting

- Run every required repository workflow against the exact final candidate SHA.
- Record workflow IDs, commit SHA, job results and relevant artifacts.
- Re-run the full suite after any code change; prior green checks do not validate a changed commit.
- Review changed files and scope against current main.
- Report implemented, tested, externally configured and unverified controls separately.

## Explicit non-goals and restrictions

This hardening candidate does not:
- Merge any pull request.
- Deploy or modify Railway services, variables, domains, plans, backups, volumes, or database settings.
- Accept or overwrite a pre-existing Railway staged patch.
- Execute production DDL or change production data.
- Claim a formal security certification or independent penetration-test result.
- Claim complete protection of arbitrary custom agent code or arbitrary host-side storage access.
- Transfer code or evidence from `PACA-Plus-Plus-New`.

## Completion criteria

The integrated candidate is ready for independent review only when Gates A–H have exact-commit evidence or explicitly recorded external blockers. A green workflow is evidence of that workflow's tests, not proof of production deployment safety or enterprise-wide security.

## Integrated implementation snapshot — 10 December 2026

At the 10 December snapshot, the draft combined the prior LangGraph/S3 hardening candidate with OPA 1.23.2, enterprise policy-activation evidence enforcement, telemetry/metrics, build-context protections and the new supply-chain workflow. The code candidate passed all six workflows on 10 December 2026 at commit `ebee2d52fd5ed6b73ac2958e65595c7902c4799f`: production-service `48609430899`, LangGraph adapter `48609430844`, compiler regression `48609430724`, prototype/hardening `48609431160`, interactive demo `48609431253`, and security/supply-chain `48609431727`. PR #134 was then open and draft; it was marked ready for review on 11 December. It remains unmerged and undeployed. Later lockfile and workflow changes advanced the PR head, so the earlier green results must not be treated as validation of those later commits.

The first pip-audit run found seven advisory records affecting cryptography 47.0.0 (three distinct CVEs plus a wheel/OpenSSL advisory). The candidate now requires cryptography 51.0.1 or later within the 51.x line in the production service and backup runner, and the backup runner has its own dependency manifest and audit matrix entry. The checked-in lockfiles use hash-locked runtime, test, agent, prototype and backup-runner dependencies; Dockerfiles and CI install them with `--require-hashes`. The four dependency audits on the earlier `ebee2d52` candidate reported `No known vulnerabilities found`, but they audited the lockfiles present at that commit. A later lock-generation run created updated lockfiles and committed them as `2ac8e69d4414997d52c7c9adca17a82d0cfcff77` (including FastAPI 0.167.0 and LangSmith 0.16.11); GitHub marked the six workflows on that bot-created commit `action_required`, so no jobs ran on it. The previous audits therefore do not validate that later lock refresh. The workflow now verifies the committed pip lockfiles against generated output, validates the committed uv environments with `uv sync --locked`, and checks the hash-locked uv bootstrap manifest. It does not push bot commits or grant write permissions to pull-request jobs. The production LangGraph agent image is also built, scanned and included in the SBOM set. These changes require successful validation on the corrected exact head. CodeQL passed on the earlier candidate. Trivy remains report-only and does not enforce a severity threshold; its findings still require manual triage.

The integration preserves PR #128's migration changes as a separate review and execution gate. The candidate does not authorize migration or deployment.

The refreshed locks pin setuptools 84.2.1 and cryptography 51.0.1; the production-service and prototype lockfiles also advance FastAPI to 0.167.0, and the agent lock advances LangSmith to 0.16.11. The lock-generation workflow now validates these files against freshly generated output before allowing dependency audits or image/SBOM builds to run. The full production-service test suite must pass on the corrected head to validate the refreshed runtime and test dependency sets. Prior production-service CI passed PostgreSQL 18 schema initialization, backup/restore/upgrade rehearsal, idempotency reapplication, OPA 1.23.2 image build and policy tests, authenticated remote-OPA checks, Keycloak OIDC authorization/execution checks, local Compose verification and the containerized agent-host demonstration. Those were isolated synthetic CI tests, not evidence of a live Railway restore, external consumer attestation, production migration, or deployment approval.


## Current status update — 11 December 2026

PR #134 is open and ready for review, not merged or deployed. A direct comparison confirms that its branch contains the current main commit and is zero commits behind. The exact code candidate `ba2c907c3315644480dbbe3f000ccf9b60dbc8b1` passed all six repository workflows before the subsequent documentation-reconciliation commits. Its production-service suite reported 523 passed and two skipped; the separate OPA-policy and local end-to-end jobs passed. The LangGraph, prototype, compiler and interactive-demo workflows passed as well.

On that validated code candidate, all four pip-audit reports showed zero known third-party vulnerabilities. Five SBOMs were generated for the Railway API image, Compose API image, OPA, backup runner and production agent. The agent SBOM contains the temporary `meteorjson` compatibility packages and no upstream `orjson`. Trivy findings were uploaded as SARIF, but the inventory remains report-only: `exit-code: 0`, with unfixed findings excluded. This does not mean that all image findings were cleared; repository owners must review and triage Code Scanning alerts.

The documentation-only reconciliation commits after `ba2c907c` require the full required workflow set to be confirmed on the latest PR head before merge. Never use an earlier green SHA as evidence for a later commit.

The GitHub branch API reports `main.protected=false`, and the repository rulesets endpoint returned an empty list. The detailed classic branch-protection endpoint returned HTTP 403, but the branch API flag confirms that classic branch protection is not enabled. Required reviews and status checks are therefore not enforced by branch protection. PR #134 has no independent approval. Even with green exact-head CI, merge remains blocked until the repository owner enables and verifies a protected-branch ruleset requiring the intended reviews/checks and obtains an independent security review. No Railway deployment, production DDL, live S3 configuration change, production backup/restore, backup deletion, volume change or plan upgrade was performed.

Additional operational boundaries: the backup runner does not itself verify backup-bucket Object Lock/versioning retention; this remains an external control. The separate audit-export sink performs its own per-object retention checks. The enterprise registry and policy enforcement flags default to false for staged onboarding and must be explicitly enabled and verified after migration before claiming those controls are active in production. The experimental `legacy_policy_engine/` regex protections are included in this candidate in a stricter form: Google RE2 provides linear-time matching with an approximate 256 KiB memory cap per compiled pattern (capture storage is disabled), 256-character pattern and 8,192-character input limits; non-string operands and invalid/unsupported expressions raise evaluation errors, and those errors must never become permits. RE2 rejects backreferences and look-around syntax that require backtracking. This package remains experimental and is not the production OPA/Rego enforcement path.
