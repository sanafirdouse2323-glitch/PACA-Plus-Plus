> **Live governance recheck — 22 December 2026 (supersedes the older dated snapshot below):** the active repository ruleset is `Main release protection` (ID `29455873`), targeted at the default branch. It protects against branch deletion and non-fast-forward updates and requires 12 strict status-check contexts: `python-and-postgres`, `opa-policy`, `local-e2e-demo`, `containerized-agent-host-demo`, `CodeQL Python analysis`, `Container vulnerability inventory and SBOM`, `Generate hash-locked dependency manifests`, and the five component dependency audits for production-service, backup-runner, agent-runtime, prototype and legacy-policy-engine.
>
> The same live ruleset currently has **zero required approving reviews**. It does not require CODEOWNER review, stale-review dismissal, last-push approval or review-thread resolution. Therefore CI status-check protection is active, but a human independent-review gate is not. The CODEOWNERS file currently routes to a single maintainer; it does not itself create an independent reviewer. See [issue #207](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/issues/207). A repository administrator must add an eligible second reviewer/team and update the remote ruleset; a self-approval is not an independent security review.
> **Current PR evidence:** PR #220's exact head has all 19 reported check runs passing, but remains unmerged and has no independent approving review. PR #219 is a documentation reconciliation and its latest exact-head CI was still running when the 22 December evidence snapshot was prepared. Passing CI does not replace the missing human review gate.
>
> This is a read-only snapshot of remote GitHub settings, not a claim that the settings have been changed by this repository. No ruleset mutation was made during the 19 December review.

# Repository governance and release controls

## Current repository state

As of 11 December 2026, the GitHub branch metadata for `main` explicitly reports `protected=false`, `protection.enabled=false`, and required-status-check enforcement `off` with no contexts; the repository-rulesets collection is empty. The separate classic branch-protection details endpoint returns HTTP 403 through this connection, but the readable branch metadata is sufficient to conclude that **no active `main` branch protection or required-check enforcement is configured**. Do not rely on CI as a merge gate until an owner/admin creates and verifies a ruleset or branch-protection policy. The CODEOWNERS file routes review requests but does not enforce them.

The connected GitHub integration cannot verify or change the classic branch-protection settings. A repository owner/admin must inspect GitHub **Settings → Rules → Rulesets** and **Settings → Branches** directly, then configure the controls below. Do not treat a checked-in document, CODEOWNERS file, or green workflow run as merge enforcement.

## Recommended `main` ruleset

Target branch: `main`.

Enable:
- Require a pull request before merging.
- Require the required status checks listed below.
- Require branches to be up to date before merging.
- Block force pushes and branch deletion.
- Require linear history if the repository's selected merge strategy is compatible.
- Restrict bypass privileges to the minimum number of repository administrators; record any emergency bypass.

Required check names from the current workflows:
- `PACA++ interactive demo checks / test`
- `PACA++ compiler regression checks / compiler-regressions`
- `PACA++ LangGraph adapter checks / langgraph-adapter`
- `PACA++ production-service checks / python-and-postgres`
- `PACA++ production-service checks / opa-policy`
- `PACA++ production-service checks / containerized-agent-host-demo`
- `PACA++ production-service checks / local-e2e-demo`
- `PACA++ prototype and hardening checks / test-prototype`
- `PACA++ security and supply-chain analysis / CodeQL Python analysis`
- `PACA++ security and supply-chain analysis / Generate hash-locked dependency manifests`
- `PACA++ security and supply-chain analysis / Container vulnerability inventory and SBOM`
- `PACA++ security and supply-chain analysis / Python dependency audit (production-service)`
- `PACA++ security and supply-chain analysis / Python dependency audit (backup-runner)`
- `PACA++ security and supply-chain analysis / Python dependency audit (agent-runtime)`
- `PACA++ security and supply-chain analysis / Python dependency audit (prototype)`

Select these exact contexts from successful PR runs when configuring the ruleset. The connected integration cannot enforce them. Require the security/supply-chain checks as well as functional tests; do not treat a workflow suite as complete when any child job is skipped or still running.
## Review policy

`.github/CODEOWNERS` routes ownership review requests to the repository maintainer. In a single-maintainer repository this does not create independent review. Require an additional approval only when a second trusted maintainer/reviewer is available; do not configure a self-approval requirement that makes the repository impossible to merge. Security-sensitive changes should be reviewed by someone other than the author whenever feasible.

## Workflow and dependency controls

- Pin third-party GitHub Actions to verified full commit SHAs and retain a release tag comment.
- Keep workflow permissions least-privilege and prefer per-job permissions.
- Review dependency update PRs; avoid unbounded dependency ranges for security-critical runtime packages.
- Generate and validate a software bill of materials and dependency vulnerability report before a tagged release.
- Do not publish a release or label the system production-approved solely because CI passes.

## Release gate

Before a tagged prototype release, confirm: all required checks passed on the release commit; the exact Docker image built; the policy revision matches the API configuration; database migration/backup/restore procedure is current; the threat model and known limitations match the implementation; and the release notes identify unverified live integrations.

The GitHub ruleset is a remote repository setting. It cannot be activated by adding this file to Git.


## Additional controls in the integrated hardening candidate — 11 December 2026

The integrated candidate adds:
- Full-commit-SHA pins for checked-in GitHub Actions.
- Immutable Python base-image digests for the root Railway API and Compose API images, plus a pinned PostgreSQL backup-runner base digest.
- Deny-by-default Docker build-context allowlists for the repository root, `production_service/`, `agent/` and `demo_site/`.
- CodeQL Python analysis.
- Trivy inventory and SARIF upload for both API image paths (Railway root Dockerfile and Compose API Dockerfile), OPA, backup runner and production LangGraph agent.
- SPDX JSON SBOMs for all five images.
- Hash-locked pip and uv dependency manifests, exact lock validation, and no privileged PR lockfile pushes.
- Blocking pip-audit jobs for production-service, backup-runner, agent-runtime and prototype dependencies.
- Manage dependency changes through maintainer-reviewed pull requests; preserve pinned and hash-locked dependency manifests.

The earlier code candidate at `ba2c907c3315644480dbbe3f000ccf9b60dbc8b1` passed its six workflow suites; that result is historical evidence for that candidate, not the current main-branch status. The reconciled PR #134 was subsequently validated on its final exact head and merged into `main` as `d480b138b0f16192858ced4027453ba359130413`. The current post-merge workflow results are recorded in the root README and the current snapshot at the top of `SECURITY_AUDIT.md`.

Trivy remains report-only (`exit-code: 0`, with unfixed findings excluded) and uploads SARIF. This is inventory, not a blocking severity gate. A repository owner must review and triage the actual Code Scanning findings before introducing a severity-based threshold. PR #134 is merged at `d480b138b0f16192858ced4027453ba359130413`; the merge does not deploy Railway or imply production approval.
## Remaining governance and legal blockers

- The current GitHub connection can read the repository rulesets collection, which returned an empty list, but branch-protection reads return 403 because the integration lacks repository-administration permission. A repository owner/admin must verify and configure the main ruleset in GitHub Settings. No branch-protection configuration was changed by this candidate.
- No LICENSE file or declared repository license is present on main. The repository owner must choose and approve a license before inviting external reuse, redistribution or commercial adoption. Do not infer permission from public visibility.
- Python project manifests retain compatible version ranges, while committed hash-locked runtime/test/backup-runner/agent/prototype/legacy-policy-engine requirement files are generated by pinned pip-tools and installed with `--require-hashes` in the relevant Docker builds and CI workflows. The legacy policy CI lock is intentionally scoped to the provenance-verified CPython 3.12 manylinux x86_64 Google RE2 wheel; developer installs use the package manifest on supported platforms. The security workflow now compares generated locks byte-for-byte with the committed files and gates dependency audits plus image/SBOM builds on that check. It no longer auto-commits lock changes; a maintainer must review and commit them. The refreshed lock set requires a successful exact-head CI run before it is considered validated.
- A successful scan is not a substitute for independent security review, threat-model validation, live cloud configuration review or penetration testing.

## Additional exact-scope limitations and open findings — 11 December 2026

- The `legacy_policy_engine/` package is experimental and is not imported by the production gateway. PR #134 includes bounded-regex protections in a stricter form than the overlapping PR #112 implementation: Google RE2 provides linear-time matching with an approximate 256 KiB memory cap per compiled pattern (capture storage is disabled), 256-character pattern and 8,192-character input limits; non-string operands and invalid/unsupported expressions raise evaluation errors. RE2 rejects backreferences and look-around constructs that require backtracking. This is not a production authorization engine; keep untrusted evaluation disabled unless its own dependency, behavior and deployment boundaries are reviewed. PR #112 was closed as superseded after its relevant overlapping paths were reconciled into merged PR #134; its source branch was retained for historical comparison. Reopen or port it only if a new, distinct change is identified.
- The backup runner encrypts/authenticates bundles and performs isolated restore verification, but it does not itself set or verify S3 Object Lock/versioning retention for the backup bucket. Backup-bucket retention, IAM denial of deletion, account separation and version inventory remain external controls requiring independent verification. The separate audit-export sink has its own per-object Object Lock checks; do not conflate the two.
- `PACA_ENFORCE_AI_APPLICATION_REGISTRY` and `PACA_ENFORCE_ENTERPRISE_POLICY` default to false for staged migration/onboarding compatibility. They must be explicitly enabled and verified after migration gates before claiming enterprise registry/policy enforcement for production workloads.
- The temporary `meteorjson` compatibility layer is a dependency workaround, not a permanent upstream fix. Reassess it before its published support window ends; the agent lock and SBOM exclude upstream `orjson`.
- No production DDL, Railway deployment, live backup/restore, S3 configuration change, backup deletion, volume change or plan upgrade was performed by this candidate. No live production recovery evidence is claimed.

## Dependency audit remediation record — 10 December 2026

The first production-service dependency audit identified cryptography 47.0.0 with seven advisory records spanning CVE-2026-69247, CVE-2026-69248, CVE-2026-69249 and GHSA-537c-gmf6-5ccf. The integrated candidate raises the production-service cryptography lower bound to 51.0.1 and introduces a dedicated backup-runner requirements manifest with the same fixed version line. The backup runner is included in the pip-audit matrix. The four audits on the earlier `ebee2d52` candidate reported `No known vulnerabilities found` for the lockfiles present at that commit. A later lock-generation run committed updated locks at `2ac8e69d4414997d52c7c9adca17a82d0cfcff77`, including FastAPI 0.167.0 and LangSmith 0.16.11; GitHub marked the six workflows on that bot-created commit `action_required`, and no jobs ran. Those earlier audits do not validate the refreshed lock set. The workflow now verifies generated/committed lock equality before audits and image builds; revalidation on the corrected exact head remains required. This does not prove that images have no vulnerabilities or replace independent security review.

## Verification refresh — 11 December 2026 (main 9073d8e)

The repository was rechecked after merge commit `9073d8eaf019030b71f6fefcf9c5bb4aaae56007`.

- The `main` branch API reports `protected=false`, `protection.enabled=false`, and required-check enforcement `off`; `GET /rulesets?includes_parents=true` returned an empty list.
- The GitHub connection cannot read the classic branch-protection details endpoint (HTTP 403, `Resource not accessible by integration`) and this work did not change remote repository administration settings.
- The five current push workflow suites all completed successfully on this exact main commit: compiler regression, prototype/hardening, LangGraph adapter, production-service, and security/supply-chain. Their workflow run IDs are recorded in the commit's Actions history. The production-service run's four jobs all passed; the security/supply-chain run's eight jobs all passed.
- There are no open pull requests in the repository at the time of this check.
- CI is not a remote merge gate until a repository owner/admin configures and verifies a ruleset. The check names above are a recommended starting point, but must be selected from successful pull-request check runs; do not blindly require historical contexts from workflows that may have been renamed or changed.

The authenticated integration has push permission but does not expose a repository-ruleset/branch-protection write operation. No GitHub administration setting was modified. Repository governance therefore remains an owner/admin action; the repository file documents the verified limitation and configuration policy but does not enforce it.
