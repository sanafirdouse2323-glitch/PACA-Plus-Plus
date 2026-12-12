# Repository governance and release controls

## Current repository state

The current main baseline is `f7278e916134e541fb2ec89ff209fa4c9e7bbcab`; all five push workflow suites passed on that exact commit. The 12 December branch listing returned 176 refs. Three pull requests are open and unmerged: #166 (repository/Railway reconciliation), #167 (authenticated TLS OPA runtime) and #168 (stored-routine migration guard); #167 and #168 are ready for independent review; all five workflow suites and all 17 checks passed on each exact PR head. See `docs/SECURITY_AUDIT.md` for the latest CI and Railway snapshot, `docs/BRANCH_HYGIENE.md` for the exact prefix inventory, and `docs/GITHUB_BRANCH_PROTECTION.md` for the owner action needed to protect main.

A previous PR #166 head `25c6df79d8f5a14a0584d459d58e81f5e27c3815` had 18 successful check runs, but subsequent commits changed its head, so those results are historical only. On the latest code-review check, PR #166's workflow runs were still in progress on production-service and security/supply-chain; PR #167 has since completed all exact-head workflow suites successfully and is ready for review; PR #168 is still running CI on its newest head. No submitted reviews or inline review threads were present on #166, #167 or #168 at the latest review. Recheck exact-head status immediately before review or merge. Earlier green checks do not establish remote required-check enforcement.

The GitHub branch metadata reports `main.protected=false`, protection disabled, and required-status-check enforcement off; the repository-rulesets collection is empty. The connected GitHub integration does not expose a branch-protection/ruleset write operation. Therefore **main is not protected and green CI is not an enforced merge gate**. A repository owner/admin must configure and verify the remote ruleset in GitHub Settings. This file and CODEOWNERS do not enforce anything remotely.

## Recommended `main` ruleset

Target branch: `main`.

Enable:
- Require a pull request before merging.
- Require the successful functional and security workflow checks listed below.
- Require branches to be up to date before merging.
- Block force pushes and branch deletion.
- Restrict bypass privileges to the minimum number of repository administrators; record emergency bypasses.
- Require one independent approval only when a second trusted reviewer exists. Do not create a self-approval deadlock in a single-maintainer repository.

Exact check-run contexts observed on PR #166's last fully checked head `25c6df79d8f5a14a0584d459d58e81f5e27c3815` (select these names as displayed by GitHub; do not prepend workflow titles):
- `compiler-regressions` (GitHub Actions)
- `langgraph-adapter` (GitHub Actions)
- `python-and-postgres` (GitHub Actions)
- `opa-policy` (GitHub Actions)
- `containerized-agent-host-demo` (GitHub Actions)
- `local-e2e-demo` (GitHub Actions)
- `test-prototype` (GitHub Actions)
- `CodeQL Python analysis` (GitHub Actions)
- `Generate hash-locked dependency manifests` (GitHub Actions)
- `Container vulnerability inventory and SBOM` (GitHub Actions)
- `Python dependency audit (production-service)` (GitHub Actions)
- `Python dependency audit (backup-runner)` (GitHub Actions)
- `Python dependency audit (agent-runtime)` (GitHub Actions)
- `Python dependency audit (prototype)` (GitHub Actions)
- `Python dependency audit (legacy-policy-engine)` (GitHub Actions)
- `test` (GitHub Actions)
- `CodeQL` (GitHub Advanced Security)
- `Trivy` (GitHub Advanced Security)

The GitHub API reported all 18 of these check runs as `completed` with conclusion `success` on the last fully checked head SHA above (16 from GitHub Actions and two from GitHub Advanced Security). Revalidate the exact current PR head after any later commit. Where the ruleset UI offers an expected-app selector, keep each check tied to its observed originating app. Trivy is currently report-only (`exit-code: 0`, unfixed findings excluded): requiring its status enforces that the scan ran, not a vulnerability-severity threshold.

The interactive-demo workflow now runs on every pull request targeting `main` and every push to `main`. Its exact check-run context on the last fully checked PR #166 head `25c6df79d8f5a14a0584d459d58e81f5e27c3815` is `test` (GitHub Actions). The workflow no longer depends on path filters, so this context was present and successful on the exact PR head.

The detailed classic branch-protection endpoint is unavailable to this integration. Do not claim a ruleset has been enabled until the owner/admin verifies it in GitHub and a deliberately failing test branch demonstrates that required checks block merging.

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
