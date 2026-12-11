# Repository governance and release controls

## Current repository state

As of 11 December 2026, the GitHub branch metadata reports `protected=false`, and the repository-rulesets endpoint returned an empty list. The classic branch-protection details endpoint returned HTTP 403, so its detailed configuration could not be read. The available metadata therefore indicates that `main` has no active protection/ruleset; a repository owner/admin should verify the settings directly. The CODEOWNERS file routes review requests but does not enforce them.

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
- `python-and-postgres`
- `opa-policy`
- `local-e2e-demo`
- `containerized-agent-host-demo`
- `langgraph-adapter`
- `compiler-regressions`
- `test-prototype`

GitHub may display these as check-run names under their workflow suites. Select the exact contexts reported by a successful pull request run. Re-check the list when workflows or job names change.

The path-filtered interactive demo workflow has a separate generic `test` check that runs only when its demo files or workflow change. Treat that as a conditional additional check, not a replacement for any of the seven core checks above. When changing the demo, require that additional check for that PR.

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

The current draft hardening candidate adds:
- Full-commit-SHA pins for the checked-in GitHub Actions used by the core test workflows.
- A pinned Python 3.12 slim multi-platform base image for the root and production API Dockerfiles.
- A pinned PostgreSQL 18.7 base digest for the one-shot backup runner.
- A root Docker build-context exclusion policy for environment files, private keys/certificates, credentials, local state and backup archives.
- CodeQL Python security analysis.
- Trivy image vulnerability inventory for the API, OPA and backup-runner images.
- SPDX JSON SBOM generation for those three images.
- A pinned pip-audit scan of the production-service, agent-runtime, prototype and backup-runner Python dependency graphs.
- Weekly Dependabot updates for Python, Docker and GitHub Actions dependencies.

These checks completed successfully on PR #134's exact head `ebee2d52fd5ed6b73ac2958e65595c7902c4799f`: CodeQL passed; all four pip-audit component scans reported no known vulnerabilities; Trivy built/scanned the API, OPA and backup-runner images and uploaded findings; SPDX SBOMs were generated. Trivy remains report-only (exit-code 0); findings must be manually reviewed and triaged before a severity-based blocking threshold is introduced. The pip-audit job is blocking for known vulnerable Python dependencies. PR #134 remains open and draft, so this is candidate CI evidence, not a merged release.

## Remaining governance and legal blockers

- The current GitHub connection can read the repository rulesets collection, which returned an empty list, but branch-protection reads return 403 because the integration lacks repository-administration permission. A repository owner/admin must verify and configure the main ruleset in GitHub Settings. No branch-protection configuration was changed by this candidate.
- No LICENSE file or declared repository license is present on main. The repository owner must choose and approve a license before inviting external reuse, redistribution or commercial adoption. Do not infer permission from public visibility.
- Python project manifests retain compatible version ranges, while committed hash-locked runtime/test/backup-runner/agent/prototype requirement files are generated by pinned pip-tools and installed with `--require-hashes` in the relevant Docker builds and CI workflows. The security workflow now compares generated locks byte-for-byte with the committed files and gates dependency audits plus image/SBOM builds on that check. It no longer auto-commits lock changes; a maintainer must review and commit them. The refreshed lock set requires a successful exact-head CI run before it is considered validated.
- A successful scan is not a substitute for independent security review, threat-model validation, live cloud configuration review or penetration testing.

## Dependency audit remediation record — 10 December 2026

The first production-service dependency audit identified cryptography 47.0.0 with seven advisory records spanning CVE-2026-69247, CVE-2026-69248, CVE-2026-69249 and GHSA-537c-gmf6-5ccf. The integrated candidate raises the production-service cryptography lower bound to 51.0.1 and introduces a dedicated backup-runner requirements manifest with the same fixed version line. The backup runner is included in the pip-audit matrix. The four audits on the earlier `ebee2d52` candidate reported `No known vulnerabilities found` for the lockfiles present at that commit. A later lock-generation run committed updated locks at `2ac8e69d4414997d52c7c9adca17a82d0cfcff77`, including FastAPI 0.167.0 and LangSmith 0.16.11; GitHub marked the six workflows on that bot-created commit `action_required`, and no jobs ran. Those earlier audits do not validate the refreshed lock set. The workflow now verifies generated/committed lock equality before audits and image builds; revalidation on the corrected exact head remains required. This does not prove that images have no vulnerabilities or replace independent security review.
