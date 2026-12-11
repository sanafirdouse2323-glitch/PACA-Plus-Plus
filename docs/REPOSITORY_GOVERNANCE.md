# Repository governance and release controls

## Current repository state

As of 11 December 2026, the connected GitHub integration returned an empty repository-rulesets list, but the classic branch-protection endpoint returned HTTP 403. Therefore the current `main` branch-protection state is **unverified**: the empty rulesets response does not establish whether a classic branch-protection rule exists. The CODEOWNERS file routes review requests but does not enforce them.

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
