# GitHub main-branch protection — owner action required

**Repository:** `sanafirdouse2323-glitch/PACA-Plus-Plus` (PACA++ Enterprise AI Security). This is not `PACA-Plus-Plus-New`.

## Verified state on 12 December 2026

- Default branch: `main`, snapshot `f7278e916134e541fb2ec89ff209fa4c9e7bbcab`.
- GitHub reported `protected=false` for `main`.
- The repository rulesets endpoint returned an empty collection.
- Three pull requests (#166, #167 and #168) were open; none had a submitted review at the time of the check.
- The connected GitHub interface available to this review supports read-only branch-protection/ruleset inspection. It exposes no create/update ruleset or branch-protection write operation. No protection change was applied.

## Recommended `main` ruleset

Create one active ruleset targeting the default branch `main` with these controls:

1. **Require a pull request before merging.** Require an independent approval where a trusted non-author reviewer is available; dismiss stale approvals after new commits; require approval of the most recent reviewable push; require code-owner review once a meaningful `CODEOWNERS` file and independent owners are in place. Do not require an approval that only the PR author could provide; add an independent reviewer before turning that requirement on.
2. **Require relevant CI checks.** Use the exact job/check names returned by GitHub's Checks API for the current PR heads. At minimum, require the compiler regression, prototype/hardening, production-service, LangGraph adapter, OPA policy, interactive-demo and security/supply-chain checks that apply to the PR. Do not guess display names; rulesets match exact check contexts.
3. **Require the branch to be up to date before merging** so checks run against the latest base.
4. **Require all review conversations to be resolved.**
5. **Block force pushes and branch deletion** for `main`.
6. **Keep bypass narrow.** Limit bypass to a documented emergency owner role and audit any use.

Do not enable signed-commit enforcement, linear history or deployment gates until contributor signing and release workflows are verified to support them. These are optional hardening controls, not prerequisites to the basic protection model.

## Apply and verify

A repository owner/admin must create and activate the ruleset in GitHub repository settings (Settings → Rules → Rulesets), target `main`, add the controls above, and then verify via the GitHub API that the ruleset is active and the branch reports protection enabled. Copy required check names from successful check runs on the exact current workflow heads. Re-run the inspection after saving; a screenshot or saved draft ruleset is not evidence that enforcement is active.

Until the owner action is completed and independently verified, treat `main` as unprotected. This document is configuration guidance and evidence of the limitation; it does not itself enforce GitHub branch protection.
