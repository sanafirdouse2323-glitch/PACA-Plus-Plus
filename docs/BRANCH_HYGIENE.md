# Branch hygiene and simplification

**Repository:** `sanafirdouse2323-glitch/PACA-Plus-Plus` (PACA++ Enterprise AI Security only). Do not mix with `PACA-Plus-Plus-New`.

## Inventory snapshot — 11 December 2026

GitHub currently returns 174 branch refs and one open pull request (#166, this reconciliation). Before creating the reconciliation branch, the inventory was 173 refs and zero open pull requests. Counts below include the new maintenance branch.

| Prefix | Branches |
|---|---:|
| docs | 32 |
| fix | 22 |
| security | 19 |
| audit | 11 |
| codex | 11 |
| dependabot | 9 |
| feature | 9 |
| integration | 8 |
| feat | 7 |
| maintenance | 8 |
| hardening | 4 |
| review | 4 |
| test | 4 |
| demo | 3 |
| chore | 2 |
| deployment | 2 |
| ops | 2 |
| assessment, benchmark, ci, cleanup, combine-paca-plus-plus-new-archive, evaluation, identity, main, portfolio, prototype, railway-opa | 1 each |
| production, reconcile, refactor | 2 each |
| **Total** | **174** |

The repository has substantial branch sprawl. The names alone do not prove that a branch is obsolete, merged, or safe to delete.

## Keep these boundaries

- `main` is the canonical source for the Enterprise AI Security repository.
- `railway-opa` remains the source of the currently deployed OPA 1.21.3 service until a newer matched OPA deployment has passed smoke tests and rollback is proven. Do not delete it early.
- Preserve branches referenced by active deployments, rollback plans, release tags, frozen benchmark protocols, historical provenance, or an unresolved unique implementation.
- `combine-paca-plus-plus-new-archive` is not permission to merge the separate PACA-Plus-Plus-New project into this repository.
- Dependabot branches should be recreated by Dependabot when updates are needed; verify no unique manual work exists before removal.

## Safe pruning rule

A branch is eligible for deletion only after all of the following are verified against its exact current head:

1. No open PR, release, deployment, workflow, environment or rollback plan references it.
2. Its commits are all reachable from `main`, or any unique commits have been reviewed and intentionally abandoned.
3. It contains no unique unmerged fix, migration evidence, backup/restore fixture, security test, policy bundle or provenance record.
4. The branch head has not moved since review; use an expected-SHA/lease check.
5. The deletion is recorded in a cleanup log.

Do not bulk-delete by prefix, age, or the absence of an open PR. Do not delete `railway-opa` while it is still deployed.

## Current cleanup result and tool limitation

The connected GitHub integration can list branches, inspect commits and update refs, but it does not expose a branch-ref deletion operation. Therefore this audit has not deleted any branch. The safe outcome is to retain all 173 refs until a repository owner with delete-ref capability completes the per-branch ancestry and deployment-reference review. This is an explicit limitation, not a claim that the branch sprawl has already been removed.

## Ongoing policy

- Keep one active short-lived branch per task.
- Close or merge a task before starting another branch for the same work.
- Use a small number of named long-lived branches only where a live deployment or release rollback requires them.
- Remove merged task branches after successful merge and a documented retention window.
- Keep audit evidence in dated documentation/commits rather than creating a new permanent branch for every snapshot.
- Review the branch inventory monthly; target a small active set rather than a fixed numeric quota.
