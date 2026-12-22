# PACA++ current release and persistence-boundary reconciliation — 22 December 2026

**Repository:** `sanafirdouse2323-glitch/PACA-Plus-Plus` (Enterprise AI Security)  
**Main baseline:** `19a47e059ed57d56df08a4f5cf3fb80f826c8cd4`  
**Inspection:** 22 December 2026, read-only GitHub and Railway inspection  
**Purpose:** Reconcile the current source, open refactors, persistence boundaries and live Railway release state. This is not an independent security audit, penetration test, production approval or certification.

## 1. Current source baseline

The inspected `main` revision is `19a47e059ed57d56df08a4f5cf3fb80f826c8cd4`.

| File | Lines at inspected main | Blob SHA |
|---|---:|---|
| `production_service/paca_service/app.py` | 2,885 | `5b95f29c9021918e4816e70d0293338a2f0e708f` |
| `production_service/paca_service/store.py` | 2,423 | `68f40a8ad651b527432777f6bd017301b7106d4f` |
| `production_service/tests/test_postgres_store.py` | 4,371 | `e76f5bfb7139935d80b2d412b6222ab13ed79d6e` |
| `production_service/tests/test_service.py` | 4,734 | `ba3cac4766d92525a03b24d5c07f7ae44b0ce9fc` |

The PostgreSQL integration test file contains 43 test methods; the service test file contains 56 test methods. These are source-level counts, not coverage percentages or proof that every test ran in the live environment.

The earlier Phase A inventory and simplification plan use an older source baseline. Their architectural cautions remain useful, but their baseline line counts and dated release observations must not be presented as current.

## 2. Persistence responsibility map

The current `PostgresStore` remains one 2,423-line façade. The method ranges below were read from the inspected main revision; they are an initial ownership map, not an instruction to split the class mechanically.

| Source range | Responsibility | Main operations |
|---|---|---|
| 131–214 | Lifecycle, signed tenant context and resource/workload reads | `open`, `close`, `ping`, `_set_tenant_context`, resource and workload lookup |
| 215–498 | AI application registry and tenant directory | application registration/review, member upsert/list, directory settings/enforcement |
| 499–837 | Enterprise policy lifecycle | policy creation, scope assignments, versioning, testing, review, activation, deactivation and active-policy lookup |
| 838–1,239 | AI risk, mitigation and evidence | risk lifecycle, mitigation lifecycle, evidence metadata/history, encrypted evidence blob operations |
| 1,240–1,571 | Audit reads, alerts and incidents | event listing, alert evaluation/lifecycle, incident lifecycle and containment |
| 1,572–1,902 | Governance snapshot | repeatable-read governance reporting across multiple domains |
| 1,903–2,025 | Permit and standalone audit operations | permit issue/read/revoke and `record_audit` |
| 2,026–2,367 | Execution ledger | atomic execution claim, completion and status |
| 2,368–2,423 | Private result/row/audit helpers | idempotency result classification, permit mapping and connection-scoped audit insert |

### Transaction boundaries that must be preserved

- `_set_tenant_context` installs the signed tenant context on the active database connection. It must remain inside the transaction whose queries it authorizes.
- `claim_execution` owns one explicit transaction. It installs tenant context, checks workload and active-policy state, serializes against lifecycle changes, locks the idempotency record and permit, validates the permit/context/resource bindings, inserts the execution claim, transitions permit state and writes the audit event.
- The external adapter effect occurs outside that database transaction. The system must retain explicit unknown-outcome semantics when the external effect or finalization cannot be proven.
- `finish_execution` updates execution/permit state and records the terminal audit state transactionally.
- `_audit(conn, ...)` uses the caller's existing connection. Public `record_audit(...)` opens its own transaction. They are not interchangeable.
- `get_governance_snapshot` performs a multi-domain read in a repeatable-read transaction. Do not decompose it into independent reads without preserving snapshot consistency and tenant scope.

**Decision:** do not extract store methods into separate pools, services or transactions as a line-count exercise. Before a persistence refactor, complete a reviewed method-to-caller-to-table-to-database-function-to-role matrix, including function owners, fixed `search_path`, RLS policies, grants, lock order, rollback behavior and test coverage. Keep the permit/claim/finalize consistency boundary intact unless a formally equivalent and race-tested design is demonstrated.

## 3. Open pull requests and exact-head CI

The following PR heads were rechecked on 22 December. Each has five completed workflow suites and 17 successful jobs in the returned job records.

| PR | Exact head | Scope | Current state |
|---|---|---|---|
| [#220](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/pull/220) | `a92bdb0bfd468fa1bf5344bbaf0f7a9f2e1149fc` | Reject backup/AWS/S3 variable names in migration-runner process | Open; no submitted review |
| [#223](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/pull/223) | `d7a2b6e7f05a4fa651513b318d4d0e3897ba7109` | Extract pure governance serializers | Open; no submitted review |
| [#224](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/pull/224) | `52554a35234edd886f407da774dbb4e053cafd61` | Includes #223 serializer extraction plus six incident routes and OpenAPI contract test | Open; no submitted review |

CI success is not independent security review. The active default-branch ruleset described in `docs/REPOSITORY_GOVERNANCE.md` requires status checks but currently requires zero approving reviews. Do not merge these changes on green CI alone.

PR #224 must not be merged before #223. After #223 is independently reviewed and merged, rebase #224 onto the new main, verify that its remaining diff is only the incident-router extraction and its tests, then rerun the complete exact-head CI suite.

## 4. Railway release reconciliation

The four application services inspected are still deployed from source commit:

`03229380b301880464895a0cfde6f22119fe7c4c`

Current GitHub main is eight commits ahead of that production revision and zero commits behind. The source difference includes application code, data-protection logic, schemas, tenant-directory routes, backup-runner logic, tests and security/supply-chain workflow/documentation changes. This is release drift, not approval to deploy.

| Service | Latest deployment | Reported status | Source |
|---|---|---|---|
| `paca-api` | `e887d739-fb0d-4929-8792-06fc7bfa448f` | SUCCESS | `03229380b301880464895a0cfde6f22119fe7c4c` |
| `paca-opa` | `e9ed0cb7-5070-4092-81e9-27cd28bbdf51` | SUCCESS | `03229380b301880464895a0cfde6f22119fe7c4c` |
| `paca-migration-runner` | `431bbba0-50b0-4b32-88e3-b4be762f2882` | SUCCESS | `03229380b301880464895a0cfde6f22119fe7c4c` |
| `paca-backup-runner` | `70997ee1-4ce3-4d4d-a329-6df1582d308e` | SUCCESS | `03229380b301880464895a0cfde6f22119fe7c4c` |

The API, OPA, migration and backup service deployments were not changed during this inspection.

## 5. Migration credential-isolation blocker

Railway reports a pending staged patch:

- Patch ID: `96e7b96b-a226-4a70-ab3a-47ee0db4f388`
- Status: `STAGED`
- Five additions to the migration service: `AWS_ACCESS_KEY_ID`, `AWS_DEFAULT_REGION`, `AWS_SECRET_ACCESS_KEY`, `S3_BUCKET`, `S3_ENDPOINT`.

The migration service's effective variable-name inventory also includes pre-existing backup-related names, including:

- `PACA_BACKUP_AUDIT_ONLY`
- `PACA_BACKUP_ENCRYPTION_KEY_HEX`
- `PACA_BACKUP_ESCROW_CHALLENGE_HEX`
- `PACA_BACKUP_ESCROW_ONLY`
- `PACA_BACKUP_ESCROW_PUBLIC_KEY_PEM`
- `PACA_BACKUP_EXPORT_KEY_HEX`

The current start command launches a Python wrapper in the original service environment, then constructs a reduced environment for the isolated child. That child allowlist does not establish service-level credential separation: the parent wrapper is still started with the original environment. The direct-entrypoint guard in PR #220 cannot detect variables already removed by the wrapper.

No secret values were inspected, recorded, overwritten or blanked. The available Railway integration can list and set variables but does not expose a variable-delete/unset action. Empty values would not remove the variable names and would not satisfy the guard.

**Required resolution before deployment:**

1. In Railway's service-variable controls, remove all backup-only AWS/S3 and `PACA_BACKUP_*` assignments from the migration service. Preserve only the minimum runtime-audit/migration configuration actually required by the reviewed entrypoint.
2. Withdraw the five staged AWS/S3 additions; do not accept patch `96e7b96b-a226-4a70-ab3a-47ee0db4f388` as-is.
3. Review and change the migration start command to invoke the guarded migration entrypoint directly, only after the forbidden variable names have been removed.
4. Verify the migration variable-name inventory contains no `AWS_*`, `S3_*` or `PACA_BACKUP_*` names; verify the backup service retains only its required backup credentials.
5. Run the migration service's non-mutating runtime audit and inspect the resulting logs/configuration without printing secret values.

Until these steps are completed and evidenced, migration credential isolation remains **not established**. No Railway variable or start-command mutation was attempted.

## 6. Backup namespace and recovery isolation

The backup-runner implementation on current `main` is not the implementation currently deployed to Railway.

| Source | Blob SHA | Lines |
|---|---|---:|
| Current main backup runner | `93ae299dc5177a03ca6bdcabf564ed746cda2033` | 1,775 |
| Deployed backup runner at production commit | `de6b63f0491acfc57e5684f46e0324bedc8a49d3` | 1,738 |

The current main implementation adds a two-variable namespace-switch control:

- `PACA_BACKUP_PREFIX` selects a validated namespace only when `PACA_BACKUP_NAMESPACE_SWITCH_APPROVED=true`.
- Without explicit approval, the default remains `paca-prototype`.
- A prefix alone does not switch the scheduled runner.
- An explicit false value preserves the legacy namespace; invalid approval values fail closed.

The current Railway backup service variable-name inventory did not contain either `PACA_BACKUP_PREFIX` or `PACA_BACKUP_NAMESPACE_SWITCH_APPROVED`. Therefore the namespace switch is not configured. The deployed backup runner is also still on the older source commit and does not contain the current main implementation. The latest successful backup cron execution is positive evidence for the deployed older runner, not evidence that the newer namespace logic is live.

**Important security distinction:** the namespace code constructs object keys beneath a selected prefix. The inspected S3 client uses the configured access key and secret key for the bucket endpoint; the application code does not itself enforce a prefix-scoped IAM policy. Treat the namespace as application-level object-key separation, not an authorization boundary, unless the object-store provider's bucket/IAM policy independently restricts the credential to the intended bucket and prefix. That provider-side policy was not verified in this inspection.

Before switching namespaces:
1. Reconcile all historical backup objects, sidecars and orphan objects; preserve potentially recoverable objects.
2. Complete and review restore evidence for the historical namespace.
3. Verify provider-side access policy and use credentials restricted to the intended backup bucket/prefix where supported.
4. Deploy and verify the current backup-runner code in a controlled release.
5. Only then configure both namespace variables explicitly, run a read-only namespace audit, and verify a new backup plus its evidence sidecar and isolated restore.
6. Keep the old namespace available until its recovery obligations are resolved; do not silently migrate or delete historical objects.

No namespace variables or backup credentials were changed during this inspection.

## 7. Release decision and next safe sequence

1. Obtain genuine independent human reviews for #220 and #223. Do not self-approve or simulate review.
2. Resolve the Railway migration variable assignments and staged patch through supported service-variable controls.
3. Rebase #224 after #223 merges, verify the isolated diff and rerun exact-head CI.
4. Complete a release-specific source/configuration review across API, OPA, migration and backup services. Verify the exact API policy revision and the backup-runner implementation that will actually be deployed.
5. Validate the candidate in an isolated production-equivalent environment, including authentication, tenant isolation, policy denial, revocation races, backup namespace isolation, restore integrity and rollback.
6. Only then perform an approved controlled rollout and verify the deployed commit, service health, policy revision and post-deploy security checks.

The absence of native Railway monitors on the current plan and the lack of an independently tested notification route remain operational assurance gaps. Do not upgrade the Railway plan as part of this work.

**Release status: NOT APPROVED.** CI is green for the three listed PR heads, but independent review, migration credential isolation, source/deployment reconciliation and recovery/monitoring assurance remain open.


## 8. Follow-up CI confirmation for this reconciliation PR

A later exact-head recheck confirmed that this documentation PR itself also completed its GitHub Actions validation. At head `9dbb51ba1b1784e7b9e18f8fe2af413f1275bbe5`, five workflow suites completed successfully: compiler regression, prototype/hardening, LangGraph adapter, production service and security/supply-chain analysis. The returned job records contained 17 jobs, all with `success` conclusions. This supersedes the earlier observation in the PR description that no workflow runs or combined statuses had yet been returned.

This is CI evidence for the documentation branch only. It does not independently validate the underlying production environment, establish migration credential isolation, verify provider-side backup IAM restrictions, or approve any production rollout. The PR remains subject to independent factual review and merge policy.


## 9. Follow-up runtime-log and evidence-baseline check

A read-only Railway log query over the one-hour window 2026-12-22 06:20:20–07:20:20 UTC returned repeated OPA `Received request.` / `Sent response.` pairs and API `policy_decision_denied` plus `internal_monitor_ok` records. Separate exact-level error queries for `paca-api` and `paca-opa` returned no rows in that one-hour window. These are bounded operational observations only: the records were not correlated into individual authorization traces, and they do not establish that every denial was expected, that all protected actions were correctly authorized, or that no errors occurred outside the queried window.

The existing main-branch `docs/PRODUCTION_EVIDENCE_2026-12-22.md` still names main as `1fd65857ed8b4e3970d4655be839b17b290412cf` and says production is seven commits behind. The current main revision rechecked for this reconciliation is `19a47e059ed57d56df08a4f5cf3fb80f826c8cd4`, eight commits ahead of production and zero behind. The production-evidence document's source-baseline paragraph is therefore stale and should be refreshed in a separately reviewed documentation update; its Railway deployment source pin remains `03229380b301880464895a0cfde6f22119fe7c4c` in the current live service configuration.

The OPA service configuration remains on the same deployed source commit as the API. The source comparison from the deployed commit to current main did not list OPA source or policy files among the changed paths. This does not verify the runtime policy revision configured in the API: Railway variable values are redacted from this inspection, so the exact expected policy revision remains an explicit release verification item.
