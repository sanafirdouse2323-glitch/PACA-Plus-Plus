# PACA++ enterprise assurance review

The historical deployment observations cover sanafirdouse2323-glitch/PACA-Plus-Plus at 35502ecf25a4c271c94def4c67e12c7652d08beb. Observations on 18 December 2026 IST refer to paca-plus-plus-prototype production. The four application services were previously pinned to ff45b71b. Check the release again before relying on the results. No live approval or independent certification is recorded here.

## Reading the current register

The [OWASP review](OWASP_REVIEW.csv) follows the [AISVS 1.01 update](AISVS_1.01_CROSSWALK_CHANGELOG.md). The table separates application requirements from AI-assisted development controls. Level 2 screening includes levels 1 and 2.

| Register section | Active rows | Level 2 screening | Partial evidence across all levels | Scope review across all levels |
|---|---:|---:|---:|---:|
| AISVS 1.01 chapters | 213 | 167 | 8 | 205 |
| AISVS 1.01 Appendix C | 69 | 53 | 0 | 69 |
| ASVS 5.0.0 | 345 | 253 | 11 | 334 |

The CSV also retains retired requirement C10.2.6 for traceability. The table excludes it. Run `python scripts/check_owasp_review.py` from the repository root to validate the register against the pinned source manifest. Recalculate the table whenever the register changes.

Higher levels remain visible for elevated risk. Review boundaries are routing suggestions. Optional features need a documented scope decision. No row is waived automatically.

The source column points to the tagged OWASP source. For ASVS use the requirement ID to locate the row in the CSV if GitHub renders it as a table. Section headings and IDs are attributed to [OWASP AISVS](https://github.com/OWASP/AISVS/releases/tag/v1.01) and [OWASP ASVS](https://github.com/OWASP/ASVS/releases/tag/v5.0.0). Respect the licenses of the linked releases.

Partial evidence identifies a test relevant to one aspect of a requirement. Scope review means applicability and implementation remain unassessed. Neither value earns a pass. Record the exact requirement text version, applicable deployment, accountable owner, rationale, test fixture, observed result, CI run or protected evidence locator, remaining risk and independent decision before closing a row. Track adverse findings through retest. Retain independent review separately from implementation status.

## Acceptance exercises

| Area | Evidence to collect | Stop condition |
|---|---|---|
| Recovery | Original authenticated object identifier, key version, ciphertext checksum and isolated restore with complete logical comparison | Unknown key custody, failed authentication or missing comparison |
| Tenant isolation | Two separately controlled identities in approved test tenants, successful own-object controls, cross-tenant denials in both directions, export and execution isolation | Wrong identity, unexpected visibility or any unintended effect |
| Revocation | Independently approved synthetic workload, permitted effect, pre-issued permit, containment, rejected reuse and fresh denial, downstream effect counter | Unapproved workload, self-approval, extra effects or missing audit correlation |
| Provenance | Independent key custodian, recorded collection rights and source, signed inventory, checked bytes and exact deployed digest | Unknown origin, mutable inputs or revision mismatch |
| Resilience | Approved maintenance window and cost, independent backup, isolated point restore, measured data loss and recovery time, failover and reconnection exercises | Untested rollback or missed recovery objective |
| Independent review | Separate assessor, conflicts declaration, scoped rules of engagement, signed report and closure evidence | Developer self-attestation or missing authorization |

### Recovery exception

The 8 December object postgres-20261208T064518Z.pacaenc previously failed authentication. On recheck, 30 of 31 archive names had corresponding evidence names. A name match alone does not verify integrity. Preserve the original. Under controlled custody compare the original key version and exact authenticated object path, then verify a read-only copy in isolation. Never turn off authentication, attempt key guessing or manufacture a replacement evidence file. Record irrecoverability as a residual risk if custody cannot be established.

### Railway rehearsal

The inspected database was standalone PostgreSQL with PITR disabled. The latest successful restore event observed at 20:34:52 UTC on 17 December reported decryption and integrity checks with 29 rows in the populated database. That is evidence for one snapshot. It cannot demonstrate a target recovery time or continuous recovery.

Before any primary conversion, establish agreed RPO and RTO and restore a separate sanitized rehearsal environment. Keep its credentials, outbound traffic and storage isolated. Record a committed marker A, a target UTC timestamp, then marker B. Restore to a separate destination at the target. Verify A is present and B absent, object counts, tenant policies, routine permissions, application readiness and policy revision. Measure elapsed recovery and last durable transaction. Rehearse primary loss only in the isolated cluster. Verify connection recovery, no duplicate effects and authorization during transition. Do not switch production traffic on a failed check.

### Assessment boundary

Use the [independent assessment plan](INDEPENDENT_ASSESSMENT_AND_BENCHMARK_PLAN.md). Supply redacted evidence only through an approved channel. Keep invoice approval and its evidence review pending. Never treat automated tests or this index as an external opinion.
