# AISVS 1.01 crosswalk update

**Source release:** OWASP/AISVS `v1.01`, immutable release commit `3ae3af45c363467b8ad823ef79219236e67ca22f`  
**Updated:** 20 December 2026  
**Crosswalk:** `docs/OWASP_REVIEW.csv`

## What changed

The crosswalk was checked against the locked upstream source files in `1.01/en/`, not updated by global version-string replacement.

- **213 active chapter requirements** are represented across C1–C12.
- **69 Appendix C AI-assisted secure-coding requirements** are represented separately as development-process controls.
- The one retired chapter requirement, **C10.2.6**, remains as a historical row marked `removed`; it is not counted as an active control.
- **23 new chapter requirement IDs** were added.
- Two retained requirements changed minimum level: **C10.2.7** from Level 2 to Level 1, and **C10.3.3** from Level 2 to Level 1.
- The 190 other retained chapter rows preserve their prior dispositions and review boundaries. The retired C10.2.6 row preserves its review boundary while changing its disposition to `removed`.
- All 345 existing ASVS rows remain byte-for-byte equivalent at the row-content level to the pre-update `main` baseline.

## Deterministic source manifest

`scripts/aisvs_1_01_source_manifest.json` pins the immutable upstream commit, 13 upstream source-file blob IDs, all 283 AISVS requirement IDs, their exact Markdown paths and line numbers, and a digest for each cited source line. It also records the previous 191 chapter-control dispositions/review boundaries and the ASVS baseline digest.

The validator rejects a missing or unexpected requirement ID, a source URL that does not match the pinned path and exact line, a changed historical disposition/review boundary, altered ASVS content, an incorrect retired ID, or an Appendix C row misclassified as a product-runtime control.

## Appendix C scope

Appendix C is maintained in separate `AC.x.y` identifiers. All 69 rows are labelled `AI-assisted development process` and remain in `scope review`. They are not product-runtime controls and must not be used to claim that PACA++ enforces requirements for AI coding tools.

## What was deliberately not changed

- Existing retained requirement dispositions and review boundaries are preserved.
- All 23 new chapter requirements and all Appendix C rows remain `scope review`; none is marked implemented or tested by virtue of being added.
- Candidate-test/evidence fields were not fabricated. New rows explicitly state that applicability and repository evidence review are pending.
- The ASVS rows were not altered.
- No AISVS conformance, certification or independent assessment is claimed.

## Validation and CI enforcement

- Unique AISVS IDs: 283.
- Active C1–C12 chapter IDs: 213.
- Historical retired ID: 1 (`C10.2.6`).
- Appendix C IDs: 69.
- All 283 source links match the pinned line manifest; all 13 upstream file blob IDs are recorded.
- ASVS rows: 345; content digest matches the previous `main` baseline.

The validator runs with negative-path regression tests in the dedicated path-scoped workflow. It also runs inside the required `python-and-postgres` production-service job, so failure blocks a PR through the existing required status context. The separate `aisvs-crosswalk-verification` status is supplemental and is not itself a branch-protection requirement.

## Independent review remains required

This is an internal versioned crosswalk, not an AISVS conformance statement. Requirement mapping, line provenance and the treatment of new requirements still require an independent security reviewer before merge. The active `main` ruleset currently requires the 12 existing CI checks but requires zero approving reviews; issue #207 records the governance gap. No self-approval is treated as independent review.

## Authoritative source

- [OWASP AISVS v1.01 release](https://github.com/OWASP/AISVS/releases/tag/v1.01)
- [AISVS release policy](https://github.com/OWASP/AISVS/blob/v1.01/RELEASE.md)
- [AISVS 1.01 English chapters](https://github.com/OWASP/AISVS/tree/v1.01/1.01/en)
- [AISVS Appendix C](https://github.com/OWASP/AISVS/blob/v1.01/1.01/en/0x92-Appendix-C_AI_for_Code_Generation.md)
