# AISVS 1.01 crosswalk update

**Source release:** OWASP/AISVS `v1.01`, immutable release commit `3ae3af4`  
**Updated:** 19 December 2026  
**Crosswalk:** `docs/OWASP_REVIEW.csv`

## What changed

The CSV was compared against the actual locked source files in `1.01/en/`, not updated by global version-string replacement.

- **213 active chapter requirements** are now represented across C1–C12.
- **69 Appendix C AI-assisted secure-coding requirements** are represented separately as development-process controls.
- The one retired chapter requirement, **C10.2.6**, remains as a historical row marked `removed`; it must not be counted as an active control.
- **23 new chapter requirement IDs** were added.
- Two retained requirements changed minimum level: **C10.2.7** from Level 2 to Level 1, and **C10.3.3** from Level 2 to Level 1.
- Existing retained requirement wording changes were checked against the canonical release source. The CSV links now point to exact v1.01 chapter line anchors.

### New chapter requirements added

`C7.1.3`, `C9.2.11`, `C9.3.9`, `C9.5.7`, `C10.2.8`, `C10.2.9`, `C10.2.10`, `C10.3.6`, `C10.4.9`–`C10.4.21`, `C11.1.6`, and `C11.3.5`.

### Appendix C scope

Appendix C is maintained in separate `AC.x.y` identifiers. These rows are labelled `AI-assisted development process` and remain in `scope review`. They are not product-runtime controls and must not be used to claim that PACA++ enforces all requirements for AI coding tools.

## What was deliberately not changed

- Existing control dispositions and review boundaries were preserved for retained requirements.
- All new requirements remain `scope review`; none was marked implemented or tested by virtue of being added.
- Candidate-test/evidence fields were not fabricated. New rows explicitly state that applicability and evidence review are pending.
- The ASVS rows were left unchanged.
- No claim of AISVS conformance, certification or independent assessment is made.

## Validation

- Unique AISVS IDs: 283.
- Active C1–C12 chapter IDs: 213.
- Historical retired ID: 1 (`C10.2.6`).
- Appendix C IDs: 69.
- Every AISVS source link references the locked `v1.01` release and an exact Markdown line.
- ASVS rows are preserved as-is.

The internal CSV integrity check is added in `scripts/check_owasp_review.py`. A dedicated GitHub Actions workflow runs it when the crosswalk changes. Because the existing active `main` ruleset has not yet been updated, this new check is not yet a required branch-protection context; see [issue #207](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/issues/207).

## Authoritative source

- [OWASP AISVS v1.01 release](https://github.com/OWASP/AISVS/releases/tag/v1.01)
- [AISVS release policy](https://github.com/OWASP/AISVS/blob/v1.01/RELEASE.md)
- [AISVS 1.01 English chapters](https://github.com/OWASP/AISVS/tree/v1.01/1.01/en)
- [AISVS Appendix C](https://github.com/OWASP/AISVS/blob/v1.01/1.01/en/0x92-Appendix-C_AI_for_Code_Generation.md)
