#!/usr/bin/env python3
"""Validate the versioned OWASP AISVS/ASVS crosswalk without third-party packages."""
from __future__ import annotations

import csv
import re
import sys
from collections import Counter
from pathlib import Path

CROSSWALK = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("docs/OWASP_REVIEW.csv")
EXPECTED = {
    "chapter_active": 213,
    "chapter_retired": 1,
    "appendix_c": 69,
    "asvs_rows": 345,
}


def main() -> int:
    with CROSSWALK.open("r", encoding="utf-8-sig", newline="") as stream:
        rows = list(csv.DictReader(stream))

    required = {
        "standard", "version", "id", "minimum_level", "level_2_review",
        "section", "review_boundary", "disposition", "candidate_test",
        "remaining_evidence", "source",
    }
    if not rows or not required.issubset(rows[0]):
        raise SystemExit("Crosswalk is empty or missing required columns")

    aisvs = [row for row in rows if row["standard"] == "AISVS"]
    asvs = [row for row in rows if row["standard"] == "ASVS"]
    ids = [row["id"] for row in aisvs]
    duplicates = sorted(key for key, count in Counter(ids).items() if count > 1)
    if duplicates:
        raise SystemExit(f"Duplicate AISVS identifiers: {duplicates}")
    if any(row["version"] != "1.01" for row in aisvs):
        raise SystemExit("Every AISVS row must reference version 1.01")
    if any("/blob/v1.01/1.01/en/" not in row["source"] for row in aisvs):
        raise SystemExit("Every AISVS source link must reference the locked v1.01 English source")
    chapter_rows = [row for row in aisvs if re.fullmatch(r"C\d+\.\d+\.\d+", row["id"])]
    appendix_rows = [row for row in aisvs if re.fullmatch(r"AC\.\d+\.\d+", row["id"])]
    retired = [row for row in chapter_rows if row["disposition"] == "removed"]
    active = [row for row in chapter_rows if row["disposition"] != "removed"]
    if len(active) != EXPECTED["chapter_active"]:
        raise SystemExit(f"Expected {EXPECTED['chapter_active']} active chapter rows, got {len(active)}")
    if len(retired) != EXPECTED["chapter_retired"] or [row["id"] for row in retired] != ["C10.2.6"]:
        raise SystemExit("Expected only the retired historical control C10.2.6")
    if len(appendix_rows) != EXPECTED["appendix_c"]:
        raise SystemExit(f"Expected {EXPECTED['appendix_c']} Appendix C rows, got {len(appendix_rows)}")
    if len(asvs) != EXPECTED["asvs_rows"]:
        raise SystemExit(f"ASVS rows changed unexpectedly: expected {EXPECTED['asvs_rows']}, got {len(asvs)}")
    if any(row["minimum_level"] not in {"1", "2", "3"} for row in active + appendix_rows):
        raise SystemExit("Active AISVS rows must have a valid verification level")
    if any(not row["source"] or not row["section"] or not row["review_boundary"] for row in aisvs):
        raise SystemExit("AISVS rows must have source, section and review boundary")
    print(
        f"Crosswalk OK: {len(active)} active chapter requirements, "
        f"{len(appendix_rows)} Appendix C controls, "
        f"{len(retired)} retired historical ID, {len(asvs)} unchanged ASVS rows."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
