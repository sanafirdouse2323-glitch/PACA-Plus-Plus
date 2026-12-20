#!/usr/bin/env python3
"""Validate the internal AISVS 1.01 / ASVS crosswalk against a pinned source manifest."""
from __future__ import annotations

import csv
import hashlib
import json
import re
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
CROSSWALK = ROOT / "docs" / "OWASP_REVIEW.csv"
MANIFEST = Path(__file__).with_name("aisvs_1_01_source_manifest.json")
PINNED_MANIFEST_GIT_BLOB_SHA = "774fc381ef94af6e6198aa3ef6e449dacaec84a1"
COLUMNS = (
    "standard", "version", "id", "minimum_level", "level_2_review",
    "section", "review_boundary", "disposition", "candidate_test",
    "remaining_evidence", "source",
)
EXPECTED_SOURCE = {
    "repository": "OWASP/AISVS",
    "tag": "v1.01",
    "commit": "3ae3af45c363467b8ad823ef79219236e67ca22f",
}


class CrosswalkValidationError(ValueError):
    """The crosswalk is inconsistent with the immutable release manifest."""


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise CrosswalkValidationError(message)


def validate_crosswalk(
    crosswalk_path: Path = CROSSWALK,
    manifest_path: Path = MANIFEST,
) -> dict[str, int]:
    """Validate IDs, exact upstream source anchors, historical mappings and ASVS baseline."""
    try:
        manifest_bytes = manifest_path.read_bytes()
    except OSError as exc:
        raise CrosswalkValidationError("AISVS source manifest is missing or invalid") from exc
    git_blob_header = f"blob {len(manifest_bytes)}\\0".encode("ascii")
    manifest_blob_sha = hashlib.sha1(git_blob_header + manifest_bytes).hexdigest()
    _require(
        manifest_blob_sha == PINNED_MANIFEST_GIT_BLOB_SHA,
        "AISVS source manifest differs from the pinned reviewed manifest",
    )
    try:
        manifest: dict[str, Any] = json.loads(manifest_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise CrosswalkValidationError("AISVS source manifest is missing or invalid") from exc

    _require(manifest.get("schema_version") == 1, "Unsupported AISVS manifest schema")
    _require(manifest.get("source") == EXPECTED_SOURCE, "AISVS source tag or commit changed unexpectedly")

    try:
        with crosswalk_path.open("r", encoding="utf-8-sig", newline="") as stream:
            reader = csv.DictReader(stream)
            headers = reader.fieldnames or []
            _require(len(headers) == len(set(headers)), "Crosswalk has duplicate columns")
            _require(set(headers) == set(COLUMNS), "Crosswalk columns do not match the reviewed schema")
            rows = list(reader)
    except (OSError, csv.Error) as exc:
        raise CrosswalkValidationError("Crosswalk CSV is missing or malformed") from exc

    _require(bool(rows), "Crosswalk is empty")
    _require(all(None not in row for row in rows), "Crosswalk contains malformed CSV rows")
    _require(all(all(row.get(column) is not None for column in COLUMNS) for row in rows),
             "Crosswalk contains incomplete CSV rows")

    standards = {row["standard"] for row in rows}
    _require(standards == {"AISVS", "ASVS"}, f"Unexpected standard identifiers: {sorted(standards)}")
    aisvs = [row for row in rows if row["standard"] == "AISVS"]
    asvs = [row for row in rows if row["standard"] == "ASVS"]
    expected = manifest.get("expected_counts", {})
    _require(len(aisvs) == expected.get("aisvs_rows"), "AISVS row count differs from the pinned manifest")
    _require(len(asvs) == expected.get("asvs_rows"), "ASVS row count differs from the pinned baseline")

    ids = [row["id"] for row in aisvs]
    _require(all(ids), "AISVS row has an empty identifier")
    _require(len(ids) == len(set(ids)), "AISVS identifiers are not unique")
    requirements = manifest.get("requirements", {})
    _require(set(ids) == set(requirements), "AISVS identifiers differ from the exact v1.01 requirement set")

    chapter_rows = [row for row in aisvs if re.fullmatch(r"C\d+\.\d+\.\d+", row["id"])]
    appendix_rows = [row for row in aisvs if re.fullmatch(r"AC\.\d+\.\d+", row["id"])]
    _require(len(chapter_rows) + len(appendix_rows) == len(aisvs),
             "AISVS contains an identifier outside the chapter and Appendix C formats")
    retired_ids = manifest.get("retired_chapter_ids", [])
    retired = [row for row in chapter_rows if row["disposition"] == "removed"]
    active = [row for row in chapter_rows if row["disposition"] != "removed"]
    _require([row["id"] for row in retired] == retired_ids,
             "Retired chapter controls differ from the reviewed historical identifier set")
    _require(len(active) == expected.get("chapter_active"), "Active chapter requirement count is incorrect")
    _require(len(retired) == expected.get("chapter_retired"), "Retired chapter requirement count is incorrect")
    _require(len(appendix_rows) == expected.get("appendix_c"), "Appendix C requirement count is incorrect")
    _require(all(row["disposition"] in {"scope review", "partial evidence"} for row in active),
             "An active chapter requirement has an unrecognized disposition")
    _require(all(row["disposition"] == "scope review" for row in appendix_rows),
             "Appendix C controls must remain in scope review")
    _require(all(row["review_boundary"] == "AI-assisted development process" for row in appendix_rows),
             "Appendix C controls must remain separate development-process controls")
    _require(all(not row["candidate_test"] and row["remaining_evidence"] for row in appendix_rows),
             "Appendix C rows must remain pending scope/evidence review without fabricated tests")

    new_ids = set(manifest.get("new_chapter_ids", []))
    _require(len(new_ids) == 23, "The pinned manifest must enumerate all 23 v1.01 chapter additions")
    chapter_by_id = {row["id"]: row for row in chapter_rows}
    _require(new_ids.issubset(chapter_by_id), "A v1.01 chapter addition is missing")
    previous = manifest.get("previous_chapter_controls", {})
    _require(len(previous) == 191, "The manifest must retain the complete 1.0 chapter baseline")
    derived_new_ids = set(chapter_by_id) - set(previous)
    _require(derived_new_ids == new_ids, "The 23 new identifiers do not match the delta from the prior chapter baseline")
    for identifier in new_ids:
        row = chapter_by_id[identifier]
        _require(row["disposition"] == "scope review", f"New requirement {identifier} must remain scope review")
        _require(not row["candidate_test"], f"Do not fabricate candidate test evidence for {identifier}")
        _require(row["remaining_evidence"].startswith("New in AISVS 1.01;"),
                 f"New requirement {identifier} must explicitly record pending applicability/evidence review")

    for identifier, old in previous.items():
        row = chapter_by_id.get(identifier)
        _require(row is not None, f"Previous chapter requirement {identifier} disappeared")
        _require(row["review_boundary"] == old["review_boundary"],
                 f"Review boundary changed for existing requirement {identifier}")
        expected_disposition = "removed" if identifier in retired_ids else old["disposition"]
        _require(row["disposition"] == expected_disposition,
                 f"Disposition changed unexpectedly for existing requirement {identifier}")

    for row in active + appendix_rows:
        _require(row["minimum_level"] in {"1", "2", "3"},
                 f"Invalid verification level for {row['id']}")
        expected_level_2 = "higher" if row["minimum_level"] == "3" else "yes"
        _require(row["level_2_review"] == expected_level_2,
                 f"Level 2 review metadata does not match minimum level for {row['id']}")
        _require(bool(row["section"] and row["review_boundary"] and row["disposition"]),
                 f"Required scope metadata missing for {row['id']}")

    source_files = manifest.get("source_files", {})
    used_paths: set[str] = set()
    for row in aisvs:
        identifier = row["id"]
        entry = requirements[identifier]
        path = entry.get("path")
        line = entry.get("line")
        source_file = source_files.get(path)
        _require(isinstance(path, str) and bool(path), f"Source path missing for {identifier}")
        _require(isinstance(line, int) and not isinstance(line, bool) and line > 0,
                 f"Source line invalid for {identifier}")
        _require(source_file is not None, f"Source file is not pinned for {identifier}")
        _require(re.fullmatch(r"[0-9a-f]{40}", str(source_file.get("blob_sha", ""))) is not None,
                 f"Upstream source blob SHA is invalid for {path}")
        _require(line <= source_file.get("line_count", 0), f"Source line is out of range for {identifier}")
        _require(re.fullmatch(r"[0-9a-f]{64}", str(entry.get("line_sha256", ""))) is not None,
                 f"Source line digest is invalid for {identifier}")
        expected_url = f"https://github.com/OWASP/AISVS/blob/v1.01/{path}#L{line}"
        _require(row["source"] == expected_url, f"Source anchor differs from the pinned line for {identifier}")
        used_paths.add(path)
    _require(used_paths == set(source_files), "Pinned source-file inventory does not match cited files")

    asvs_payload = [[row[column] for column in COLUMNS] for row in asvs]
    asvs_digest = hashlib.sha256(
        json.dumps(asvs_payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    _require(asvs_digest == manifest.get("asvs_rows_sha256"),
             "ASVS rows differ from the preserved baseline content")

    return {
        "aisvs_rows": len(aisvs),
        "active_chapter": len(active),
        "retired_chapter": len(retired),
        "appendix_c": len(appendix_rows),
        "asvs_rows": len(asvs),
    }


def main() -> int:
    try:
        result = validate_crosswalk()
    except CrosswalkValidationError as exc:
        raise SystemExit(f"Crosswalk validation failed: {exc}") from exc
    print(
        "Crosswalk OK against pinned OWASP AISVS v1.01: "
        f"{result['active_chapter']} active chapter requirements, "
        f"{result['appendix_c']} Appendix C controls, "
        f"{result['retired_chapter']} retired historical ID, "
        f"{result['asvs_rows']} unchanged ASVS rows; exact source anchors validated."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
