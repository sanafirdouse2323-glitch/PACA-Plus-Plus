#!/usr/bin/env python3
"""Negative-path regression tests for the versioned OWASP crosswalk checker."""
from __future__ import annotations

import csv
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from scripts.check_owasp_review import (
    CROSSWALK,
    MANIFEST,
    CrosswalkValidationError,
    validate_crosswalk,
)  # noqa: E402


class CrosswalkValidatorTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.path = Path(self.temp.name) / "OWASP_REVIEW.csv"
        shutil.copyfile(CROSSWALK, self.path)

    def tearDown(self) -> None:
        self.temp.cleanup()

    def _mutate(self, mutate) -> None:
        with self.path.open("r", encoding="utf-8-sig", newline="") as stream:
            reader = csv.DictReader(stream)
            headers = reader.fieldnames
            rows = list(reader)
        mutate(rows)
        with self.path.open("w", encoding="utf-8", newline="") as stream:
            writer = csv.DictWriter(stream, fieldnames=headers)
            writer.writeheader()
            writer.writerows(rows)

    def test_current_crosswalk_matches_pinned_source_manifest(self) -> None:
        result = validate_crosswalk(self.path, MANIFEST)
        self.assertEqual(result["active_chapter"], 213)
        self.assertEqual(result["appendix_c"], 69)
        self.assertEqual(result["asvs_rows"], 345)

    def test_wrong_source_line_is_rejected(self) -> None:
        def change(rows):
            row = next(item for item in rows if item["id"] == "C1.1.1")
            row["source"] = row["source"].replace("#L15", "#L16")
        self._mutate(change)
        with self.assertRaisesRegex(CrosswalkValidationError, "Source anchor"):
            validate_crosswalk(self.path, MANIFEST)

    def test_missing_requirement_is_rejected(self) -> None:
        with self.path.open("r", encoding="utf-8-sig", newline="") as stream:
            reader = csv.DictReader(stream)
            headers = reader.fieldnames
            rows = [row for row in reader if row["id"] != "C1.1.1"]
        with self.path.open("w", encoding="utf-8", newline="") as stream:
            writer = csv.DictWriter(stream, fieldnames=headers)
            writer.writeheader()
            writer.writerows(rows)
        with self.assertRaisesRegex(CrosswalkValidationError, "AISVS row count"):
            validate_crosswalk(self.path, MANIFEST)

    def test_substituted_identifier_is_rejected_even_when_row_count_is_unchanged(self) -> None:
        def change(rows):
            row = next(item for item in rows if item["id"] == "C1.1.1")
            row["id"] = "C99.99.99"
        self._mutate(change)
        with self.assertRaisesRegex(CrosswalkValidationError, "exact v1.01 requirement set"):
            validate_crosswalk(self.path, MANIFEST)

    def test_modified_manifest_is_rejected(self) -> None:
        manifest_copy = Path(self.temp.name) / "manifest.json"
        manifest_copy.write_text(MANIFEST.read_text(encoding="utf-8") + " ", encoding="utf-8")
        with self.assertRaisesRegex(CrosswalkValidationError, "pinned reviewed manifest"):
            validate_crosswalk(self.path, manifest_copy)

    def test_asvs_content_change_is_rejected_even_when_row_count_is_unchanged(self) -> None:
        def change(rows):
            row = next(item for item in rows if item["standard"] == "ASVS")
            row["remaining_evidence"] = row["remaining_evidence"] + " changed"
        self._mutate(change)
        with self.assertRaisesRegex(CrosswalkValidationError, "ASVS rows differ"):
            validate_crosswalk(self.path, MANIFEST)


if __name__ == "__main__":
    unittest.main()
