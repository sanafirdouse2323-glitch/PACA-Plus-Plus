import hashlib
import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch
from uuid import UUID

from paca_service.reconcile_usage import MAX_BYTES, main


class UsageReconciliationTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.manifest = Path(directory.name) / "inventory.json"
        self.usage = Path(directory.name) / "usage.json"
        self.entry = {
            "application_id": str(UUID(int=1)), "model": "private-model",
            "provider": "vendor", "environment": "test", "classes": ["internal"],
            "expires": "2099-01-01T00:00:00Z",
            "components": [{"ref": "private-model", "kind": "model", "source": "fixture",
                            "version": "1", "sha256": "a" * 64}],
        }
        self.row = {
            "tenant": "private-team", "environment": "test", "source": "proxy",
            "event_id": str(UUID(int=2)), "application_id": self.entry["application_id"],
            "model": "private-model", "provider": "vendor", "classification": "internal",
        }
        self.write_inventory()
        self.write_rows(self.row)

    def write_inventory(self):
        self.manifest.write_bytes(json.dumps({"tenant": "private-team", "entries": [self.entry]}).encode())
        self.pin = hashlib.sha256(self.manifest.read_bytes()).hexdigest()

    def write_rows(self, *rows):
        self.usage.write_bytes(json.dumps({"observations": rows}).encode())

    def check(self, code):
        argv = ["reconcile", "--usage", str(self.usage), "--manifest", str(self.manifest),
                "--tenant", "private-team", "--environment", "test", "--source", "proxy",
                "--expected-sha256", self.pin]
        out, err = io.StringIO(), io.StringIO()
        with patch.object(sys, "argv", argv), redirect_stdout(out), redirect_stderr(err):
            self.assertEqual(main(), code)
        self.assertEqual(err.getvalue(), "")
        for text in ("private", "vendor", "proxy", self.row["application_id"], str(self.usage)):
            self.assertNotIn(text, out.getvalue())
        result = json.loads(out.getvalue())
        if code == 2:
            self.assertEqual(result, {"event": "PACA_USAGE_RECONCILIATION_V1", "status": "invalid_input"})
        return result

    def test_match_does_not_modify_files(self):
        before = [p.read_bytes() for p in (self.manifest, self.usage)]
        self.assertEqual(self.check(0)["matched"], 1)
        self.assertEqual(before, [p.read_bytes() for p in (self.manifest, self.usage)])

    def test_findings_are_by_row_and_count_all_reasons(self):
        self.write_rows(
            self.row,
            {**self.row, "event_id": str(UUID(int=3)), "application_id": str(UUID(int=9))},
            {**self.row, "event_id": str(UUID(int=4)), "provider": "private-other",
             "classification": "restricted"},
            {**self.row, "event_id": str(UUID(int=5)), "model": "other"},
        )
        report = self.check(1)
        self.assertEqual(report["matched"], 1)
        self.assertEqual([finding["row"] for finding in report["findings"]], [2, 3, 4])
        self.assertEqual(report["reason_counts"], {
            "inventory_missing": 1, "provider_binding_mismatch": 2,
            "resource_classification_denied": 1,
        })

    def test_expired_and_disabled(self):
        self.entry.update(expires="2001-01-01T00:00:00Z", classes=[], components=[])
        self.write_inventory()
        self.assertEqual(self.check(1)["reason_counts"],
                         {"inventory_review_expired": 1, "processing_disabled": 1})

    def test_reject_entire_mixed_or_invalid_export(self):
        for field in ("tenant", "environment", "source", "prompt", "classification", "event_id"):
            with self.subTest(field=field):
                self.write_rows(self.row, {**self.row, "event_id": str(UUID(int=8)), field: "private"})
                self.check(2)
        self.write_rows(self.row, self.row)
        self.check(2)
        self.write_rows()
        self.check(2)
        self.write_rows(*[{**self.row, "event_id": str(UUID(int=i))} for i in range(1001)])
        self.check(2)

    def test_manifest_scope_and_pin(self):
        self.pin = "b" * 64
        self.check(2)
        self.entry["environment"] = "other"
        self.write_inventory()
        self.check(2)

    def test_ambiguous_and_invalid_files(self):
        raw = self.usage.read_bytes()
        for invalid in (raw.replace(b'"tenant":', b'"tenant":"other","tenant":'),
                        b'\xff', b'[' * 2000, raw + b' ' * MAX_BYTES):
            self.usage.write_bytes(invalid)
            self.check(2)
        self.usage.unlink()
        self.check(2)
        actual = self.usage.with_suffix(".source")
        actual.write_bytes(raw)
        self.usage.symlink_to(actual)
        self.check(2)
