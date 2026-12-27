"""Exercise the offline inventory command with disposable synthetic SPDX files."""

import hashlib
import json
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
COMMAND = ROOT / "scripts/check_release_sboms.py"


class ReleaseInventoryTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)
        workflow = (ROOT / ".github/workflows/security-supply-chain.yml").read_text()
        names = re.findall(r"output-file: (sbom-[\w-]+\.spdx\.json)", workflow)
        self.assertEqual(len(set(names)), 7)
        self.paths = [self.directory / name for name in names]
        for path in self.paths:
            doc = {
                "SPDXID": "SPDXRef-DOCUMENT",
                "spdxVersion": "SPDX-2.3",
                "packages": [{"name": f"synthetic-{path.name}"}],
            }
            path.write_text(json.dumps(doc))

    def invoke(self):
        return subprocess.run(
            [sys.executable, "-I", str(COMMAND), str(self.directory)],
            capture_output=True, text=True, timeout=10, check=False,
        )

    def test_reproducible_inventory_without_package_names(self):
        result = self.invoke()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, self.invoke().stdout)
        self.assertEqual(json.loads(result.stdout), [
            {"file": p.name, "sha256": hashlib.sha256(p.read_bytes()).hexdigest(), "packages": 1}
            for p in sorted(self.paths)
        ])

    def assert_rejected(self):
        result = self.invoke()
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, "")
        self.assertNotIn("synthetic-", result.stderr)

    def test_missing_duplicate_malformed_and_empty(self):
        target = self.paths[-1]
        target.unlink()
        self.assert_rejected()
        target.write_bytes(self.paths[0].read_bytes())
        self.assert_rejected()
        target.write_text("synthetic-invalid")
        self.assert_rejected()
        doc = json.loads(self.paths[0].read_text())
        doc["packages"] = []
        target.write_text(json.dumps(doc))
        self.assert_rejected()

    def test_unexpected_entry_and_symbolic_link(self):
        extra = self.directory / "extra"
        extra.touch()
        self.assert_rejected()
        extra.unlink()
        self.paths[0].unlink()
        self.paths[0].symlink_to(self.paths[1])
        self.assert_rejected()
