"""Offline tests for safe historical-backup reconciliation diagnostics."""
from __future__ import annotations

import hashlib
import importlib.util
import io
import json
import tarfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import Mock, patch

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "railway_prototype_backup.py"
SPEC = importlib.util.spec_from_file_location("paca_railway_reconciliation_diagnostics", SCRIPT)
assert SPEC is not None and SPEC.loader is not None
backup = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(backup)


class ReconciliationDiagnosticsTests(unittest.TestCase):
    """Use synthetic encrypted archives and a fake in-memory object store only."""

    object_key = "paca-test/postgres-20261208T000000Z.pacaenc"
    evidence_key = object_key + ".evidence.pacaenc"
    key = bytes.fromhex("ab" * 32)
    marker = "synthetic-sensitive-diagnostic-marker"

    def setUp(self):
        self.s3 = Mock()
        self.objects = {}
        self.store_archive()
        self.s3.list_objects_v2.side_effect = lambda **kwargs: {
            "Contents": [{"Key": key} for key in self.objects],
            "IsTruncated": False,
        }
        self.s3.get_object.side_effect = self.get_object
        self.s3.put_object.side_effect = self.put_object

    def store_archive(self, *, invalid_tar=False, invalid_manifest=False):
        manifest = {
            "format": "paca-postgresql-prototype-backup-v1",
            "server_version": "18.7",
            "databases": [] if invalid_manifest else [{
                "name": "synthetic",
                "archive": "database-000.dump",
                "user_object_count": 1,
            }],
        }
        buffer = io.BytesIO()
        with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
            for name, payload in (
                ("manifest.json", json.dumps(manifest).encode()),
                ("globals.sql", b"-- synthetic"),
                ("database-000.dump", b"synthetic dump"),
            ):
                info = tarfile.TarInfo(name)
                info.size = len(payload)
                archive.addfile(info, io.BytesIO(payload))
        nonce = bytes.fromhex("cd" * 12)
        plaintext = b"not a tar archive" if invalid_tar else buffer.getvalue()
        self.objects[self.object_key] = backup.MAGIC + nonce + AESGCM(self.key).encrypt(
            nonce, plaintext, backup.AAD_PREFIX + self.object_key.encode(),
        )

    def get_object(self, *, Bucket, Key):
        self.assertEqual(Bucket, "synthetic-bucket")
        payload = self.objects[Key]
        return {
            "Body": io.BytesIO(payload),
            "Metadata": {"sha256": hashlib.sha256(payload).hexdigest()},
        }

    def put_object(self, *, Bucket, Key, Body, IfNoneMatch, **kwargs):
        self.assertEqual(Bucket, "synthetic-bucket")
        self.assertEqual(IfNoneMatch, "*")
        self.assertNotIn(Key, self.objects)
        self.objects[Key] = Body

    def restored(self):
        return {
            "globals_export_present": True,
            "restored_databases": [{
                "database": "synthetic",
                "user_objects": 1,
                "data_integrity_verified": False,
                "verification_level": "object_inventory_only",
            }],
        }

    def reconcile(self, *, key=None, object_key=None):
        return backup.reconcile_orphan_backup(
            self.s3, "synthetic-bucket",
            self.key if key is None else key,
            self.object_key if object_key is None else object_key,
            "paca-test",
        )

    def assert_failure(self, stage, error_type, operation, *, sidecar_written=False):
        original = self.objects[self.object_key]
        output = io.StringIO()
        with redirect_stdout(output), self.assertRaises(error_type) as raised:
            operation()
        self.assertEqual(json.loads(output.getvalue()), {
            "event": "PACA_BACKUP_RECONCILIATION_FAILED",
            "stage": stage,
            "error_type": error_type.__name__,
        })
        self.assertNotIn(self.marker, output.getvalue())
        self.assertNotIn(self.object_key, output.getvalue())
        self.assertEqual(self.objects[self.object_key], original)
        self.assertEqual(self.evidence_key in self.objects, sidecar_written)
        if not sidecar_written:
            self.s3.put_object.assert_not_called()
        return raised.exception

    def test_namespace_and_authentication_fail_without_writing(self):
        self.assert_failure("namespace_validation", RuntimeError, lambda: self.reconcile(
            object_key="other/postgres-20261208T000000Z.pacaenc",
        ))
        self.s3.list_objects_v2.assert_not_called()
        with patch.object(backup, "restore_test") as restore:
            self.assert_failure("archive_authentication", RuntimeError, lambda: self.reconcile(
                key=bytes(32),
            ))
            restore.assert_not_called()

    def test_object_inventory_and_download_failure_are_distinguishable(self):
        self.s3.list_objects_v2.side_effect = RuntimeError(self.marker)
        self.assert_failure("object_inventory", RuntimeError, self.reconcile)
        self.s3.list_objects_v2.side_effect = None
        self.s3.list_objects_v2.return_value = {
            "Contents": [{"Key": self.object_key}],
            "IsTruncated": False,
        }
        self.s3.get_object.side_effect = RuntimeError(self.marker)
        self.assert_failure("download_and_checksum", RuntimeError, self.reconcile)

    def test_invalid_archive_and_manifest_have_distinct_stages(self):
        self.store_archive(invalid_tar=True)
        self.assert_failure("archive_extraction", tarfile.ReadError, self.reconcile)
        self.store_archive(invalid_manifest=True)
        self.assert_failure("manifest_validation", RuntimeError, self.reconcile)

    def test_restore_failure_is_redacted_and_original_exception_propagates(self):
        failure = RuntimeError(self.marker)
        with patch.object(backup, "restore_test", side_effect=failure):
            self.assertIs(self.assert_failure("isolated_restore", RuntimeError, self.reconcile), failure)
        with patch.object(backup, "restore_test", return_value={"restored_databases": []}):
            self.assert_failure("restore_result_validation", RuntimeError, self.reconcile)

    def test_storage_failure_distinguishes_conditional_write_from_readback(self):
        with patch.object(backup, "restore_test", return_value=self.restored()):
            self.s3.put_object.side_effect = RuntimeError(self.marker)
            # The attempted conditional write failed; no archive or sidecar changed.
            output = io.StringIO()
            original = self.objects[self.object_key]
            with redirect_stdout(output), self.assertRaises(RuntimeError):
                self.reconcile()
            self.assertEqual(json.loads(output.getvalue()), {
                "event": "PACA_BACKUP_RECONCILIATION_FAILED",
                "stage": "evidence_conditional_write",
                "error_type": "RuntimeError",
            })
            self.assertEqual(self.objects, {self.object_key: original})
            self.s3.put_object.side_effect = self.put_object

            def fail_readback(**kwargs):
                if kwargs["Key"] == self.evidence_key:
                    raise RuntimeError(self.marker)
                return self.get_object(**kwargs)

            self.s3.get_object.side_effect = fail_readback
            self.assert_failure(
                "evidence_readback", RuntimeError, self.reconcile, sidecar_written=True,
            )

    def test_successful_legacy_restore_remains_inventory_only(self):
        original = self.objects[self.object_key]
        output = io.StringIO()
        with redirect_stdout(output), patch.object(
            backup, "restore_test", return_value=self.restored(),
        ):
            report = self.reconcile()
        self.assertEqual(output.getvalue(), "")
        self.assertEqual(report["event"], "PACA_PROTOTYPE_BACKUP_RESTORE_INVENTORY_ONLY")
        self.assertFalse(report["data_integrity_verified"])
        self.assertEqual(self.objects[self.object_key], original)
        self.assertIn(self.evidence_key, self.objects)
        evidence = json.loads(backup.decrypt_encrypted_object(
            self.objects[self.evidence_key], self.key, self.evidence_key,
        ))
        self.assertEqual(evidence["verification_level"], "object_inventory_only")
        self.assertFalse(evidence["data_integrity_verified"])
