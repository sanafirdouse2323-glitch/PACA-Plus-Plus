import base64
import hashlib
import importlib.util
import json
import os
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from paca_service.inventory import configured_inventory, restriction
from paca_service.verify_inventory import verify

spec = importlib.util.spec_from_file_location(
    "migration_check", Path(__file__).parents[1] / "scripts/railway_prototype_migrate.py"
)
runner = importlib.util.module_from_spec(spec)
spec.loader.exec_module(runner)


class MigratorTests(unittest.TestCase):
    def setUp(self):
        self.env = {
            "PACA_MIGRATOR_DATABASE_URL": "postgresql://paca_migrator:fixture@db/railway",
            "DB_CA_PEM": "fixture",
        }

    def test_refuse_mixed_roles_and_apply(self):
        for updates in (
            {"PACA_MIGRATION_MODE": "apply"},
            {"PACA_BACKUP_DATABASE_URL": "unused"},
            {"PACA_MIGRATOR_DATABASE_URL": "postgresql://postgres:fixture@db/railway"},
            {"PACA_MIGRATOR_DATABASE_URL": "postgresql://paca_migrator:fixture@db/postgres"},
        ):
            with patch.object(runner, "_run") as run:
                with self.assertRaises(runner.MigrationError):
                    runner._audit_migrator(self.env | updates)
                run.assert_not_called()

    def test_verified_read_only_query(self):
        with patch.object(runner, "_run", return_value='{"restricted":true}') as run:
            runner._audit_migrator(self.env | {"DATABASE_URL": "unrelated"})
            args, env = run.call_args.args
            self.assertNotIn("DATABASE_URL", env)
            self.assertEqual(env["PGSSLMODE"], "verify-full")
            self.assertIn("BEGIN READ ONLY", args[-1])
            self.assertEqual(env["PGUSER"], "paca_migrator")
            for result in ('{"restricted":false}', '{"restricted":1}', '{}', ''):
                run.return_value = result
                with self.assertRaises(runner.MigrationError):
                    runner._audit_migrator(self.env)


class InventoryTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.dict(os.environ, {}, clear=True))
        configured_inventory.cache_clear()
        self.addCleanup(configured_inventory.cache_clear)
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.app = {
            "application_id": "10000000-0000-4000-8000-000000000001",
            "provider": "p", "model": "m", "environment": "demo",
        }
        components = []
        for ref, kind in (("d", "dataset"), ("m", "model")):
            digest = hashlib.sha256(ref.encode()).hexdigest()
            (self.root / digest).write_bytes(ref.encode())
            components.append({
                "ref": ref, "kind": kind, "sha256": digest, "source": "p", "version": "1",
            })
        entry = dict(self.app, classes=["internal"], expires="2099-01-01T00:00:00Z",
                     components=components)
        raw = json.dumps({"tenant": "tenant-a", "entries": [entry]})
        key = Ed25519PrivateKey.generate()
        signature = key.sign(b"PACA++/inventory/v1\0" + raw.encode())
        os.environ.update(
            PACA_COMPONENT_INVENTORY=raw,
            PACA_INVENTORY_PUBLIC_KEY_B64=base64.b64encode(
                key.public_key().public_bytes_raw()
            ).decode(),
            PACA_INVENTORY_SIGNATURE_B64=base64.b64encode(signature).decode(),
        )

    def test_artifact_and_tenant_binding(self):
        self.assertEqual(verify(self.root, "tenant-a"), 2)
        attrs = {"classification": "internal"}
        self.assertIsNone(restriction("tenant-a", self.app, attrs))
        self.assertEqual(restriction("tenant-b", self.app, attrs), "inventory_missing")
        with self.assertRaises(ValueError):
            verify(self.root, "tenant-b")
        next(self.root.iterdir()).write_bytes(b"changed")
        with self.assertRaises(ValueError):
            verify(self.root, "tenant-a")

    def test_tampering_and_missing_fields(self):
        for name in tuple(k for k in os.environ if k.startswith("PACA_")):
            with patch.dict(os.environ):
                del os.environ[name]
                with self.assertRaises(RuntimeError):
                    configured_inventory()
        os.environ["PACA_COMPONENT_INVENTORY"] += " "
        with self.assertRaises(RuntimeError):
            configured_inventory()
