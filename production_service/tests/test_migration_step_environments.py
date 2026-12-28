"""Exercise the migration coordinator with synthetic inputs and no database."""

import importlib.util
import io
import os
import shutil
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "railway_prototype_migrate.py"
SPEC = importlib.util.spec_from_file_location("migration_steps", SCRIPT)
assert SPEC is not None and SPEC.loader is not None
runner = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(runner)


class MigrationStepTest(unittest.TestCase):
    def setUp(self):
        self.runtime = "a" * 64
        self.key = "b" * 64
        self.env = {
            "DATABASE_URL": "postgresql://postgres:synthetic@db.invalid/railway",
            "DB_CA_PEM": "-----BEGIN CERTIFICATE-----synthetic",
            "PACA_RUNTIME_PASSWORD": self.runtime,
            "PACA_RUNTIME_DATABASE_URL": f"postgresql://paca_runtime:{self.runtime}@db.invalid/railway",
            "PACA_TENANT_CONTEXT_HMAC_KEY": self.key,
            "PACA_TENANT_CONTEXT_KEY_ID": "test-key",
            "PACA_MIGRATION_MODE": "apply",
            "PACA_MIGRATION_APPLY_CONFIRMATION": runner.APPLY_CONFIRMATION,
            "PACA_MIGRATION_PREFLIGHT_SHA256": "c" * 64,
            "PACA_MIGRATION_BACKUP_VERIFIED": "true",
            "PACA_MIGRATION_MAINTENANCE_CONFIRMED": "true",
            "PACA_MIGRATION_LEGACY_CONSUMERS_REVIEWED": "true",
            "PACA_MIGRATION_STORED_ROUTINES_REVIEWED": "true",
        }
        _, digest, bundle = runner._migration_bundle_manifest()
        result = ("", "c" * 64, {}, digest, bundle, [], {})
        self.preflight = self.enterContext(patch.object(runner, "_preflight", return_value=result))
        self.real_run = runner._run
        self.run_step = self.enterContext(patch.object(runner, "_run", return_value=""))
        self.verify = self.enterContext(patch.object(runner, "_verify_postflight", return_value={}))
        self.enterContext(patch.dict(os.environ, self.env, clear=True))
        self.output = self.enterContext(redirect_stdout(io.StringIO()))

    def test_apply_scopes_each_child_environment(self):
        runner.migrate(self.env)
        steps = self.run_step.call_args_list
        self.assertEqual(
            [call.kwargs["label"] for call in steps],
            ["runtime_role_bootstrap"]
            + [f"migration_{name}" for name, _ in runner.MIGRATIONS]
            + ["tenant_context_key_provisioning"],
        )
        bootstrap = {"POSTGRES_USER": "postgres", "POSTGRES_DB": "railway"}
        key = {"PACA_TENANT_CONTEXT_HMAC_KEY": self.key, "PACA_TENANT_CONTEXT_KEY_ID": "test-key"}

        def extras(child):
            return {k: v for k, v in child.items() if k.startswith(("PACA_", "POSTGRES_"))}

        self.assertEqual(extras(self.preflight.call_args.args[2]), {})
        self.assertEqual(extras(steps[0].args[1]), {**bootstrap, "PACA_RUNTIME_PASSWORD": self.runtime})
        for step in steps[1:-1]:
            with self.subTest(step=step.kwargs["label"]):
                self.assertEqual(extras(step.args[1]), {})
        self.assertEqual(extras(steps[-1].args[1]), {**bootstrap, **key})
        admin, runtime = self.verify.call_args.args[2:4]
        self.assertEqual(extras(admin), key)
        self.assertEqual(extras(runtime), {})
        self.assertEqual(runtime["PGUSER"], "paca_runtime")
        self.assertEqual(runtime["PGPASSWORD"], self.runtime)
        for child in [admin, *(step.args[1] for step in steps)]:
            self.assertEqual(child["PGUSER"], "postgres")
            self.assertEqual(child["PGPASSWORD"], "synthetic")
        for value in (self.runtime, self.key):
            self.assertNotIn(value, self.output.getvalue())
            for step in steps:
                self.assertNotIn(value, repr(step.args[0]))

    @unittest.skipUnless(os.name == "posix" and shutil.which("bash"), "requires Bash")
    def test_bootstrap_shells_forward_only_their_own_inputs(self):
        # PATH contains only Bash and a disposable psql stand-in. No SQL runs.
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "bash").symlink_to(shutil.which("bash"))
            stub = root / "psql"
            stub.write_text("""#!/bin/sh
set -eu
case " $* " in
    *" --file "*)
        test -z "${PACA_RUNTIME_PASSWORD+x}${PACA_TENANT_CONTEXT_HMAC_KEY+x}"
        ;;
    *)
        read -r first
        case "$first" in
            *PACA_RUNTIME_PASSWORD)
                test -n "$PACA_RUNTIME_PASSWORD"
                test -z "${PACA_TENANT_CONTEXT_HMAC_KEY+x}"
                ;;
            *PACA_TENANT_CONTEXT_KEY_ID)
                test -n "$PACA_TENANT_CONTEXT_HMAC_KEY"
                test -z "${PACA_RUNTIME_PASSWORD+x}"
                ;;
            *) exit 1 ;;
        esac
        ;;
esac
""")
            stub.chmod(0o700)
            os.environ["PATH"] = directory
            self.run_step.side_effect = self.real_run
            runner.migrate(self.env)
            self.assertEqual(self.run_step.call_count, len(runner.MIGRATIONS) + 2)

    def test_changed_preflight_stops_before_bootstrap(self):
        self.env["PACA_MIGRATION_PREFLIGHT_SHA256"] = "d" * 64
        with self.assertRaisesRegex(runner.MigrationError, "preflight_inventory_changed"):
            runner.migrate(self.env)
        self.run_step.assert_not_called()
        self.verify.assert_not_called()
