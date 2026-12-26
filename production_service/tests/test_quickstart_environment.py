"""Run the quickstart launcher without a Docker daemon, network, or uv installation."""

import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

LAUNCHER = Path(__file__).resolve().parents[2] / "scripts/run-local-oidc-demo.sh"


@unittest.skipUnless(shutil.which("bash") and os.name == "posix", "requires Bash on POSIX")
class QuickstartEnvironmentTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="demo with spaces ")
        self.addCleanup(temporary.cleanup)
        self.home = Path(temporary.name)
        for tool, body in {
            "docker": "exit 90",
            "uv": 'printf "%s\\n" "$@" > "$HOME/args"\nenv > "$HOME/received"',
        }.items():
            path = self.home / tool
            path.write_text("#!/bin/sh\nset -eu\n" + body + "\n")
            path.chmod(0o700)

    def launch(self, **overrides):
        return subprocess.run(
            [shutil.which("bash"), str(LAUNCHER), "--quickstart"],
            cwd=self.home,
            env={
                "PATH": f"{self.home}:{os.defpath}",
                "HOME": str(self.home),
                "PACA_TEST_SENTINEL": "synthetic",
                "KEEP_PACA_DEMO_STACK": "1",
                "HTTPS_PROXY": "https://proxy.invalid",
                **overrides,
            },
            capture_output=True, text=True, timeout=10, check=False,
        )

    def received(self):
        lines = (self.home / "received").read_text().splitlines()
        return dict(line.split("=", 1) for line in lines)

    def test_no_optional_settings(self):
        result = self.launch()
        self.assertEqual(result.returncode, 0, result.stderr)
        values = self.received()
        self.assertEqual(values["HOME"], str(self.home))
        self.assertEqual(values["PACA_DEMO_POSTGRES_PORT"], "55432")
        self.assertEqual(values["PACA_DEMO_OPA_PORT"], "18181")
        self.assertEqual(values["PACA_DEMO_KEYCLOAK_PORT"], "18081")
        for name in (
            "DOCKER_CONFIG", "GITHUB_SHA", "GITHUB_RUN_ID", "PACA_TEST_SENTINEL",
            "KEEP_PACA_DEMO_STACK", "HTTPS_PROXY",
        ):
            self.assertNotIn(name, values)
        self.assertEqual(
            (self.home / "args").read_text().splitlines(),
            ["run", "--no-env-file", "--project", "ci", "--locked", "--python", "3.12",
             "bash", "scripts/run-local-oidc-demo.sh"],
        )

    def test_explicit_settings_survive_as_single_values(self):
        settings = {
            "DOCKER_CONFIG": str(self.home / "docker config"),
            "GITHUB_SHA": "a" * 40,
            "GITHUB_RUN_ID": "123",
            "PACA_DEMO_OPA_PORT": "19000",
        }
        result = self.launch(**settings)
        self.assertEqual(result.returncode, 0, result.stderr)
        values = self.received()
        for key, value in settings.items():
            self.assertEqual(values[key], value)

    def test_remote_overrides_stop_before_uv(self):
        for name in ("DOCKER_HOST", "DOCKER_CONTEXT"):
            with self.subTest(name=name):
                result = self.launch(**{name: "remote.invalid"})
                self.assertEqual(result.returncode, 2)
                self.assertIn("local Docker context", result.stderr)
                self.assertFalse((self.home / "received").exists())
