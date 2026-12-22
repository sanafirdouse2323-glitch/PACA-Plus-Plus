"""Exercise real Compose interpolation without starting services or using live credentials."""
from __future__ import annotations

import json
import os
import shutil
import subprocess

import pytest

import paca_deploy


def test_effective_compose_security_isolation(tmp_path, monkeypatch, capsys):
    if not shutil.which("docker"):
        pytest.skip("Docker CLI unavailable; effective Compose verification requires Compose v2")
    probe = subprocess.run(
        ["docker", "compose", "version"], capture_output=True, check=False
    )
    if probe.returncode:
        pytest.skip("Docker Compose v2 unavailable")

    expected = {
        "PACA_SUBJECT_CUTOFFS_JSON": '[["synthetic-tenant","synthetic-subject",null]]',
        "PACA_OPA_TLS_CA_PEM": "-----BEGIN CERTIFICATE-----\nsynthetic-fixture\n-----END CERTIFICATE-----",
        "PACA_EVIDENCE_ENCRYPTION_KEY_HEX": "d" * 64,
        "PACA_EVIDENCE_ENCRYPTION_KEY_ID": "synthetic-v2",
    }
    values = {
        "POSTGRES_PASSWORD": "a" * 64,
        "PACA_RUNTIME_PASSWORD": "b" * 64,
        "PACA_TENANT_CONTEXT_HMAC_KEY": "c" * 64,
        "PACA_EXPECTED_POLICY_REVISION": "sha256:" + "0" * 64,
        "PACA_JWT_ISSUER": "https://id.example.test",
        "PACA_JWT_AUDIENCE": "paca-api",
        "PACA_JWT_JWKS_URL": "https://id.example.test/keys",
        "PACA_API_ROUTES_JSON": "{}",
        **expected,
    }
    env_file = tmp_path / ".env"
    env_file.write_text(
        "".join(f"{key}='{value}'\n" for key, value in values.items()),
        encoding="utf-8",
    )
    monkeypatch.setattr(paca_deploy, "ENV_FILE", env_file)
    for key in expected:
        monkeypatch.setenv(key, "ambient-conflict")
    monkeypatch.setenv("POSTGRES_PASSWORD", "ambient-conflict")
    parsed = paca_deploy.read_env()
    for key, value in expected.items():
        assert parsed[key] == value

    # Capture the real subprocess output without mocking Compose execution.
    run = subprocess.run
    results = []

    def capture(*args, **kwargs):
        result = run(*args, **kwargs, capture_output=True, text=True)
        results.append(result)
        return result

    monkeypatch.setattr(paca_deploy.subprocess, "run", capture)
    paca_deploy.compose("config", "--format", "json")
    services = json.loads(results[0].stdout)["services"]
    assert {"api", "database", "opa"} <= services.keys()
    for name, service in services.items():
        environment = service.get("environment") or {}
        for key, value in expected.items():
            if name == "api":
                assert environment.get(key) == value
            else:
                assert key not in environment
                assert all(value not in str(item) for item in environment.values())
    assert services["database"]["environment"]["POSTGRES_PASSWORD"] == values["POSTGRES_PASSWORD"]
    assert "POSTGRES_PASSWORD" not in services["api"]["environment"]
    assert "POSTGRES_PASSWORD" not in (services["opa"].get("environment") or {})
