from __future__ import annotations

import json
import os
import shutil
import stat
import subprocess
import sys
from unittest.mock import MagicMock, Mock

import pytest

import paca_deploy


def parse_values(content: str) -> dict[str, str]:
    return {
        key: value
        for line in content.splitlines()
        if line and not line.startswith("#") and "=" in line
        for key, value in [line.split("=", 1)]
    }


def sample_environment(monkeypatch) -> dict[str, str]:
    generated = iter(("a" * 64, "b" * 64, "c" * 64))
    monkeypatch.setattr(paca_deploy.secrets, "token_hex", lambda _size: next(generated))
    metadata = {
        "issuer": "https://id.example.test/realms/paca",
        "jwks_uri": "https://id.example.test/realms/paca/keys",
    }
    return parse_values(paca_deploy.make_environment(metadata, "paca-api"))


def test_environment_generation_uses_independent_secrets_and_repository_policy(monkeypatch):
    values = sample_environment(monkeypatch)

    assert values["POSTGRES_PASSWORD"] == "a" * 64
    assert values["PACA_RUNTIME_PASSWORD"] == "b" * 64
    assert values["PACA_TENANT_CONTEXT_HMAC_KEY"] == "c" * 64
    assert values["PACA_JWT_ISSUER"] == "https://id.example.test/realms/paca"
    assert values["PACA_JWT_JWKS_URL"] == "https://id.example.test/realms/paca/keys"
    assert values["PACA_JWT_AUDIENCE"] == "paca-api"
    assert values["PACA_JWT_TOKEN_PROFILE"] == "oidc"
    assert values["PACA_EXPECTED_POLICY_REVISION"] == paca_deploy.verify_policy_revision()


def test_policy_revision_is_content_addressed_and_revision_field_is_excluded(tmp_path):
    copied_opa = tmp_path / "opa"
    shutil.copytree(paca_deploy.POLICY_DATA.parent, copied_opa)

    expected = paca_deploy.compute_policy_revision(copied_opa)
    assert expected == "sha256:ee60217da68229ea92b4572fab8de73bfc886bf18b31fee3c506ff14e5835d61"

    data_path = copied_opa / "data.json"
    policy_data = json.loads(data_path.read_text(encoding="utf-8"))
    policy_data["paca"]["meta"]["revision"] = "sha256:" + "0" * 64
    data_path.write_text(json.dumps(policy_data, indent=2) + "\n", encoding="utf-8")

    # The revision label is excluded from its own digest, but a stale label fails verification.
    assert paca_deploy.compute_policy_revision(copied_opa) == expected
    with pytest.raises(paca_deploy.DeployError, match="policy revision is stale"):
        paca_deploy.verify_policy_revision(copied_opa)

    policy_data["paca"]["meta"]["revision"] = expected
    data_path.write_text(json.dumps(policy_data, indent=2) + "\n", encoding="utf-8")
    assert paca_deploy.verify_policy_revision(copied_opa) == expected

    policy_file = copied_opa / "policies" / "authz.rego"
    original_source = policy_file.read_bytes()
    policy_file.write_bytes(original_source.replace(b"\n", b"\r\n"))
    assert paca_deploy.compute_policy_revision(copied_opa) == expected

    policy_file.write_bytes(original_source + b"\n# content change\n")
    assert paca_deploy.compute_policy_revision(copied_opa) != expected
    with pytest.raises(paca_deploy.DeployError, match="policy revision is stale"):
        paca_deploy.verify_policy_revision(copied_opa)


def test_policy_revision_changes_when_application_policy_data_changes(tmp_path):
    copied_opa = tmp_path / "opa"
    shutil.copytree(paca_deploy.POLICY_DATA.parent, copied_opa)

    original = paca_deploy.compute_policy_revision(copied_opa)
    data_path = copied_opa / "data.json"
    policy_data = json.loads(data_path.read_text(encoding="utf-8"))
    policy_data["paca"]["policy_config"] = {"strict_mode": True}
    policy_data["paca"]["meta"]["revision"] = original
    data_path.write_text(json.dumps(policy_data, indent=2) + "\n", encoding="utf-8")

    assert paca_deploy.compute_policy_revision(copied_opa) != original


def test_policy_check_cli_does_not_require_environment_or_docker(monkeypatch, capsys):
    revision = "sha256:ee60217da68229ea92b4572fab8de73bfc886bf18b31fee3c506ff14e5835d61"
    monkeypatch.setattr(paca_deploy, "verify_policy_revision", lambda: revision)

    assert paca_deploy.main(["policy-check"]) == 0
    assert revision in capsys.readouterr().out


def test_configuration_validation_reuses_runtime_settings(monkeypatch):
    values = sample_environment(monkeypatch)
    paca_deploy.validate_configuration(values)


def test_configuration_validation_rejects_policy_revision_mismatch(monkeypatch):
    values = sample_environment(monkeypatch)
    values["PACA_EXPECTED_POLICY_REVISION"] = "wrong-revision"

    with pytest.raises(paca_deploy.DeployError, match="does not match"):
        paca_deploy.validate_configuration(values)


def test_configuration_validation_requires_remote_opa_authentication(monkeypatch):
    values = sample_environment(monkeypatch)
    values["PACA_OPA_URL"] = "https://opa.example.test"

    with pytest.raises(paca_deploy.DeployError, match="invalid"):
        paca_deploy.validate_configuration(values)


def test_oidc_discovery_extracts_issuer_and_jwks_uri(monkeypatch):
    metadata = {
        "issuer": "https://id.example.test/realms/paca",
        "jwks_uri": "https://id.example.test/realms/paca/keys",
    }
    response = MagicMock()
    response.__enter__.return_value = response
    response.read.return_value = json.dumps(metadata).encode("utf-8")
    opener = Mock()
    opener.open.return_value = response
    monkeypatch.setattr(
        paca_deploy.urllib.request, "build_opener", lambda *_args: opener
    )

    result = paca_deploy.oidc_metadata(
        "https://id.example.test/realms/paca/.well-known/openid-configuration"
    )

    assert result == metadata
    opener.open.assert_called_once()


def test_oidc_discovery_rejects_http():
    with pytest.raises(paca_deploy.DeployError, match="HTTPS"):
        paca_deploy.oidc_metadata("http://id.example.test/.well-known/openid-configuration")


@pytest.mark.parametrize(
    "value",
    [
        "$HOME",
        "value#comment",
        "value'quoted",
        'value"quoted',
        r"value\escaped",
        "line\nbreak",
        "nul\x00value",
    ],
)
def test_replace_env_value_rejects_compose_metacharacters(value):
    with pytest.raises(paca_deploy.DeployError, match="safely set"):
        paca_deploy.replace_env_value("PACA_VALUE=original", "PACA_VALUE", value)


def test_replace_env_value_accepts_percent_encoded_url_characters():
    result = paca_deploy.replace_env_value(
        "PACA_JWT_ISSUER=https://placeholder",
        "PACA_JWT_ISSUER",
        "https://id.example.test/realms/paca%24production%23issuer",
    )
    assert result == (
        "PACA_JWT_ISSUER=https://id.example.test/realms/paca%24production%23issuer\n"
    )


@pytest.mark.parametrize(
    ("field", "unsafe_url"),
    [
        ("issuer", "https://user@id.example.test/realms/paca"),
        ("issuer", "https://id.example.test/realms/paca?query=1"),
        ("issuer", "https://id.example.test/realms/paca#fragment"),
        ("jwks_uri", "https://user@id.example.test/realms/paca/keys"),
        ("jwks_uri", "https://id.example.test/realms/paca/keys?query=1"),
        ("jwks_uri", "https://id.example.test/realms/paca/keys#fragment"),
    ],
)
def test_oidc_discovery_rejects_metadata_urls_with_userinfo_query_or_fragment(
    monkeypatch, field, unsafe_url
):
    metadata = {
        "issuer": "https://id.example.test/realms/paca",
        "jwks_uri": "https://id.example.test/realms/paca/keys",
    }
    metadata[field] = unsafe_url
    response = MagicMock()
    response.__enter__.return_value = response
    response.read.return_value = json.dumps(metadata).encode("utf-8")
    opener = Mock()
    opener.open.return_value = response
    monkeypatch.setattr(
        paca_deploy.urllib.request, "build_opener", lambda *_args: opener
    )

    with pytest.raises(paca_deploy.DeployError):
        paca_deploy.oidc_metadata(
            "https://id.example.test/realms/paca/.well-known/openid-configuration"
        )


def test_write_env_is_restrictive_and_does_not_overwrite(tmp_path, monkeypatch):
    env_path = tmp_path / ".env"
    monkeypatch.setattr(paca_deploy, "ENV_FILE", env_path)
    paca_deploy.write_env("PACA_VALUE=value\n")

    assert env_path.read_text(encoding="utf-8") == "PACA_VALUE=value\n"
    if os.name == "posix":
        assert stat.S_IMODE(env_path.stat().st_mode) == 0o600
    with pytest.raises(paca_deploy.DeployError, match="refusing to overwrite"):
        paca_deploy.write_env("PACA_VALUE=changed\n")


def test_down_command_preserves_named_volumes(monkeypatch):
    calls = []
    monkeypatch.setattr(paca_deploy, "compose", lambda *args: calls.append(args))

    assert paca_deploy.main(["down"]) == 0
    assert calls == [("down",)]


def test_compose_forwards_oauth_resource_indicators():
    compose_text = (paca_deploy.SERVICE_DIR / "compose.yaml").read_text(encoding="utf-8")

    assert "PACA_OPA_OAUTH_RESOURCE: ${PACA_OPA_OAUTH_RESOURCE:-}" in compose_text
    assert "PACA_API_OAUTH_RESOURCE: ${PACA_API_OAUTH_RESOURCE:-}" in compose_text


def test_compose_forwards_optional_ai_analyst_jwt_namespace_and_demo_console_settings():
    compose_text = (paca_deploy.SERVICE_DIR / "compose.yaml").read_text(encoding="utf-8")

    assert "PACA_JWT_CLAIM_NAMESPACE: ${PACA_JWT_CLAIM_NAMESPACE:-}" in compose_text
    assert "PACA_DEMO_CONSOLE_ENABLED: ${PACA_DEMO_CONSOLE_ENABLED:-false}" in compose_text
    assert "PACA_SECURITY_ANALYST_API_URL: ${PACA_SECURITY_ANALYST_API_URL:-}" in compose_text
    assert "PACA_SECURITY_ANALYST_MODEL: ${PACA_SECURITY_ANALYST_MODEL:-}" in compose_text
    assert "PACA_SECURITY_ANALYST_API_KEY: ${PACA_SECURITY_ANALYST_API_KEY:-}" in compose_text
    assert "PACA_SECURITY_ANALYST_TIMEOUT_SECONDS: ${PACA_SECURITY_ANALYST_TIMEOUT_SECONDS:-8}" in compose_text



def test_compose_forwards_oauth_audience_indicators():
    compose_text = (paca_deploy.SERVICE_DIR / "compose.yaml").read_text(encoding="utf-8")

    assert "PACA_OPA_OAUTH_AUDIENCE: ${PACA_OPA_OAUTH_AUDIENCE:-}" in compose_text
    assert "PACA_API_OAUTH_AUDIENCE: ${PACA_API_OAUTH_AUDIENCE:-}" in compose_text


def test_compose_forwards_security_critical_optional_settings():
    compose_text = (paca_deploy.SERVICE_DIR / "compose.yaml").read_text(encoding="utf-8")
    for setting, default in (
        ("PACA_OPA_TLS_CA_PEM", ""),
        ("PACA_SUBJECT_CUTOFFS_JSON", "[]"),
        ("PACA_EVIDENCE_ENCRYPTION_KEY_HEX", ""),
        ("PACA_EVIDENCE_ENCRYPTION_KEY_ID", "v1"),
    ):
        assert setting + ": ${" + setting + ":-" + default + "}" in compose_text


def test_configuration_rejects_malformed_revocation_list_before_launch(monkeypatch):
    values = sample_environment(monkeypatch)
    values["PACA_SUBJECT_CUTOFFS_JSON"] = '[["tenant-a","subject-a",null]]'
    paca_deploy.validate_configuration(values)
    values["PACA_SUBJECT_CUTOFFS_JSON"] = '[["tenant-a","subject-a",true]]'
    with pytest.raises(paca_deploy.DeployError, match="invalid_subject_cutoffs"):
        paca_deploy.validate_configuration(values)


def test_read_env_preserves_literal_multiline_pem_and_json(tmp_path, monkeypatch):
    path = tmp_path / ".env"
    path.write_text(
        "PACA_OPA_TLS_CA_PEM='-----BEGIN CERTIFICATE-----\n"
        "fixture\n-----END CERTIFICATE-----'\n"
        "PACA_SUBJECT_CUTOFFS_JSON='[[\"tenant\",\"subject\",null]]'\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(paca_deploy, "ENV_FILE", path)
    values = paca_deploy.read_env()
    assert values["PACA_OPA_TLS_CA_PEM"] == "-----BEGIN CERTIFICATE-----\nfixture\n-----END CERTIFICATE-----"
    assert json.loads(values["PACA_SUBJECT_CUTOFFS_JSON"]) == [["tenant", "subject", None]]


@pytest.mark.parametrize("content", ["PACA_KEY=$HOME\n", "PACA_KEY='unclosed\n", "PACA_KEY=a\nPACA_KEY=b\n"])
def test_read_env_rejects_ambiguous_values(tmp_path, monkeypatch, content):
    path = tmp_path / ".env"
    path.write_text(content, encoding="utf-8")
    monkeypatch.setattr(paca_deploy, "ENV_FILE", path)
    with pytest.raises(paca_deploy.DeployError):
        paca_deploy.read_env()


def test_compose_does_not_override_checked_env_with_ambient_paca_settings(monkeypatch):
    monkeypatch.setenv("PACA_SUBJECT_CUTOFFS_JSON", "[]")
    monkeypatch.setenv("POSTGRES_PASSWORD", "ambient")
    captured = Mock(return_value=Mock(returncode=0))
    monkeypatch.setattr(paca_deploy.subprocess, "run", captured)
    paca_deploy.compose("config", "--quiet")
    environment = captured.call_args.kwargs["env"]
    assert "PACA_SUBJECT_CUTOFFS_JSON" not in environment
    assert "POSTGRES_PASSWORD" not in environment

def test_deployment_helper_import_does_not_require_pyjwt():
    script = """
import importlib.abc
import sys

class BlockPyJWT(importlib.abc.MetaPathFinder):
    def find_spec(self, fullname, path=None, target=None):
        if fullname == "jwt" or fullname.startswith("jwt."):
            raise ModuleNotFoundError("PyJWT intentionally blocked in this test")

sys.meta_path.insert(0, BlockPyJWT())
import paca_deploy
assert callable(paca_deploy.validate_configuration)
"""
    result = subprocess.run(
        [sys.executable, "-c", script],
        cwd=paca_deploy.SERVICE_DIR,
        check=False,
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, result.stderr


@pytest.mark.parametrize("flag", [
    "PACA_ENFORCE_AI_APPLICATION_REGISTRY", "PACA_ENFORCE_ENTERPRISE_POLICY",
])
@pytest.mark.parametrize("value", [None, "false", ""])
def test_bundled_up_rejects_missing_or_disabled_enforcement(monkeypatch, tmp_path, flag, value):
    values = sample_environment(monkeypatch)
    assert values[flag] == "true"
    if value is None:
        del values[flag]
    else:
        values[flag] = value
    path = tmp_path / ".env"
    path.touch(mode=0o600)
    monkeypatch.setattr(paca_deploy, "ENV_FILE", path)
    monkeypatch.setattr(paca_deploy, "read_env", lambda: values)
    compose = Mock()
    monkeypatch.setattr(paca_deploy, "compose", compose)
    assert paca_deploy.main(["up"]) == 2
    compose.assert_not_called()


@pytest.mark.parametrize(("status", "payload", "expected"), [
    (200, b'{"status":"ready"}', True),
    (503, b'{"status":"ready"}', False),
    (200, b'{"status":"not_ready"}', False),
    (200, b'[]', False),
    (200, b'not json', False),
])
def test_cli_requires_enforcement_readiness(monkeypatch, status, payload, expected):
    response = MagicMock(status=status)
    response.read.return_value = payload
    opener = MagicMock()
    opener.open.return_value.__enter__.return_value = response
    build = Mock(return_value=opener)
    monkeypatch.setattr(paca_deploy.urllib.request, "build_opener", build)
    assert paca_deploy.check_ready() is expected
    opener.open.assert_called_once_with("http://127.0.0.1:8000/readyz/enforcement", timeout=5)
    proxy, redirect = build.call_args.args
    assert proxy.proxies == {}
    assert isinstance(redirect, paca_deploy.NoRedirect)
