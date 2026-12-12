from __future__ import annotations

import base64
import importlib.util
import pathlib

import pytest

ENTRYPOINT_PATH = (
    pathlib.Path(__file__).resolve().parents[1]
    / "opa"
    / "remote_auth"
    / "railway_entrypoint.py"
)
SPEC = importlib.util.spec_from_file_location("paca_opa_railway_entrypoint", ENTRYPOINT_PATH)
assert SPEC is not None and SPEC.loader is not None
entrypoint = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(entrypoint)


def base64url_uint(value: int) -> str:
    raw = value.to_bytes((value.bit_length() + 7) // 8, "big")
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def valid_config() -> dict:
    return {
        "issuer": "https://identity.example.org/",
        "audience": "https://opa.example.org/",
        "client_id": "paca-opa-client",
        "required_scope": "opa.decide",
        "jwks": {
            "keys": [{
                "kty": "RSA",
                "kid": "paca-key-1",
                "alg": "RS256",
                "use": "sig",
                "n": base64url_uint((1 << 2047) | 0x1B),
                "e": base64url_uint(65537),
            }]
        },
    }


def test_railway_auth_config_accepts_public_rs256_jwks():
    result = entrypoint.validate_auth_config(__import__("json").dumps(valid_config()))
    assert result == valid_config()


@pytest.mark.parametrize(
    ("modulus", "error"),
    [
        (1 << 1023 | 1, "jwks_modulus_size_invalid"),
        ((1 << 2047) | 0x1A, "jwks_modulus_must_be_odd"),
        ((1 << 8192) | 1, "jwks_modulus_size_invalid"),
    ],
)
def test_railway_auth_config_rejects_weak_or_invalid_rsa_modulus(modulus, error):
    config = valid_config()
    config["jwks"]["keys"][0]["n"] = base64url_uint(modulus)
    with pytest.raises(entrypoint.StartupConfigurationError, match=error):
        entrypoint.validate_auth_config(__import__("json").dumps(config))


def test_railway_auth_config_rejects_noncanonical_modulus_and_weak_exponent():
    config = valid_config()
    config["jwks"]["keys"][0]["n"] = "***"
    with pytest.raises(entrypoint.StartupConfigurationError, match="jwks_modulus_base64url_invalid"):
        entrypoint.validate_auth_config(__import__("json").dumps(config))
    config = valid_config()
    config["jwks"]["keys"][0]["e"] = base64url_uint(3)
    with pytest.raises(entrypoint.StartupConfigurationError, match="jwks_exponent_invalid"):
        entrypoint.validate_auth_config(__import__("json").dumps(config))


def test_railway_auth_config_rejects_missing_jwks_keys():
    config = valid_config()
    config["jwks"] = {"keys": []}
    with pytest.raises(entrypoint.StartupConfigurationError, match="jwks_keys_required"):
        entrypoint.validate_auth_config(__import__("json").dumps(config))


def test_railway_auth_config_rejects_private_jwk_material():
    config = valid_config()
    config["jwks"]["keys"][0]["d"] = "private-key-material"
    with pytest.raises(entrypoint.StartupConfigurationError, match="jwks_private_or_invalid_key"):
        entrypoint.validate_auth_config(__import__("json").dumps(config))


def test_railway_auth_config_rejects_wrong_scope_and_non_https_identity():
    config = valid_config()
    config["required_scope"] = "admin"
    with pytest.raises(entrypoint.StartupConfigurationError, match="auth_client_or_scope_invalid"):
        entrypoint.validate_auth_config(__import__("json").dumps(config))
    config = valid_config()
    config["issuer"] = "http://identity.example.org/"
    with pytest.raises(entrypoint.StartupConfigurationError, match="issuer_must_be_https_uri"):
        entrypoint.validate_auth_config(__import__("json").dumps(config))


def test_railway_auth_config_rejects_duplicate_json_keys():
    raw = (
        '{"issuer":"https://identity.example.org/",'
        '"issuer":"https://attacker.example/",'
        '"audience":"https://opa.example.org/",'
        '"client_id":"paca-opa-client","required_scope":"opa.decide",'
        '"jwks":{"keys":[{"kty":"RSA","kid":"k1","alg":"RS256","use":"sig","n":"uQ","e":"AQAB"}]}}'
    )
    with pytest.raises(entrypoint.StartupConfigurationError, match="auth_config_duplicate_json_key"):
        entrypoint.validate_auth_config(raw)


def test_runtime_data_preserves_application_policy_revision():
    base = {"paca": {"meta": {"revision": "sha256:" + "a" * 64}}}
    merged = entrypoint.build_runtime_data(base, valid_config())
    assert "paca" not in merged
    assert merged == {"paca_opa_auth": valid_config()}
    assert "paca_opa_auth" not in base


def test_runtime_data_rejects_missing_or_malformed_application_revision():
    with pytest.raises(entrypoint.StartupConfigurationError, match="application_policy_revision_invalid"):
        entrypoint.build_runtime_data({"paca": {"meta": {"revision": "latest"}}}, valid_config())


def test_prepare_runtime_fails_closed_when_runtime_credentials_are_missing(tmp_path):
    with pytest.raises(entrypoint.StartupConfigurationError, match="PACA_OPA_AUTH_CONFIG_JSON_required"):
        entrypoint.prepare_runtime({}, tmp_path, tmp_path / "runtime")
