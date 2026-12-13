from __future__ import annotations

import base64
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from production_service.opa.remote_auth.railway_entrypoint import (
    StartupConfigurationError,
    prepare_runtime,
    validate_auth_config,
)


def _b64(value: bytes) -> str:
    return base64.b64encode(value).decode("ascii")


def _valid_auth_config() -> dict:
    modulus = base64.urlsafe_b64encode(
        b"\x80" + (b"\x00" * 254) + b"\x01"
    ).rstrip(b"=").decode("ascii")
    return {
        "issuer": "https://identity.example.org/",
        "audience": "https://opa.example.org/",
        "client_id": "paca-opa-client",
        "required_scope": "opa.decide",
        "jwks": {
            "keys": [{
                "kty": "RSA",
                "kid": "test-key",
                "alg": "RS256",
                "use": "sig",
                "n": modulus,
                "e": "AQAB",
            }]
        },
    }


def _certificate_pair() -> tuple[bytes, bytes]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = datetime.now(UTC)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "opa.test")])
    certificate = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    cert_pem = certificate.public_bytes(serialization.Encoding.PEM)
    key_pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    return cert_pem, key_pem


def test_authenticated_opa_config_accepts_only_public_rs256_jwks() -> None:
    validated = validate_auth_config(json.dumps(_valid_auth_config()))
    assert validated["required_scope"] == "opa.decide"


def test_authenticated_opa_config_rejects_duplicate_json_keys() -> None:
    raw = (
        '{"issuer":"https://identity.example.org/",'
        '"issuer":"https://attacker.example.org/",'
        '"audience":"https://opa.example.org/",'
        '"client_id":"paca-opa-client","required_scope":"opa.decide",'
        '"jwks":{"keys":[]}}'
    )
    with pytest.raises(StartupConfigurationError, match="duplicate_json_key"):
        validate_auth_config(raw)


def test_authenticated_opa_config_rejects_private_jwk_material() -> None:
    config = _valid_auth_config()
    config["jwks"]["keys"][0]["d"] = "private-key-material"
    with pytest.raises(StartupConfigurationError, match="jwks_private_or_invalid_key"):
        validate_auth_config(json.dumps(config))


def test_authenticated_opa_runtime_rejects_missing_auth_config(tmp_path: Path) -> None:
    with pytest.raises(StartupConfigurationError, match="AUTH_CONFIG_JSON_required"):
        prepare_runtime({}, tmp_path, tmp_path / "runtime")


def test_authenticated_opa_runtime_rejects_missing_tls_material(tmp_path: Path) -> None:
    env = {"PACA_OPA_AUTH_CONFIG_JSON": json.dumps(_valid_auth_config())}
    with pytest.raises(StartupConfigurationError, match="TLS_CERTIFICATE_AND_KEY_required"):
        prepare_runtime(env, tmp_path, tmp_path / "runtime")


def test_authenticated_opa_runtime_rejects_certificate_key_mismatch(tmp_path: Path) -> None:
    cert_pem, _matching_key = _certificate_pair()
    _other_cert, different_key = _certificate_pair()
    bundle = tmp_path / "bundle"
    bundle.mkdir()
    (bundle / "data.json").write_text(
        json.dumps({"paca": {"meta": {"revision": "sha256:" + ("a" * 64)}}}),
        encoding="utf-8",
    )
    env = {
        "PACA_OPA_AUTH_CONFIG_JSON": json.dumps(_valid_auth_config()),
        "PACA_OPA_TLS_CERT_PEM_B64": _b64(cert_pem),
        "PACA_OPA_TLS_KEY_PEM_B64": _b64(different_key),
    }
    with pytest.raises(StartupConfigurationError, match="CERTIFICATE_KEY_PAIR_invalid"):
        prepare_runtime(env, bundle, tmp_path / "runtime")
