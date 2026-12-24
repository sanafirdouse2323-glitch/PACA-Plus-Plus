from __future__ import annotations

import base64
import json
import os
import pathlib
import re
import ssl
import sys
from urllib.parse import urlsplit


class StartupConfigurationError(RuntimeError):
    """A safe, non-secret startup validation failure."""


_PRIVATE_JWK_MEMBERS = frozenset({"d", "p", "q", "dp", "dq", "qi", "oth", "k"})
_B64URL = re.compile(r"^[A-Za-z0-9_-]+$")


def _unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise StartupConfigurationError("auth_config_duplicate_json_key")
        result[key] = value
    return result


def _https_identifier(name: str, value: object) -> str:
    if not isinstance(value, str):
        raise StartupConfigurationError(f"{name}_invalid")
    parts = urlsplit(value)
    if (
        parts.scheme != "https"
        or not parts.hostname
        or parts.username
        or parts.password
        or parts.query
        or parts.fragment
        or any(ch.isspace() for ch in value)
    ):
        raise StartupConfigurationError(f"{name}_must_be_https_uri")
    return value




def _base64url_uint(name: str, value: object, *, min_bits: int, max_bits: int) -> int:
    if not isinstance(value, str) or not _B64URL.fullmatch(value):
        raise StartupConfigurationError(f"{name}_base64url_invalid")
    try:
        decoded = base64.b64decode(
            value + "=" * (-len(value) % 4), altchars=b"-_", validate=True
        )
    except (ValueError, TypeError) as exc:
        raise StartupConfigurationError(f"{name}_base64url_invalid") from exc
    if (
        not decoded
        or decoded[0] == 0
        or base64.urlsafe_b64encode(decoded).rstrip(b"=").decode("ascii") != value
    ):
        raise StartupConfigurationError(f"{name}_base64url_noncanonical")
    number = int.from_bytes(decoded, "big")
    if not min_bits <= number.bit_length() <= max_bits:
        raise StartupConfigurationError(f"{name}_size_invalid")
    return number

def validate_auth_config(raw: str) -> dict[str, object]:
    try:
        value = json.loads(raw, object_pairs_hook=_unique_object)
    except StartupConfigurationError:
        raise
    except (TypeError, json.JSONDecodeError) as exc:
        raise StartupConfigurationError("auth_config_invalid_json") from exc
    required = {"issuer", "audience", "client_id", "required_scope", "jwks"}
    if not isinstance(value, dict) or set(value) != required:
        raise StartupConfigurationError("auth_config_fields_invalid")
    issuer = _https_identifier("issuer", value["issuer"])
    audience = _https_identifier("audience", value["audience"])
    client_id = value["client_id"]
    scope = value["required_scope"]
    if (
        not isinstance(client_id, str)
        or not re.fullmatch(r"[A-Za-z0-9._:-]{1,128}", client_id)
        or not isinstance(scope, str)
        or scope != "opa.decide"
    ):
        raise StartupConfigurationError("auth_client_or_scope_invalid")
    jwks = value["jwks"]
    if not isinstance(jwks, dict) or set(jwks) != {"keys"}:
        raise StartupConfigurationError("jwks_shape_invalid")
    keys = jwks["keys"]
    if not isinstance(keys, list) or not 1 <= len(keys) <= 16:
        raise StartupConfigurationError("jwks_keys_required")
    seen: set[str] = set()
    for key in keys:
        if not isinstance(key, dict) or _PRIVATE_JWK_MEMBERS.intersection(key):
            raise StartupConfigurationError("jwks_private_or_invalid_key")
        modulus = _base64url_uint(
            "jwks_modulus", key.get("n"), min_bits=2048, max_bits=8192
        )
        exponent = _base64url_uint(
            "jwks_exponent", key.get("e"), min_bits=1, max_bits=32
        )
        if modulus % 2 == 0:
            raise StartupConfigurationError("jwks_modulus_must_be_odd")
        if exponent < 65537 or exponent % 2 == 0:
            raise StartupConfigurationError("jwks_exponent_invalid")
        if (
            key.get("kty") != "RSA"
            or key.get("alg") != "RS256"
            or key.get("use") != "sig"
            or not isinstance(key.get("kid"), str)
            or not re.fullmatch(r"[A-Za-z0-9._-]{1,128}", key["kid"])
            or key["kid"] in seen
            or set(key).difference({"kty", "kid", "alg", "use", "n", "e", "key_ops", "x5t", "x5c"})
        ):
            raise StartupConfigurationError("jwks_public_rs256_key_invalid")
        if "key_ops" in key and key["key_ops"] != ["verify"]:
            raise StartupConfigurationError("jwks_key_operations_invalid")
        seen.add(key["kid"])
    return {
        "issuer": issuer,
        "audience": audience,
        "client_id": client_id,
        "required_scope": scope,
        "jwks": jwks,
    }


def build_runtime_data(base_data: dict[str, object], auth_config: dict[str, object]) -> dict[str, object]:
    paca = base_data.get("paca")
    meta = paca.get("meta") if isinstance(paca, dict) else None
    revision = meta.get("revision") if isinstance(meta, dict) else None
    if not isinstance(revision, str) or not re.fullmatch(r"sha256:[0-9a-f]{64}", revision):
        raise StartupConfigurationError("application_policy_revision_invalid")
    # /bundle/data.json is already loaded by OPA. Write only the separate
    # authentication subtree to avoid duplicate/conflicting policy metadata.
    return {"paca_opa_auth": auth_config}


def _decode_pem(name: str, value: str, expected_header: str) -> bytes:
    try:
        decoded = base64.b64decode(value, validate=True)
    except (ValueError, TypeError) as exc:
        raise StartupConfigurationError(f"{name}_base64_invalid") from exc
    if not decoded.startswith(expected_header.encode("ascii")) or b"PRIVATE KEY" in decoded and name.endswith("CERT_PEM_B64"):
        raise StartupConfigurationError(f"{name}_pem_invalid")
    return decoded


def prepare_runtime(env: dict[str, str], bundle_dir: pathlib.Path, runtime_dir: pathlib.Path) -> tuple[pathlib.Path, pathlib.Path, pathlib.Path]:
    raw_config = env.get("PACA_OPA_AUTH_CONFIG_JSON", "")
    auth_mode = env.get("PACA_OPA_AUTH_MODE", "token")
    client_ca_b64 = env.get("PACA_OPA_CLIENT_CA_PEM_B64", "")
    if auth_mode == "token":
        if client_ca_b64:
            raise StartupConfigurationError("OPA_token_mode_rejects_client_CA")
        if not raw_config:
            raise StartupConfigurationError("PACA_OPA_AUTH_CONFIG_JSON_required")
        auth_config = validate_auth_config(raw_config)
    elif auth_mode == "mtls":
        if raw_config or not client_ca_b64:
            raise StartupConfigurationError("OPA_mtls_requires_client_CA_without_JWT_configuration")
        auth_config = {"mode": "mtls"}
    else:
        raise StartupConfigurationError("OPA_auth_mode_invalid")
    cert_b64 = env.get("PACA_OPA_TLS_CERT_PEM_B64", "")
    key_b64 = env.get("PACA_OPA_TLS_KEY_PEM_B64", "")
    if not cert_b64 or not key_b64:
        raise StartupConfigurationError("OPA_TLS_CERTIFICATE_AND_KEY_required")
    cert_bytes = _decode_pem(
        "PACA_OPA_TLS_CERT_PEM_B64", cert_b64, "-----BEGIN CERTIFICATE-----"
    )
    key_bytes = _decode_pem(
        "PACA_OPA_TLS_KEY_PEM_B64", key_b64, "-----BEGIN"
    )
    if b"PRIVATE KEY-----" not in key_bytes[:96]:
        raise StartupConfigurationError("PACA_OPA_TLS_KEY_PEM_B64_must_be_private_key")
    runtime_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(runtime_dir, 0o700)
    if auth_mode == "mtls":
        client_ca = _decode_pem(
            "PACA_OPA_CLIENT_CA_PEM_B64", client_ca_b64, "-----BEGIN CERTIFICATE-----"
        )
        if b"PRIVATE KEY" in client_ca:
            raise StartupConfigurationError("OPA_client_CA_must_be_certificate_only")
        try:
            tls_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            tls_context.load_verify_locations(cadata=client_ca.decode("ascii"))
        except (UnicodeError, ValueError, ssl.SSLError):
            raise StartupConfigurationError("OPA_client_CA_invalid") from None
        client_ca_path = runtime_dir / "client-ca.crt"
        client_ca_path.write_bytes(client_ca)
        os.chmod(client_ca_path, 0o600)
    cert_path = runtime_dir / "server.crt"
    key_path = runtime_dir / "server.key"
    data_path = runtime_dir / "data.json"
    cert_path.write_bytes(cert_bytes)
    key_path.write_bytes(key_bytes)
    os.chmod(cert_path, 0o600)
    os.chmod(key_path, 0o600)
    try:
        server_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        server_context.load_cert_chain(str(cert_path), str(key_path))
    except (OSError, ssl.SSLError) as exc:
        raise StartupConfigurationError("OPA_TLS_CERTIFICATE_KEY_PAIR_invalid") from exc
    try:
        base_data = json.loads((bundle_dir / "data.json").read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise StartupConfigurationError("application_policy_data_unreadable") from exc
    runtime_data = build_runtime_data(base_data, auth_config)
    temporary = runtime_dir / "data.json.tmp"
    temporary.write_text(
        json.dumps(runtime_data, separators=(",", ":"), sort_keys=True) + "\n",
        encoding="utf-8",
    )
    os.chmod(temporary, 0o600)
    os.replace(temporary, data_path)
    return cert_path, key_path, data_path


def main() -> None:
    try:
        cert_path, key_path, data_path = prepare_runtime(
            dict(os.environ),
            pathlib.Path("/bundle"),
            pathlib.Path("/run/opa"),
        )
    except StartupConfigurationError as exc:
        print(f"paca_opa_startup_rejected: {exc}", file=sys.stderr, flush=True)
        raise SystemExit(78) from exc
    authentication = (
        ["--authentication=tls", "--tls-ca-cert-file=/run/opa/client-ca.crt"]
        if os.environ.get("PACA_OPA_AUTH_MODE") == "mtls"
        else ["--authentication=token"]
    )
    os.execv(
        "/usr/local/bin/opa",
        [
            "/usr/local/bin/opa",
            "run",
            "--server",
            "--addr=https://0.0.0.0:8080",
            f"--tls-cert-file={cert_path}",
            f"--tls-private-key-file={key_path}",
            *authentication,
            "--authorization=basic",
            "--log-format=json",
            "/bundle",
            str(data_path),
        ],
    )


if __name__ == "__main__":
    main()
