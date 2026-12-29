from __future__ import annotations

import argparse
import base64
import binascii
import hashlib
import ipaddress
import json
import os
import re
import secrets
import stat
import subprocess
import sys
import urllib.error
import urllib.request
import uuid
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from paca_service.config import ConfigurationError, Settings, parse_subject_cutoffs_json

SERVICE_DIR = Path(__file__).resolve().parent
ENV_EXAMPLE = SERVICE_DIR / ".env.example"
ENV_FILE = SERVICE_DIR / ".env"
COMPOSE_FILE = SERVICE_DIR / "compose.yaml"
POLICY_DATA = SERVICE_DIR / "opa" / "data.json"


class DeployError(RuntimeError):
    """A safe, actionable setup or deployment error."""


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(
        self, request: Any, fp: Any, code: int, msg: str, headers: Any, new_url: str
    ) -> None:
        return None


def _load_policy_sources(
    opa_dir: Path | None = None,
) -> tuple[dict[str, Any], list[tuple[str, bytes]]]:
    """Load the application authorization policy sources and policy data."""
    root = Path(opa_dir) if opa_dir is not None else POLICY_DATA.parent
    policy_root = root / "policies"
    data_path = root / "data.json"
    if root.is_symlink() or not root.is_dir():
        raise DeployError("OPA policy directory is missing or is a symbolic link.")
    if policy_root.is_symlink() or not policy_root.is_dir():
        raise DeployError("OPA policies directory is missing or is a symbolic link.")
    if data_path.is_symlink() or not data_path.is_file():
        raise DeployError("OPA data.json is missing, not a regular file, or is a symbolic link.")

    try:
        policy_data = json.loads(data_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise DeployError("OPA data.json must be valid UTF-8 JSON.") from exc
    if not isinstance(policy_data, dict):
        raise DeployError("OPA data.json must contain a JSON object.")
    paca = policy_data.get("paca")
    metadata = paca.get("meta") if isinstance(paca, dict) else None
    if not isinstance(metadata, dict):
        raise DeployError("OPA data.json must define paca.meta.")
    recorded_revision = metadata.get("revision")
    if not isinstance(recorded_revision, str) or not recorded_revision.strip():
        raise DeployError("OPA data.json must define a non-empty paca.meta.revision.")

    source_files: list[tuple[str, bytes]] = []
    has_rego = False

    def walk_error(error: OSError) -> None:
        raise DeployError(f"Could not inspect OPA policy sources: {error}") from error

    try:
        for current, directory_names, file_names in os.walk(
            policy_root, topdown=True, onerror=walk_error, followlinks=False
        ):
            current_path = Path(current)
            for name in tuple(directory_names):
                if (current_path / name).is_symlink():
                    raise DeployError(
                        "OPA policy sources must not contain symbolic-link directories."
                    )
            directory_names.sort()
            for name in sorted(file_names):
                source_path = current_path / name
                if source_path.is_symlink() or not source_path.is_file():
                    raise DeployError(
                        "OPA policy sources must be regular files, not symbolic links."
                    )
                relative_name = source_path.relative_to(root).as_posix()
                if source_path.suffix == ".rego":
                    has_rego = True
                source_content = source_path.read_bytes()
                if source_path.suffix.lower() in {".rego", ".json", ".yaml", ".yml"}:
                    # Git may check out text sources with CRLF on Windows; normalize
                    # line endings so the same Git tree produces the same digest.
                    source_content = source_content.replace(b"\r\n", b"\n").replace(b"\r", b"\n")
                source_files.append((relative_name, source_content))
    except OSError as exc:
        raise DeployError(f"Could not read OPA policy sources: {exc}") from exc

    if not source_files or not has_rego:
        raise DeployError("OPA policies directory must contain at least one Rego policy source.")
    source_files.sort(key=lambda item: item[0])
    return policy_data, source_files


def _hash_policy_revision(
    policy_data: dict[str, Any], source_files: list[tuple[str, bytes]]
) -> str:
    # Exclude only the revision field to avoid a self-referential digest.
    # Every file under opa/policies and all remaining data.json values are covered.
    metadata = policy_data["paca"]["meta"]
    metadata.pop("revision", None)
    try:
        canonical_data = json.dumps(
            policy_data,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError, UnicodeEncodeError) as exc:
        raise DeployError("OPA policy data must be finite, canonicalizable JSON.") from exc

    digest = hashlib.sha256()
    digest.update(b"PACA-OPA-AUTHZ-POLICY-V1\0")

    def add_framed(name: str, payload: bytes) -> None:
        encoded_name = name.encode("utf-8")
        digest.update(len(encoded_name).to_bytes(8, "big"))
        digest.update(encoded_name)
        digest.update(len(payload).to_bytes(8, "big"))
        digest.update(payload)

    for relative_name, source in source_files:
        add_framed(relative_name, source)
    add_framed("data.json", canonical_data)
    return "sha256:" + digest.hexdigest()


def compute_policy_revision(opa_dir: Path | None = None) -> str:
    """Return the deterministic SHA-256 identity of the application OPA policy."""
    policy_data, source_files = _load_policy_sources(opa_dir)
    return _hash_policy_revision(policy_data, source_files)


def verify_policy_revision(opa_dir: Path | None = None) -> str:
    """Fail unless data.json records the digest of the checked-in application policy."""
    policy_data, source_files = _load_policy_sources(opa_dir)
    recorded = policy_data["paca"]["meta"]["revision"]
    calculated = _hash_policy_revision(policy_data, source_files)
    if recorded != calculated:
        raise DeployError(
            "OPA policy revision is stale: opa/data.json records "
            f"{recorded!r}, but the application policy sources calculate {calculated}. "
            "Update paca.meta.revision to the calculated value and rerun policy-check."
        )
    return calculated


def policy_check() -> None:
    revision = verify_policy_revision()
    print(f"OPA authorization policy revision verified: {revision}")


def oidc_metadata(discovery_url: str) -> dict[str, str]:
    parts = urlsplit(discovery_url)
    if (
        parts.scheme != "https"
        or not parts.hostname
        or parts.username
        or parts.password
        or parts.query
        or parts.fragment
    ):
        raise DeployError("Use the identity provider's HTTPS OIDC discovery URL without a query.")

    request = urllib.request.Request(
        discovery_url, headers={"Accept": "application/json", "User-Agent": "PACA-Setup/1.0"}
    )
    try:
        opener = urllib.request.build_opener(NoRedirect)
        with opener.open(request, timeout=10) as response:
            body = response.read(1_000_001)
    except urllib.error.HTTPError as exc:
        if 300 <= exc.code < 400:
            raise DeployError("OIDC discovery redirected; provide its final HTTPS URL.") from exc
        raise DeployError(f"OIDC discovery returned HTTP {exc.code}.") from exc
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise DeployError(f"Could not retrieve OIDC discovery metadata: {exc}") from exc

    if len(body) > 1_000_000:
        raise DeployError("OIDC discovery document exceeded the 1 MB safety limit.")
    try:
        document = json.loads(body)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise DeployError("OIDC discovery did not return valid JSON.") from exc

    if not isinstance(document, dict):
        raise DeployError("OIDC discovery document must be a JSON object.")
    issuer, jwks_uri = document.get("issuer"), document.get("jwks_uri")
    issuer_parts = urlsplit(issuer) if isinstance(issuer, str) else None
    jwks_parts = urlsplit(jwks_uri) if isinstance(jwks_uri, str) else None
    if (
        issuer_parts is None
        or issuer_parts.scheme != "https"
        or not issuer_parts.hostname
        or issuer_parts.username
        or issuer_parts.password
        or issuer_parts.query
        or issuer_parts.fragment
        or (issuer_parts.scheme, issuer_parts.hostname, issuer_parts.port)
        != (parts.scheme, parts.hostname, parts.port)
    ):
        raise DeployError("OIDC metadata issuer must be HTTPS and match the discovery host.")
    if (
        jwks_parts is None
        or jwks_parts.scheme != "https"
        or not jwks_parts.hostname
        or jwks_parts.username
        or jwks_parts.password
        or jwks_parts.query
        or jwks_parts.fragment
    ):
        raise DeployError("OIDC metadata must contain a valid HTTPS jwks_uri.")
    return {"issuer": issuer, "jwks_uri": jwks_uri}


def replace_env_value(template: str, key: str, value: str) -> str:
    lines = template.splitlines()
    matches = [i for i, line in enumerate(lines) if line.startswith(f"{key}=")]
    # Values are written unquoted into a Docker Compose .env file. Reject
    # interpolation, comment, quoting, escape and line-control characters.
    unsafe_env_characters = "\r\n\x00$#'\"\\"
    if len(matches) != 1 or any(ch in value for ch in unsafe_env_characters):
        raise DeployError(f"Could not safely set {key} in .env.example.")
    lines[matches[0]] = f"{key}={value}"
    return "\n".join(lines) + "\n"


def make_environment(discovery: dict[str, str], audience: str) -> str:
    if not audience or any(ch.isspace() or ord(ch) in (34, 35, 36, 39, 92) for ch in audience):
        raise DeployError("Choose a simple API audience without whitespace or .env metacharacters.")
    try:
        template = ENV_EXAMPLE.read_text(encoding="utf-8")
    except OSError as exc:
        raise DeployError(f"Could not read deployment defaults: {exc}") from exc
    revision = verify_policy_revision()

    values = {
        "POSTGRES_PASSWORD": secrets.token_hex(32),
        "PACA_RUNTIME_PASSWORD": secrets.token_hex(32),
        "PACA_TENANT_CONTEXT_HMAC_KEY": secrets.token_hex(32),
        "PACA_EXPECTED_POLICY_REVISION": revision,
        "PACA_JWT_ISSUER": discovery["issuer"],
        "PACA_JWT_AUDIENCE": audience,
        "PACA_JWT_JWKS_URL": discovery["jwks_uri"],
        "PACA_JWT_TOKEN_PROFILE": "oidc",
        "PACA_JWT_TOKEN_USE_CLAIM": "token_use",
        "PACA_JWT_EXPECTED_TOKEN_USE": "access",
        "PACA_OPA_URL": "http://opa:8181",
        "PACA_API_ROUTES_JSON": "{}",
    }
    if len({values[key] for key in (
        "POSTGRES_PASSWORD", "PACA_RUNTIME_PASSWORD", "PACA_TENANT_CONTEXT_HMAC_KEY"
    )}) != 3:
        raise DeployError("Could not generate independent deployment secrets.")
    for key, value in values.items():
        template = replace_env_value(template, key, value)
    return template


def write_env(content: str) -> None:
    try:
        descriptor = os.open(ENV_FILE, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError as exc:
        raise DeployError(".env already exists; refusing to overwrite deployment secrets.") from exc
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        if os.name == "posix":
            os.chmod(ENV_FILE, 0o600)
    except Exception:
        ENV_FILE.unlink(missing_ok=True)
        raise


def read_env() -> dict[str, str]:
    """Read the supported literal subset of Compose dotenv syntax.

    Single-quoted values may span lines (for public CA PEM). Reject interpolation
    and ambiguous escaping rather than validating a different value from Compose.
    """
    values: dict[str, str] = {}
    lines = iter(enumerate(ENV_FILE.read_text(encoding="utf-8").splitlines(), 1))
    for number, raw in lines:
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if "=" not in line:
            raise DeployError(f"Invalid .env syntax on line {number}.")
        key, value = line.split("=", 1)
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", key):
            raise DeployError(f"Invalid .env key on line {number}.")
        if key in values:
            raise DeployError(f"Duplicate .env key: {key}.")
        value = value.strip()
        if value.startswith("'"):
            # Support literal single-quoted values, including newline-delimited
            # PEM. Preserve interior JSON quotes; reject unsupported escaping.
            literal = value[1:]
            while "'" not in literal:
                try:
                    _, continuation = next(lines)
                except StopIteration:
                    raise DeployError(f"Unterminated .env value for {key}.") from None
                literal += "\n" + continuation
            if not literal.endswith("'") or "'" in literal[:-1] or "\\" in literal:
                raise DeployError(f"Unsupported quoted .env value for {key}.")
            value = literal[:-1]
        elif value.startswith('"'):
            if len(value) < 2 or not value.endswith('"') or any(
                char in value[1:-1] for char in ('"', "$", "\\")
            ):
                raise DeployError(f"Unsupported quoted .env value for {key}; use single quotes.")
            value = value[1:-1]
        elif "$" in value or re.search(r"\s#", value):
            raise DeployError(f"Unsupported interpolation or inline comment for {key}; use single quotes.")
        values[key] = value
    return values

def validate_configuration(values: dict[str, str]) -> None:
    for key in ("POSTGRES_PASSWORD", "PACA_RUNTIME_PASSWORD"):
        if len(values.get(key, "")) < 32:
            raise DeployError(f"{key} must contain at least 32 characters.")
    if values["POSTGRES_PASSWORD"] == values["PACA_RUNTIME_PASSWORD"]:
        raise DeployError("Database administrator and runtime passwords must be different.")

    if values.get("PACA_DATABASE_SSLROOTCERT_PEM", "").strip():
        raise DeployError("The bundled local database does not support external TLS configuration; use the separately managed database profile.")

    # Compose constructs this URL from the generated hexadecimal runtime password.
    values = dict(values)
    values["PACA_DATABASE_URL"] = (
        "postgresql://paca_runtime:"
        + values["PACA_RUNTIME_PASSWORD"]
        + "@database:5432/paca"
    )
    revision = verify_policy_revision()
    try:
        settings = Settings.from_env(values)
        # Validate revocation data with the shared standard-library parser;
        # the deployment helper must remain usable before PyJWT is installed.
        parse_subject_cutoffs_json(values.get("PACA_SUBJECT_CUTOFFS_JSON", "[]"))
    except (ConfigurationError, ValueError) as exc:
        raise DeployError(f"Deployment configuration is invalid: {exc}") from exc
    if not (settings.enforce_ai_application_registry and settings.enforce_enterprise_policy):
        raise DeployError(
            "Bundled Compose requires PACA_ENFORCE_AI_APPLICATION_REGISTRY=true "
            "and PACA_ENFORCE_ENTERPRISE_POLICY=true. Review the migration guide before upgrading."
        )
    if settings.expected_policy_revision != revision:
        raise DeployError(
            "PACA_EXPECTED_POLICY_REVISION does not match the verified "
            "OPA authorization policy revision."
        )


def compose(*arguments: str) -> None:
    command = [
        "docker", "compose", "--env-file", str(ENV_FILE), "-f", str(COMPOSE_FILE),
        *arguments,
    ]
    try:
        # Compose gives ambient shell variables precedence over --env-file.
        # The helper validates the .env file, so use that same source at launch.
        environment = {key: value for key, value in os.environ.items()
                       if not key.startswith("PACA_") and key != "POSTGRES_PASSWORD"}
        result = subprocess.run(command, cwd=SERVICE_DIR, check=False, env=environment)
    except FileNotFoundError as exc:
        raise DeployError("Install Docker Engine/Desktop with Docker Compose v2 first.") from exc
    if result.returncode:
        raise DeployError(f"Docker Compose failed with exit code {result.returncode}.")


def check_ready() -> bool:
    try:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
        with opener.open("http://127.0.0.1:8000/readyz/enforcement", timeout=5) as response:
            if response.status != 200:
                return False
            payload = json.loads(response.read(16_384))
            return isinstance(payload, dict) and payload.get("status") == "ready"
    except (urllib.error.URLError, TimeoutError, OSError, ValueError):
        return False


def _verify_api_request(
    opener: Any,
    base_url: str,
    method: str,
    path: str,
    token: str,
    payload: dict[str, Any] | None = None,
    idempotency_key: str | None = None,
) -> tuple[int, dict[str, Any]]:
    headers = {"Accept": "application/json", "Authorization": f"Bearer {token}"}
    data = None
    if payload is not None:
        data = json.dumps(payload, separators=(",", ":"), allow_nan=False).encode("utf-8")
        headers["Content-Type"] = "application/json"
    if idempotency_key:
        headers["Idempotency-Key"] = idempotency_key
    request = urllib.request.Request(
        base_url + path, data=data, headers=headers, method=method
    )
    try:
        with opener.open(request, timeout=10) as response:
            status = response.status
            body = response.read(16_385)
    except urllib.error.HTTPError as exc:
        status = exc.code
        body = exc.read(16_385)
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise DeployError(f"Deployment verification could not reach the API ({method} {path}).") from exc
    if len(body) > 16_384:
        raise DeployError(f"Deployment verification received an oversized response ({method} {path}).")
    if not body:
        return status, {}
    try:
        document = json.loads(body)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise DeployError(f"Deployment verification received invalid JSON ({method} {path}).") from exc
    if not isinstance(document, dict):
        raise DeployError(f"Deployment verification received an unexpected response ({method} {path}).")
    return status, document


def _expect_status(
    actual: tuple[int, dict[str, Any]],
    expected: int,
    method: str,
    path: str,
) -> dict[str, Any]:
    status, body = actual
    if status != expected:
        detail = body.get("detail")
        code = detail.get("code") if isinstance(detail, dict) else None
        suffix = f"; API code: {code}" if isinstance(code, str) and len(code) <= 128 else ""
        raise DeployError(
            f"Deployment verification expected HTTP {expected} for {method} {path}, "
            f"received HTTP {status}{suffix}."
        )
    return body


def _unverified_smoke_token_claims(token: str, variable: str) -> dict[str, Any]:
    """Decode claims for smoke-scenario checks; the API remains the signature authority."""
    if len(token) > 16_384 or any(character.isspace() for character in token):
        raise DeployError(f"{variable} is not a valid bearer-token value.")
    parts = token.split(".")
    if len(parts) != 3 or not parts[1]:
        raise DeployError(f"{variable} must be a compact JWT access token.")
    try:
        payload = base64.b64decode(
            parts[1] + "=" * (-len(parts[1]) % 4), altchars=b"-_", validate=True
        )
        claims = json.loads(payload)
    except (binascii.Error, UnicodeDecodeError, ValueError) as exc:
        raise DeployError(f"{variable} has an invalid JWT claims payload.") from exc
    if not isinstance(claims, dict):
        raise DeployError(f"{variable} must contain a JSON-object claims payload.")
    return claims


def _smoke_claim_set(claims: dict[str, Any], variable: str) -> tuple[str, str, set[str], set[str]]:
    subject = claims.get("sub")
    tenant_id = claims.get("tenant_id")
    if not isinstance(subject, str) or not subject.strip():
        raise DeployError(f"{variable} must contain a non-empty sub claim.")
    if not isinstance(tenant_id, str) or not tenant_id.strip():
        raise DeployError(f"{variable} must contain a non-empty tenant_id claim.")

    roles = claims.get("roles", [])
    if not isinstance(roles, list) or any(
        not isinstance(item, str) or not item.strip() or len(item) > 128 for item in roles
    ):
        raise DeployError(f"{variable} must contain a valid roles claim.")
    raw_scopes = claims.get("scopes")
    if raw_scopes is None:
        raw_scopes = claims.get("scope", "")
    if isinstance(raw_scopes, str):
        scopes = set(raw_scopes.split())
    elif isinstance(raw_scopes, list) and all(
        isinstance(item, str) and item.strip() and len(item) <= 128 for item in raw_scopes
    ):
        scopes = set(raw_scopes)
    else:
        raise DeployError(f"{variable} must contain a valid scopes or scope claim.")
    return subject, tenant_id, set(roles), scopes


def _require_detail_code(body: dict[str, Any], expected: str, context: str) -> None:
    detail = body.get("detail")
    actual = detail.get("code") if isinstance(detail, dict) else None
    if actual != expected:
        raise DeployError(
            f"Deployment verification expected API code {expected} for {context}; "
            f"received {actual if isinstance(actual, str) else 'no code'}."
        )


def verify_live_deployment(environment: dict[str, str] | None = None, *, enterprise: bool = False) -> None:
    values = os.environ if environment is None else environment
    required = (
        "PACA_VERIFY_OWNER_TOKEN",
        "PACA_VERIFY_SAME_TENANT_NONOWNER_TOKEN",
        "PACA_VERIFY_OTHER_TENANT_TOKEN",
        "PACA_VERIFY_RESOURCE_ID",
    )
    missing = [key for key in required if not values.get(key)]
    if missing:
        raise DeployError(
            "Set the three PACA_VERIFY_* access-token variables and PACA_VERIFY_RESOURCE_ID; "
            "tokens are read only from the environment, never command-line arguments."
        )
    token_claims = {
        key: _smoke_claim_set(_unverified_smoke_token_claims(values[key], key), key)
        for key in required[:3]
    }
    owner_sub, owner_tenant, owner_roles, owner_scopes = token_claims["PACA_VERIFY_OWNER_TOKEN"]
    nonowner_sub, nonowner_tenant, nonowner_roles, nonowner_scopes = token_claims[
        "PACA_VERIFY_SAME_TENANT_NONOWNER_TOKEN"
    ]
    _other_sub, other_tenant, other_roles, other_scopes = token_claims[
        "PACA_VERIFY_OTHER_TENANT_TOKEN"
    ]
    for key, roles, scopes in (
        ("PACA_VERIFY_OWNER_TOKEN", owner_roles, owner_scopes),
        ("PACA_VERIFY_SAME_TENANT_NONOWNER_TOKEN", nonowner_roles, nonowner_scopes),
        ("PACA_VERIFY_OTHER_TENANT_TOKEN", other_roles, other_scopes),
    ):
        if "admin" in roles:
            raise DeployError(f"{key} must not carry the privileged admin role for this smoke test.")
        if "file:read" not in scopes:
            raise DeployError(f"{key} must carry the file:read scope for this smoke test.")
    if nonowner_tenant != owner_tenant:
        raise DeployError("The same-tenant non-owner token must have the owner's tenant_id.")
    if nonowner_sub == owner_sub:
        raise DeployError("The same-tenant non-owner token must have a different sub claim.")
    if other_tenant == owner_tenant:
        raise DeployError("The cross-tenant token must have a different tenant_id.")

    resource_id = values["PACA_VERIFY_RESOURCE_ID"]
    if (
        not resource_id.strip()
        or len(resource_id) > 256
        or any(ord(character) < 32 or character == "\x00" for character in resource_id)
    ):
        raise DeployError("PACA_VERIFY_RESOURCE_ID must be a non-empty safe resource identifier.")

    api_url = values.get("PACA_VERIFY_API_URL", "http://127.0.0.1:8000").rstrip("/")
    parts = urlsplit(api_url)
    if (
        parts.scheme not in {"http", "https"}
        or not parts.hostname
        or parts.username
        or parts.password
        or parts.path not in {"", "/"}
        or parts.query
        or parts.fragment
    ):
        raise DeployError("PACA_VERIFY_API_URL must be an origin-only HTTP(S) URL.")
    try:
        loopback = ipaddress.ip_address(parts.hostname).is_loopback or parts.hostname == "localhost"
    except ValueError:
        loopback = parts.hostname == "localhost"
    if parts.scheme == "http" and not loopback:
        raise DeployError("Use HTTPS for a non-loopback PACA_VERIFY_API_URL.")

    expected_revision = values.get("PACA_VERIFY_EXPECTED_POLICY_REVISION")
    if not expected_revision and ENV_FILE.is_file():
        try:
            expected_revision = read_env().get("PACA_EXPECTED_POLICY_REVISION")
        except OSError as exc:
            raise DeployError(f"Could not read deployment .env: {exc}") from exc
    base_url = api_url
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())

    authorize_path = "/v1/authorizations"
    owner_token = values["PACA_VERIFY_OWNER_TOKEN"]
    same_tenant_token = values["PACA_VERIFY_SAME_TENANT_NONOWNER_TOKEN"]
    other_tenant_token = values["PACA_VERIFY_OTHER_TENANT_TOKEN"]
    operation = {"action": "file.read", "resource_id": resource_id, "arguments": {}}

    if enterprise:
        digest = values.get("PACA_VERIFY_ENTERPRISE_POLICY_DIGEST", "")
        if not re.fullmatch(r"[0-9a-f]{64}", digest):
            raise DeployError("Set PACA_VERIFY_ENTERPRISE_POLICY_DIGEST to the reviewed policy definition digest.")
        if not expected_revision:
            raise DeployError("Enterprise verification requires an expected OPA policy revision.")
        for token_name, denial_code in (
            ("PACA_VERIFY_UNAPPROVED_WORKLOAD_TOKEN", "workload_not_approved"),
            ("PACA_VERIFY_UNASSIGNED_POLICY_TOKEN", "enterprise_policy_not_assigned"),
        ):
            negative_token = values.get(token_name, "")
            claims = _unverified_smoke_token_claims(negative_token, token_name)
            _, tenant, roles, scopes = _smoke_claim_set(claims, token_name)
            if tenant != owner_tenant or "admin" in roles or "file:read" not in scopes:
                raise DeployError(f"{token_name} requires a same-tenant non-admin identity with file:read scope.")
            denial = _expect_status(
                _verify_api_request(opener, base_url, "POST", authorize_path, negative_token, operation),
                403, "POST", authorize_path,
            )
            _require_detail_code(denial, denial_code, token_name)

    authorized = _expect_status(
        _verify_api_request(opener, base_url, "POST", authorize_path, owner_token, operation),
        201,
        "POST",
        authorize_path,
    )
    permit_id = authorized.get("permit_id")
    try:
        uuid.UUID(str(permit_id))
    except (ValueError, TypeError, AttributeError) as exc:
        raise DeployError("Deployment verification received an invalid permit identifier.") from exc
    policy_revision = authorized.get("policy_revision")
    if not isinstance(policy_revision, str) or not policy_revision:
        raise DeployError("Authorization response did not include a policy revision.")
    if expected_revision and policy_revision != expected_revision:
        raise DeployError("Live authorization policy revision does not match the deployment configuration.")

    if enterprise:
        policy = authorized.get("enterprise_policy")
        if not isinstance(policy, dict) or policy.get("definition_digest") != digest:
            raise DeployError("Authorization did not bind the reviewed enterprise policy definition.")

    idempotency_key = "paca-smoke-" + secrets.token_hex(16)
    execute_path = "/v1/executions"
    execution = _expect_status(
        _verify_api_request(
            opener,
            base_url,
            "POST",
            execute_path,
            owner_token,
            {**operation, "permit_id": permit_id},
            idempotency_key,
        ),
        200,
        "POST",
        execute_path,
    )
    result = execution.get("result")
    execution_id = execution.get("execution_id")
    if execution.get("status") != "succeeded" or not isinstance(result, dict):
        raise DeployError("The permitted file.read operation did not complete successfully.")
    if not isinstance(result.get("content"), str):
        raise DeployError("The permitted file.read adapter did not return file content.")
    try:
        uuid.UUID(str(execution_id))
    except (ValueError, TypeError, AttributeError) as exc:
        raise DeployError("Execution response did not include a valid execution identifier.") from exc

    status_path = "/v1/executions/" + str(execution_id)
    owner_status = _expect_status(
        _verify_api_request(opener, base_url, "GET", status_path, owner_token),
        200,
        "GET",
        status_path,
    )
    if owner_status.get("status") != "succeeded":
        raise DeployError("The owner could not retrieve the completed execution status.")

    same_tenant_denial = _expect_status(
        _verify_api_request(
            opener, base_url, "POST", authorize_path, same_tenant_token, operation
        ),
        403,
        "POST",
        authorize_path,
    )
    _require_detail_code(same_tenant_denial, "authorization_denied", "same-tenant non-owner")
    cross_tenant_resource = _expect_status(
        _verify_api_request(
            opener, base_url, "POST", authorize_path, other_tenant_token, operation
        ),
        404,
        "POST",
        authorize_path,
    )
    _require_detail_code(cross_tenant_resource, "resource_not_found", "cross-tenant resource lookup")
    cross_tenant_execution = _expect_status(
        _verify_api_request(opener, base_url, "GET", status_path, other_tenant_token),
        404,
        "GET",
        status_path,
    )
    _require_detail_code(cross_tenant_execution, "execution_not_found", "cross-tenant execution lookup")
    if enterprise:
        print("Verified workload and missing-policy denials and the reviewed enterprise policy definition.")
    print(
        "End-to-end deployment verification passed: non-admin owner read/execution, "
        "same-tenant non-owner authorization denial, and cross-tenant resource/status isolation."
    )


def check() -> None:
    if not ENV_FILE.is_file():
        raise DeployError("No .env found. Run: python paca_deploy.py init")
    try:
        values = read_env()
    except OSError as exc:
        raise DeployError(f"Could not read .env: {exc}") from exc
    validate_configuration(values)
    if os.name == "posix" and stat.S_IMODE(ENV_FILE.stat().st_mode) & 0o077:
        raise DeployError("Restrict .env permissions with: chmod 600 .env")
    compose("config", "--quiet")
    print("Configuration valid; no services were started.")


def init(args: argparse.Namespace) -> None:
    if ENV_FILE.exists():
        raise DeployError(".env already exists; refusing to overwrite it.")
    discovery_url = args.discovery_url
    audience = args.audience
    if not discovery_url and sys.stdin.isatty():
        discovery_url = input("HTTPS OIDC discovery URL: ").strip()
    if not audience and sys.stdin.isatty():
        audience = input("API audience [paca-api]: ").strip() or "paca-api"
    if not discovery_url or not audience:
        raise DeployError("Provide --discovery-url and --audience, or run init interactively.")
    write_env(make_environment(oidc_metadata(discovery_url), audience))
    print("Created .env with separate random secrets and your provider's OIDC metadata.")
    print("Next: python paca_deploy.py check")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="PACA++ production-service setup and operations.")
    commands = parser.add_subparsers(dest="command", required=True)
    init_parser = commands.add_parser("init", help="Create .env from HTTPS OIDC metadata.")
    init_parser.add_argument("--discovery-url")
    init_parser.add_argument("--audience")
    for name in ("check", "up", "status", "logs", "down"):
        commands.add_parser(name)
    commands.add_parser(
        "policy-check",
        help="Verify the content-addressed OPA authorization policy without Docker or .env.",
    )
    verify_parser = commands.add_parser(
        "verify",
        help="Verify a live deployment using three pre-obtained test access tokens and a provisioned file.",
    )

    verify_parser.add_argument(
        "--enterprise", action="store_true",
        help="Also verify unapproved-workload denial and the reviewed enterprise policy digest.",
    )
    args = parser.parse_args(argv)
    try:
        if args.command == "init":
            init(args)
        elif args.command == "policy-check":
            policy_check()
        elif args.command == "check":
            check()
        elif args.command == "up":
            check()
            compose("up", "--build", "--detach", "--wait")
            if not check_ready():
                raise DeployError("API did not pass /readyz/enforcement; inspect: python paca_deploy.py logs")
            print("PACA++ is ready at http://127.0.0.1:8000 (loopback only).")
        elif args.command == "status":
            compose("ps")
            print("Enterprise enforcement readiness: " + ("ready" if check_ready() else "not ready"))
        elif args.command == "logs":
            compose("logs", "--tail", "100", "--follow")
        elif args.command == "down":
            compose("down")
            print("Services stopped; named database and file volumes were preserved.")
        elif args.command == "verify":
            verify_live_deployment(enterprise=args.enterprise)
        return 0
    except DeployError as exc:
        print(f"Deployment error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
