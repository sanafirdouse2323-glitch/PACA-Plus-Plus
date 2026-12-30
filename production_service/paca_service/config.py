from __future__ import annotations

import hmac
import json
import os
import re
import ssl
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import parse_qs, unquote, urlsplit

from .opa_tls import client_tls_context


class ConfigurationError(RuntimeError):
    """Raised when security-critical configuration is missing or invalid."""

def validate_dpop_public_origin(value: str) -> str:
    """Pin the externally visible origin; never trust forwarded host headers."""
    try:
        if not isinstance(value, str) or not value or any(
            ord(ch) <= 32 or ord(ch) >= 127 for ch in value
        ) or "\\" in value or "%" in value or "?" in value or "#" in value:
            raise ValueError
        parts = urlsplit(value)
        host = parts.hostname
        if (not host or parts.username is not None or parts.password is not None
                or parts.path not in ("", "/") or host.endswith(".")
                or (parts.scheme != "https" and not (
                    parts.scheme == "http" and host in {"localhost", "127.0.0.1", "::1"}
                ))):
            raise ValueError
        _ = parts.port
        return parts.scheme + "://" + parts.netloc
    except (TypeError, ValueError):
        raise ConfigurationError("PACA_DPOP_PUBLIC_ORIGIN must be a trusted HTTPS origin (HTTP loopback only).") from None


def parse_subject_cutoffs_json(subject_cutoffs_json: str) -> dict[tuple[str, str], int | None]:
    """Parse bounded operator-managed subject revocations without third-party imports."""
    cutoffs: dict[tuple[str, str], int | None] = {}
    try:
        entries = json.loads(subject_cutoffs_json)
    except (TypeError, ValueError, RecursionError):
        raise ValueError("invalid_subject_cutoffs") from None
    if not isinstance(entries, list) or len(entries) > 10000:
        raise ValueError("invalid_subject_cutoffs")
    for entry in entries:
        if not isinstance(entry, list) or len(entry) != 3:
            raise ValueError("invalid_subject_cutoffs")
        tenant, subject, cutoff = entry
        if (
            not all(isinstance(x, str) and x and x == x.strip() for x in (tenant, subject))
            or (cutoff is not None and (type(cutoff) is not int or cutoff < 0))
            or (tenant, subject) in cutoffs
        ):
            raise ValueError("invalid_subject_cutoffs")
        cutoffs[tenant, subject] = cutoff
    return cutoffs




def parse_reviewed_client_bindings(raw: str) -> dict[str, tuple[str, str, str]]:
    """One non-secret deployment contract shared with the Auth0 Action renderer."""
    def unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        value: dict[str, Any] = {}
        for key, item in pairs:
            if key in value:
                raise ValueError("duplicate_binding_field")
            value[key] = item
        return value

    def valid_id(value: Any, maximum: int) -> bool:
        return (
            isinstance(value, str) and 1 <= len(value) <= maximum
            and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:-]*", value) is not None
        )

    try:
        if not isinstance(raw, str) or len(raw) > 100_000:
            raise ValueError
        entries = json.loads(raw, object_pairs_hook=unique_object)
        if not isinstance(entries, list) or len(entries) > 100:
            raise ValueError
        result: dict[str, tuple[str, str, str]] = {}
        workloads: set[tuple[str, str]] = set()
        limits = {"client_id": 256, "tenant_id": 64, "workload_id": 256, "department_id": 128}
        for entry in entries:
            if (
                not isinstance(entry, dict) or set(entry) != set(limits)
                or any(not valid_id(entry[name], limit) for name, limit in limits.items())
            ):
                raise ValueError
            client = entry["client_id"]
            tenant, workload, department = (
                entry["tenant_id"], entry["workload_id"], entry["department_id"],
            )
            if client in result or (tenant, workload) in workloads:
                raise ValueError
            result[client] = (tenant, workload, department)
            workloads.add((tenant, workload))
        return result
    except (TypeError, ValueError, RecursionError):
        raise ValueError("invalid_reviewed_client_bindings") from None


_LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})

# Railway private OPA is reachable only inside this project environment over WireGuard.
_PRIVATE_OPA_HOSTS = frozenset({"opa", "opa.railway.internal"})
_RAILWAY_PRIVATE_OPA_PORT = 8080


def is_trusted_private_opa_url(value: str) -> bool:
    """Return whether OPA is reached through an approved local/private network URL."""
    try:
        parts = urlsplit(value)
        host = (parts.hostname or "").lower().rstrip(".")
        if (
            not host
            or parts.username
            or parts.password
            or parts.query
            or parts.fragment
        ):
            return False
        if host in _LOOPBACK_HOSTS | {"opa"}:
            return True
        if parts.scheme != "http" or host != "opa.railway.internal":
            return False
        return parts.port == _RAILWAY_PRIVATE_OPA_PORT
    except ValueError:
        return False


def _required(env: dict[str, str], name: str) -> str:
    value = env.get(name, "").strip()
    if not value:
        raise ConfigurationError(f"Required setting {name} is missing.")
    return value


def _strict_bool(env: dict[str, str], name: str, default: bool = False) -> bool:
    raw = env.get(name)
    if raw is None:
        return default
    value = raw.strip().lower()
    if value == "true":
        return True
    if value == "false":
        return False
    raise ConfigurationError(f"{name} must be exactly 'true' or 'false'.")


def _positive_float(env: dict[str, str], name: str, default: str, maximum: float) -> float:
    try:
        value = float(env.get(name, default))
    except ValueError as exc:
        raise ConfigurationError(f"{name} must be numeric.") from exc
    if not (0 < value <= maximum):
        raise ConfigurationError(f"{name} must be greater than zero and at most {maximum}.")
    return value


def _positive_int(env: dict[str, str], name: str, default: str, maximum: int) -> int:
    raw = env.get(name, default)
    try:
        value = int(raw)
    except ValueError as exc:
        raise ConfigurationError(f"{name} must be an integer.") from exc
    if not (0 < value <= maximum):
        raise ConfigurationError(f"{name} must be greater than zero and at most {maximum}.")
    return value


def _validate_database_url(value: str) -> str:
    parts = urlsplit(value)
    if parts.scheme not in {"postgresql", "postgres"} or not parts.hostname:
        raise ConfigurationError("PACA_DATABASE_URL must be an absolute PostgreSQL URL.")
    host = parts.hostname.lower().rstrip(".")
    # The supplied Compose stack intentionally uses private Docker-network traffic.
    # Any other remote database must authenticate its TLS peer, not merely encrypt.
    if host not in _LOOPBACK_HOSTS | {"database"}:
        sslmodes = parse_qs(parts.query, keep_blank_values=True).get("sslmode", [])
        if sslmodes != ["verify-full"]:
            raise ConfigurationError(
                "Remote PACA_DATABASE_URL must set sslmode=verify-full."
            )
    return value


def _validate_service_url(
    name: str,
    value: str,
    allow_http: bool,
    http_host_allowlist: frozenset[str] = frozenset(),
) -> str:
    parts = urlsplit(value)
    allowed_schemes = {"https", "http"} if allow_http else {"https"}
    if parts.scheme not in allowed_schemes or not parts.hostname:
        raise ConfigurationError(
            f"{name} must be an absolute {'HTTP(S)' if allow_http else 'HTTPS'} URL."
        )
    if parts.username or parts.password or parts.query or parts.fragment:
        raise ConfigurationError(f"{name} must not contain credentials, query parameters, or fragments.")
    if parts.scheme == "http":
        host = parts.hostname.lower().rstrip(".")
        if host not in _LOOPBACK_HOSTS | http_host_allowlist:
            raise ConfigurationError(f"{name} must use HTTPS for non-local hosts.")
    return value.rstrip("/")



def _oauth_client_configuration(
    env: dict[str, str],
    prefix: str,
    *,
    static_token: str | None,
) -> tuple[str | None, str | None, str | None, str | None, str | None, str | None]:
    token_url_name = f"{prefix}_OAUTH_TOKEN_URL"
    client_id_name = f"{prefix}_OAUTH_CLIENT_ID"
    client_secret_name = f"{prefix}_OAUTH_CLIENT_SECRET"
    scope_name = f"{prefix}_OAUTH_SCOPE"
    resource_name = f"{prefix}_OAUTH_RESOURCE"
    audience_name = f"{prefix}_OAUTH_AUDIENCE"
    raw_url = env.get(token_url_name, "").strip()
    raw_client_id = env.get(client_id_name, "")
    raw_client_secret = env.get(client_secret_name, "")
    raw_scope = env.get(scope_name, "")
    raw_resource = env.get(resource_name, "").strip()
    raw_audience = env.get(audience_name, "").strip()
    configured = any((raw_url, raw_client_id, raw_client_secret, raw_scope, raw_resource, raw_audience))
    if not configured:
        return None, None, None, None, None, None
    if static_token:
        raise ConfigurationError(
            f"{prefix}_BEARER_TOKEN and {prefix}_OAUTH_* settings are mutually exclusive."
        )
    if not raw_url or not raw_client_id or not raw_client_secret:
        raise ConfigurationError(
            f"{token_url_name}, {client_id_name}, and {client_secret_name} must be configured together."
        )
    token_url = _validate_service_url(
        token_url_name, raw_url, allow_http=True
    )
    if (
        raw_client_id.strip() != raw_client_id
        or any(ch.isspace() for ch in raw_client_id)
        or any(ch in raw_client_id for ch in "\r\n")
    ):
        raise ConfigurationError(f"{client_id_name} must be a non-whitespace identifier.")
    if any(ch in raw_client_secret for ch in "\r\n"):
        raise ConfigurationError(f"{client_secret_name} must not contain CR or LF.")
    if raw_scope and (
        raw_scope.strip() != raw_scope
        or any(ch in raw_scope for ch in "\r\n\t")
        or len(raw_scope) > 1024
    ):
        raise ConfigurationError(f"{scope_name} is invalid.")
    if raw_resource and raw_audience:
        raise ConfigurationError(
            f"Configure exactly one of {resource_name} or {audience_name}, not both."
        )
    resource = None
    if raw_resource:
        resource_parts = urlsplit(raw_resource)
        if (
            any(ch.isspace() for ch in raw_resource)
            or resource_parts.scheme != "https"
            or not resource_parts.hostname
            or resource_parts.query
            or resource_parts.fragment
            or resource_parts.username
            or resource_parts.password
        ):
            raise ConfigurationError(
                f"{resource_name} must be an absolute HTTPS resource URI without credentials, query or fragment."
            )
        resource = raw_resource
    audience = None
    if raw_audience:
        audience_parts = urlsplit(raw_audience)
        if (
            any(ch.isspace() for ch in raw_audience)
            or audience_parts.scheme != "https"
            or not audience_parts.hostname
            or audience_parts.query
            or audience_parts.fragment
            or audience_parts.username
            or audience_parts.password
        ):
            raise ConfigurationError(
                f"{audience_name} must be an absolute HTTPS audience URI without credentials, query or fragment."
            )
        audience = raw_audience
    return token_url, raw_client_id, raw_client_secret, raw_scope or None, resource, audience


@dataclass(frozen=True)
class Settings:
    database_url: str = field(repr=False)
    tenant_context_hmac_key: bytes = field(repr=False)
    tenant_context_key_id: str
    opa_url: str
    opa_decision_path: str
    opa_timeout_seconds: float
    expected_policy_revision: str
    jwt_issuer: str
    jwt_audience: str
    jwt_jwks_url: str
    jwt_timeout_seconds: float
    permit_ttl_seconds: int
    execution_timeout_seconds: float
    api_base_url: str | None
    api_routes: dict[str, dict[str, Any]]
    api_bearer_token: str | None = field(repr=False)
    file_root: str | None
    api_effect_key: bytes | None = field(default=None, repr=False)
    api_tls_ca_file: str | None = None
    database_sslrootcert_pem: str = field(default="", repr=False)
    opa_tls_ca_pem: str | None = field(default=None, repr=False)
    opa_tls_client_cert_pem_b64: str | None = field(default=None, repr=False)
    opa_tls_client_key_pem_b64: str | None = field(default=None, repr=False)
    jwt_token_profile: str = "oidc"
    jwt_token_use_claim: str = "token_use"
    jwt_expected_token_use: str = "access"
    jwt_claim_namespace: str | None = None
    reviewed_client_bindings: str = field(default="[]", repr=False)
    opa_bearer_token: str | None = field(default=None, repr=False)
    opa_oauth_token_url: str | None = None
    opa_oauth_client_id: str | None = None
    opa_oauth_client_secret: str | None = field(default=None, repr=False)
    opa_oauth_scope: str | None = None
    opa_oauth_resource: str | None = None
    opa_oauth_audience: str | None = None
    api_oauth_token_url: str | None = None
    api_oauth_client_id: str | None = None
    api_oauth_client_secret: str | None = field(default=None, repr=False)
    api_oauth_scope: str | None = None
    api_oauth_resource: str | None = None
    api_oauth_audience: str | None = None
    demo_console_enabled: bool = False
    security_analyst_api_url: str | None = None
    security_analyst_model: str | None = None
    security_analyst_api_key: str | None = field(default=None, repr=False)
    security_analyst_timeout_seconds: float = 8.0
    evidence_encryption_key: bytes | None = field(default=None, repr=False)
    evidence_encryption_key_id: str = "v1"

    enforce_ai_application_registry: bool = False
    enforce_enterprise_policy: bool = False
    dpop_public_origin: str | None = None
    dpop_required_for_effects: bool = False
    admission_execution_limit: int = 24
    admission_control_limit: int = 8
    admission_tenant_limit: int = 8
    distributed_tenant_execution_limit: int = 8
    distributed_tenant_permit_rate: int = 120
    reporting_pool_size: int = 2
    metrics_enabled: bool = False
    metrics_bearer_token: str | None = field(default=None, repr=False)

    @classmethod
    def from_env(cls, environ: dict[str, str] | None = None) -> Settings:
        env = dict(os.environ if environ is None else environ)
        demo_console_enabled = _strict_bool(env, "PACA_DEMO_CONSOLE_ENABLED", False)
        dpop_origin = env.get("PACA_DPOP_PUBLIC_ORIGIN") or None
        if dpop_origin is not None:
            dpop_origin = validate_dpop_public_origin(dpop_origin)
        dpop_required = _strict_bool(env, "PACA_DPOP_REQUIRED_FOR_EFFECTS", False)
        if dpop_required and dpop_origin is None:
            raise ConfigurationError("Required DPoP needs PACA_DPOP_PUBLIC_ORIGIN.")
        execution_limit = _positive_int(env, "PACA_ADMISSION_EXECUTION_LIMIT", "24", 256)
        control_limit = _positive_int(env, "PACA_ADMISSION_CONTROL_LIMIT", "8", 256)
        tenant_limit = _positive_int(env, "PACA_ADMISSION_TENANT_LIMIT", str(min(8, execution_limit)), execution_limit)
        distributed_execution_limit = _positive_int(env, "PACA_DISTRIBUTED_TENANT_EXECUTION_LIMIT", "8", 10000)
        distributed_permit_rate = _positive_int(env, "PACA_DISTRIBUTED_TENANT_PERMIT_RATE", "120", 100000)
        reporting_pool_size = _positive_int(env, "PACA_REPORTING_POOL_SIZE", "2", 8)
        metrics_enabled = _strict_bool(env, "PACA_METRICS_ENABLED", False)
        raw_metrics_token = env.get("PACA_METRICS_BEARER_TOKEN", "")
        metrics_token = raw_metrics_token or None
        if metrics_token is not None and (
            metrics_token.strip() != metrics_token
            or any(ch.isspace() for ch in metrics_token)
        ):
            raise ConfigurationError("PACA_METRICS_BEARER_TOKEN must not contain whitespace.")
        if metrics_enabled and (metrics_token is None or len(metrics_token) < 32):
            raise ConfigurationError(
                "PACA_METRICS_ENABLED=true requires a distinct bearer token of at least 32 characters."
            )
        database_url = _validate_database_url(_required(env, "PACA_DATABASE_URL"))
        enforce_ai_application_registry = _strict_bool(
            env, "PACA_ENFORCE_AI_APPLICATION_REGISTRY", default=False
        )
        enforce_enterprise_policy = _strict_bool(
            env, "PACA_ENFORCE_ENTERPRISE_POLICY", default=False
        )
        if enforce_enterprise_policy and not enforce_ai_application_registry:
            raise ConfigurationError(
                "PACA_ENFORCE_ENTERPRISE_POLICY=true requires "
                "PACA_ENFORCE_AI_APPLICATION_REGISTRY=true."
            )
        database_sslrootcert_pem = env.get("PACA_DATABASE_SSLROOTCERT_PEM", "").strip()
        if database_sslrootcert_pem:
            if (
                not database_sslrootcert_pem.startswith("-----BEGIN CERTIFICATE-----")
                or not database_sslrootcert_pem.endswith("-----END CERTIFICATE-----")
                or database_sslrootcert_pem.count("-----BEGIN CERTIFICATE-----") != 1
                or database_sslrootcert_pem.count("-----END CERTIFICATE-----") != 1
                or "PRIVATE KEY" in database_sslrootcert_pem
            ):
                raise ConfigurationError(
                    "PACA_DATABASE_SSLROOTCERT_PEM must contain exactly one public PEM certificate."
                )
            try:
                ssl.PEM_cert_to_DER_cert(database_sslrootcert_pem)
            except (ValueError, UnicodeEncodeError) as exc:
                raise ConfigurationError(
                    "PACA_DATABASE_SSLROOTCERT_PEM must contain valid PEM/base64 encoding."
                ) from exc
        raw_context_key = _required(env, "PACA_TENANT_CONTEXT_HMAC_KEY")
        if not re.fullmatch(r"[0-9a-fA-F]{64}", raw_context_key):
            raise ConfigurationError(
                "PACA_TENANT_CONTEXT_HMAC_KEY must be exactly 64 hexadecimal characters (32 bytes)."
            )
        context_key_id = env.get("PACA_TENANT_CONTEXT_KEY_ID", "v1").strip()
        if not re.fullmatch(r"[A-Za-z0-9._-]{1,32}", context_key_id):
            raise ConfigurationError(
                "PACA_TENANT_CONTEXT_KEY_ID must be 1-32 safe identifier characters."
            )

        opa_url = _validate_service_url(
            "PACA_OPA_URL",
            _required(env, "PACA_OPA_URL"),
            allow_http=True,
            http_host_allowlist=_PRIVATE_OPA_HOSTS,
        )
        decision_path = env.get("PACA_OPA_DECISION_PATH", "/v1/data/paca/authz/decision")
        if not decision_path.startswith("/v1/data/") or "?" in decision_path or "#" in decision_path:
            raise ConfigurationError("PACA_OPA_DECISION_PATH must be a fixed OPA Data API path.")
        raw_opa_bearer_token = env.get("PACA_OPA_BEARER_TOKEN", "")
        opa_bearer_token = raw_opa_bearer_token or None
        if opa_bearer_token and (
            opa_bearer_token.strip() != opa_bearer_token
            or any(ch.isspace() for ch in opa_bearer_token)
        ):
            raise ConfigurationError("PACA_OPA_BEARER_TOKEN must be a non-whitespace token.")
        (
            opa_oauth_token_url,
            opa_oauth_client_id,
            opa_oauth_client_secret,
            opa_oauth_scope,
            opa_oauth_resource,
            opa_oauth_audience,
        ) = _oauth_client_configuration(
            env, "PACA_OPA", static_token=opa_bearer_token
        )
        opa_tls_ca_pem = env.get("PACA_OPA_TLS_CA_PEM", "").strip() or None
        if opa_tls_ca_pem:
            if (
                "-----BEGIN CERTIFICATE-----" not in opa_tls_ca_pem
                or "PRIVATE KEY" in opa_tls_ca_pem
            ):
                raise ConfigurationError(
                    "PACA_OPA_TLS_CA_PEM must contain CA certificates only, not a private key."
                )
            if urlsplit(opa_url).scheme != "https":
                raise ConfigurationError("PACA_OPA_TLS_CA_PEM requires an HTTPS OPA URL.")
            try:
                ca_context = ssl.create_default_context()
                ca_context.load_verify_locations(cadata=opa_tls_ca_pem)
            except (ssl.SSLError, ValueError, TypeError) as exc:
                raise ConfigurationError(
                    "PACA_OPA_TLS_CA_PEM must contain valid PEM-encoded CA certificates."
                ) from exc
        opa_tls_client_cert = env.get("PACA_OPA_TLS_CLIENT_CERT_PEM_B64", "") or None
        opa_tls_client_key = env.get("PACA_OPA_TLS_CLIENT_KEY_PEM_B64", "") or None
        opa_mtls = opa_tls_client_cert is not None or opa_tls_client_key is not None
        if opa_mtls:
            if not (opa_tls_client_cert and opa_tls_client_key and opa_tls_ca_pem):
                raise ConfigurationError("OPA mTLS requires the client certificate, key and dedicated server CA.")
            if opa_bearer_token or opa_oauth_token_url:
                raise ConfigurationError("OPA mTLS cannot be combined with bearer or OAuth credentials.")
            try:
                client_tls_context(opa_tls_ca_pem, opa_tls_client_cert, opa_tls_client_key)
            except ValueError:
                raise ConfigurationError("OPA mTLS certificate, key or CA is invalid.") from None
        opa_parts = urlsplit(opa_url)
        opa_host = (opa_parts.hostname or "").lower().rstrip(".")
        is_private_opa = is_trusted_private_opa_url(opa_url)
        try:
            opa_port = opa_parts.port
        except ValueError as exc:
            raise ConfigurationError("PACA_OPA_URL contains an invalid port.") from exc
        if opa_host == "opa.railway.internal" and opa_port != _RAILWAY_PRIVATE_OPA_PORT:
            raise ConfigurationError(
                "PACA_OPA_URL for opa.railway.internal must use port 8080."
            )
        if not is_private_opa and opa_oauth_token_url and not (opa_oauth_resource or opa_oauth_audience):
            raise ConfigurationError(
                "Remote OPA OAuth credentials require PACA_OPA_OAUTH_RESOURCE or PACA_OPA_OAUTH_AUDIENCE for audience restriction."
            )
        if (
            not is_private_opa
            and not opa_bearer_token
            and opa_oauth_token_url is None
            and not opa_mtls
        ):
            raise ConfigurationError(
                "Remote OPA requires PACA_OPA_BEARER_TOKEN or the PACA_OPA_OAUTH_* client-credentials settings, or mTLS."
            )

        issuer = _required(env, "PACA_JWT_ISSUER")
        issuer_parts = urlsplit(issuer)
        if (
            issuer_parts.scheme != "https"
            or not issuer_parts.hostname
            or issuer_parts.username
            or issuer_parts.password
            or issuer_parts.query
            or issuer_parts.fragment
        ):
            raise ConfigurationError("PACA_JWT_ISSUER must be an absolute HTTPS URL without credentials/query/fragment.")
        audience = _required(env, "PACA_JWT_AUDIENCE")
        token_profile = env.get("PACA_JWT_TOKEN_PROFILE", "oidc").strip().lower()
        if token_profile not in {"oidc", "rfc9068"}:
            raise ConfigurationError(
                "PACA_JWT_TOKEN_PROFILE must be either 'oidc' or 'rfc9068'."
            )
        token_use_claim = env.get("PACA_JWT_TOKEN_USE_CLAIM", "token_use").strip()
        expected_token_use = env.get("PACA_JWT_EXPECTED_TOKEN_USE", "access").strip()
        if (
            not token_use_claim
            or not token_use_claim.replace("_", "").isalnum()
            or not expected_token_use
        ):
            raise ConfigurationError(
                "PACA_JWT_TOKEN_USE_CLAIM and PACA_JWT_EXPECTED_TOKEN_USE must be non-empty safe values."
            )
        jwks_url = _validate_service_url(
            "PACA_JWT_JWKS_URL", _required(env, "PACA_JWT_JWKS_URL"), allow_http=False
        )
        claim_namespace = env.get("PACA_JWT_CLAIM_NAMESPACE", "").strip().rstrip("/") or None
        if claim_namespace:
            namespace_parts = urlsplit(claim_namespace)
            if (
                namespace_parts.scheme != "https"
                or not namespace_parts.hostname
                or namespace_parts.username
                or namespace_parts.password
                or namespace_parts.query
                or namespace_parts.fragment
            ):
                raise ConfigurationError(
                    "PACA_JWT_CLAIM_NAMESPACE must be an absolute HTTPS URL without credentials/query/fragment."
                )
        reviewed_client_bindings = env.get("PACA_REVIEWED_CLIENT_BINDINGS", "[]")
        try:
            bindings = parse_reviewed_client_bindings(reviewed_client_bindings)
        except ValueError:
            raise ConfigurationError("PACA_REVIEWED_CLIENT_BINDINGS is invalid.") from None
        if bindings and (
            not claim_namespace or not enforce_ai_application_registry
            or not enforce_enterprise_policy
        ):
            raise ConfigurationError(
                "PACA_REVIEWED_CLIENT_BINDINGS requires a claim namespace and enforced "
                "workload registry and enterprise policy."
            )
        expected_revision = _required(env, "PACA_EXPECTED_POLICY_REVISION")

        try:
            routes = json.loads(env.get("PACA_API_ROUTES_JSON", "{}"))
        except json.JSONDecodeError as exc:
            raise ConfigurationError("PACA_API_ROUTES_JSON must be valid JSON.") from exc
        if not isinstance(routes, dict) or any(
            not isinstance(action, str) or not isinstance(route, dict)
            for action, route in routes.items()
        ):
            raise ConfigurationError("PACA_API_ROUTES_JSON must map action names to route objects.")

        base = env.get("PACA_API_BASE_URL", "").strip() or None
        if routes and not base:
            raise ConfigurationError("PACA_API_BASE_URL is required when API routes are configured.")
        if base:
            base = _validate_service_url("PACA_API_BASE_URL", base, allow_http=True)
        api_tls_ca_file = env.get("PACA_API_TLS_CA_FILE", "").strip() or None
        if api_tls_ca_file is not None and (
            not base or not routes or urlsplit(base).scheme != "https"
            or not os.path.isabs(api_tls_ca_file) or "\x00" in api_tls_ca_file
        ):
            raise ConfigurationError(
                "PACA_API_TLS_CA_FILE requires HTTPS API routes and an absolute CA file path."
            )
        api_bearer_token = env.get("PACA_API_BEARER_TOKEN", "")
        if api_bearer_token and (
            api_bearer_token.strip() != api_bearer_token
            or any(ch.isspace() for ch in api_bearer_token)
        ):
            raise ConfigurationError("PACA_API_BEARER_TOKEN must be a non-whitespace token.")
        api_bearer_token = api_bearer_token or None
        (
            api_oauth_token_url,
            api_oauth_client_id,
            api_oauth_client_secret,
            api_oauth_scope,
            api_oauth_resource,
            api_oauth_audience,
        ) = _oauth_client_configuration(
            env, "PACA_API", static_token=api_bearer_token
        )
        if (api_oauth_token_url is not None) and not (base and routes):
            raise ConfigurationError(
                "PACA_API_OAUTH_* settings require PACA_API_BASE_URL and configured API routes."
            )
        if base and routes:
            api_host = urlsplit(base).hostname.lower().rstrip(".")
            if api_host not in _LOOPBACK_HOSTS and api_oauth_token_url and not (api_oauth_resource or api_oauth_audience):
                raise ConfigurationError(
                    "Remote downstream OAuth credentials require PACA_API_OAUTH_RESOURCE or PACA_API_OAUTH_AUDIENCE for audience restriction."
                )
            if (
                api_host not in _LOOPBACK_HOSTS
                and not api_bearer_token
                and api_oauth_token_url is None
            ):
                raise ConfigurationError(
                    "Remote downstream API routes require PACA_API_BEARER_TOKEN or PACA_API_OAUTH_* client-credentials settings."
                )

        # OPA and downstream APIs are separate service identities. Refuse
        # accidental credential reuse rather than relying only on documentation.
        opa_oauth_target = opa_oauth_audience or opa_oauth_resource
        api_oauth_target = api_oauth_audience or api_oauth_resource
        if opa_oauth_target and opa_oauth_target == audience:
            raise ConfigurationError(
                "Gateway and OPA OAuth audiences must be different."
            )
        if opa_oauth_target and api_oauth_target and hmac.compare_digest(
            opa_oauth_target.encode("utf-8"),
            api_oauth_target.encode("utf-8"),
        ):
            raise ConfigurationError(
                "OPA and downstream API OAuth audience/resource indicators must be different."
            )
        if opa_oauth_client_id and api_oauth_client_id:
            if opa_oauth_client_id == api_oauth_client_id:
                raise ConfigurationError(
                    "OPA and downstream API OAuth clients must use different client IDs."
                )
            if hmac.compare_digest(
                opa_oauth_client_secret.encode("utf-8"),
                api_oauth_client_secret.encode("utf-8"),
            ):
                raise ConfigurationError(
                    "OPA and downstream API OAuth clients must use different client secrets."
                )
        if opa_bearer_token and api_bearer_token and hmac.compare_digest(
            opa_bearer_token.encode("utf-8"),
            api_bearer_token.encode("utf-8"),
        ):
            raise ConfigurationError(
                "OPA and downstream API static bearer tokens must be different."
            )

        execution_timeout = _positive_float(env, "PACA_EXECUTION_TIMEOUT_SECONDS", "10", 120)
        analyst_url = env.get("PACA_SECURITY_ANALYST_API_URL", "").strip() or None
        analyst_model = env.get("PACA_SECURITY_ANALYST_MODEL", "").strip() or None
        analyst_key_raw = env.get("PACA_SECURITY_ANALYST_API_KEY", "")
        analyst_key = analyst_key_raw or None
        if (analyst_url is None) != (analyst_model is None):
            raise ConfigurationError(
                "PACA_SECURITY_ANALYST_API_URL and PACA_SECURITY_ANALYST_MODEL must be configured together."
            )
        if analyst_key and analyst_url is None:
            raise ConfigurationError(
                "PACA_SECURITY_ANALYST_API_KEY requires the AI analyst endpoint and model."
            )
        if analyst_key and (
            analyst_key.strip() != analyst_key or any(ch.isspace() for ch in analyst_key)
        ):
            raise ConfigurationError("PACA_SECURITY_ANALYST_API_KEY must be a non-whitespace token.")
        if analyst_url is not None:
            analyst_url = _validate_service_url(
                "PACA_SECURITY_ANALYST_API_URL", analyst_url, allow_http=True
            )
        if analyst_model and not re.fullmatch(
            r"[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}", analyst_model
        ):
            raise ConfigurationError("PACA_SECURITY_ANALYST_MODEL must be a safe identifier.")
        analyst_timeout = _positive_float(
            env, "PACA_SECURITY_ANALYST_TIMEOUT_SECONDS", "8", 30
        )
        raw_evidence_key = env.get("PACA_EVIDENCE_ENCRYPTION_KEY_HEX", "").strip()
        raw_effect_key = env.get("PACA_API_EFFECT_KEY_HEX", "").strip()
        if raw_effect_key and (not routes or not re.fullmatch(r"[0-9a-fA-F]{64}", raw_effect_key)):
            raise ConfigurationError("PACA_API_EFFECT_KEY_HEX requires API routes and 32 bytes of hexadecimal.")
        database_password = urlsplit(database_url).password
        decoded_database_password = unquote(database_password) if database_password else None
        if raw_effect_key:
            for value in (raw_context_key, raw_evidence_key, api_bearer_token, api_oauth_client_secret,
                          opa_bearer_token, opa_oauth_client_secret, analyst_key, decoded_database_password):
                if value and hmac.compare_digest(raw_effect_key.lower().encode("utf-8"), value.lower().encode("utf-8")):
                    raise ConfigurationError("PACA_API_EFFECT_KEY_HEX must not reuse another credential.")
        if metrics_token is not None:
            protected_credentials = {
                "PACA_TENANT_CONTEXT_HMAC_KEY": raw_context_key,
                "PACA_OPA_BEARER_TOKEN": opa_bearer_token,
                "PACA_OPA_OAUTH_CLIENT_SECRET": opa_oauth_client_secret,
                "PACA_API_BEARER_TOKEN": api_bearer_token,
                "PACA_API_OAUTH_CLIENT_SECRET": api_oauth_client_secret,
                "PACA_SECURITY_ANALYST_API_KEY": analyst_key,
                "PACA_DATABASE_URL password": decoded_database_password,
                "PACA_EVIDENCE_ENCRYPTION_KEY_HEX": raw_evidence_key.lower() or None,
                "PACA_API_EFFECT_KEY_HEX": raw_effect_key.lower() or None,
            }
            for protected_value in protected_credentials.values():
                if protected_value and hmac.compare_digest(
                    metrics_token.encode("utf-8"), protected_value.encode("utf-8")
                ):
                    raise ConfigurationError(
                        "PACA_METRICS_BEARER_TOKEN must not reuse another PACA credential."
                    )
            if re.fullmatch(r"[0-9a-fA-F]{64}", metrics_token):
                normalized_token = metrics_token.lower().encode("ascii")
                for hex_credential in (raw_context_key, raw_evidence_key, raw_effect_key):
                    if hex_credential and hmac.compare_digest(
                        normalized_token, hex_credential.lower().encode("ascii")
                    ):
                        raise ConfigurationError(
                            "PACA_METRICS_BEARER_TOKEN must not reuse another PACA credential."
                        )

        evidence_key_id = env.get("PACA_EVIDENCE_ENCRYPTION_KEY_ID", "v1").strip()
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}", evidence_key_id):
            raise ConfigurationError("PACA_EVIDENCE_ENCRYPTION_KEY_ID must be a safe identifier.")
        evidence_key: bytes | None = None
        if raw_evidence_key:
            if not re.fullmatch(r"[0-9a-fA-F]{64}", raw_evidence_key):
                raise ConfigurationError(
                    "PACA_EVIDENCE_ENCRYPTION_KEY_HEX must be exactly 32 bytes of hexadecimal."
                )
            evidence_key = bytes.fromhex(raw_evidence_key)

        return cls(
            database_url=database_url,
            tenant_context_hmac_key=bytes.fromhex(raw_context_key),
            tenant_context_key_id=context_key_id,
            opa_url=opa_url,
            opa_decision_path=decision_path,
            opa_timeout_seconds=_positive_float(env, "PACA_OPA_TIMEOUT_SECONDS", "2", 30),
            expected_policy_revision=expected_revision,
            jwt_issuer=issuer,
            jwt_audience=audience,
            jwt_jwks_url=jwks_url,
            jwt_timeout_seconds=_positive_float(env, "PACA_JWT_TIMEOUT_SECONDS", "5", 30),
            permit_ttl_seconds=_positive_int(env, "PACA_PERMIT_TTL_SECONDS", "30", 300),
            execution_timeout_seconds=execution_timeout,
            api_base_url=base,
            api_routes=routes,
            api_bearer_token=api_bearer_token,
            api_effect_key=bytes.fromhex(raw_effect_key) if raw_effect_key else None,
            api_tls_ca_file=api_tls_ca_file,
            file_root=env.get("PACA_FILE_ROOT", "").strip() or None,
            database_sslrootcert_pem=database_sslrootcert_pem,
            opa_tls_ca_pem=opa_tls_ca_pem,
            opa_tls_client_cert_pem_b64=opa_tls_client_cert,
            opa_tls_client_key_pem_b64=opa_tls_client_key,
            jwt_token_profile=token_profile,
            jwt_token_use_claim=token_use_claim,
            jwt_expected_token_use=expected_token_use,
            jwt_claim_namespace=claim_namespace,
            reviewed_client_bindings=reviewed_client_bindings,
            opa_bearer_token=opa_bearer_token,
            opa_oauth_token_url=opa_oauth_token_url,
            opa_oauth_client_id=opa_oauth_client_id,
            opa_oauth_client_secret=opa_oauth_client_secret,
            opa_oauth_scope=opa_oauth_scope,
            opa_oauth_resource=opa_oauth_resource,
            opa_oauth_audience=opa_oauth_audience,
            api_oauth_token_url=api_oauth_token_url,
            api_oauth_client_id=api_oauth_client_id,
            api_oauth_client_secret=api_oauth_client_secret,
            api_oauth_scope=api_oauth_scope,
            api_oauth_resource=api_oauth_resource,
            api_oauth_audience=api_oauth_audience,
            demo_console_enabled=demo_console_enabled,
            security_analyst_api_url=analyst_url,
            security_analyst_model=analyst_model,
            security_analyst_api_key=analyst_key,
            security_analyst_timeout_seconds=analyst_timeout,
            evidence_encryption_key=evidence_key,
            evidence_encryption_key_id=evidence_key_id,
            enforce_ai_application_registry=enforce_ai_application_registry,
            enforce_enterprise_policy=enforce_enterprise_policy,
            dpop_public_origin=dpop_origin,
            dpop_required_for_effects=dpop_required,
            admission_execution_limit=execution_limit,
            admission_control_limit=control_limit,
            admission_tenant_limit=tenant_limit,
            distributed_tenant_execution_limit=distributed_execution_limit,
            distributed_tenant_permit_rate=distributed_permit_rate,
            reporting_pool_size=reporting_pool_size,
            metrics_enabled=metrics_enabled,
            metrics_bearer_token=metrics_token,
        )

