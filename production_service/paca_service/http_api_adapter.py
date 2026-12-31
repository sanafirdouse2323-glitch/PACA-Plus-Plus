from __future__ import annotations

import ipaddress
import json
import math
import re
from typing import Any, ClassVar
from urllib.parse import quote, urlsplit

import httpx

from .adapter_base import EffectOutcomeUnknown, EffectRejected, EffectRequest, ExecutionAdapter
from .service_tokens import ClientCredentialsTokenProvider, TokenProviderUnavailable
from .telemetry import child_traceparent_header, current_request_id


class HttpAPIAdapter(ExecutionAdapter):
    """Call only server-configured API routes on a fixed upstream origin.

    Client data cannot choose the scheme, hostname, port, HTTP method, or path
    template. Mutating requests forward the stable PACA execution UUID as the
    upstream Idempotency-Key; upstream services must honor that contract.
    """

    _METHODS: ClassVar[frozenset[str]] = frozenset({"GET", "POST", "PUT", "PATCH", "DELETE"})
    _ACTION_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_.:-]*$")
    # HTTP path placeholders are one opaque ASCII path segment. Keep this
    # restriction local to HTTP routing; other adapters may use broader IDs.
    _RESOURCE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._~-]{0,255}$")
    _HEADER_ID_RE = re.compile(r"^[A-Za-z0-9._:@~-]{1,256}$")
    _FIELD_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]{0,63}$")
    _FIELD_TYPES: ClassVar[frozenset[str]] = frozenset({"string", "integer", "number", "boolean"})
    _RESERVED: ClassVar[frozenset[str]] = frozenset({
        "tenant", "tenantid", "subject", "subjectid", "principal", "principalid",
        "resource", "resourceid", "executionid", "idempotencykey", "authorization",
        "accesstoken", "token", "credential", "credentials", "password", "secret",
        "url", "uri", "host", "endpoint", "method", "path", "headers",
    })

    def __init__(
        self,
        base_url: str,
        routes: dict[str, dict[str, Any]],
        timeout_seconds: float,
        bearer_token: str | None = None,
        client: httpx.Client | None = None,
        max_response_bytes: int = 1_000_000,
        token_provider: ClientCredentialsTokenProvider | None = None,
        allowed_tenants: tuple[str, ...] | None = None,
    ) -> None:
        parts = urlsplit(base_url)
        if parts.scheme not in {"http", "https"} or not parts.hostname:
            raise ValueError("upstream_base_url_must_be_absolute_http_url")
        if parts.username or parts.password or parts.query or parts.fragment:
            raise ValueError("upstream_base_url_must_not_contain_credentials_query_or_fragment")
        host = parts.hostname.lower().rstrip(".")
        try:
            loopback = ipaddress.ip_address(host).is_loopback
        except ValueError:
            loopback = host == "localhost"
        if parts.scheme == "http" and not loopback:
            raise ValueError("https_required_for_non_loopback_upstreams")
        if bearer_token is not None and (
            not isinstance(bearer_token, str)
            or not bearer_token
            or bearer_token.strip() != bearer_token
            or any(ch.isspace() for ch in bearer_token)
        ):
            raise ValueError("invalid_upstream_bearer_token")
        if token_provider is not None and not isinstance(
            token_provider, ClientCredentialsTokenProvider
        ):
            raise TypeError("upstream token_provider must be a ClientCredentialsTokenProvider")
        if bearer_token is not None and token_provider is not None:
            raise ValueError("configure either a static upstream bearer token or an OAuth token provider, not both")
        if not loopback and not bearer_token and token_provider is None:
            raise ValueError("upstream_service_credential_required_for_remote_hosts")
        if not isinstance(timeout_seconds, (int, float)) or isinstance(timeout_seconds, bool) or timeout_seconds <= 0:
            raise ValueError("upstream_timeout_must_be_positive")
        if not isinstance(max_response_bytes, int) or isinstance(max_response_bytes, bool) or max_response_bytes < 1:
            raise ValueError("max_response_bytes_must_be_positive")
        if allowed_tenants is not None and (
            not isinstance(allowed_tenants, tuple) or not 1 <= len(allowed_tenants) <= 16
            or any(not isinstance(tenant, str) or not self._HEADER_ID_RE.fullmatch(tenant)
                   for tenant in allowed_tenants)
            or len(set(allowed_tenants)) != len(allowed_tenants)
        ):
            raise ValueError("invalid_upstream_allowed_tenants")
        self.allowed_tenants = frozenset(allowed_tenants) if allowed_tenants is not None else None
        self.base_url = base_url.rstrip("/")
        self.bearer_token = bearer_token
        self.token_provider = token_provider
        self.max_response_bytes = max_response_bytes
        self._routes: dict[str, dict[str, Any]] = {}
        for action, raw in routes.items():
            if not self._ACTION_RE.fullmatch(action):
                raise ValueError("invalid_upstream_action")
            if not isinstance(raw, dict):
                raise TypeError("invalid_upstream_route")
            if set(raw) - {"method", "path", "args_mode", "effect_not_applied_statuses",
                           "argument_fields", "required_arguments"}:
                raise ValueError(f"unknown_upstream_route_setting_for_{action}")
            method = raw.get("method")
            path = raw.get("path")
            args_mode = raw.get("args_mode", "json" if method != "GET" else "query")
            if method not in self._METHODS:
                raise ValueError(f"unsupported_upstream_method_for_{action}")
            if not isinstance(path, str) or not path.startswith("/") or path.startswith("//"):
                raise ValueError(f"upstream_path_must_be_absolute_path_for_{action}")
            if ("?" in path or "#" in path or "://" in path or "\\" in path
                    or "%" in path or any(ord(ch) < 33 or ord(ch) > 126 for ch in path)):
                raise ValueError(f"unsafe_upstream_path_for_{action}")
            if any(part in {".", ".."} for part in path.split("/")):
                raise ValueError(f"unsafe_upstream_path_for_{action}")
            if re.sub(r"\{resource_id\}", "", path).find("{") >= 0 or re.sub(r"\{resource_id\}", "", path).find("}") >= 0:
                raise ValueError(f"unsupported_path_template_for_{action}")
            if path.split("/").count("{resource_id}") != 1:
                raise ValueError(f"upstream_route_requires_one_resource_segment_for_{action}")
            if args_mode not in {"json", "query", "none"}:
                raise ValueError(f"invalid_args_mode_for_{action}")
            if method != "GET" and args_mode == "query":
                raise ValueError(f"mutating_route_cannot_use_query_arguments_for_{action}")
            fields = raw.get("argument_fields", {})
            required = raw.get("required_arguments", [])
            if (
                not isinstance(fields, dict) or len(fields) > 64
                or any(not isinstance(name, str) or not self._FIELD_RE.fullmatch(name)
                       or name.lower().replace("_", "") in self._RESERVED
                       or not isinstance(kind, str) or kind not in self._FIELD_TYPES
                       for name, kind in fields.items())
                or not isinstance(required, list)
                or any(not isinstance(name, str) or name not in fields for name in required)
                or len(set(required)) != len(required)
                or (args_mode == "none" and bool(fields))
            ):
                raise ValueError(f"invalid_upstream_argument_contract_for_{action}")
            # An upstream status is a definitive no-effect rejection only when
            # that upstream's documented contract explicitly guarantees it.
            # By default every non-2xx result is ambiguous and must be reconciled.
            no_effect_statuses = raw.get("effect_not_applied_statuses", [])
            if (
                not isinstance(no_effect_statuses, list)
                or any(type(status) is not int or status < 400 or status > 499
                       for status in no_effect_statuses)
                or len(set(no_effect_statuses)) != len(no_effect_statuses)
            ):
                raise ValueError(f"effect_not_applied_statuses_must_be_unique_4xx_codes_for_{action}")
            self._routes[action] = {
                "method": method,
                "path": path,
                "args_mode": args_mode,
                "argument_fields": dict(fields),
                "required_arguments": frozenset(required),
                "effect_not_applied_statuses": frozenset(no_effect_statuses),
            }
        if client is not None and client.follow_redirects:
            raise ValueError("upstream HTTP client must disable redirects")
        self.client = client or httpx.Client(
            timeout=httpx.Timeout(timeout_seconds),
            follow_redirects=False,
            trust_env=False,
        )

    def supports(
        self, action: str, arguments: dict[str, Any], context: dict[str, Any]
    ) -> bool:
        return action in self._routes

    @staticmethod
    def _matches_field(value: Any, kind: str) -> bool:
        if kind == "string":
            try:
                return isinstance(value, str) and len(value.encode("utf-8")) <= 65_536
            except UnicodeEncodeError:
                return False
        if kind == "integer":
            return type(value) is int and -(2**63) <= value < 2**63
        if kind == "number":
            return (type(value) in (float, int) and abs(value) <= 2**53
                    and math.isfinite(value))
        return type(value) is bool

    def execute(self, request: EffectRequest) -> dict[str, Any]:
        route = self._routes[request.action]
        if self.allowed_tenants is not None and request.principal.tenant_id not in self.allowed_tenants:
            raise EffectRejected("upstream_tenant_not_bound_to_connector")
        if "{resource_id}" in route["path"] and (
            not isinstance(request.resource_id, str)
            or not self._RESOURCE_ID_RE.fullmatch(request.resource_id)
            or request.resource_id in {".", ".."}
        ):
            raise EffectRejected("unsafe_upstream_resource_identifier")
        fields = route["argument_fields"]
        arguments = request.arguments
        if (
            not isinstance(arguments, dict)
            or not set(arguments) <= set(fields)
            or not route["required_arguments"] <= set(arguments)
            or any(not self._matches_field(value, fields[name]) for name, value in arguments.items())
        ):
            raise EffectRejected("upstream_argument_contract_rejected")
        resource = request.context.get("resource", {})
        if (
            not isinstance(resource, dict)
            or resource.get("id") != request.resource_id
            or resource.get("tenant_id") != request.principal.tenant_id
            or not self._HEADER_ID_RE.fullmatch(request.principal.tenant_id)
        ):
            raise EffectRejected("upstream_trusted_resource_binding_mismatch")
        path = route["path"].replace("{resource_id}", quote(request.resource_id, safe=""))
        url = self.base_url + path
        headers = {
            "Accept": "application/json",
            "X-PACA-Execution-ID": request.execution_id,
            "Idempotency-Key": request.execution_id,
            "X-PACA-Tenant-ID": request.principal.tenant_id,
            "X-PACA-Resource-ID": request.resource_id,
            "X-PACA-Action": request.action,
        }
        traceparent = child_traceparent_header()
        request_id = current_request_id()
        if traceparent:
            headers["traceparent"] = traceparent
        if request_id:
            headers["X-Request-ID"] = request_id
        try:
            access_token = self.bearer_token
            if self.token_provider is not None:
                access_token = self.token_provider.get_token()
        except TokenProviderUnavailable as exc:
            # The downstream request has not been sent; no remote effect occurred.
            raise EffectRejected("upstream_credentials_unavailable") from exc
        if access_token:
            headers["Authorization"] = f"Bearer {access_token}"
        kwargs: dict[str, Any] = {"headers": headers}
        if route["args_mode"] == "json":
            kwargs["json"] = request.arguments
        elif route["args_mode"] == "query":
            kwargs["params"] = request.arguments

        try:
            with self.client.stream(route["method"], url, **kwargs) as response:
                if not 200 <= response.status_code < 300:
                    if response.status_code in route["effect_not_applied_statuses"]:
                        raise EffectRejected(
                            "upstream_rejected_with_documented_no_effect_status",
                            status_code=response.status_code,
                        )
                    # Do not assume a 4xx or 5xx proves that a remote effect did
                    # not happen. Gateways and applications can fail after commit.
                    raise EffectOutcomeUnknown("upstream_non_success_outcome_unknown")

                summary: dict[str, Any] = {"status_code": response.status_code}
                content_type = response.headers.get("content-type", "").lower()
                chunks: list[bytes] = []
                total_bytes = 0
                too_large = False
                chunk_size = max(1, min(64 * 1024, self.max_response_bytes + 1))
                for chunk in response.iter_bytes(chunk_size=chunk_size):
                    if total_bytes + len(chunk) > self.max_response_bytes:
                        too_large = True
                        break
                    chunks.append(chunk)
                    total_bytes += len(chunk)

                if too_large:
                    summary["response_body_omitted"] = "size_limit"
                    return summary

                body = b"".join(chunks)
                if "application/json" in content_type:
                    try:
                        decoded = json.loads(body)
                    except (ValueError, UnicodeDecodeError):
                        summary["response_body_omitted"] = "invalid_json"
                    else:
                        if isinstance(decoded, (dict, list)):
                            summary["body"] = decoded
                        else:
                            summary["body"] = {"value": decoded}
                return summary
        except (httpx.TimeoutException, httpx.TransportError) as exc:
            raise EffectOutcomeUnknown("upstream_transport_outcome_unknown") from exc

    def close(self) -> None:
        self.client.close()
        if self.token_provider is not None:
            self.token_provider.close()
