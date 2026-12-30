from __future__ import annotations

import ipaddress
import re
import ssl
from typing import Any, ClassVar
from urllib.parse import quote, urlsplit

import httpx

from .adapter_base import EffectOutcomeUnknown, EffectRejected, EffectRequest, ExecutionAdapter
from .effect_contract import parse_success_body, sign_request, verify_receipt
from .http_transport import (
    ResponseBodyError, decode_strict_json, isolate_client_session, read_identity_body, stateless_stream,
)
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

    def __init__(
        self,
        base_url: str,
        routes: dict[str, dict[str, Any]],
        timeout_seconds: float,
        bearer_token: str | None = None,
        client: httpx.Client | None = None,
        max_response_bytes: int = 1_000_000,
        token_provider: ClientCredentialsTokenProvider | None = None,
        effect_key: bytes | None = None,
        require_effect_contract: bool = False,
        tls_ca_file: str | None = None,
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
        self.base_url = base_url.rstrip("/")
        self.bearer_token = bearer_token
        self.token_provider = token_provider
        self.max_response_bytes = max_response_bytes
        if effect_key is not None and (not isinstance(effect_key, bytes) or len(effect_key) != 32):
            raise ValueError("invalid_effect_contract_key")
        self._effect_key = effect_key
        self._routes: dict[str, dict[str, Any]] = {}
        for action, raw in routes.items():
            if not self._ACTION_RE.fullmatch(action):
                raise ValueError("invalid_upstream_action")
            if not isinstance(raw, dict):
                raise TypeError("invalid_upstream_route")
            method = raw.get("method")
            path = raw.get("path")
            args_mode = raw.get("args_mode", "json" if method != "GET" else "query")
            if require_effect_contract and method != "GET" and effect_key is None:
                raise ValueError("gateway_ha_mutating_route_requires_effect_contract")
            if method not in self._METHODS:
                raise ValueError(f"unsupported_upstream_method_for_{action}")
            if not isinstance(path, str) or not path.startswith("/") or path.startswith("//"):
                raise ValueError(f"upstream_path_must_be_absolute_path_for_{action}")
            if "?" in path or "#" in path or "://" in path or "\\" in path:
                raise ValueError(f"unsafe_upstream_path_for_{action}")
            if any(part in {".", ".."} for part in path.split("/")):
                raise ValueError(f"unsafe_upstream_path_for_{action}")
            if re.sub(r"\{resource_id\}", "", path).find("{") >= 0 or re.sub(r"\{resource_id\}", "", path).find("}") >= 0:
                raise ValueError(f"unsupported_path_template_for_{action}")
            if args_mode not in {"json", "query", "none"}:
                raise ValueError(f"invalid_args_mode_for_{action}")
            if method != "GET" and args_mode == "query":
                raise ValueError(f"mutating_route_cannot_use_query_arguments_for_{action}")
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
            # Native third-party APIs that do not implement the PACA commit
            # receipt protocol are deliberately restricted to safe reads.
            provider = raw.get("provider", "generic")
            if provider not in ("generic", "github_issue_read", "paca_enterprise_transactional"):
                raise ValueError("unsupported_upstream_provider")
            github_version = raw.get("github_api_version", "2022-11-28")
            if provider == "github_issue_read":
                if (parts.scheme != "https" or parts.path.rstrip("/") not in ("", "/api/v3")
                        or method != "GET" or args_mode != "none"
                        or not re.fullmatch(r"/repos/[A-Za-z0-9-]{1,100}/[A-Za-z0-9._-]{1,100}/issues/\{resource_id\}", path)
                        or github_version not in ("2022-11-28", "2026-03-10")):
                    raise ValueError("github_issue_read_route_invalid")
            elif provider == "paca_enterprise_transactional":
                if (parts.scheme != "https" or parts.path.rstrip("/") != ""
                        or method == "GET" or args_mode != "json" or effect_key is None
                        or bearer_token is None or not re.fullmatch(r"[0-9a-f]{64}", bearer_token)
                        or token_provider is not None
                        or bytes.fromhex(bearer_token) == effect_key
                        or not re.fullmatch(r"/v1/paca/effects/[a-z][a-z0-9_-]{0,63}/\{resource_id\}", path)):
                    raise ValueError("enterprise_transactional_requires_tls_credentials_and_effect_contract")
                if "github_api_version" in raw:
                    raise ValueError("github_api_version_requires_github_profile")
            elif "github_api_version" in raw:
                raise ValueError("github_api_version_requires_github_profile")
            self._routes[action] = {
                "method": method,
                "path": path,
                "args_mode": args_mode,
                "provider": provider,
                "github_api_version": github_version,
                "effect_not_applied_statuses": frozenset(no_effect_statuses),
            }
        if any(route["provider"] == "github_issue_read" for route in self._routes.values()):
            if (any(route["provider"] != "github_issue_read" for route in self._routes.values())
                    or effect_key is not None or token_provider is not None or not bearer_token):
                raise ValueError("github_issue_read_requires_dedicated_read_only_adapter")
        if (any(route["provider"] == "paca_enterprise_transactional" for route in self._routes.values())
                and any(route["provider"] != "paca_enterprise_transactional" for route in self._routes.values())):
            raise ValueError("enterprise_transactional_requires_dedicated_adapter")
        if client is not None and client.follow_redirects:
            raise ValueError("upstream HTTP client must disable redirects")
        verify: ssl.SSLContext | bool = True
        if tls_ca_file is not None:
            if parts.scheme != "https" or client is not None:
                raise ValueError("upstream_ca_requires_managed_https_client")
            try:
                # No ambient SSL_CERT_FILE, proxy or trust_env overrides. This
                # explicitly configured CA verifies TLS and the fixed hostname.
                verify = ssl.create_default_context(cafile=tls_ca_file)
            except (OSError, ValueError) as exc:
                raise ValueError("upstream_ca_unavailable_or_invalid") from exc
        self.client = client or httpx.Client(
            timeout=httpx.Timeout(timeout_seconds),
            follow_redirects=False,
            trust_env=False,
            verify=verify,
        )
        # Share connections, never upstream login sessions. The adapter owns
        # its client, including an injected client, and closes it on shutdown.
        isolate_client_session(self.client)

    def supports(
        self, action: str, arguments: dict[str, Any], context: dict[str, Any]
    ) -> bool:
        return action in self._routes

    def execute(self, request: EffectRequest) -> dict[str, Any]:
        route = self._routes[request.action]
        if "{resource_id}" in route["path"] and (
            not isinstance(request.resource_id, str)
            or not self._RESOURCE_ID_RE.fullmatch(request.resource_id)
            or request.resource_id in {".", ".."}
        ):
            raise EffectRejected("unsafe_upstream_resource_identifier")
        github_read = route["provider"] == "github_issue_read"
        if github_read and (request.arguments or not isinstance(request.resource_id, str)
                            or not re.fullmatch(r"[1-9][0-9]{0,9}", request.resource_id)):
            raise EffectRejected("github_issue_read_requires_integer_identifier_and_no_arguments")
        path = route["path"].replace("{resource_id}", quote(request.resource_id, safe=""))
        url = self.base_url + path
        headers = {
            "Accept": "application/json",
            "X-PACA-Execution-ID": request.execution_id,
            "Idempotency-Key": request.execution_id,
            "X-PACA-Tenant-ID": request.principal.tenant_id,
        }
        if github_read:
            # The native provider requires a User-Agent; stateless transport
            # intentionally does not merge default client headers.
            headers["User-Agent"] = "PACA-Plus-Plus"
            headers["Accept"] = "application/vnd.github+json"
            headers["X-GitHub-Api-Version"] = route["github_api_version"]
            for name in ("X-PACA-Execution-ID", "Idempotency-Key", "X-PACA-Tenant-ID"):
                headers.pop(name)
        traceparent = child_traceparent_header()
        request_id = current_request_id()
        if traceparent and not github_read:
            headers["traceparent"] = traceparent
        if request_id and not github_read:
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

        envelope = None
        if self._effect_key is not None and route["method"] != "GET":
            try:
                envelope, signature = sign_request(
                    self._effect_key, execution=request.execution_id,
                    tenant=request.principal.tenant_id, action=request.action,
                    resource=request.resource_id, method=route["method"],
                    path=httpx.URL(url).raw_path.decode("ascii"),
                    arguments=request.arguments if route["args_mode"] == "json" else None,
                    token_expiry=request.principal.expires_at,
                )
            except (ValueError, TypeError, RecursionError) as exc:
                raise EffectRejected("effect_contract_request_invalid") from exc
            headers["X-PACA-Effect-Envelope"] = envelope
            headers["X-PACA-Effect-Signature"] = signature

        try:
            with stateless_stream(self.client, route["method"], url, **kwargs) as response:
                if not 200 <= response.status_code < 300:
                    if envelope is None and response.status_code in route["effect_not_applied_statuses"]:
                        raise EffectRejected(
                            "upstream_rejected_with_documented_no_effect_status",
                            status_code=response.status_code,
                        )
                    # Do not assume a 4xx or 5xx proves that a remote effect did
                    # not happen. Gateways and applications can fail after commit.
                    raise EffectOutcomeUnknown("upstream_non_success_outcome_unknown")

                summary: dict[str, Any] = {"status_code": response.status_code}
                content_type = response.headers.get("content-type", "").lower()
                try:
                    body = read_identity_body(response, self.max_response_bytes)
                except ResponseBodyError as exc:
                    if envelope is not None:
                        raise EffectOutcomeUnknown("effect_receipt_body_unavailable") from exc
                    if github_read:
                        raise EffectOutcomeUnknown("github_issue_response_unavailable") from exc
                    summary["response_body_omitted"] = str(exc)
                    return summary

                if github_read:
                    try:
                        if (response.status_code != 200 or
                                not content_type.split(";", 1)[0].strip() in
                                ("application/json", "application/vnd.github+json")):
                            raise ValueError("github_issue_response_invalid")
                        data = decode_strict_json(body)
                        if (type(data) is not dict or type(data.get("number")) is not int
                                or data["number"] != int(request.resource_id) or "pull_request" in data
                                or data.get("state") not in ("open", "closed")
                                or type(data.get("locked")) is not bool):
                            raise ValueError("github_issue_response_binding_invalid")
                    except (ValueError, TypeError, RecursionError) as exc:
                        raise EffectOutcomeUnknown("github_issue_response_invalid") from exc
                    # Deliberately omit titles, Markdown, comments, identities
                    # and arbitrary remote text. Normal gateway output policy
                    # still evaluates this minimal status projection.
                    summary["body"] = {key: data[key] for key in ("number", "state", "locked")}
                    return summary

                if envelope is not None:
                    signatures = response.headers.get_list("X-PACA-Effect-Receipt")
                    if (len(signatures) != 1 or self._effect_key is None or
                            not verify_receipt(self._effect_key, envelope, response.status_code, body, signatures[0])):
                        raise EffectOutcomeUnknown("effect_commit_receipt_invalid")
                    try:
                        # Interpret authenticated bytes using the fixed contract,
                        # not a mutable upstream Content-Type header.
                        decoded = parse_success_body(response.status_code, body)
                    except (ValueError, RecursionError) as exc:
                        raise EffectOutcomeUnknown("effect_receipt_response_invalid") from exc
                    if response.status_code not in (204, 205):
                        summary["body"] = decoded if isinstance(decoded, (dict, list)) else {"value": decoded}
                    return summary

                if "application/json" in content_type:
                    try:
                        decoded = decode_strict_json(body)
                    except (ValueError, RecursionError):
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
