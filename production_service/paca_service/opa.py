from __future__ import annotations

import json
import logging
import ssl
import time
from contextlib import closing
from dataclasses import dataclass
from http.cookiejar import CookieJar, DefaultCookiePolicy
from threading import BoundedSemaphore
from typing import Any
from urllib.parse import urlsplit

import httpx

from .config import is_trusted_private_opa_url
from .opa_tls import client_tls_context
from .service_tokens import ClientCredentialsTokenProvider, TokenProviderUnavailable
from .telemetry import child_traceparent_header, current_request_id


def _unique_decision_fields(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate_policy_decision_field")
        result[key] = value
    return result


def _reject_decision_constant(value: str) -> None:
    raise ValueError("non_finite_policy_decision_constant")


class PolicyEngineUnavailable(RuntimeError):
    """OPA could not return a well-formed, expected-revision decision."""


@dataclass(frozen=True)
class PolicyDecision:
    allowed: bool
    reason: str
    policy_revision: str
    decision_id: str | None = None


class OPAClient:
    """HTTP client for a named OPA Data API decision.

    OPA is the policy decision point; this service remains the enforcement point.
    An undefined, malformed, unavailable or unexpected-revision decision fails closed.
    """

    def __init__(
        self,
        base_url: str,
        decision_path: str,
        expected_policy_revision: str,
        timeout_seconds: float = 2.0,
        client: httpx.Client | None = None,
        bearer_token: str | None = None,
        max_response_bytes: int = 1_000_000,
        token_provider: ClientCredentialsTokenProvider | None = None,
        tls_ca_pem: str | None = None,
        tls_client_cert_pem_b64: str | None = None,
        tls_client_key_pem_b64: str | None = None,
        max_in_flight: int = 16,
    ) -> None:
        if type(max_in_flight) is not int or not 1 <= max_in_flight <= 256:
            raise ValueError("invalid_opa_concurrency_limit")
        self._slots = BoundedSemaphore(max_in_flight)
        parts = urlsplit(base_url)
        if parts.scheme not in {"http", "https"} or not parts.hostname:
            raise ValueError("OPA base URL must be absolute HTTP(S).")
        if parts.username or parts.password or parts.query or parts.fragment:
            raise ValueError("OPA base URL must not contain credentials, query or fragment.")
        host = parts.hostname.lower().rstrip(".")
        local_hosts = {"localhost", "127.0.0.1", "::1", "opa"}
        trusted_private_endpoint = is_trusted_private_opa_url(base_url)
        if parts.scheme == "http" and host not in local_hosts and not trusted_private_endpoint:
            raise ValueError("remote OPA must use HTTPS.")
        if token_provider is not None and not isinstance(
            token_provider, ClientCredentialsTokenProvider
        ):
            raise TypeError("OPA token_provider must be a ClientCredentialsTokenProvider.")
        if bearer_token is not None and token_provider is not None:
            raise ValueError("configure either a static OPA bearer token or an OAuth token provider, not both.")
        mtls = tls_client_cert_pem_b64 is not None or tls_client_key_pem_b64 is not None
        if mtls and (
            not tls_client_cert_pem_b64 or not tls_client_key_pem_b64 or not tls_ca_pem
            or parts.scheme != "https" or client is not None
            or bearer_token is not None or token_provider is not None
        ):
            raise ValueError("OPA mTLS requires HTTPS, dedicated CA, certificate and key, without other authentication.")
        if (
            host not in local_hosts
            and not trusted_private_endpoint
            and not bearer_token
            and token_provider is None
            and not mtls
        ):
            raise ValueError("remote OPA requires a configured service credential.")
        if bearer_token is not None and (
            not isinstance(bearer_token, str)
            or not bearer_token
            or bearer_token.strip() != bearer_token
            or any(ch.isspace() for ch in bearer_token)
        ):
            raise ValueError("OPA bearer token must be a non-whitespace string.")
        if not decision_path.startswith("/v1/data/") or "?" in decision_path or "#" in decision_path:
            raise ValueError("OPA decision path must use the OPA Data API without query or fragment.")
        self.tls_context: ssl.SSLContext | None = None
        if tls_ca_pem is not None:
            if not isinstance(tls_ca_pem, str) or not tls_ca_pem.strip():
                raise ValueError("OPA TLS CA bundle must be a non-empty PEM certificate bundle.")
            if (
                parts.scheme != "https"
                or "-----BEGIN CERTIFICATE-----" not in tls_ca_pem
                or "PRIVATE KEY" in tls_ca_pem
            ):
                raise ValueError("OPA TLS CA bundle requires HTTPS and certificate-only PEM.")
            if client is not None:
                raise ValueError(
                    "configure the injected OPA HTTP client's TLS verification context directly."
                )
            try:
                if mtls:
                    self.tls_context = client_tls_context(
                        tls_ca_pem, tls_client_cert_pem_b64 or "", tls_client_key_pem_b64 or ""
                    )
                else:
                    self.tls_context = ssl.create_default_context()
                    self.tls_context.load_verify_locations(cadata=tls_ca_pem)
            except (ssl.SSLError, ValueError, TypeError) as exc:
                if mtls:
                    raise ValueError("OPA mTLS certificate, key or CA is invalid.") from None
                raise ValueError("OPA TLS CA bundle must contain valid PEM certificates.") from exc
        if client is not None and client.follow_redirects:
            raise ValueError("OPA HTTP client must disable redirects.")
        if not isinstance(max_response_bytes, int) or isinstance(max_response_bytes, bool) or max_response_bytes < 1:
            raise ValueError("OPA max_response_bytes must be a positive integer.")
        self.url = base_url.rstrip("/") + decision_path
        self.expected_policy_revision = expected_policy_revision
        self.bearer_token = bearer_token
        self.token_provider = token_provider
        self.max_response_bytes = max_response_bytes
        self.client = client or httpx.Client(
            timeout=httpx.Timeout(timeout_seconds),
            verify=self.tls_context if self.tls_context is not None else True,
            follow_redirects=False,
            trust_env=False,
        )
        self.client.cookies = CookieJar(policy=DefaultCookiePolicy(allowed_domains=()))

    def evaluate(self, input_document: dict[str, Any]) -> PolicyDecision:
        started = time.perf_counter()
        outcome = "unavailable"
        acquired = self._slots.acquire(blocking=False)
        try:
            if not acquired:
                outcome = "overloaded"
                raise PolicyEngineUnavailable("opa_capacity_exhausted")
            result = self._request_decision(input_document)
            outcome = "allowed" if result.allowed else "denied"
            return result
        finally:
            if acquired:
                self._slots.release()
            logging.getLogger("paca_service").info(
                "policy_decision_%s", outcome,
                extra={"duration_ms": round((time.perf_counter() - started) * 1000, 3)},
            )

    def _request_decision(self, input_document: dict[str, Any]) -> PolicyDecision:
        headers = {"Accept": "application/json", "Accept-Encoding": "identity"}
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
            if access_token:
                headers["Authorization"] = f"Bearer {access_token}"
            outgoing = httpx.Request(
                "POST", self.url, json={"input": input_document}, headers=headers
            )
            with closing(self.client.send(
                outgoing, stream=True, auth=None, follow_redirects=False
            )) as response:
                if response.status_code != 200:
                    raise PolicyEngineUnavailable(f"opa_http_{response.status_code}")
                if response.headers.get("content-encoding", "identity").strip().lower() != "identity":
                    raise PolicyEngineUnavailable("opa_unsupported_content_encoding")
                body = bytearray()
                for chunk in response.iter_bytes(chunk_size=min(65536, self.max_response_bytes + 1)):
                    if len(body) + len(chunk) > self.max_response_bytes:
                        raise PolicyEngineUnavailable("opa_response_too_large")
                    body.extend(chunk)
        except TokenProviderUnavailable as exc:
            raise PolicyEngineUnavailable("opa_credentials_unavailable") from exc
        except httpx.RequestError as exc:
            raise PolicyEngineUnavailable("opa_unavailable") from exc
        try:
            payload = json.loads(
                bytes(body),
                object_pairs_hook=_unique_decision_fields,
                parse_constant=_reject_decision_constant,
            )
        except (ValueError, RecursionError) as exc:
            raise PolicyEngineUnavailable("opa_invalid_json") from exc
        result = payload.get("result") if isinstance(payload, dict) else None
        if not isinstance(result, dict) or type(result.get("allow")) is not bool:
            raise PolicyEngineUnavailable("opa_undefined_or_malformed_decision")
        revision = result.get("policy_revision")
        if not isinstance(revision, str) or not revision:
            raise PolicyEngineUnavailable("opa_policy_revision_missing")
        if revision != self.expected_policy_revision:
            raise PolicyEngineUnavailable("opa_policy_revision_mismatch")
        reason = result.get("reason")
        if not isinstance(reason, str) or not reason:
            reason = "policy_denied" if result["allow"] is False else "policy_allowed"
        decision_id = payload.get("decision_id") if isinstance(payload, dict) else None
        if not isinstance(decision_id, str):
            decision_id = None
        return PolicyDecision(
            allowed=result["allow"],
            reason=reason,
            policy_revision=revision,
            decision_id=decision_id,
        )

    def health(self) -> None:
        decision = self.evaluate({
            "principal": {"id": "healthcheck", "tenant_id": "healthcheck",
                          "roles": [], "scopes": [], "tools": []},
            "action": "__paca_healthcheck__",
            "resource": {"id": "healthcheck", "tenant_id": "healthcheck",
                         "owner_id": "", "kind": "healthcheck", "status": "inactive",
                         "attributes": {}},
            "arguments": {},
        })
        if decision.allowed:
            raise PolicyEngineUnavailable("opa_healthcheck_unexpected_allow")

    def close(self) -> None:
        self.client.close()
        if self.token_provider is not None:
            self.token_provider.close()
