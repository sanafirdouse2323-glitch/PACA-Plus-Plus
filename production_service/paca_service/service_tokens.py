from __future__ import annotations

import base64
import json
import math
import re
import threading
import time
from collections.abc import Callable
from email.utils import parsedate_to_datetime
from urllib.parse import quote_plus, urlsplit

import httpx


def _unique_json_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate_json_key")
        result[key] = value
    return result


def _reject_json_constant(_value: str) -> None:
    raise ValueError("non_finite_json_constant")


class TokenProviderUnavailable(RuntimeError):
    """A service access token could not be obtained or safely reused."""


class _EndpointRejected(TokenProviderUnavailable):
    def __init__(self, retry_after: float) -> None:
        super().__init__("oauth_token_endpoint_rejected_request")
        self.retry_after = retry_after


def _retry_after(response: httpx.Response) -> float:
    """Bound server-directed backoff. Keep token validity on the monotonic clock."""
    if response.status_code not in {429, 503}:
        return 0.0
    raw = response.headers.get("retry-after", "").strip()
    if not raw or len(raw) > 128:
        return 0.0
    if raw.isascii() and raw.isdecimal():
        return min(3600.0, float(raw))
    try:
        until = parsedate_to_datetime(raw)
        if until.tzinfo is None:
            return 0.0
        return min(3600.0, max(0.0, until.timestamp() - time.time()))
    except (ValueError, OverflowError, TypeError, OSError):
        return 0.0


class ClientCredentialsTokenProvider:
    """Thread-safe OAuth 2.0 client-credentials token cache.

    Uses client_secret_basic, disables redirects and environment proxy inheritance,
    bounds token-response size, and refreshes before expiry. If a refresh attempt
    fails while the cached token is still valid, the valid token may be used until
    its expiry; after expiry, the provider fails closed. Repeated endpoint failures
    are subject to a bounded per-provider retry cooldown, including cold starts.
    """

    def __init__(
        self,
        token_url: str,
        client_id: str,
        client_secret: str,
        *,
        scope: str | None = None,
        resource: str | None = None,
        audience: str | None = None,
        timeout_seconds: float = 5.0,
        refresh_skew_seconds: float = 30.0,
        max_response_bytes: int = 65_536,
        client: httpx.Client | None = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        parts = urlsplit(token_url)
        if parts.scheme not in {"https", "http"} or not parts.hostname:
            raise ValueError("oauth_token_url_must_be_absolute_http_url")
        if parts.username or parts.password or parts.query or parts.fragment:
            raise ValueError("oauth_token_url_must_not_contain_credentials_query_or_fragment")
        host = parts.hostname.lower().rstrip(".")
        if parts.scheme == "http" and host not in {"localhost", "127.0.0.1", "::1"}:
            raise ValueError("oauth_token_endpoint_requires_https")
        if not isinstance(client_id, str) or not client_id or any(ch in client_id for ch in "\r\n"):
            raise ValueError("oauth_client_id_invalid")
        if not isinstance(client_secret, str) or not client_secret or any(
            ch in client_secret for ch in "\r\n"
        ):
            raise ValueError("oauth_client_secret_invalid")
        if scope is not None and (
            not isinstance(scope, str)
            or scope.strip() != scope
            or any(ch in scope for ch in "\r\n")
            or len(scope) > 1024
        ):
            raise ValueError("oauth_scope_invalid")
        if resource is not None:
            if (
                not isinstance(resource, str)
                or not resource
                or resource.strip() != resource
                or any(ch.isspace() for ch in resource)
            ):
                raise ValueError("oauth_resource_indicator_invalid")
            resource_parts = urlsplit(resource)
            if (
                resource_parts.scheme != "https"
                or not resource_parts.hostname
                or resource_parts.query
                or resource_parts.fragment
                or resource_parts.username
                or resource_parts.password
            ):
                raise ValueError("oauth_resource_indicator_invalid")
        if (
            not isinstance(timeout_seconds, (int, float))
            or isinstance(timeout_seconds, bool)
            or timeout_seconds <= 0
            or timeout_seconds > 60
        ):
            raise ValueError("oauth_timeout_must_be_positive_and_at_most_60_seconds")
        if (
            not isinstance(refresh_skew_seconds, (int, float))
            or isinstance(refresh_skew_seconds, bool)
            or refresh_skew_seconds < 0
            or refresh_skew_seconds > 300
        ):
            raise ValueError("oauth_refresh_skew_must_be_between_0_and_300_seconds")
        if (
            not isinstance(max_response_bytes, int)
            or isinstance(max_response_bytes, bool)
            or max_response_bytes < 1
            or max_response_bytes > 1_000_000
        ):
            raise ValueError("oauth_max_response_bytes_must_be_between_1_and_1000000")
        if client is not None and client.follow_redirects:
            raise ValueError("oauth_http_client_must_disable_redirects")

        self.token_url = token_url
        self.client_id = client_id
        self.client_secret = client_secret
        if resource is not None and audience is not None:
            raise ValueError("oauth_audience_and_resource_are_mutually_exclusive")
        if audience is not None:
            if (
                not isinstance(audience, str)
                or not audience
                or audience.strip() != audience
                or any(ch.isspace() for ch in audience)
            ):
                raise ValueError("oauth_audience_indicator_invalid")
            audience_parts = urlsplit(audience)
            if (
                audience_parts.scheme != "https"
                or not audience_parts.hostname
                or audience_parts.query
                or audience_parts.fragment
                or audience_parts.username
                or audience_parts.password
            ):
                raise ValueError("oauth_audience_indicator_invalid")
        self.scope = scope
        self.resource = resource
        self.audience = audience
        self.refresh_skew_seconds = float(refresh_skew_seconds)
        self.max_response_bytes = max_response_bytes
        self._clock = clock
        self._lock = threading.Lock()
        self._access_token: str | None = None
        self._expires_at = 0.0
        self._refresh_at = 0.0
        self._retry_at = 0.0
        self._consecutive_failures = 0
        self._owns_client = client is None
        self.client = client or httpx.Client(
            timeout=httpx.Timeout(float(timeout_seconds)),
            follow_redirects=False,
            trust_env=False,
        )

    def _request_token(self) -> tuple[str, float]:
        form = {"grant_type": "client_credentials"}
        if self.scope:
            form["scope"] = self.scope
        if self.audience:
            form["audience"] = self.audience
        elif self.resource:
            form["resource"] = self.resource
        # RFC 6749 client_secret_basic form-encodes each credential before
        # joining with ':' and Base64 encoding the result.
        encoded_id = quote_plus(self.client_id, safe="")
        encoded_secret = quote_plus(self.client_secret, safe="")
        basic = base64.b64encode(
            f"{encoded_id}:{encoded_secret}".encode("ascii")
        ).decode("ascii")
        try:
            with self.client.stream(
                "POST",
                self.token_url,
                data=form,
                headers={
                    "Accept": "application/json",
                    "Authorization": f"Basic {basic}",
                },
            ) as response:
                if response.status_code != 200:
                    raise _EndpointRejected(_retry_after(response))
                body = bytearray()
                for chunk in response.iter_bytes():
                    if len(body) + len(chunk) > self.max_response_bytes:
                        raise TokenProviderUnavailable("oauth_token_response_too_large")
                    body.extend(chunk)
        except httpx.RequestError as exc:
            raise TokenProviderUnavailable("oauth_token_endpoint_unavailable") from exc

        try:
            payload = json.loads(
                bytes(body),
                object_pairs_hook=_unique_json_object,
                parse_constant=_reject_json_constant,
            )
        except (ValueError, UnicodeDecodeError) as exc:
            raise TokenProviderUnavailable("oauth_token_response_invalid_json") from exc
        if not isinstance(payload, dict):
            raise TokenProviderUnavailable("oauth_token_response_invalid_shape")

        token = payload.get("access_token")
        token_type = payload.get("token_type")
        lifetime = payload.get("expires_in")
        if (
            not isinstance(token, str)
            or re.fullmatch(r"[A-Za-z0-9._~+/-]+=*", token) is None
        ):
            raise TokenProviderUnavailable("oauth_access_token_invalid")
        if not isinstance(token_type, str) or token_type.lower() != "bearer":
            raise TokenProviderUnavailable("oauth_token_type_not_bearer")
        if not isinstance(lifetime, (int, float)) or isinstance(lifetime, bool):
            raise TokenProviderUnavailable("oauth_expires_in_invalid")
        try:
            lifetime_seconds = float(lifetime)
        except OverflowError as exc:
            raise TokenProviderUnavailable("oauth_expires_in_invalid") from exc
        if (
            not math.isfinite(lifetime_seconds)
            or lifetime_seconds <= 0
            or lifetime_seconds > 86_400
        ):
            raise TokenProviderUnavailable("oauth_expires_in_invalid")
        return token, lifetime_seconds

    def get_token(self) -> str:
        """Return a current access token, refreshing once across concurrent callers."""
        with self._lock:
            now = self._clock()
            if self._access_token is not None and now < self._refresh_at:
                return self._access_token
            if now < self._retry_at:
                if self._access_token is not None and now < self._expires_at:
                    return self._access_token
                raise TokenProviderUnavailable("oauth_token_retry_backoff")

            started = now
            try:
                token, lifetime = self._request_token()
                # The provider can issue the token before the response arrives.
                expires_at = started + lifetime
                if self._clock() >= expires_at:
                    raise TokenProviderUnavailable("oauth_token_expired_in_transit")
            except TokenProviderUnavailable as exc:
                now = self._clock()
                # Back off even with no usable cached token. Otherwise request
                # volume becomes token-endpoint traffic during an identity outage.
                # Cap both the exponent and delay; successful renewal resets it.
                self._consecutive_failures = min(self._consecutive_failures + 1, 7)
                delay = min(300.0, 5.0 * 2 ** (self._consecutive_failures - 1))
                if isinstance(exc, _EndpointRejected):
                    delay = max(delay, exc.retry_after)
                self._retry_at = now + delay
                if self._access_token is not None and now < self._expires_at:
                    return self._access_token
                self._access_token = None
                raise

            self._consecutive_failures = 0
            self._access_token = token
            self._expires_at = expires_at
            refresh_margin = min(self.refresh_skew_seconds, lifetime * 0.1)
            self._refresh_at = self._expires_at - refresh_margin
            self._retry_at = self._refresh_at
            return token

    def close(self) -> None:
        if self._owns_client:
            self.client.close()
