from __future__ import annotations

import base64
import json
from concurrent.futures import ThreadPoolExecutor
from threading import Lock

import httpx
import pytest

from paca_service.service_tokens import (
    ClientCredentialsTokenProvider,
    TokenProviderUnavailable,
)


def token_response(token: str, expires_in: int = 120) -> httpx.Response:
    return httpx.Response(
        200,
        json={"access_token": token, "token_type": "Bearer", "expires_in": expires_in},
    )


def make_provider(handler, *, clock=lambda: 100.0, client=None, skew=30):
    http = client or httpx.Client(transport=httpx.MockTransport(handler))
    return ClientCredentialsTokenProvider(
        "https://identity.example.org/oauth2/token",
        "paca-service-client",
        "test-client-secret",
        scope="opa.decide service.execute",
        resource="https://opa.example.org/",
        client=http,
        clock=clock,
        refresh_skew_seconds=skew,
    )


def test_client_credentials_uses_basic_auth_and_caches_token_until_refresh_window():
    observed = []
    calls = 0

    def handler(request):
        nonlocal calls
        calls += 1
        observed.append(request)
        return token_response("opaque-token-1")

    provider = make_provider(handler)
    try:
        assert provider.get_token() == "opaque-token-1"
        assert provider.get_token() == "opaque-token-1"
        assert calls == 1
        request = observed[0]
        expected = base64.b64encode(
            b"paca-service-client:test-client-secret"
        ).decode("ascii")
        assert request.headers["Authorization"] == f"Basic {expected}"
        assert request.headers["Content-Type"].startswith(
            "application/x-www-form-urlencoded"
        )
        assert dict(httpx.QueryParams(request.content.decode())) == {
            "grant_type": "client_credentials",
            "scope": "opa.decide service.execute",
            "resource": "https://opa.example.org/",
        }
    finally:
        provider.close()


def test_client_credentials_refreshes_before_expiry_and_replaces_cached_token():
    now = [100.0]
    calls = 0

    def handler(request):
        nonlocal calls
        calls += 1
        return token_response(f"token-{calls}", expires_in=100)

    provider = make_provider(handler, clock=lambda: now[0], skew=20)
    try:
        assert provider.get_token() == "token-1"
        now[0] = 191.0
        assert provider.get_token() == "token-2"
        assert provider.get_token() == "token-2"
        assert calls == 2
    finally:
        provider.close()


def test_concurrent_callers_share_one_token_refresh():
    calls = 0
    call_lock = Lock()

    def handler(request):
        nonlocal calls
        with call_lock:
            calls += 1
        return token_response("one-shared-token")

    provider = make_provider(handler)
    try:
        with ThreadPoolExecutor(max_workers=12) as pool:
            tokens = list(pool.map(lambda _index: provider.get_token(), range(48)))
        assert set(tokens) == {"one-shared-token"}
        assert calls == 1
    finally:
        provider.close()


def test_failed_proactive_refresh_reuses_only_a_still_valid_token():
    now = [100.0]
    calls = 0

    def handler(request):
        nonlocal calls
        calls += 1
        if calls == 1:
            return token_response("still-valid", expires_in=100)
        return httpx.Response(503, json={"error": "temporarily_unavailable"})

    provider = make_provider(handler, clock=lambda: now[0], skew=20)
    try:
        assert provider.get_token() == "still-valid"
        now[0] = 191.0
        assert provider.get_token() == "still-valid"
        assert calls == 2
        now[0] = 201.0
        with pytest.raises(TokenProviderUnavailable, match="oauth_token_endpoint_rejected_request"):
            provider.get_token()
    finally:
        provider.close()


@pytest.mark.parametrize(
    "payload",
    [
        {"access_token": "token", "token_type": "MAC", "expires_in": 60},
        {"access_token": "token", "token_type": "Bearer", "expires_in": 0},
        {"access_token": "token", "token_type": "Bearer", "expires_in": True},
        {"access_token": "token", "token_type": "Bearer", "expires_in": 86_401},
        {"access_token": "bad token", "token_type": "Bearer", "expires_in": 60},
        {"access_token": "bad:token", "token_type": "Bearer", "expires_in": 60},
        {"access_token": "token" + chr(127), "token_type": "Bearer", "expires_in": 60},
        {"access_token": "non-ascii-☃", "token_type": "Bearer", "expires_in": 60},
        {"access_token": "", "token_type": "Bearer", "expires_in": 60},
    ],
)
def test_invalid_oauth_token_responses_are_rejected(payload):
    provider = make_provider(lambda request: httpx.Response(200, json=payload))
    try:
        with pytest.raises(TokenProviderUnavailable):
            provider.get_token()
    finally:
        provider.close()


def test_oversized_oauth_token_response_is_rejected():
    body = json.dumps(
        {
            "access_token": "x" * 200,
            "token_type": "Bearer",
            "expires_in": 60,
            "extra": "y" * 1000,
        }
    ).encode()
    client = httpx.Client(
        transport=httpx.MockTransport(
            lambda request: httpx.Response(200, content=body)
        )
    )
    provider = ClientCredentialsTokenProvider(
        "https://identity.example.org/token",
        "client",
        "secret",
        client=client,
        max_response_bytes=128,
    )
    try:
        with pytest.raises(TokenProviderUnavailable, match="oauth_token_response_too_large"):
            provider.get_token()
    finally:
        provider.close()


def test_oauth_token_endpoint_does_not_inherit_client_session_state():
    observed = []

    def responder(request):
        observed.append(request)
        response = token_response("dedicated-token")
        response.headers["Set-Cookie"] = "session=synthetic; Path=/; Secure"
        return response

    client = httpx.Client(
        transport=httpx.MockTransport(responder),
        cookies={"session": "ambient"},
        headers={"Cookie": "ambient=1"},
        params={"tenant": "wrong"},
        auth=("ambient-user", "ambient-password"),
    )
    provider = make_provider(responder, client=client)
    try:
        assert provider.get_token() == "dedicated-token"
        assert not client.cookies
        assert len(observed) == 1
        outgoing = observed[0]
        assert "cookie" not in outgoing.headers
        assert not outgoing.url.query
        assert outgoing.headers["Authorization"] == "Basic " + base64.b64encode(
            b"paca-service-client:test-client-secret"
        ).decode("ascii")
        assert outgoing.headers["Accept-Encoding"] == "identity"
    finally:
        provider.close()
        client.close()


def test_oauth_token_endpoint_rejects_compressed_response_before_reading():
    class UnreadableStream(httpx.SyncByteStream):
        def __iter__(self):
            raise AssertionError("encoded token response must not be consumed")

    provider = make_provider(lambda req: httpx.Response(
        200, headers={"content-encoding": "gzip"}, stream=UnreadableStream()
    ))
    try:
        with pytest.raises(TokenProviderUnavailable, match="oauth_token_response_unsupported_content_encoding"):
            provider.get_token()
    finally:
        provider.close()


def test_redirecting_token_endpoint_client_is_rejected():
    client = httpx.Client(
        transport=httpx.MockTransport(
            lambda request: httpx.Response(
                302, headers={"Location": "https://attacker.example/collect"}
            )
        ),
        follow_redirects=True,
    )
    with pytest.raises(ValueError, match="disable_redirects"):
        ClientCredentialsTokenProvider(
            "https://identity.example.org/token",
            "client",
            "secret",
            client=client,
        )
    client.close()


def test_http_token_endpoint_is_allowed_only_for_loopback_test_services():
    provider = ClientCredentialsTokenProvider(
        "http://127.0.0.1:9001/token",
        "client",
        "secret",
        client=httpx.Client(
            transport=httpx.MockTransport(
                lambda request: token_response("local-token")
            )
        ),
    )
    try:
        assert provider.get_token() == "local-token"
    finally:
        provider.close()

    with pytest.raises(ValueError, match="requires_https"):
        ClientCredentialsTokenProvider(
            "http://identity.example.org/token",
            "client",
            "secret",
        )



def test_oauth_token_response_rejects_duplicate_json_fields():
    response = httpx.Response(
        200,
        content=(
            b'{"access_token":"first","access_token":"second",'
            b'"token_type":"Bearer","expires_in":60}'
        ),
        headers={"Content-Type": "application/json"},
    )
    provider = make_provider(lambda request: response)
    try:
        with pytest.raises(TokenProviderUnavailable, match="oauth_token_response_invalid_json"):
            provider.get_token()
    finally:
        provider.close()


def test_client_credentials_basic_auth_form_encodes_client_id_and_secret():
    observed = []

    def handler(request):
        observed.append(request)
        return token_response("encoded-credentials-token")

    client = httpx.Client(transport=httpx.MockTransport(handler))
    provider = ClientCredentialsTokenProvider(
        "https://identity.example.org/oauth2/token",
        "client:id+",
        "secret:%+",
        client=client,
    )
    try:
        assert provider.get_token() == "encoded-credentials-token"
        expected = base64.b64encode(
            b"client%3Aid%2B:secret%3A%25%2B"
        ).decode("ascii")
        assert observed[0].headers["Authorization"] == f"Basic {expected}"
    finally:
        provider.close()



@pytest.mark.parametrize(
    "expires_in_json",
    [b"NaN", b"Infinity", b"-Infinity", b"1e999999"],
)
def test_oauth_token_response_rejects_non_finite_expiry_json(expires_in_json):
    response = httpx.Response(
        200,
        content=(
            b'{"access_token":"token","token_type":"Bearer","expires_in":'
            + expires_in_json
            + b"}"
        ),
        headers={"Content-Type": "application/json"},
    )
    provider = make_provider(lambda request: response)
    try:
        with pytest.raises(TokenProviderUnavailable, match="oauth_(token_response_invalid_json|expires_in_invalid)"):
            provider.get_token()
    finally:
        provider.close()



def test_oauth_resource_indicator_is_sent_as_rfc8707_form_parameter():
    observed = []
    client = httpx.Client(
        transport=httpx.MockTransport(
            lambda request: observed.append(request) or token_response("resource-bound-token")
        )
    )
    provider = ClientCredentialsTokenProvider(
        "https://identity.example.org/oauth/token",
        "paca-opa",
        "opa-secret",
        scope="opa.decide",
        resource="https://opa.example.org/",
        client=client,
    )
    try:
        assert provider.get_token() == "resource-bound-token"
        form = dict(httpx.QueryParams(observed[0].content.decode()))
        assert form == {
            "grant_type": "client_credentials",
            "scope": "opa.decide",
            "resource": "https://opa.example.org/",
        }
    finally:
        provider.close()
        client.close()


@pytest.mark.parametrize(
    "resource",
    [
        "",
        "not-a-uri",
        "http://opa.example.org/",
        "https://opa.example.org/?query=bad",
        "https://opa.example.org/#fragment",
        "https://u:p@opa.example.org/",
    ],
)
def test_oauth_resource_indicator_rejects_invalid_uri(resource):
    with pytest.raises(ValueError, match="resource_indicator_invalid"):
        ClientCredentialsTokenProvider(
            "https://identity.example.org/oauth/token",
            "paca-opa",
            "opa-secret",
            resource=resource,
        )


def test_auth0_client_credentials_sends_audience_parameter_not_resource():
    observed = []
    client = httpx.Client(
        transport=httpx.MockTransport(
            lambda request: observed.append(request) or token_response("auth0-access-token")
        )
    )
    provider = ClientCredentialsTokenProvider(
        "https://tenant.uk.auth0.com/oauth/token",
        "paca-opa-client",
        "test-secret",
        scope="opa.decide",
        audience="https://paca-opa.example.test/",
        client=client,
    )
    try:
        assert provider.get_token() == "auth0-access-token"
        form = dict(httpx.QueryParams(observed[0].content.decode()))
        assert form == {
            "grant_type": "client_credentials",
            "scope": "opa.decide",
            "audience": "https://paca-opa.example.test/",
        }
    finally:
        provider.close()
        client.close()


def test_oauth_audience_and_resource_cannot_be_sent_together():
    with pytest.raises(ValueError, match="mutually_exclusive"):
        ClientCredentialsTokenProvider(
            "https://identity.example.org/oauth/token",
            "paca-opa-client",
            "test-secret",
            resource="https://opa.example.org/",
            audience="https://opa.example.org/",
        )


@pytest.mark.parametrize(
    "audience",
    [
        "",
        "not-a-uri",
        "http://opa.example.org/",
        "https://opa.example.org/?query=1",
        "https://opa.example.org/#fragment",
        "https://user@opa.example.org/",
        "https://opa.example.org/with space",
    ],
)
def test_invalid_oauth_audience_is_rejected(audience):
    with pytest.raises(ValueError, match="oauth_audience_indicator_invalid"):
        ClientCredentialsTokenProvider(
            "https://identity.example.org/oauth/token",
            "paca-opa-client",
            "test-secret",
            audience=audience,
        )


@pytest.mark.parametrize("status", [429, 503])
def test_retry_after_survives_cache_expiry_and_concurrent_load(status):
    now = [0.0]
    calls = []

    def handler(request):
        calls.append(now[0])
        if len(calls) == 1:
            return token_response("first", 100)
        if len(calls) == 2:
            return httpx.Response(status, headers={"Retry-After": "120"})
        return token_response("second")

    provider = make_provider(handler, clock=lambda: now[0])
    try:
        assert provider.get_token() == "first"
        now[0] = 91.0
        assert provider.get_token() == "first"
        now[0] = 101.0

        def blocked(_):
            with pytest.raises(TokenProviderUnavailable, match="oauth_token_retry_backoff"):
                provider.get_token()

        with ThreadPoolExecutor(max_workers=8) as pool:
            list(pool.map(blocked, range(64)))
        assert calls == [0.0, 91.0]
        now[0] = 211.0
        assert provider.get_token() == "second"
        assert calls == [0.0, 91.0, 211.0]
    finally:
        provider.close()


@pytest.mark.parametrize(("header", "delay"), [
    ("Thu, 01 Jan 1970 00:02:00 GMT", 120),
    ("invalid", 5), ("-10", 5), ("0", 5), ("999999", 3600),
])
def test_provider_delay_uses_bounded_monotonic_deadline(monkeypatch, header, delay):
    monkeypatch.setattr("paca_service.service_tokens.time.time", lambda: 0.0)
    now = [10.0]
    calls = []

    def handler(request):
        calls.append(1)
        if len(calls) == 1:
            return httpx.Response(429, headers={"Retry-After": header})
        return token_response("recovered")

    provider = make_provider(handler, clock=lambda: now[0])
    try:
        with pytest.raises(TokenProviderUnavailable, match="endpoint_rejected"):
            provider.get_token()
        now[0] += delay - 0.1
        with pytest.raises(TokenProviderUnavailable, match="retry_backoff"):
            provider.get_token()
        now[0] += 0.2
        assert provider.get_token() == "recovered"
        assert len(calls) == 2
    finally:
        provider.close()


def test_response_latency_cannot_extend_access_token_lifetime():
    now = [10.0]

    def handler(request):
        now[0] += 15.0
        return token_response("too-late", 10)

    provider = make_provider(handler, clock=lambda: now[0])
    try:
        with pytest.raises(TokenProviderUnavailable, match="expired_in_transit"):
            provider.get_token()
        with pytest.raises(TokenProviderUnavailable, match="retry_backoff"):
            provider.get_token()
    finally:
        provider.close()
