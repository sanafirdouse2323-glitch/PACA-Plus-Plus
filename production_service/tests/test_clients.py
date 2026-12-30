from __future__ import annotations

import json
import ssl
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from threading import Event
from types import SimpleNamespace

import httpx
import jwt
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from jwt.exceptions import PyJWKClientConnectionError

from paca_service.auth import (
    AuthenticationError,
    IdentityProviderUnavailable,
    JWTAuthenticator,
)
from paca_service.opa import OPAClient, PolicyEngineUnavailable
from paca_service.service_tokens import ClientCredentialsTokenProvider

ISSUER = "https://identity.example.org/"
AUDIENCE = "paca-api"
POLICY_REVISION = "sha256:dc455a493699ee658bb49e7123619b8d3c5e8cc7ed71dde06f8d2fd7eeacf2fd"


class FakeJWKS:
    def __init__(self, key):
        self.key = key

    def get_signing_key_from_jwt(self, token: str):
        return SimpleNamespace(key=self.key)


def signed_token(
    private_key,
    kid: str = "test-key",
    omit_claim: str | None = None,
    token_type: str | list[str] | None = "JWT",
    **overrides,
):
    now = datetime.now(UTC)
    payload = {
        "iss": ISSUER,
        "aud": AUDIENCE,
        "sub": "alice",
        "tenant_id": "tenant-1",
        "token_use": "access",
        "client_id": "paca-test-client",
        "roles": ["analyst"],
        "scope": "file:read tool:invoke",
        "tools": ["text.word_count"],
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(minutes=5)).timestamp()),
        "jti": "jwt-123",
    }
    payload.update(overrides)
    if omit_claim is not None:
        payload.pop(omit_claim, None)
    headers = {"kid": kid}
    if token_type is not None:
        headers["typ"] = token_type
    return jwt.encode(payload, private_key, algorithm="RS256", headers=headers)



def public_jwk(public_key, kid: str) -> dict[str, object]:
    jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(public_key))
    jwk.update({"kid": kid, "use": "sig", "alg": "RS256"})
    return jwk


@pytest.fixture
def rsa_keys():
    private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return private, private.public_key()


def test_authenticator_verifies_signature_issuer_audience_and_required_claims(rsa_keys):
    private, public = rsa_keys
    auth = JWTAuthenticator(ISSUER, AUDIENCE, "https://identity.example.org/jwks", jwks_client=FakeJWKS(public))
    principal = auth.authenticate(signed_token(private))
    assert principal.subject == "alice"
    assert principal.tenant_id == "tenant-1"
    assert principal.roles == ("analyst",)
    assert principal.scopes == ("file:read", "tool:invoke")
    assert principal.tools == ("text.word_count",)
    assert principal.token_id == "jwt-123"

    with pytest.raises(AuthenticationError):
        auth.authenticate(signed_token(private, iss="https://attacker.example/"))
    with pytest.raises(AuthenticationError):
        auth.authenticate(signed_token(private, aud="another-api"))
    with pytest.raises(AuthenticationError):
        auth.authenticate(signed_token(private, tenant_id=""))


def test_authenticator_retains_verified_expiry_for_runtime_fencing(rsa_keys):
    private, public = rsa_keys
    authenticator = JWTAuthenticator(
        ISSUER, AUDIENCE, "https://identity.example.org/jwks", jwks_client=FakeJWKS(public),
    )
    expiry = int((datetime.now(UTC) + timedelta(minutes=5)).timestamp())
    principal = authenticator.authenticate(signed_token(private, exp=expiry))
    assert principal.expires_at == expiry


def test_authenticator_defaults_to_compatibility_oidc_profile(rsa_keys):
    private, public = rsa_keys
    auth = JWTAuthenticator(
        ISSUER, AUDIENCE, "https://identity.example.org/jwks", jwks_client=FakeJWKS(public)
    )
    assert auth.token_profile == "oidc"
    assert auth.authenticate(signed_token(private, token_type="JWT")).subject == "alice"


@pytest.mark.parametrize(
    "token_type",
    ["at+jwt", "application/at+jwt", "AT+JWT", "APPLICATION/AT+JWT"],
)
def test_authenticator_accepts_rfc9068_access_token_types(rsa_keys, token_type):
    private, public = rsa_keys
    auth = JWTAuthenticator(
        ISSUER, AUDIENCE, "https://identity.example.org/jwks",
        jwks_client=FakeJWKS(public), token_profile="rfc9068",
    )
    assert auth.authenticate(signed_token(private, token_type=token_type)).subject == "alice"


@pytest.mark.parametrize(
    "token_type", [None, "JWT", "application/jwt", "", ["at+jwt"]]
)
def test_authenticator_rejects_non_rfc9068_access_token_types(rsa_keys, token_type):
    private, public = rsa_keys
    auth = JWTAuthenticator(
        ISSUER, AUDIENCE, "https://identity.example.org/jwks",
        jwks_client=FakeJWKS(public), token_profile="rfc9068",
    )
    with pytest.raises(AuthenticationError, match="invalid_access_token_type"):
        auth.authenticate(signed_token(private, token_type=token_type))


@pytest.mark.parametrize("missing_claim", ["client_id", "jti"])
def test_rfc9068_requires_client_id_and_jti(rsa_keys, missing_claim):
    private, public = rsa_keys
    auth = JWTAuthenticator(
        ISSUER, AUDIENCE, "https://identity.example.org/jwks",
        jwks_client=FakeJWKS(public), token_profile="rfc9068",
    )
    with pytest.raises(AuthenticationError):
        auth.authenticate(signed_token(private, omit_claim=missing_claim, token_type="at+jwt"))


@pytest.mark.parametrize("claims", [{"client_id": ""}, {"client_id": 7}, {"jti": ""}, {"jti": 7}])
def test_rfc9068_rejects_malformed_client_and_token_identifiers(rsa_keys, claims):
    private, public = rsa_keys
    auth = JWTAuthenticator(
        ISSUER, AUDIENCE, "https://identity.example.org/jwks",
        jwks_client=FakeJWKS(public), token_profile="rfc9068",
    )
    with pytest.raises(AuthenticationError):
        auth.authenticate(signed_token(private, token_type="at+jwt", **claims))


@pytest.mark.parametrize(
    "confirmation",
    [{"jkt": "test-thumbprint"}, {"x5t#S256": "test-cert-thumbprint"}, {}, None, "invalid"],
)
def test_bearer_authenticator_rejects_sender_constrained_tokens(rsa_keys, confirmation):
    private, public = rsa_keys
    auth = JWTAuthenticator(
        ISSUER, AUDIENCE, "https://identity.example.org/jwks", jwks_client=FakeJWKS(public)
    )
    with pytest.raises(AuthenticationError, match="sender_constrained_token_unsupported"):
        auth.authenticate(signed_token(private, cnf=confirmation))
    assert auth.authenticate(signed_token(private)).subject == "alice"


@pytest.mark.parametrize(
    ("scope", "expected"),
    [
        ("openid profile document:read", ("document:read",)),
        ("openid profile", ()),
        ("", ()),
    ],
)
def test_auth0_permissions_are_bounded_by_delegated_scope(rsa_keys, scope, expected):
    private, public = rsa_keys
    auth = JWTAuthenticator(
        ISSUER,
        AUDIENCE,
        "https://identity.example.org/jwks",
        jwks_client=FakeJWKS(public),
    )
    principal = auth.authenticate(
        signed_token(
            private,
            scope=scope,
            permissions=["document:read", "document:write"],
        )
    )
    assert principal.scopes == expected



@pytest.mark.parametrize("missing_claim", ["sub", "exp", "iat", "iss", "aud", "tenant_id"])
def test_authenticator_requires_identity_claims(rsa_keys, missing_claim):
    private, public = rsa_keys
    auth = JWTAuthenticator(
        ISSUER,
        AUDIENCE,
        "https://identity.example.org/jwks",
        jwks_client=FakeJWKS(public),
    )
    with pytest.raises(AuthenticationError):
        auth.authenticate(signed_token(private, omit_claim=missing_claim))


@pytest.mark.parametrize(
    "claims",
    [
        {"sub": ""},
        {"sub": 42},
        {"tenant_id": 7},
        {"tenant_id": "   "},
        {"roles": "admin"},
        {"roles": [7]},
        {"tools": [" "]},
        {"scopes": 7},
        {"permissions": 7},
    ],
)
def test_authenticator_rejects_malformed_identity_and_authorization_claims(rsa_keys, claims):
    private, public = rsa_keys
    auth = JWTAuthenticator(
        ISSUER,
        AUDIENCE,
        "https://identity.example.org/jwks",
        jwks_client=FakeJWKS(public),
    )
    with pytest.raises(AuthenticationError):
        auth.authenticate(signed_token(private, **claims))


def test_authenticator_refreshes_jwks_when_provider_rotates_to_a_new_kid(monkeypatch):
    old_private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    new_private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    published = {"keys": [public_jwk(old_private.public_key(), "key-1")]}
    fetch_count = 0

    jwks_client = jwt.PyJWKClient(
        "https://identity.example.org/jwks",
        cache_jwk_set=True,
        lifespan=300,
        timeout=1,
        cooldown_duration=30,
    )

    def fetch_data():
        nonlocal fetch_count
        fetch_count += 1
        return published

    monkeypatch.setattr(jwks_client, "fetch_data", fetch_data)
    auth = JWTAuthenticator(
        ISSUER,
        AUDIENCE,
        "https://identity.example.org/jwks",
        jwks_client=jwks_client,
    )

    old_principal = auth.authenticate(signed_token(old_private, kid="key-1"))
    assert old_principal.subject == "alice"
    assert fetch_count == 1

    # Simulate the provider publishing a rotated public key with a new, unique kid.
    published["keys"] = [public_jwk(new_private.public_key(), "key-2")]
    new_principal = auth.authenticate(signed_token(new_private, kid="key-2"))
    assert new_principal.subject == "alice"
    assert fetch_count == 2


def test_authenticator_pins_rs256_and_rejects_unsigned_or_hmac_tokens(rsa_keys):
    _private, public = rsa_keys
    auth = JWTAuthenticator(ISSUER, AUDIENCE, "https://identity.example.org/jwks", jwks_client=FakeJWKS(public))
    now = datetime.now(UTC)
    token = jwt.encode(
        {
            "iss": ISSUER, "aud": AUDIENCE, "sub": "alice", "tenant_id": "tenant-1",
            "iat": int(now.timestamp()), "exp": int((now + timedelta(minutes=5)).timestamp()),
        },
        "not-a-real-rsa-key-for-negative-test-only-32-bytes",
        algorithm="HS256",
    )
    with pytest.raises(AuthenticationError):
        auth.authenticate(token)


def test_authenticator_fails_with_service_unavailable_when_jwks_is_unreachable():
    class OfflineJWKS:
        def get_signing_key_from_jwt(self, token: str):
            raise PyJWKClientConnectionError("offline")

    auth = JWTAuthenticator(ISSUER, AUDIENCE, "https://identity.example.org/jwks", jwks_client=OfflineJWKS())
    with pytest.raises(IdentityProviderUnavailable):
        auth.authenticate("a.valid-looking-but-unchecked.token")


def opa_client(handler, expected=POLICY_REVISION, base_url="http://opa:8181", bearer_token=None):
    client = httpx.Client(transport=httpx.MockTransport(handler))
    return OPAClient(
        base_url,
        "/v1/data/paca/authz/decision",
        expected,
        timeout_seconds=1,
        client=client,
        bearer_token=bearer_token,
    )


def test_opa_named_decision_result_is_parsed_with_decision_id():
    client = opa_client(lambda req: httpx.Response(
        200, json={"result": {"allow": True, "reason": "ok", "policy_revision": POLICY_REVISION},
                   "decision_id": "decision-1"}
    ))
    decision = client.evaluate({"action": "document.read"})
    assert decision.allowed is True
    assert decision.decision_id == "decision-1"
    client.close()


def test_opa_client_allows_exact_railway_private_endpoint_without_service_credential():
    client = opa_client(
        lambda req: httpx.Response(
            200,
            json={"result": {
                "allow": False,
                "reason": "default_deny",
                "policy_revision": POLICY_REVISION,
            }},
        ),
        base_url="http://opa.railway.internal:8080",
    )
    decision = client.evaluate({"action": "document.read"})
    assert decision.allowed is False
    client.close()


@pytest.mark.parametrize(
    "base_url",
    [
        "http://evil.railway.internal:8080",
        "http://opa.railway.internal.attacker.example:8080",
        "http://opa.railway.internal.example:8080",
        "http://opa.railway.internal:8181",
    ],
)
def test_opa_client_rejects_untrusted_railway_private_http_endpoints(base_url: str):
    with pytest.raises(ValueError, match="remote OPA must use HTTPS"):
        OPAClient(
            base_url,
            "/v1/data/paca/authz/decision",
            POLICY_REVISION,
        )


@pytest.mark.parametrize(
    "body",
    [
        {},
        {"result": True},
        {"result": {"allow": "true", "reason": "bad", "policy_revision": POLICY_REVISION}},
        {"result": {"allow": True, "reason": "ok"}},
        {"result": {"allow": True, "reason": "ok", "policy_revision": "wrong-revision"}},
    ],
)
def test_opa_undefined_or_malformed_decision_fails_closed(body):
    client = opa_client(lambda req: httpx.Response(200, json=body))
    with pytest.raises(PolicyEngineUnavailable):
        client.evaluate({"action": "document.read"})
    client.close()


def test_opa_http_error_and_network_error_fail_closed():
    client = opa_client(lambda req: httpx.Response(404, json={"error": "undefined"}))
    with pytest.raises(PolicyEngineUnavailable):
        client.evaluate({"action": "document.read"})
    client.close()

    def network_error(req: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("offline", request=req)
    client = opa_client(network_error)
    with pytest.raises(PolicyEngineUnavailable):
        client.evaluate({"action": "document.read"})
    client.close()


def test_authenticator_rejects_id_tokens_and_tokens_without_access_use_marker(rsa_keys):
    private, public = rsa_keys
    auth = JWTAuthenticator(
        ISSUER, AUDIENCE, "https://identity.example.org/jwks",
        jwks_client=FakeJWKS(public),
    )
    with pytest.raises(AuthenticationError, match="wrong_token_use"):
        auth.authenticate(signed_token(private, token_use="id"))
    with pytest.raises(AuthenticationError):
        auth.authenticate(signed_token(private, omit_claim="token_use"))


def test_remote_opa_requires_token_and_sends_bearer_header():
    with pytest.raises(ValueError, match="service credential"):
        OPAClient(
            "https://opa.example.org",
            "/v1/data/paca/authz/decision",
            POLICY_REVISION,
        )

    observed = []
    def handler(request: httpx.Request) -> httpx.Response:
        observed.append(request.headers.get("authorization"))
        return httpx.Response(
            200,
            json={"result": {"allow": False, "reason": "default_deny",
                             "policy_revision": POLICY_REVISION}},
        )
    client = opa_client(
        handler,
        base_url="https://opa.example.org",
        bearer_token="opa-service-token",
    )
    decision = client.evaluate({"action": "document.read"})
    assert decision.allowed is False
    assert observed == ["Bearer opa-service-token"]
    client.close()


def test_opa_rejects_injected_http_client_that_enables_redirects():
    client = httpx.Client(
        transport=httpx.MockTransport(lambda req: httpx.Response(302, headers={"Location": "https://elsewhere.example"})),
        follow_redirects=True,
    )
    with pytest.raises(ValueError, match="disable redirects"):
        OPAClient(
            "https://opa.example.org",
            "/v1/data/paca/authz/decision",
            POLICY_REVISION,
            client=client,
            bearer_token="opa-service-token",
        )
    client.close()


def test_opa_response_size_limit_fails_closed():
    oversized = (
        b'{"result":{"allow":false,"policy_revision":"'
        + POLICY_REVISION.encode("ascii")
        + b'","padding":"'
        + (b"x" * 256)
        + b'"}}'
    )
    client = httpx.Client(
        transport=httpx.MockTransport(lambda req: httpx.Response(200, content=oversized))
    )
    opa = OPAClient(
        "http://opa:8181",
        "/v1/data/paca/authz/decision",
        POLICY_REVISION,
        client=client,
        max_response_bytes=128,
    )
    with pytest.raises(PolicyEngineUnavailable, match="opa_response_too_large"):
        opa.evaluate({"action": "document.read"})
    opa.close()


@pytest.mark.parametrize("body", [
    '{"result":{"allow":false,"allow":true,"policy_revision":"' + POLICY_REVISION + '"}}',
    '{"result":{},"result":{"allow":true,"policy_revision":"' + POLICY_REVISION + '"}}',
    '{"result":{"allow":true,"policy_revision":"' + POLICY_REVISION + '","extra":NaN}}',
])
def test_opa_ambiguous_or_nonstandard_json_fails_closed(body):
    client = opa_client(lambda req: httpx.Response(200, content=body.encode("utf-8")))
    try:
        with pytest.raises(PolicyEngineUnavailable, match="opa_invalid_json"):
            client.evaluate({})
    finally:
        client.close()


def test_opa_encoded_response_is_rejected_without_consuming_stream():
    class UnreadableStream(httpx.SyncByteStream):
        def __iter__(self):
            raise AssertionError("unexpected encoding must not be decoded")

    def responder(req):
        assert req.headers["Accept-Encoding"] == "identity"
        return httpx.Response(
            200, headers={"content-encoding": "gzip"}, stream=UnreadableStream()
        )

    client = opa_client(responder)
    try:
        with pytest.raises(PolicyEngineUnavailable, match="opa_unsupported_content_encoding"):
            client.evaluate({})
    finally:
        client.close()


def test_opa_client_does_not_inherit_session_headers_or_query_parameters():
    observed = []

    def responder(req):
        observed.append(req)
        return httpx.Response(
            200,
            json={"result": {"allow": False, "policy_revision": POLICY_REVISION}},
            headers={"Set-Cookie": "session=synthetic; Path=/; Secure"},
        )

    transport = httpx.Client(
        transport=httpx.MockTransport(responder),
        cookies={"session": "ambient"},
        headers={"Cookie": "ambient=1"},
        params={"explain": "full"},
        auth=("ambient-user", "ambient-password"),
    )
    client = OPAClient(
        "https://opa.example.org", "/v1/data/paca/authz/decision",
        POLICY_REVISION, client=transport, bearer_token="opa-service-token",
    )
    try:
        assert client.evaluate({"principal": {"tenant_id": "tenant-a"}}).allowed is False
        assert client.evaluate({"principal": {"tenant_id": "tenant-b"}}).allowed is False
        assert not transport.cookies
        assert len(observed) == 2
        assert all("cookie" not in req.headers for req in observed)
        assert all(not req.url.query for req in observed)
        assert all(req.headers["Authorization"] == "Bearer opa-service-token" for req in observed)
    finally:
        client.close()


def test_opa_response_size_limit_must_be_positive():
    with pytest.raises(ValueError, match="max_response_bytes"):
        OPAClient(
            "http://opa:8181",
            "/v1/data/paca/authz/decision",
            POLICY_REVISION,
            max_response_bytes=0,
        )



def test_opa_client_uses_automatically_refreshed_oauth_service_tokens():
    now = [100.0]
    token_calls = 0
    resource_authorizations = []

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal token_calls
        if request.url.path == "/oauth/token":
            token_calls += 1
            return httpx.Response(
                200,
                json={
                    "access_token": f"opa-token-{token_calls}",
                    "token_type": "Bearer",
                    "expires_in": 100,
                },
            )
        resource_authorizations.append(request.headers.get("authorization"))
        return httpx.Response(
            200,
            json={
                "result": {
                    "allow": False,
                    "reason": "default_deny",
                    "policy_revision": POLICY_REVISION,
                }
            },
        )

    transport = httpx.MockTransport(handler)
    token_provider = ClientCredentialsTokenProvider(
        "https://identity.example.org/oauth/token",
        "paca-opa-client",
        "opa-client-secret",
        client=httpx.Client(transport=transport),
        clock=lambda: now[0],
        refresh_skew_seconds=20,
    )
    client = OPAClient(
        "https://opa.example.org",
        "/v1/data/paca/authz/decision",
        POLICY_REVISION,
        client=httpx.Client(transport=transport),
        token_provider=token_provider,
    )
    try:
        assert client.evaluate({"action": "read"}).allowed is False
        now[0] = 191.0
        assert client.evaluate({"action": "read"}).allowed is False
        assert token_calls == 2
        assert resource_authorizations == [
            "Bearer opa-token-1",
            "Bearer opa-token-2",
        ]
    finally:
        client.close()



def test_opa_client_loads_private_ca_without_disabling_hostname_or_chain_verification():
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = datetime.now(UTC)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "PACA test CA")])
    certificate = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    ca_pem = certificate.public_bytes(serialization.Encoding.PEM).decode("ascii")
    client = OPAClient(
        "https://opa.example.org",
        "/v1/data/paca/authz/decision",
        POLICY_REVISION,
        bearer_token="test-opaque-service-token",
        tls_ca_pem=ca_pem,
    )
    try:
        assert client.tls_context is not None
        assert client.tls_context.check_hostname is True
        assert client.tls_context.verify_mode == ssl.CERT_REQUIRED
    finally:
        client.close()


def test_opa_client_rejects_invalid_private_ca_and_ambiguous_injected_client():
    invalid_pem = "-----BEGIN CERTIFICATE-----\\nYWJj\\n-----END CERTIFICATE-----"
    with pytest.raises(ValueError, match="valid PEM certificates"):
        OPAClient(
            "https://opa.example.org",
            "/v1/data/paca/authz/decision",
            POLICY_REVISION,
            bearer_token="test-opaque-service-token",
            tls_ca_pem=invalid_pem,
        )
    injected = httpx.Client(
        transport=httpx.MockTransport(lambda request: httpx.Response(200))
    )
    try:
        with pytest.raises(ValueError, match="TLS verification context directly"):
            OPAClient(
                "https://opa.example.org",
                "/v1/data/paca/authz/decision",
                POLICY_REVISION,
                client=injected,
                bearer_token="test-opaque-service-token",
                tls_ca_pem=invalid_pem,
            )
    finally:
        injected.close()


def test_tenant_subject_cutoff_rejects_previously_valid_signed_token(rsa_keys):
    private, public = rsa_keys
    now = int(datetime.now(UTC).timestamp())
    old = signed_token(private, iat=now - 30)

    def verifier(entries):
        return JWTAuthenticator(
            ISSUER, AUDIENCE, "https://identity.example.org/jwks",
            jwks_client=FakeJWKS(public), subject_cutoffs_json=json.dumps(entries),
        )

    assert verifier([]).authenticate(old).subject == "alice"
    auth = verifier([["tenant-1", "alice", now - 30]])
    with pytest.raises(AuthenticationError):
        auth.authenticate(old)
    assert auth.authenticate(signed_token(private, iat=now)).subject == "alice"
    suspended = verifier([["tenant-1", "alice", None]])
    with pytest.raises(AuthenticationError):
        suspended.authenticate(signed_token(private))
    assert suspended.authenticate(signed_token(private, tenant_id="tenant-2")).tenant_id == "tenant-2"
    assert suspended.authenticate(signed_token(private, sub="bob")).subject == "bob"
    for invalid in ({}, [["a", "b", True]], [["a", "b", 1], ["a", "b", None]], [["", "b", 0]]):
        with pytest.raises(ValueError, match="invalid_subject_cutoffs"):
            verifier(invalid)


@pytest.mark.parametrize("claims", [
    {"act": {"sub": "alternate-actor"}},
    {"act": {"sub": "alternate-actor", "act": {"sub": "earlier-actor"}}},
    {"act": None},
    {"act": {}},
    {"act": "alternate-actor"},
    {"actor_subject": "alternate-actor"},
    {"actor_subject": None},
    {"https://claims.example/actor_subject": "alternate-actor"},
    {"https://claims.example/actor_subject": None},
    {"act": {"sub": "other"}, "actor_subject": "alternate-actor"},
])
def test_direct_bearer_profile_rejects_unsupported_delegation(rsa_keys, claims):
    private, public = rsa_keys
    auth = JWTAuthenticator(
        ISSUER, AUDIENCE, "https://identity.example.org/jwks",
        jwks_client=FakeJWKS(public), claim_namespace="https://claims.example",
    )
    with pytest.raises(AuthenticationError, match="delegated_access_token_unsupported"):
        auth.authenticate(signed_token(private, roles=["admin"], **claims))
    assert auth.authenticate(signed_token(private)).subject == "alice"


def test_suspended_acting_identity_cannot_use_direct_subject_permissions(rsa_keys):
    private, public = rsa_keys
    auth = JWTAuthenticator(
        ISSUER, AUDIENCE, "https://identity.example.org/jwks",
        jwks_client=FakeJWKS(public),
        subject_cutoffs_json=json.dumps([["tenant-1", "suspended-actor", None]]),
    )
    with pytest.raises(AuthenticationError, match="delegated_access_token_unsupported"):
        auth.authenticate(signed_token(private, roles=["admin"], act={"sub": "suspended-actor"}))
    assert auth.authenticate(signed_token(private)).subject == "alice"


@pytest.mark.parametrize("limit", [0, -1, True, 257, 1.5])
def test_opa_rejects_invalid_capacity(limit):
    with pytest.raises(ValueError, match="invalid_opa_concurrency_limit"):
        OPAClient("http://opa:8181", "/v1/data/paca/authz/decision",
                  POLICY_REVISION, max_in_flight=limit)


def test_opa_overload_is_bounded_and_recovers_after_failure():
    entered, release = Event(), Event()
    calls = []

    def handler(request):
        calls.append(1)
        if len(calls) == 1:
            entered.set()
            assert release.wait(timeout=10)
            return httpx.Response(503)
        return httpx.Response(200, json={"result": {
            "allow": False, "reason": "denied", "policy_revision": POLICY_REVISION,
        }})

    with httpx.Client(transport=httpx.MockTransport(handler)) as http:
        opa = OPAClient("http://opa:8181", "/v1/data/paca/authz/decision",
                        POLICY_REVISION, client=http, max_in_flight=1)
        with ThreadPoolExecutor(max_workers=2) as pool:
            first = pool.submit(opa.evaluate, {})
            try:
                assert entered.wait(timeout=5)
                for _ in range(64):
                    with pytest.raises(PolicyEngineUnavailable, match="opa_capacity_exhausted"):
                        opa.evaluate({})
                assert len(calls) == 1
            finally:
                release.set()
            with pytest.raises(PolicyEngineUnavailable, match="opa_http_503"):
                first.result(timeout=5)
        assert opa.evaluate({}).allowed is False
        assert len(calls) == 2


@pytest.mark.parametrize("profile", ["oidc", "rfc9068"])
def test_signed_client_identity_survives_refresh_without_accepting_conflicts(rsa_keys, profile):
    private, public = rsa_keys
    auth = JWTAuthenticator(
        ISSUER, AUDIENCE, "https://identity.example.org/jwks",
        jwks_client=FakeJWKS(public), token_profile=profile,
    )
    options = {"token_type": "at+jwt" if profile == "rfc9068" else "JWT"}
    for jti in ("original", "refreshed"):
        principal = auth.authenticate(signed_token(private, jti=jti, azp="paca-test-client", **options))
        assert principal.client_id == "paca-test-client"
    with pytest.raises(AuthenticationError, match="conflicting_client_id_claims"):
        auth.authenticate(signed_token(private, azp="other-client", **options))
    if profile == "oidc":
        principal = auth.authenticate(signed_token(private, omit_claim="client_id", azp="legacy-client"))
        assert principal.client_id == "legacy-client"


def test_dpop_confirmation_is_available_only_to_explicit_proof_path(rsa_keys):
    private, public = rsa_keys
    auth = JWTAuthenticator(ISSUER, AUDIENCE, "https://identity.example.org/jwks",
                            jwks_client=FakeJWKS(public))
    jkt = "A" * 43
    bound = signed_token(private, cnf={"jkt": jkt})
    assert auth.authenticate(bound, allow_dpop=True).confirmation_jkt == jkt
    with pytest.raises(AuthenticationError, match="sender_constrained_token_unsupported"):
        auth.authenticate(bound)
    with pytest.raises(AuthenticationError, match="dpop_token_binding_required"):
        auth.authenticate(signed_token(private), allow_dpop=True)
    for cnf in (None, {}, {"jkt": "short"}, {"jkt": jkt, "x5t#S256": jkt}):
        with pytest.raises(AuthenticationError, match="invalid_dpop_token_binding"):
            auth.authenticate(signed_token(private, cnf=cnf), allow_dpop=True)


MACHINE_NS = "https://claims.example"
MACHINE_BINDINGS = json.dumps([{
    "client_id": "paca-test-client", "tenant_id": "tenant-1",
    "workload_id": "workload-a", "department_id": "department-a",
}])


def reviewed_machine_claims():
    return {
        "sub": "paca-test-client@clients",
        "roles": ["user"], "tools": [],
        f"{MACHINE_NS}/tenant_id": "tenant-1",
        f"{MACHINE_NS}/token_use": "access",
        f"{MACHINE_NS}/roles": ["user"], f"{MACHINE_NS}/tools": [],
        f"{MACHINE_NS}/workload_id": "workload-a",
        f"{MACHINE_NS}/department_id": "department-a",
        f"{MACHINE_NS}/workload_binding": "paca-test-client",
    }


@pytest.mark.parametrize("profile", ["oidc", "rfc9068"])
def test_reviewed_machine_identity_is_bound_to_signed_client(rsa_keys, profile):
    private, public = rsa_keys
    verifier = JWTAuthenticator(
        ISSUER, AUDIENCE, "https://identity.example.org/jwks",
        jwks_client=FakeJWKS(public), claim_namespace=MACHINE_NS, token_profile=profile,
        reviewed_client_bindings=MACHINE_BINDINGS,
    )
    claims = reviewed_machine_claims()
    if profile == "oidc":
        claims.update(azp="paca-test-client", gty="client-credentials")
    token = signed_token(private, token_type="at+jwt" if profile == "rfc9068" else "JWT",
                         omit_claim="client_id" if profile == "oidc" else None, **claims)
    principal = verifier.authenticate(token)
    assert principal.client_id == "paca-test-client"
    assert principal.workload_id == "workload-a"
    assert principal.tenant_id == "tenant-1"
    assert principal.roles == ("user",)
    assert principal.tools == ()


@pytest.mark.parametrize("mutation", [
    {"omit_claim": f"{MACHINE_NS}/workload_binding"},
    {f"{MACHINE_NS}/workload_binding": "another-client"},
    {"workload_binding": "paca-test-client"},
    {"sub": "different-client@clients"},
    {"sub": "human", "gty": "client-credentials"},
    {"client_id": "other-client"},
    {"omit_claim": f"{MACHINE_NS}/workload_id"},
    {"omit_claim": f"{MACHINE_NS}/tenant_id"},
    {"omit_claim": f"{MACHINE_NS}/department_id"},
    {f"{MACHINE_NS}/department_id": "invalid department"},
    {f"{MACHINE_NS}/department_id": "department-b"},
    {f"{MACHINE_NS}/workload_id": "workload-b"},
    {"tenant_id": "tenant-2", f"{MACHINE_NS}/tenant_id": "tenant-2"},
    {"roles": ["admin"], f"{MACHINE_NS}/roles": ["admin"]},
    {"tools": ["tool"], f"{MACHINE_NS}/tools": ["tool"]},
    {f"{MACHINE_NS}/scopes": ["admin"]},
    {"scope": ["file:read"]},
])
def test_legacy_and_conflicting_machine_bindings_fail_closed(rsa_keys, mutation):
    private, public = rsa_keys
    verifier = JWTAuthenticator(
        ISSUER, AUDIENCE, "https://identity.example.org/jwks",
        jwks_client=FakeJWKS(public), claim_namespace=MACHINE_NS,
        reviewed_client_bindings=MACHINE_BINDINGS,
    )
    claims = reviewed_machine_claims()
    claims.update(mutation)
    with pytest.raises(AuthenticationError, match="reviewed_machine_workload_binding_required"):
        verifier.authenticate(signed_token(private, **claims))
    # Existing interactive and non-Auth0 OIDC identities remain supported.
    assert verifier.authenticate(signed_token(private)).subject == "alice"


def test_reviewed_machine_without_local_binding_is_rejected(rsa_keys):
    private, public = rsa_keys
    verifier = JWTAuthenticator(
        ISSUER, AUDIENCE, "https://identity.example.org/jwks",
        jwks_client=FakeJWKS(public), claim_namespace=MACHINE_NS,
    )
    with pytest.raises(AuthenticationError, match="reviewed_machine_workload_binding_required"):
        verifier.authenticate(signed_token(private, **reviewed_machine_claims()))


def test_machine_workload_department_drift_is_denied_before_resource_lookup(rsa_keys):
    from paca_service.context import AuthorizationContextProvider, WorkloadNotApproved

    private, public = rsa_keys
    verifier = JWTAuthenticator(
        ISSUER, AUDIENCE, "https://identity.example.org/jwks",
        jwks_client=FakeJWKS(public), claim_namespace=MACHINE_NS,
        reviewed_client_bindings=MACHINE_BINDINGS,
    )
    principal = verifier.authenticate(signed_token(private, **reviewed_machine_claims()))

    class Store:
        def fetch_ai_application_for_workload(self, tenant, subject, workload):
            return {"tenant_id": tenant, "workload_subject": workload,
                    "department_id": "changed-department", "status": "approved"}

        def fetch_resource(self, *_):
            pytest.fail("department drift must be rejected before disclosure")

    provider = AuthorizationContextProvider(Store(), enforce_ai_application_registry=True)
    with pytest.raises(WorkloadNotApproved, match="workload_department_binding_mismatch"):
        provider.build(principal, "file.read", "resource-a", {})
