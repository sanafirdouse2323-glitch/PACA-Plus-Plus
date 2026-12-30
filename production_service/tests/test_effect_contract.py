"""Deferred validation for the authenticated downstream effect contract."""
import time
from contextlib import contextmanager

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from paca_service.effect_contract import (
    parse_http_request, parse_success_body, receipt, sign_request, verify_receipt, verify_request,
)
from paca_service import effect_receiver
from paca_service.effect_receiver import ReceiptCipher, local_effect_endpoint
from paca_service.http_api_adapter import HttpAPIAdapter

KEY = b"k" * 32
EXECUTION = "7798d657-6eae-4a15-adb2-b79a347c099a"


def signed():
    return sign_request(KEY, execution=EXECUTION, tenant="tenant-a", action="records.write",
                        resource="record-a", method="POST", path="/records/record-a",
                        arguments={"value": 7}, token_expiry=int(time.time()) + 30)


def test_request_and_receipt_bind_actual_bytes():
    envelope, signature = signed()
    claims = verify_request(KEY, envelope, signature, method="POST",
                            path="/records/record-a", arguments={"value": 7})
    assert claims["tenant"] == "tenant-a"
    assert claims["execution"] == EXECUTION
    result = b'{"ok":true}'
    signed_receipt = receipt(KEY, envelope, 200, result)
    assert verify_receipt(KEY, envelope, 200, result, signed_receipt)
    assert not verify_receipt(KEY, envelope, 201, result, signed_receipt)
    assert not verify_receipt(KEY, envelope, 200, b'{}', signed_receipt)


@pytest.mark.parametrize("method,path,arguments", [
    ("DELETE", "/records/record-a", {"value": 7}),
    ("POST", "/records/record-b", {"value": 7}),
    ("POST", "/records/record-a", {"value": 8}),
])
def test_changed_request_is_rejected(method, path, arguments):
    envelope, signature = signed()
    with pytest.raises(ValueError, match="binding_mismatch"):
        verify_request(KEY, envelope, signature, method=method, path=path, arguments=arguments)


def test_expired_and_forged_envelope_is_rejected():
    envelope, signature = signed()
    with pytest.raises(ValueError, match="expired"):
        verify_request(KEY, envelope, signature, method="POST", path="/records/record-a",
                       arguments={"value": 7}, now=int(time.time()) + 31)
    with pytest.raises(ValueError, match="signature"):
        verify_request(b"d" * 32, envelope, signature, method="POST",
                       path="/records/record-a", arguments={"value": 7})


def test_ha_mutating_routes_require_receipt_contract():
    with pytest.raises(ValueError, match="requires_effect_contract"):
        HttpAPIAdapter("http://127.0.0.1:8000",
                       {"records.write": {"method": "POST", "path": "/records"}}, 1,
                       require_effect_contract=True)


def raw_headers():
    envelope, signature = signed()
    return [(b"content-type", b"application/json"),
            (b"x-paca-effect-envelope", envelope.encode()),
            (b"x-paca-effect-signature", signature.encode()),
            (b"x-paca-execution-id", EXECUTION.encode()),
            (b"idempotency-key", EXECUTION.encode()),
            (b"x-paca-tenant-id", b"tenant-a")]


def test_request_headers_and_wire_body_are_verified():
    headers = raw_headers()
    args = {"method": "POST", "path": "/records/record-a", "body": b'{"value":7}'}
    _, _, arguments, claims = parse_http_request(KEY, headers, **args)
    assert claims["tenant"] == "tenant-a" and arguments == {"value": 7}
    with pytest.raises(ValueError, match="ambiguous_header"):
        parse_http_request(KEY, headers + [(b"X-PACA-Tenant-ID", b"tenant-b")], **args)
    with pytest.raises(ValueError, match="header_binding_mismatch"):
        parse_http_request(KEY, headers[:-1] + [(b"x-paca-tenant-id", b"tenant-b")], **args)
    with pytest.raises(ValueError, match="duplicate_json_key"):
        parse_http_request(KEY, headers, method="POST", path="/records/record-a",
                           body=b'{"value":0,"value":7}')


def test_receipt_result_cipher_authenticates_coordinates_and_handles_rotation():
    claims = {"tenant": "tenant-a", "execution": EXECUTION}
    digest = "a" * 64
    cipher = ReceiptCipher("v1", {"v1": b"e" * 32}, signing_key=KEY)
    key_id, blob = cipher.seal(claims, digest, 200, b'{"ok":true}')
    rotated = ReceiptCipher("v2", {"v1": b"e" * 32, "v2": b"n" * 32}, signing_key=KEY)
    assert rotated.open(claims, digest, 200, key_id, blob) == b'{"ok":true}'
    with pytest.raises(ValueError, match="authentication_failed"):
        rotated.open(dict(claims, tenant="tenant-b"), digest, 200, key_id, blob)
    with pytest.raises(ValueError, match="authentication_failed"):
        rotated.open(claims, digest, 201, key_id, blob)
    with pytest.raises(ValueError, match="keyring_invalid"):
        ReceiptCipher("v1", {"v1": KEY}, signing_key=KEY)


def test_receipt_response_interpretation_is_fixed_and_strict():
    assert parse_success_body(204, b"") is None
    assert parse_success_body(200, b'{"ok":true}') == {"ok": True}
    with pytest.raises(ValueError):
        parse_success_body(204, b'{}')
    with pytest.raises(ValueError):
        parse_success_body(200, b'{"ok":false,"ok":true}')


def test_reference_http_route_rejects_unauthenticated_and_ambiguous_requests(monkeypatch):
    app = FastAPI()
    calls = []

    @contextmanager
    def connection():
        calls.append("connection")
        yield object()

    def commit(conn, key, cipher, envelope, arguments, claims, handler):
        calls.append("commit")
        result = b'{"ok":true}'
        return 200, result, receipt(key, envelope, 200, result)

    monkeypatch.setattr(effect_receiver, "_commit_verified_effect", commit)
    app.add_api_route("/records/record-a", local_effect_endpoint(
        method="POST", path="/records/record-a", tenant="tenant-a",
        action="records.write", resource="record-a",
        key=KEY, cipher=ReceiptCipher("v1", {"v1": b"e" * 32}, signing_key=KEY),
        authenticate_service=lambda token: token == "synthetic-service-token",
        connection=connection, handler=lambda *_: (200, b'{"ok":true}'),
    ), methods=["POST"])
    client = TestClient(app)
    url = "/records/record-a"
    body = b'{"value":7}'
    headers = raw_headers()
    auth = (b"authorization", b"Bearer synthetic-service-token")
    assert client.post(url, content=body, headers=headers).status_code == 401
    assert client.post(url, content=body, headers=headers + [
        (b"authorization", b"Bearer another-token"),
    ]).status_code == 401
    assert client.post(url, content=body, headers=headers + [auth, auth]).status_code == 400
    assert client.post(url + "?extra=1", content=body, headers=headers + [auth]).status_code == 400
    assert client.post(url, content=body, headers=headers + [auth, (
        b"x-paca-tenant-id", b"tenant-b",
    )]).status_code == 400
    assert client.post(url, content=b'{"value":8}', headers=headers + [auth]).status_code == 400
    assert client.post(url, content=b"x" * 1_000_001,
                       headers=headers + [auth]).status_code == 413
    assert calls == []
    response = client.post(url, content=body, headers=headers + [auth])
    envelope = dict(headers)[b"x-paca-effect-envelope"].decode("ascii")
    assert response.status_code == 200
    assert verify_receipt(KEY, envelope, response.status_code, response.content,
                          response.headers["X-PACA-Effect-Receipt"])
    assert calls == ["connection", "commit"]


def test_reference_http_route_does_not_issue_receipt_on_uncertain_database_result():
    app = FastAPI()

    @contextmanager
    def connection():
        raise RuntimeError("synthetic database failure must not be disclosed")
        yield

    app.add_api_route("/records/record-a", local_effect_endpoint(
        method="POST", path="/records/record-a", tenant="tenant-a",
        action="records.write", resource="record-a",
        key=KEY, cipher=ReceiptCipher("v1", {"v1": b"e" * 32}, signing_key=KEY),
        authenticate_service=lambda _: True, connection=connection,
        handler=lambda *_: (200, b'{"ok":true}'),
    ), methods=["POST"])
    response = TestClient(app).post(
        "/records/record-a", content=b'{"value":7}',
        headers=raw_headers() + [(b"authorization", b"Bearer synthetic-service-token")],
    )
    assert response.status_code == 503
    assert "X-PACA-Effect-Receipt" not in response.headers
    assert response.content == b""
