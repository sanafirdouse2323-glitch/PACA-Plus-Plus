from __future__ import annotations

import asyncio
from typing import Any

import pytest

from paca_service.http_boundary import RequestBoundaryMiddleware, _RequestBodyLengthMismatch

MAX_TEST_BODY_BYTES = 1_048_576


def invoke(
    headers: list[tuple[bytes, bytes]],
    chunks: list[bytes],
    max_body_bytes: int = 8,
    path: str = "/",
):
    messages: list[dict[str, Any]] = []
    received = 0

    async def app(scope, receive, send):
        nonlocal received
        while True:
            message = await receive()
            if message["type"] == "http.request":
                received += len(message.get("body", b""))
                if not message.get("more_body", False):
                    break
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"ok"})

    middleware = RequestBoundaryMiddleware(app, max_body_bytes=max_body_bytes)
    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": "POST",
        "scheme": "http",
        "path": path,
        "raw_path": path.encode("ascii"),
        "query_string": b"",
        "headers": headers,
        "client": ("test", 1234),
        "server": ("test", 80),
    }
    queue = list(chunks)

    async def receive():
        if queue:
            body = queue.pop(0)
            return {
                "type": "http.request",
                "body": body,
                "more_body": bool(queue),
            }
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(message):
        messages.append(message)

    asyncio.run(middleware(scope, receive, send))
    status = next(message["status"] for message in messages if message["type"] == "http.response.start")
    return status, received, messages


def test_rejects_duplicate_authorization_and_idempotency_headers():
    for name in (b"authorization", b"idempotency-key", b"dpop"):
        status, _, _ = invoke(
            [(name, b"one"), (name, b"two")],
            [b""],
        )
        assert status == 400


def test_rejects_conflicting_content_length_and_transfer_encoding():
    status, _, _ = invoke(
        [(b"content-length", b"0"), (b"transfer-encoding", b"chunked")],
        [b""],
    )
    assert status == 400


def test_rejects_invalid_content_length():
    status, _, _ = invoke([(b"content-length", b"not-a-number")], [b""])
    assert status == 400


def test_rejects_declared_oversize_body_before_reading_it():
    status, received, _ = invoke([(b"content-length", b"9")], [b"123456789"])
    assert status == 413
    assert received == 0


def test_rejects_oversize_chunked_body_while_reading():
    status, received, _ = invoke([(b"transfer-encoding", b"chunked")], [b"123456", b"789"])
    assert status == 413
    assert received == 6


def test_accepts_small_unambiguous_request():
    status, received, _ = invoke([(b"content-length", b"3")], [b"abc"])
    assert status == 200
    assert received == 3


def test_large_base64_evidence_upload_has_a_route_specific_body_limit():
    artifact_upload_path = (
        "/v1/risks/00000000-0000-4000-8000-000000000001/"
        "mitigations/00000000-0000-4000-8000-000000000002/"
        "evidence/00000000-0000-4000-8000-000000000003/artifact"
    )
    body = b"x" * 1_398_200
    status, received, _ = invoke(
        [(b"content-length", str(len(body)).encode("ascii"))],
        [body],
        max_body_bytes=MAX_TEST_BODY_BYTES,
        path=artifact_upload_path,
    )
    assert status == 200
    assert received == len(body)

    status, received, _ = invoke(
        [(b"content-length", str(len(body)).encode("ascii"))],
        [body],
        max_body_bytes=MAX_TEST_BODY_BYTES,
        path="/v1/authorizations",
    )
    assert status == 413
    assert received == 0

def test_duplicate_traceparent_headers_are_rejected_before_application():
    status, received, _ = invoke(
        [
            (b"traceparent", b"00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"),
            (b"traceparent", b"00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b8-01"),
        ],
        [b"body"],
    )
    assert status == 400
    assert received == 0


def test_rejects_short_body_before_delivering_final_chunk():
    status, received, messages = invoke([(b"content-length", b"5")], [b"ab", b"c"])
    assert (status, received) == (400, 2)
    assert b"request_body_length_mismatch" in messages[-1]["body"]


def test_rejects_excess_before_final_chunk():
    assert invoke([(b"content-length", b"3")], [b"ab", b"cd", b"e"])[:2] == (400, 2)
    assert invoke([(b"content-length", b"0")], [b"x"])[:2] == (400, 0)
    assert invoke([(b"content-length", b"3")], [b"123456789"])[:2] == (413, 0)


def test_accepts_exact_declared_length_across_chunks():
    assert invoke([(b"content-length", b"3")], [b"ab", b"c", b""])[:2] == (200, 3)
    assert invoke([(b"content-length", b"0")], [b""])[:2] == (200, 0)


@pytest.mark.parametrize("read_first", [False, True])
def test_middleware_does_not_drain_unread_or_partial_bodies(read_first):
    messages = []
    reads = 0

    async def app(scope, receive, send):
        if read_first:
            assert (await receive())["body"] == b"ab"
        await send({"type": "http.response.start", "status": 204, "headers": []})
        await send({"type": "http.response.body", "body": b""})

    async def receive():
        nonlocal reads
        reads += 1
        assert reads <= int(read_first)
        return {"type": "http.request", "body": b"ab", "more_body": True}

    async def send(message):
        messages.append(message)

    scope = {"type": "http", "method": "POST", "path": "/", "headers": [(b"content-length", b"3")]}
    asyncio.run(RequestBoundaryMiddleware(app)(scope, receive, send))
    assert reads == int(read_first)
    assert messages[0]["status"] == 204


def test_streaming_mismatch_after_response_start_aborts_without_second_response():
    messages = []
    chunks = iter([
        {"type": "http.request", "body": b"ab", "more_body": True},
        {"type": "http.request", "body": b"cd", "more_body": False},
    ])

    async def app(scope, receive, send):
        assert (await receive())["body"] == b"ab"
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await receive()

    async def receive():
        return next(chunks)

    async def send(message):
        messages.append(message)

    scope = {"type": "http", "method": "POST", "path": "/", "headers": [(b"content-length", b"3")]}
    with pytest.raises(_RequestBodyLengthMismatch):
        asyncio.run(RequestBoundaryMiddleware(app)(scope, receive, send))
    assert messages == [{"type": "http.response.start", "status": 200, "headers": []}]
