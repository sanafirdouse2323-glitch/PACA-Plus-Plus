"""Shared, stateless transport primitives for the gateway's outbound clients.

Authorization and effect outcome semantics remain with the calling integration.
"""
from __future__ import annotations

import json
import math
from collections.abc import Iterator
from contextlib import contextmanager
from http.cookiejar import CookieJar, DefaultCookiePolicy
from typing import Any

import httpx


class ResponseBodyError(ValueError):
    """A response cannot be safely consumed within the configured boundary."""


def isolate_client_session(client: httpx.Client) -> None:
    """Use a dedicated connection pool without persistent upstream sessions."""
    client.cookies = CookieJar(policy=DefaultCookiePolicy(allowed_domains=()))


@contextmanager
def stateless_stream(
    client: httpx.Client, method: str, url: str, *, headers: dict[str, str], **kwargs: Any
) -> Iterator[httpx.Response]:
    # Explicit requests do not merge client-default cookies, headers, query
    # parameters or authentication. Client timeouts and connection pooling remain.
    outgoing = httpx.Request(
        method, url, headers={**headers, "Accept-Encoding": "identity"}, **kwargs
    )
    response = client.send(outgoing, stream=True, auth=None, follow_redirects=False)
    try:
        yield response
    finally:
        response.close()


def read_identity_body(response: httpx.Response, max_bytes: int) -> bytes:
    """Reject unexpected compression before decoding and bound accumulated bytes."""
    if response.headers.get("content-encoding", "identity").strip().lower() != "identity":
        raise ResponseBodyError("unsupported_content_encoding")
    body = bytearray()
    for chunk in response.iter_bytes(chunk_size=min(65536, max_bytes + 1)):
        if len(body) + len(chunk) > max_bytes:
            raise ResponseBodyError("size_limit")
        body.extend(chunk)
    return bytes(body)


def _unique_fields(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate_json_key")
        result[key] = value
    return result


def _reject_constant(_value: str) -> None:
    raise ValueError("non_finite_json_constant")


def _finite_float(value: str) -> float:
    result = float(value)
    if not math.isfinite(result):
        raise ValueError("non_finite_json_number")
    return result


def decode_strict_json(body: bytes) -> Any:
    """Reject duplicate fields, non-standard constants and non-finite numbers."""
    return json.loads(
        body, object_pairs_hook=_unique_fields,
        parse_constant=_reject_constant, parse_float=_finite_float,
    )
