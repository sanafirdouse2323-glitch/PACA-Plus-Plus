"""Versioned, short-lived effect requests and authenticated commit receipts.

Provision an independent key per upstream over the existing authenticated TLS
channel. The receiver must verify before performing any operation and commit
its deduplication record atomically with the effect; HMAC by itself is not fencing.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import time
from collections.abc import Iterable
from typing import Any
from uuid import UUID

from .http_transport import decode_strict_json

MAX_ENVELOPE = 8192
MAX_TTL = 30
MAX_EFFECT_BODY = 1_000_000


def _json(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                      allow_nan=False).encode("ascii")


def _mac(key: bytes, domain: bytes, payload: bytes) -> str:
    if not isinstance(key, bytes) or len(key) != 32:
        raise ValueError("invalid_effect_contract_key")
    return hmac.new(key, domain + b"\x00" + payload, hashlib.sha256).hexdigest()


def _digest(value: Any) -> str:
    return hashlib.sha256(_json(value)).hexdigest()


def _check_claims(claims: dict[str, Any], now: int) -> None:
    if set(claims) != {"v", "execution", "tenant", "action", "resource", "method",
                       "path", "arguments_sha256", "exp"} or type(claims["v"]) is not int or claims["v"] != 1:
        raise ValueError("invalid_effect_envelope")
    if (type(claims["exp"]) is not int or not now < claims["exp"] <= now + MAX_TTL
            or claims["method"] not in {"POST", "PUT", "PATCH", "DELETE"}):
        raise ValueError("expired_or_invalid_effect_envelope")
    for name in ("execution", "tenant", "action", "resource", "path", "arguments_sha256"):
        if not isinstance(claims[name], str) or not claims[name] or len(claims[name]) > 2048:
            raise ValueError("invalid_effect_envelope_field")
    if (str(UUID(claims["execution"])) != claims["execution"]
            or not claims["path"].startswith("/") or "?" in claims["path"]
            or not re.fullmatch(r"[0-9a-f]{64}", claims["arguments_sha256"])):
        raise ValueError("invalid_effect_envelope_field")


def sign_request(key: bytes, *, execution: str, tenant: str, action: str, resource: str,
                 method: str, path: str, arguments: Any, token_expiry: int | None) -> tuple[str, str]:
    now = int(time.time())
    if type(token_expiry) is not int:
        raise ValueError("effect_contract_requires_token_expiry")
    claims = {"v": 1, "execution": execution, "tenant": tenant, "action": action,
              "resource": resource, "method": method, "path": path,
              "arguments_sha256": _digest(arguments), "exp": min(now + MAX_TTL, token_expiry)}
    _check_claims(claims, now)
    encoded = base64.urlsafe_b64encode(_json(claims)).decode("ascii")
    if len(encoded) > MAX_ENVELOPE:
        raise ValueError("effect_envelope_too_large")
    return encoded, _mac(key, b"PACA/effect-request/v1", encoded.encode("ascii"))


def verify_request(key: bytes, envelope: str, signature: str, *, method: str, path: str,
                   arguments: Any, now: int | None = None) -> dict[str, Any]:
    """Call on the receiver after bounded parsing of the actual HTTP request."""
    if (not isinstance(envelope, str) or len(envelope) > MAX_ENVELOPE
            or not re.fullmatch(r"[A-Za-z0-9_-]+={0,2}", envelope)
            or not isinstance(signature, str) or not re.fullmatch(r"[0-9a-f]{64}", signature)
            or not hmac.compare_digest(signature, _mac(key, b"PACA/effect-request/v1", envelope.encode("ascii")))):
        raise ValueError("invalid_effect_signature")
    raw = base64.urlsafe_b64decode(envelope)
    claims = json.loads(raw)
    if not isinstance(claims, dict) or _json(claims) != raw:
        raise ValueError("invalid_effect_envelope")
    _check_claims(claims, int(time.time()) if now is None else now)
    if claims["method"] != method or claims["path"] != path or claims["arguments_sha256"] != _digest(arguments):
        raise ValueError("effect_request_binding_mismatch")
    return claims


def receipt(key: bytes, envelope: str, status: int, body: bytes) -> str:
    """Sign only after the deduplication record and local effect have committed."""
    payload = _json({"request_sha256": hashlib.sha256(envelope.encode("ascii")).hexdigest(),
                     "status": status, "body_sha256": hashlib.sha256(body).hexdigest()})
    return _mac(key, b"PACA/effect-receipt/v1", payload)


def verify_receipt(key: bytes, envelope: str, status: int, body: bytes, signature: str) -> bool:
    return bool(isinstance(signature, str) and re.fullmatch(r"[0-9a-f]{64}", signature)
                and hmac.compare_digest(signature, receipt(key, envelope, status, body)))


def _security_headers(headers: Iterable[tuple[bytes, bytes]]) -> dict[str, str]:
    """Use raw framework header pairs: never a lossy joined mapping."""
    relevant = {"authorization", "content-type", "content-encoding",
                "content-length", "transfer-encoding",
                "x-paca-execution-id", "idempotency-key", "x-paca-tenant-id",
                "x-paca-effect-envelope", "x-paca-effect-signature"}
    result = {}
    for index, (name, value) in enumerate(headers):
        if index >= 128:
            raise ValueError("effect_request_too_many_headers")
        name = name.decode("ascii").lower()
        if name not in relevant:
            continue
        if name in result or len(value) > MAX_ENVELOPE:
            raise ValueError("effect_request_ambiguous_header")
        result[name] = value.decode("ascii")
    return result


def _json_content_type(value: str) -> bool:
    return value.strip().lower() in {"application/json", "application/json; charset=utf-8"}


def parse_http_request(key: bytes, headers: Iterable[tuple[bytes, bytes]], *,
                       method: str, path: str, body: bytes) -> tuple[str, str, Any, dict[str, Any]]:
    """Bind the exact incoming HTTP fields after transport/service authentication."""
    if not isinstance(body, bytes) or len(body) > MAX_EFFECT_BODY:
        raise ValueError("effect_request_body_too_large")
    fields = _security_headers(headers)
    if fields.get("content-encoding", "identity").strip().lower() != "identity":
        raise ValueError("effect_request_encoding_unsupported")
    if body:
        if not _json_content_type(fields.get("content-type", "")):
            raise ValueError("effect_request_json_required")
        body.decode("utf-8", errors="strict")
        arguments = decode_strict_json(body)
        if type(arguments) is not dict:
            raise ValueError("effect_request_object_required")
    else:
        if fields.get("content-type"):
            raise ValueError("effect_request_empty_body_ambiguous")
        arguments = None
    envelope = fields.get("x-paca-effect-envelope", "")
    signature = fields.get("x-paca-effect-signature", "")
    claims = verify_request(key, envelope, signature, method=method, path=path, arguments=arguments)
    if (fields.get("x-paca-execution-id") != claims["execution"]
            or fields.get("idempotency-key") != claims["execution"]
            or fields.get("x-paca-tenant-id") != claims["tenant"]):
        raise ValueError("effect_request_header_binding_mismatch")
    return envelope, signature, arguments, claims


def parse_success_body(status: int, body: bytes) -> Any:
    """Define receipt interpretation independent of untrusted HTTP headers."""
    if type(status) is not int or not 200 <= status < 300 or len(body) > MAX_EFFECT_BODY:
        raise ValueError("invalid_effect_success_response")
    if status in (204, 205):
        if body:
            raise ValueError("unexpected_effect_success_body")
        return None
    body.decode("utf-8", errors="strict")
    return decode_strict_json(body)


def sign_lookup(key: bytes, *, execution: str, tenant: str) -> tuple[str, str]:
    """Separate-purpose status query; never accepted as a mutation envelope."""
    import secrets

    now = int(time.time())
    claims = {"v": 1, "execution": execution, "tenant": tenant,
              "nonce": secrets.token_hex(16), "exp": now + MAX_TTL}
    _check_lookup(claims, now)
    envelope = base64.urlsafe_b64encode(_json(claims)).decode("ascii")
    return envelope, _mac(key, b"PACA/effect-lookup/v1", envelope.encode("ascii"))


def _check_lookup(claims: Any, now: int) -> None:
    if (type(claims) is not dict or set(claims) != {"v", "execution", "tenant", "nonce", "exp"}
            or type(claims["v"]) is not int or claims["v"] != 1
            or type(claims["exp"]) is not int or not now < claims["exp"] <= now + MAX_TTL
            or not isinstance(claims["execution"], str)
            or not isinstance(claims["tenant"], str) or not 1 <= len(claims["tenant"]) <= 256
            or not isinstance(claims["nonce"], str) or not re.fullmatch(r"[0-9a-f]{32}", claims["nonce"])
            or str(UUID(claims["execution"])) != claims["execution"]):
        raise ValueError("effect_lookup_invalid")


def verify_lookup(key: bytes, envelope: str, signature: str, *, execution: str, tenant: str) -> dict:
    if (not isinstance(envelope, str) or len(envelope) > MAX_ENVELOPE
            or not re.fullmatch(r"[A-Za-z0-9_-]+={0,2}", envelope)
            or not isinstance(signature, str) or not re.fullmatch(r"[0-9a-f]{64}", signature)
            or not hmac.compare_digest(signature, _mac(key, b"PACA/effect-lookup/v1", envelope.encode("ascii")))):
        raise ValueError("effect_lookup_signature_invalid")
    raw = base64.urlsafe_b64decode(envelope)
    claims = json.loads(raw)
    _check_lookup(claims, int(time.time()))
    if _json(claims) != raw or (claims["execution"], claims["tenant"]) != (execution, tenant):
        raise ValueError("effect_lookup_binding_mismatch")
    return claims


def lookup_proof(key: bytes, envelope: str, body: bytes) -> str:
    """Authenticate only successful, non-content receipt evidence."""
    payload = _json({"lookup_sha256": hashlib.sha256(envelope.encode("ascii")).hexdigest(),
                     "body_sha256": hashlib.sha256(body).hexdigest()})
    return _mac(key, b"PACA/effect-lookup-proof/v1", payload)


def verify_lookup_proof(key: bytes, envelope: str, body: bytes, signature: str) -> bool:
    return bool(isinstance(signature, str) and re.fullmatch(r"[0-9a-f]{64}", signature)
                and hmac.compare_digest(signature, lookup_proof(key, envelope, body)))
