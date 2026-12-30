"""Reference receiver for effects entirely contained in one PostgreSQL transaction.

Includes an explicit route factory for an authenticated upstream. Mount it on
that upstream only, with an owner-separated durable database and trusted handler.
No downstream receiver is automatically installed in the PACA gateway.
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import os
import re
import time
from collections.abc import Awaitable, Callable, Iterable
from contextlib import AbstractContextManager
from threading import BoundedSemaphore
from typing import Any

from fastapi import Request, Response
from starlette.concurrency import run_in_threadpool

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from psycopg import Connection
from psycopg.pq import TransactionStatus

from .effect_contract import (
    MAX_EFFECT_BODY, _security_headers, parse_http_request, parse_success_body, receipt,
)


class ReceiptCipher:
    """Separate AES-256-GCM keyring; retained keys are decrypt-only."""
    def __init__(self, active: str, keys: dict[str, bytes], *, signing_key: bytes):
        if (type(active) is not str or not isinstance(signing_key, bytes) or len(signing_key) != 32
                or type(keys) is not dict or not 1 <= len(keys) <= 16 or active not in keys
                or any(type(k) is not str or not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", k)
                       or type(v) is not bytes or len(v) != 32 or v == signing_key
                       for k, v in keys.items())
                or len(set(keys.values())) != len(keys)):
            raise ValueError("effect_receiver_keyring_invalid")
        self._active = active
        self._keys = {key_id: AESGCM(key) for key_id, key in keys.items()}
        self._fingerprints = {hashlib.sha256(key).digest() for key in keys.values()}

    def check_signing_key(self, signing_key: bytes) -> None:
        if hashlib.sha256(signing_key).digest() in self._fingerprints:
            raise ValueError("effect_receiver_key_reuse")

    @staticmethod
    def _aad(claims: dict[str, Any], digest: str, status: int, key_id: str) -> bytes:
        return b"PACA/effect-result/v1\x00" + json.dumps(
            [claims["tenant"], claims["execution"], digest, status, key_id],
            ensure_ascii=True, separators=(",", ":"),
        ).encode("ascii")

    def seal(self, claims: dict[str, Any], digest: str, status: int, body: bytes) -> tuple[str, bytes]:
        nonce = os.urandom(12)
        return self._active, nonce + self._keys[self._active].encrypt(
            nonce, body, self._aad(claims, digest, status, self._active),
        )

    def open(self, claims: dict[str, Any], digest: str, status: int, key_id: str, blob: bytes) -> bytes:
        if key_id not in self._keys or not 28 <= len(blob) <= MAX_EFFECT_BODY + 28:
            raise ValueError("effect_receiver_result_unavailable")
        try:
            return self._keys[key_id].decrypt(blob[:12], blob[12:],
                                              self._aad(claims, digest, status, key_id))
        except InvalidTag:
            raise ValueError("effect_receiver_result_authentication_failed") from None


def execute_local_effect(
    conn: Connection, key: bytes, cipher: ReceiptCipher, *,
    headers: Iterable[tuple[bytes, bytes]], method: str, path: str, body: bytes,
    expected_action: str, expected_tenant: str, expected_resource: str,
    handler: Callable[[Connection, dict[str, Any], Any], tuple[int, bytes]],
) -> tuple[int, bytes, str]:
    """Execute only one locally transactional effect and return committed bytes.

    Caller must authenticate the service first, derive expected route/resource/
    tenant from the upstream registry and pass the actual raw HTTP fields.
    Handler is trusted code: use only this transaction, never commit or perform
    external I/O. A lost response does not authorize a fresh execution UUID.
    """
    if type(cipher) is not ReceiptCipher:
        raise ValueError("effect_receiver_encryption_required")
    cipher.check_signing_key(key)
    envelope, _signature, arguments, claims = parse_http_request(
        key, headers, method=method, path=path, body=body,
    )
    if (claims["action"], claims["tenant"], claims["resource"]) != (
        expected_action, expected_tenant, expected_resource,
    ):
        raise ValueError("effect_receiver_route_mismatch")
    return _commit_verified_effect(conn, key, cipher, envelope, arguments, claims, handler)


def _commit_verified_effect(
    conn: Connection, key: bytes, cipher: ReceiptCipher, envelope: str,
    arguments: Any, claims: dict[str, Any],
    handler: Callable[[Connection, dict[str, Any], Any], tuple[int, bytes]],
) -> tuple[int, bytes, str]:
    """Private transaction path; callers must already verify the signed envelope."""
    if conn.info.transaction_status != TransactionStatus.IDLE:
        raise ValueError("effect_receiver_requires_fresh_transaction")
    with conn.transaction():
        conn.execute("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
        conn.execute("SET LOCAL synchronous_commit = 'on'")
        conn.execute("SET LOCAL statement_timeout = '15s'")
        conn.execute("SET LOCAL lock_timeout = '5s'")
        status, result = _verified_effect_sql(conn, cipher, envelope, arguments, claims, handler)
    # Never emit a receipt before confirmed commit.
    return status, result, receipt(key, envelope, status, result)


def _verified_effect_sql(conn, cipher, envelope, arguments, claims, handler):
    """One already-open trusted transaction; caller owns commit and HA checks."""
    if conn.info.transaction_status != TransactionStatus.INTRANS:
        raise ValueError("effect_receiver_requires_active_transaction")
    digest = hashlib.sha256(envelope.encode("ascii")).hexdigest()
    created = conn.execute(
        """INSERT INTO paca_effect_receiver.receipts(execution_id,tenant_id,request_digest)
           VALUES (%s,%s,%s) ON CONFLICT (execution_id) DO NOTHING RETURNING execution_id""",
        (claims["execution"], claims["tenant"], digest),
    ).fetchone()
    if created is None:
        row = conn.execute(
            """SELECT tenant_id,request_digest,status,key_id,sealed_body
               FROM paca_effect_receiver.receipts WHERE execution_id=%s""",
            (claims["execution"],),
        ).fetchone()
        if (row is None or row[0] != claims["tenant"] or row[1] != digest
                or any(field is None for field in row[2:])):
            raise ValueError("effect_receiver_replay_conflict")
        status = row[2]
        result = cipher.open(claims, digest, status, row[3], bytes(row[4]))
        parse_success_body(status, result)
    else:
        if int(time.time()) >= claims["exp"]:
            raise ValueError("effect_receiver_expired_before_execution")
        status, result = handler(conn, claims, arguments)
        if not isinstance(result, bytes):
            raise ValueError("effect_receiver_invalid_result")
        parse_success_body(status, result)
        key_id, sealed = cipher.seal(claims, digest, status, result)
        updated = conn.execute(
            """UPDATE paca_effect_receiver.receipts
               SET status=%s,key_id=%s,sealed_body=%s
               WHERE execution_id=%s AND status IS NULL""",
            (status, key_id, sealed, claims["execution"]),
        )
        if updated.rowcount != 1:
            raise ValueError("effect_receiver_receipt_transition_failed")
    return status, result


def local_effect_endpoint(
    *, method: str, path: str, tenant: str, action: str, resource: str,
    key: bytes, cipher: ReceiptCipher,
    authenticate_service: Callable[[str], bool],
    connection: Callable[[], AbstractContextManager[Connection]],
    handler: Callable[[Connection, dict[str, Any], Any], tuple[int, bytes]],
    max_in_flight: int = 8,
    ha_transaction: Callable[[], AbstractContextManager[Connection]] | None = None,
    resource_template: bool = False,
    shared_admission: BoundedSemaphore | None = None,
) -> Callable[[Request], Awaitable[Response]]:
    """Build one explicitly registered upstream route, never a generic proxy.

    Register the returned callable on the exact FastAPI path and HTTP method.
    The service verifier MUST verify the full Bearer access token for this
    receiver, including audience, client and scope, or compare a dedicated
    service credential in constant time. TLS is mandatory off loopback.
    Route coordinates are deployment-owned, never inferred from request headers.
    A terminal resource_id template is optional; the plain ASCII wire resource
    must equal the signed claim and the trusted business handler must enforce
    its tenant/resource ACL independently in the same transaction.
    Connection factory must supply a fresh, dedicated least-privilege
    PostgreSQL connection; handler effects must stay in that transaction.
    """
    # A deployment-owned terminal path placeholder enables a large resource
    # registry without registering one application route per business record.
    # Its value is validated independently against the signed resource claim.
    static_path = path.removesuffix("/{resource_id}") if resource_template and isinstance(path, str) else path
    if (
        type(resource_template) is not bool
        or (resource_template and (not isinstance(path, str) or not path.endswith("/{resource_id}")
                                  or resource != "{resource_id}"))
        or method not in {"POST", "PUT", "PATCH", "DELETE"}
        or not isinstance(static_path, str) or not re.fullmatch(r"/[A-Za-z0-9._~/-]{1,2047}", static_path)
        or "//" in static_path or any(part in {".", ".."} for part in static_path.split("/"))
        or (resource_template and static_path.endswith("/"))
        or any(not isinstance(value, str) or not 1 <= len(value) <= 2048
               or value != value.strip() or "\x00" in value for value in (tenant, action, resource))
        or not isinstance(key, bytes) or len(key) != 32 or type(cipher) is not ReceiptCipher
        or type(max_in_flight) is not int or not 1 <= max_in_flight <= 128
        or not all(callable(item) for item in (authenticate_service, connection, handler))
        or (ha_transaction is not None and not callable(ha_transaction))
    ):
        raise ValueError("effect_receiver_route_configuration_invalid")
    cipher.check_signing_key(key)
    admission = shared_admission if shared_admission is not None else BoundedSemaphore(max_in_flight)
    wire_path = path.encode("ascii")

    async def endpoint(request: Request) -> Response:
        if not admission.acquire(blocking=False):
            return Response(status_code=503)
        try:
            # Use the actual wire path and refuse query or decoded-path
            # ambiguities instead of routing a normalized alternate target.
            requested_resource = resource
            expected_wire_path = wire_path
            if resource_template:
                requested_resource = request.path_params.get("resource_id")
                if (not isinstance(requested_resource, str)
                        or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._~-]{0,255}", requested_resource)):
                    return Response(status_code=400)
                expected_wire_path = (static_path + "/" + requested_resource).encode("ascii")
            if (
                request.method != method or request.scope.get("raw_path") != expected_wire_path
                or request.scope.get("query_string", b"") != b""
            ):
                return Response(status_code=400)
            headers = tuple(request.scope["headers"])
            try:
                fields = _security_headers(headers)
            except (TypeError, ValueError):
                return Response(status_code=400)
            credential = fields.get("authorization", "")
            if (
                not credential.startswith("Bearer ") or len(credential) <= 7
                or any(char.isspace() for char in credential[7:])
            ):
                return Response(status_code=401)
            try:
                authorized = await run_in_threadpool(authenticate_service, credential[7:])
            except Exception:
                return Response(status_code=503)
            if authorized is not True:
                return Response(status_code=401)

            length = fields.get("content-length")
            if "transfer-encoding" in fields:
                return Response(status_code=400)
            if length is not None and (
                not re.fullmatch(r"0|[1-9][0-9]{0,7}", length)
                or int(length) > MAX_EFFECT_BODY
            ):
                return Response(status_code=413)
            body = bytearray()
            try:
                async with asyncio.timeout(10):
                    async for chunk in request.stream():
                        if len(body) + len(chunk) > MAX_EFFECT_BODY:
                            return Response(status_code=413)
                        body.extend(chunk)
            except TimeoutError:
                return Response(status_code=408)
            except Exception:
                return Response(status_code=400)
            if length is not None and int(length) != len(body):
                return Response(status_code=400)

            # Reject invalid requests before acquiring a scarce DB connection.
            try:
                envelope, _, arguments, claims = parse_http_request(
                    key, headers, method=method, path=expected_wire_path.decode("ascii"), body=bytes(body),
                )
                if (claims["tenant"], claims["action"], claims["resource"]) != (
                    tenant, action, requested_resource,
                ):
                    return Response(status_code=403)
            except (ValueError, TypeError, RecursionError):
                return Response(status_code=400)

            def execute() -> tuple[int, bytes, str]:
                if ha_transaction is not None:
                    # The HA gate owns the whole transaction and a synchronous
                    # barrier, including replay reads and post-commit authority.
                    with ha_transaction() as conn:
                        status, result = _verified_effect_sql(
                            conn, cipher, envelope, arguments, claims, handler,
                        )
                    return status, result, receipt(key, envelope, status, result)
                with connection() as conn:
                    return _commit_verified_effect(
                        conn, key, cipher, envelope, arguments, claims, handler,
                    )

            try:
                status, result, signature = await run_in_threadpool(execute)
            except Exception:
                # An error is not evidence of no effect. Never emit a receipt
                # or leak database/authentication diagnostics on this path.
                return Response(status_code=503)
            return Response(
                content=result, status_code=status,
                media_type="application/json" if result else None,
                headers={"X-PACA-Effect-Receipt": signature, "Cache-Control": "no-store"},
            )
        finally:
            admission.release()

    return endpoint
