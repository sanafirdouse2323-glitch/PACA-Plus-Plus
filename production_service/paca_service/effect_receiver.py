"""Reference receiver for effects entirely contained in one PostgreSQL transaction.

Not an installed endpoint. Bind the helper to the actual authenticated upstream
route and use a dedicated durable database, owner-separated role and handler.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import time
from collections.abc import Callable, Iterable
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from psycopg import Connection
from psycopg.pq import TransactionStatus

from .effect_contract import MAX_EFFECT_BODY, parse_http_request, parse_success_body, receipt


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
    if conn.info.transaction_status != TransactionStatus.IDLE:
        raise ValueError("effect_receiver_requires_fresh_transaction")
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
    digest = hashlib.sha256(envelope.encode("ascii")).hexdigest()
    with conn.transaction():
        conn.execute("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
        conn.execute("SET LOCAL synchronous_commit = 'on'")
        conn.execute("SET LOCAL statement_timeout = '15s'")
        conn.execute("SET LOCAL lock_timeout = '5s'")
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
    # Never produce a receipt until the transaction context has committed.
    return status, result, receipt(key, envelope, status, result)
