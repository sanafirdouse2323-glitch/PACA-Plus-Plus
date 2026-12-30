"""Reference receiver for effects entirely contained in one PostgreSQL transaction.

Not a proxy and not an installed HTTP endpoint. Adapt the actual upstream route
to this helper, with a dedicated durable DB, role, key and trusted handler.
"""
from __future__ import annotations

import hashlib
import time
from collections.abc import Callable
from typing import Any

from psycopg import Connection
from psycopg.pq import TransactionStatus

from .effect_contract import receipt, verify_request

MAX_RESULT = 1_000_000


def execute_local_effect(
    conn: Connection, key: bytes, envelope: str, signature: str, *,
    method: str, path: str, arguments: Any, expected_action: str,
    handler: Callable[[Connection, dict[str, Any], Any], tuple[int, bytes]],
) -> tuple[int, bytes, str]:
    """Handler must use only this transaction, never commit or perform external I/O.

    The caller must additionally enforce upstream service authentication, exact
    route/resource mapping, bounded strict JSON, and an isolated receiver role.
    A lost response is not permission to issue a new execution UUID.
    """
    if conn.info.transaction_status != TransactionStatus.IDLE:
        raise ValueError("effect_receiver_requires_fresh_transaction")
    claims = verify_request(key, envelope, signature, method=method, path=path, arguments=arguments)
    if claims["action"] != expected_action:
        raise ValueError("effect_receiver_route_mismatch")
    digest = hashlib.sha256(envelope.encode("ascii")).hexdigest()
    with conn.transaction():
        conn.execute("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
        conn.execute("SET LOCAL synchronous_commit = 'on'")
        conn.execute("SET LOCAL statement_timeout = '15s'")
        created = conn.execute(
            """INSERT INTO paca_effect_receiver.receipts(execution_id,tenant_id,request_digest)
               VALUES (%s,%s,%s) ON CONFLICT (execution_id) DO NOTHING RETURNING execution_id""",
            (claims["execution"], claims["tenant"], digest),
        ).fetchone()
        if created is None:
            row = conn.execute(
                """SELECT tenant_id,request_digest,status,body
                   FROM paca_effect_receiver.receipts WHERE execution_id=%s""",
                (claims["execution"],),
            ).fetchone()
            if row is None or row[0] != claims["tenant"] or row[1] != digest or row[2] is None or row[3] is None:
                raise ValueError("effect_receiver_replay_conflict")
            status, body = row[2], bytes(row[3])
        else:
            if int(time.time()) >= claims["exp"]:
                raise ValueError("effect_receiver_expired_before_execution")
            status, body = handler(conn, claims, arguments)
            if type(status) is not int or not 200 <= status < 300 or not isinstance(body, bytes) or len(body) > MAX_RESULT:
                raise ValueError("effect_receiver_invalid_result")
            conn.execute(
                """UPDATE paca_effect_receiver.receipts SET status=%s,body=%s
                   WHERE execution_id=%s""",
                (status, body, claims["execution"]),
            )
    # Never produce a receipt until the transaction context has committed.
    return status, body, receipt(key, envelope, status, body)
