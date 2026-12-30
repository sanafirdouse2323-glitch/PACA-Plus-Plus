"""Explicit synthetic document upstream; never mounted in the PACA gateway.

A real PostgreSQL update and an encrypted receipt commit in one transaction.
This local integration profile is not a customer document service.
"""
from __future__ import annotations

import hmac
import json
import os
import re
from contextlib import asynccontextmanager
from typing import Any
from urllib.parse import urlsplit

from fastapi import FastAPI
from psycopg import Connection
from psycopg_pool import ConnectionPool

from .effect_ha import EffectReceiverHA
from .effect_receiver import ReceiptCipher, local_effect_endpoint
from .gateway_host import verify_gateway_host

TENANT = "tenant-e2e"
ACTION = "document.update"


def _hex_secret(name: str) -> bytes:
    raw = os.environ.get(name, "")
    if not re.fullmatch(r"[0-9a-fA-F]{64}", raw):
        raise RuntimeError("demo_receiver_invalid_credential")
    return bytes.fromhex(raw)


def document_update(
    conn: Connection, claims: dict[str, Any], arguments: Any,
) -> tuple[int, bytes]:
    """Perform only the registered synthetic transition, not arbitrary SQL."""
    if type(arguments) is not dict or arguments != {"state": "reviewed"}:
        raise ValueError("demo_receiver_invalid_document_transition")
    row = conn.execute(
        """UPDATE paca_effect_receiver.documents
           SET state='reviewed', revision=revision+1
           WHERE tenant_id=%s AND resource_id=%s AND state='pending' AND revision=0
           RETURNING state, revision""",
        (claims["tenant"], claims["resource"]),
    ).fetchone()
    if row != ("reviewed", 1):
        raise ValueError("demo_receiver_document_transition_not_available")
    return 200, json.dumps(
        {"state": row[0], "revision": row[1]}, separators=(",", ":"),
    ).encode("ascii")


def create_receiver() -> FastAPI:
    if os.environ.get("PACA_EFFECT_RECEIVER_PROFILE") not in (
        "isolated-synthetic-demo", "isolated-synthetic-ha",
    ):
        raise RuntimeError("demo_receiver_explicit_profile_required")
    ha = EffectReceiverHA.from_env()
    if ha is not None:
        verify_gateway_host()
    resource = os.environ.get("PACA_EFFECT_RECEIVER_RESOURCE_ID", "")
    if not re.fullmatch(r"demo-document-[0-9a-f]{32}", resource):
        raise RuntimeError("demo_receiver_resource_invalid")
    signing = _hex_secret("PACA_EFFECT_RECEIVER_HMAC_KEY_HEX")
    encryption = _hex_secret("PACA_EFFECT_RECEIVER_ENCRYPTION_KEY_HEX")
    bearer = _hex_secret("PACA_EFFECT_RECEIVER_BEARER_TOKEN")
    if len({signing, encryption, bearer}) != 3:
        raise RuntimeError("demo_receiver_credentials_must_be_independent")
    cipher = ReceiptCipher("demo-v1", {"demo-v1": encryption}, signing_key=signing)
    dsn = os.environ.get("PACA_EFFECT_RECEIVER_DATABASE_URL", "")
    if ha is None:
        parts = urlsplit(dsn)
        # The local demo cannot accidentally target a hosted/customer database.
        if (
            parts.scheme != "postgresql" or parts.hostname != "effect-db"
            or parts.port != 5432 or parts.username != "paca_effect_receiver"
            or parts.path != "/paca_effects" or not parts.password
            or parts.query or parts.fragment
        ):
            raise RuntimeError("demo_receiver_database_invalid")
        pool = ConnectionPool(
            dsn, min_size=1, max_size=4, timeout=3, open=False,
            kwargs={"connect_timeout": 3, "autocommit": True},
        )
    else:
        pool = ha.pool(dsn)
    connection = pool.connection if ha is None else lambda: ha.transaction(pool)

    @asynccontextmanager
    async def lifespan(_app):
        try:
            pool.open(wait=True, timeout=10)
            with connection() as conn:
                security = conn.execute(
                    """SELECT current_user='paca_effect_receiver',
                              current_database()='paca_effects',
                              NOT (rolsuper OR rolcreaterole OR rolcreatedb OR rolbypassrls
                                   OR rolreplication),
                              NOT has_schema_privilege(current_user,'paca_effect_receiver','CREATE'),
                              NOT has_table_privilege(current_user,'paca_effect_receiver.receipts','DELETE'),
                              NOT has_table_privilege(current_user,'paca_effect_receiver.receipts','TRUNCATE'),
                              NOT has_table_privilege(current_user,'paca_effect_receiver.documents','INSERT'),
                              NOT has_table_privilege(current_user,'paca_effect_receiver.documents','DELETE'),
                              NOT has_table_privilege(current_user,'paca_effect_receiver.documents','TRUNCATE'),
                              NOT has_column_privilege(current_user,'paca_effect_receiver.documents','tenant_id','UPDATE'),
                              NOT has_column_privilege(current_user,'paca_effect_receiver.documents','resource_id','UPDATE'),
                              NOT has_database_privilege(current_user,current_database(),'TEMP'),
                              NOT has_database_privilege(current_user,current_database(),'CREATE'),
                              NOT pg_has_role(current_user,'paca_effect_owner','MEMBER')
                       FROM pg_roles WHERE rolname=current_user"""
                ).fetchone()
                row = conn.execute(
                    """SELECT state, revision FROM paca_effect_receiver.documents
                       WHERE tenant_id=%s AND resource_id=%s""", (TENANT, resource),
                ).fetchone()
                if security != (True,) * 14 or row not in (("pending", 0), ("reviewed", 1)):
                    raise RuntimeError("demo_receiver_database_boundary_invalid")
            yield
        finally:
            pool.close()
            if ha is not None:
                ha.authority.close()

    app = FastAPI(lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None,
                  redirect_slashes=False)

    def authenticate(token: str) -> bool:
        return bool(re.fullmatch(r"[0-9a-f]{64}", token) and
                    hmac.compare_digest(token.encode("ascii"), bearer.hex().encode("ascii")))

    path = "/v1/documents/" + resource
    app.add_api_route(path, local_effect_endpoint(
        method="PATCH", path=path, tenant=TENANT, action=ACTION, resource=resource,
        key=signing, cipher=cipher, authenticate_service=authenticate,
        connection=pool.connection, handler=document_update, max_in_flight=4,
        ha_transaction=connection if ha is not None else None,
    ), methods=["PATCH"])

    @app.get("/readyz", include_in_schema=False)
    def ready():
        with connection() as conn:
            conn.execute("SELECT 1")
        return {"ready": True}

    return app
