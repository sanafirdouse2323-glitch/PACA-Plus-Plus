"""One isolated local/CI database exercise for the transactional receiver."""
from __future__ import annotations

import os
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from pathlib import Path
from uuid import uuid4

import psycopg
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from psycopg import sql
from psycopg.conninfo import conninfo_to_dict

from paca_service.effect_contract import receipt, sign_request
from paca_service.effect_receiver import ReceiptCipher, local_effect_endpoint

KEY = b"r" * 32


@pytest.fixture
def receiver_database():
    admin_dsn = os.environ.get("PACA_TEST_ADMIN_DATABASE_URL")
    if not admin_dsn:
        pytest.skip("isolated PostgreSQL CI database is required")
    info = conninfo_to_dict(admin_dsn)
    if info.get("host") not in {"localhost", "127.0.0.1", "::1"} or info.get("dbname") != "paca_test":
        pytest.skip("receiver test may only provision a loopback paca_test cluster")
    database = "paca_effect_test_" + uuid4().hex
    identifier = sql.Identifier(database)
    role_created = database_created = False
    with psycopg.connect(admin_dsn, autocommit=True) as admin:
        try:
            # Never take ownership of a pre-existing role.
            admin.execute("CREATE ROLE paca_effect_receiver NOLOGIN")
            role_created = True
            admin.execute(sql.SQL("CREATE DATABASE {}").format(identifier))
            database_created = True
            with psycopg.connect(admin_dsn, dbname=database, autocommit=True) as owner:
                schema = (Path(__file__).resolve().parents[1] /
                          "ops" / "effect_receiver_schema.sql").read_text()
                owner.execute(schema)
                owner.execute(
                    "CREATE TABLE paca_effect_receiver.effects "
                    "(execution_id uuid PRIMARY KEY, tenant_id text NOT NULL, value integer NOT NULL)"
                )
                owner.execute(
                    "GRANT INSERT ON paca_effect_receiver.effects TO paca_effect_receiver"
                )
            yield admin_dsn, database
        finally:
            if database_created:
                admin.execute(sql.SQL("DROP DATABASE {} WITH (FORCE)").format(identifier))
            if role_created:
                admin.execute("DROP ROLE paca_effect_receiver")


def test_receiver_http_atomic_replay_and_encrypted_commit(receiver_database):
    dsn, database = receiver_database

    @contextmanager
    def connection():
        with psycopg.connect(dsn, dbname=database, autocommit=True) as conn:
            conn.execute("SET ROLE paca_effect_receiver")
            yield conn

    def handler(conn, claims, arguments):
        conn.execute(
            "INSERT INTO paca_effect_receiver.effects VALUES (%s, %s, %s)",
            (claims["execution"], claims["tenant"], arguments["value"]),
        )
        if arguments["value"] == -1:
            raise RuntimeError("synthetic failure after local write")
        return 200, b'{"private":"synthetic-result"}'

    app = FastAPI()
    app.add_api_route("/records/record-a", local_effect_endpoint(
        method="POST", path="/records/record-a", tenant="tenant-a",
        action="records.write", resource="record-a",
        key=KEY, cipher=ReceiptCipher("v1", {"v1": b"e" * 32}, signing_key=KEY),
        authenticate_service=lambda value: value == "synthetic-test-service",
        connection=connection, handler=handler,
    ), methods=["POST"])

    def request_headers(execution, value):
        envelope, signature = sign_request(
            KEY, execution=execution, tenant="tenant-a", action="records.write",
            resource="record-a", method="POST", path="/records/record-a",
            arguments={"value": value}, token_expiry=int(time.time()) + 30,
        )
        return envelope, {
            "Authorization": "Bearer synthetic-test-service",
            "X-PACA-Execution-ID": execution, "Idempotency-Key": execution,
            "X-PACA-Tenant-ID": "tenant-a", "X-PACA-Effect-Envelope": envelope,
            "X-PACA-Effect-Signature": signature,
        }

    # Identical concurrent requests exercise the real unique-key contention and
    # commit/replay path; neither request can perform a second local effect.
    execution = str(uuid4())
    envelope, headers = request_headers(execution, 7)
    def submit():
        with TestClient(app) as client:
            return client.post("/records/record-a", json={"value": 7}, headers=headers)

    with ThreadPoolExecutor(max_workers=2) as executor:
        responses = list(executor.map(lambda _: submit(), range(2)))
    expected = b'{"private":"synthetic-result"}'
    for response in responses:
        assert response.status_code == 200
        assert response.content == expected
        assert response.headers["X-PACA-Effect-Receipt"] == receipt(KEY, envelope, 200, expected)

    # Different signed arguments using that UUID must never become a new effect.
    _, conflicting = request_headers(execution, 8)
    failed_execution = str(uuid4())
    _, failing = request_headers(failed_execution, -1)
    with TestClient(app) as client:
        for body, request in (({"value": 8}, conflicting), ({"value": -1}, failing)):
            rejected = client.post("/records/record-a", json=body, headers=request)
            assert rejected.status_code == 503
            assert "X-PACA-Effect-Receipt" not in rejected.headers

    with psycopg.connect(dsn, dbname=database) as owner:
        assert owner.execute(
            "SELECT value FROM paca_effect_receiver.effects"
        ).fetchall() == [(7,)]
        rows = owner.execute(
            "SELECT tenant_id, status, key_id, sealed_body FROM paca_effect_receiver.receipts"
        ).fetchall()
        assert len(rows) == 1
        assert rows[0][:3] == ("tenant-a", 200, "v1")
        assert expected not in bytes(rows[0][3])
    with connection() as conn:
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            conn.execute("DELETE FROM paca_effect_receiver.receipts")
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            conn.execute("TRUNCATE paca_effect_receiver.receipts")
