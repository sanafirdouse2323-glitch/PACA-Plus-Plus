"""Real loopback HTTP contract test; no hosted credentials or provider calls.

The upstream server owns its resource ACL and SQLite transaction independently
of PACA. This is not evidence of any external enterprise provider integration.
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Thread
from types import SimpleNamespace
from uuid import uuid4

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

from paca_service.adapters import EffectRejected, EffectRequest, HttpAPIAdapter
from paca_service.auth import AuthenticationError, JWTAuthenticator, Principal


def test_real_http_upstream_authentication_tenant_acl_and_idempotency(tmp_path):
    db = tmp_path / "upstream.sqlite"
    with sqlite3.connect(db) as con:
        con.executescript("""
            CREATE TABLE documents (tenant TEXT, id TEXT, title TEXT,
                revision INTEGER DEFAULT 0, PRIMARY KEY (tenant,id));
            INSERT INTO documents VALUES ('tenant-a','doc-a','original',0);
            INSERT INTO documents VALUES ('tenant-b','doc-b','private',0);
            CREATE TABLE receipts (tenant TEXT, execution TEXT, digest TEXT, response TEXT,
                PRIMARY KEY (tenant,execution));
        """)
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    issuer, audience = "https://identity.example/", "independent-resource"
    now = int(datetime.now(UTC).timestamp())

    def issue(tenant, subject="gateway-service", scope="document:write", aud=audience):
        return jwt.encode(
            {"iss": issuer, "aud": aud, "sub": subject, "tenant_id": tenant,
             "token_use": "access", "scope": scope, "iat": now, "exp": now + 300},
            key, algorithm="RS256",
        )

    verifier = JWTAuthenticator(
        issuer, audience, issuer + "jwks",
        jwks_client=SimpleNamespace(
            get_signing_key_from_jwt=lambda _: SimpleNamespace(key=key.public_key())
        ),
    )

    class Upstream(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def reply(self, status, payload):
            raw = json.dumps(payload).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_PATCH(self):
            scheme, _, token = self.headers.get("Authorization", "").partition(" ")
            try:
                if scheme != "Bearer":
                    raise AuthenticationError("credential_required")
                principal = verifier.authenticate(token)
            except AuthenticationError:
                return self.reply(401, {"code": "unauthenticated"})
            tenant = self.headers.get("X-PACA-Tenant-ID")
            resource = self.headers.get("X-PACA-Resource-ID")
            execution = self.headers.get("Idempotency-Key")
            if (principal.subject != "gateway-service" or "document:write" not in principal.scopes
                    or principal.tenant_id != tenant or self.path != "/documents/" + str(resource)
                    or self.headers.get("X-PACA-Action") != "document.update"
                    or not execution or execution != self.headers.get("X-PACA-Execution-ID")):
                return self.reply(403, {"code": "upstream_authorization_denied"})
            if not 0 < int(self.headers.get("Content-Length", "0")) <= 4096:
                return self.reply(400, {"code": "invalid_body"})
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            if set(body) != {"title"} or not isinstance(body["title"], str):
                return self.reply(400, {"code": "invalid_body"})
            digest = hashlib.sha256(json.dumps([resource, body], sort_keys=True).encode()).hexdigest()
            with sqlite3.connect(db, isolation_level="IMMEDIATE") as con:
                con.execute("BEGIN IMMEDIATE")
                row = con.execute(
                    "SELECT title, revision FROM documents WHERE tenant=? AND id=?", (tenant, resource)
                ).fetchone()
                if row is None:
                    return self.reply(403, {"code": "resource_denied"})
                prior = con.execute(
                    "SELECT digest,response FROM receipts WHERE tenant=? AND execution=?", (tenant, execution)
                ).fetchone()
                if prior:
                    return self.reply(200, json.loads(prior[1])) if prior[0] == digest else self.reply(
                        409, {"code": "execution_conflict"}
                    )
                result = {"revision": row[1] + 1}
                con.execute(
                    "UPDATE documents SET title=?,revision=revision+1 WHERE tenant=? AND id=?",
                    (body["title"], tenant, resource),
                )
                con.execute("INSERT INTO receipts VALUES (?,?,?,?)",
                            (tenant, execution, digest, json.dumps(result)))
            # The transaction is committed before a successful response.
            return self.reply(200, result)

    server = ThreadingHTTPServer(("127.0.0.1", 0), Upstream)
    worker = Thread(target=server.serve_forever, daemon=True)
    worker.start()
    base = f"http://127.0.0.1:{server.server_port}"
    token = issue("tenant-a")
    execution = str(uuid4())
    route = {"document.update": {
        "method": "PATCH", "path": "/documents/{resource_id}",
        "argument_fields": {"title": "string"}, "required_arguments": ["title"],
        "effect_not_applied_statuses": [400, 401, 403, 409],
    }}

    def effect(tenant, resource, title):
        principal = Principal("caller", tenant, (), ("document:write",), ())
        return EffectRequest(execution, principal, "document.update", resource, {"title": title},
                             {"resource": {"id": resource, "tenant_id": tenant}})

    adapter = HttpAPIAdapter(base, route, 2, bearer_token=token, allowed_tenants=("tenant-a",))
    try:
        first = adapter.execute(effect("tenant-a", "doc-a", "approved"))
        replay = adapter.execute(effect("tenant-a", "doc-a", "approved"))
        assert first == replay
        with pytest.raises(EffectRejected):
            adapter.execute(effect("tenant-a", "doc-a", "changed"))
        with pytest.raises(EffectRejected):
            adapter.execute(effect("tenant-a", "doc-b", "unauthorized"))
        with pytest.raises(EffectRejected):
            adapter.execute(effect("tenant-b", "doc-b", "unauthorized"))
        headers = {
            "X-PACA-Tenant-ID": "tenant-b", "X-PACA-Resource-ID": "doc-b",
            "X-PACA-Action": "document.update", "Idempotency-Key": execution,
            "X-PACA-Execution-ID": execution,
        }
        with httpx.Client(trust_env=False, timeout=2) as client:
            url = base + "/documents/doc-b"
            assert client.patch(url, headers=headers, json={"title": "forged"}).status_code == 401
            assert client.patch(url, headers={**headers, "Authorization": "Bearer " + token},
                                json={"title": "forged"}).status_code == 403
            wrong = issue("tenant-b", aud="wrong-audience")
            assert client.patch(url, headers={**headers, "Authorization": "Bearer " + wrong},
                                json={"title": "forged"}).status_code == 401
        with sqlite3.connect(db) as con:
            assert con.execute("SELECT title,revision FROM documents WHERE tenant='tenant-a'").fetchone() == ("approved", 1)
            assert con.execute("SELECT title,revision FROM documents WHERE tenant='tenant-b'").fetchone() == ("private", 0)
            assert con.execute("SELECT count(*) FROM receipts").fetchone() == (1,)
    finally:
        adapter.close()
        server.shutdown()
        server.server_close()
        worker.join(timeout=3)
