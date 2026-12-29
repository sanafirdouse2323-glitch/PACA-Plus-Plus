from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

from agent.paca_client import PACAClient


def test_client_performs_authorize_then_execute_with_same_operation_and_key():
    observed = []

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            observed.append((self.path, self.headers.get("Authorization"),
                             self.headers.get("Idempotency-Key"), body))
            if self.path == "/v1/authorizations":
                result = {
                    "permit_id": "00000000-0000-0000-0000-000000000123",
                    "tenant_id": "tenant-test",
                    "principal_id": "principal-test",
                    "context_digest": "a" * 64,
                    "policy_revision": "paca-test-policy-v1",
                }
            else:
                result = {"execution_id": "exec-123", "status": "succeeded"}
            encoded = json.dumps(result).encode()
            self.send_response(201 if self.path.endswith("authorizations") else 200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(encoded)))
            self.end_headers()
            self.wfile.write(encoded)

        def log_message(self, *_args):
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        client = PACAClient(f"http://127.0.0.1:{server.server_port}", "test-token")
        result = client.authorize_and_execute(
            action="file.read",
            resource_id="report-1",
            arguments={"format": "text"},
            idempotency_key="stable-operation-1",
        )
    finally:
        server.shutdown()
        thread.join()
        server.server_close()

    assert result["status"] == "succeeded"
    assert [entry[0] for entry in observed] == ["/v1/authorizations", "/v1/executions"]
    assert all(entry[1] == "Bearer test-token" for entry in observed)
    assert observed[0][2] is None
    assert observed[1][2] == "stable-operation-1"
    assert observed[0][3] == {
        "action": "file.read", "resource_id": "report-1", "arguments": {"format": "text"}
    }
    assert observed[1][3] == {
        "action": "file.read", "resource_id": "report-1",
        "arguments": {"format": "text"}, "permit_id": "00000000-0000-0000-0000-000000000123"
    }


def test_client_rejects_invalid_configuration_and_key():
    import pytest
    with pytest.raises(ValueError):
        PACAClient("not-a-url", "token")
    with pytest.raises(ValueError):
        PACAClient("http://localhost", "bad\ntoken")
    client = PACAClient("http://localhost", "token")
    with pytest.raises(ValueError):
        client.authorize_and_execute(
            action="file.read", resource_id="r", arguments={}, idempotency_key="bad\nkey"
        )



def test_client_does_not_follow_redirects():
    import pytest
    from agent.paca_client import PACARequestError

    observed = []

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            observed.append(self.path)
            self.send_response(302)
            self.send_header("Location", "http://127.0.0.1:1/collect")
            self.end_headers()

        def log_message(self, *_args):
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        client = PACAClient(f"http://127.0.0.1:{server.server_port}", "test-token")
        with pytest.raises(PACARequestError) as error:
            client.authorize_and_execute(
                action="file.read", resource_id="report-1", arguments={},
                idempotency_key="stable-operation-2",
            )
        assert error.value.status == 302
        assert observed == ["/v1/authorizations"]
    finally:
        server.shutdown()
        thread.join()
        server.server_close()



def test_execution_retry_reuses_the_original_permit_and_idempotency_key():
    from agent.paca_client import PACARequestError
    import pytest

    observed = []
    execution_attempts = 0

    class Handler(BaseHTTPRequestHandler):
        def _send(self, status, payload):
            encoded = json.dumps(payload).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(encoded)))
            self.end_headers()
            self.wfile.write(encoded)

        def do_POST(self):
            nonlocal execution_attempts
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            key = self.headers.get("Idempotency-Key")
            observed.append((self.path, key, body))
            if self.path == "/v1/authorizations":
                self._send(201, {
                    "permit_id": "00000000-0000-0000-0000-000000000123",
                    "tenant_id": "tenant-test",
                    "principal_id": "principal-test",
                    "context_digest": "a" * 64,
                    "policy_revision": "paca-test-policy-v1",
                })
                return
            execution_attempts += 1
            if execution_attempts == 1:
                self._send(503, {"detail": {"code": "temporary_store_failure"}})
            else:
                self._send(200, {"execution_id": "00000000-0000-0000-0000-000000000456",
                                 "status": "succeeded", "idempotent_replay": True})

        def do_GET(self):
            observed.append((self.path, None, None))
            self._send(200, {"status": "succeeded"})

        def log_message(self, *_args):
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        client = PACAClient(f"http://127.0.0.1:{server.server_port}", "test-token")
        with pytest.raises(PACARequestError) as error:
            client.authorize_and_execute(
                action="file.read", resource_id="report-1", arguments={},
                idempotency_key="retry-key-1",
            )
        permit_id = error.value.permit_id
        assert permit_id == "00000000-0000-0000-0000-000000000123"

        result = client.execute(
            action="file.read", resource_id="report-1", arguments={},
            permit_id=permit_id, idempotency_key="retry-key-1",
        )
        assert result["status"] == "succeeded"
        assert observed[1][2]["permit_id"] == observed[2][2]["permit_id"] == permit_id
        assert observed[1][1] == observed[2][1] == "retry-key-1"

        status = client.execution_status("00000000-0000-0000-0000-000000000456")
        assert status["status"] == "succeeded"
        assert observed[-1][0] == "/v1/executions/00000000-0000-0000-0000-000000000456"
    finally:
        server.shutdown()
        thread.join()
        server.server_close()


def test_client_rejects_invalid_execution_identifiers_and_idempotency_keys():
    import pytest

    client = PACAClient("http://localhost", "test-token")
    with pytest.raises(ValueError, match="invalid_permit_id"):
        client.execute(
            action="file.read", resource_id="r", arguments={},
            permit_id="not-a-uuid", idempotency_key="valid-key",
        )
    with pytest.raises(ValueError, match="invalid_idempotency_key"):
        client.execute(
            action="file.read", resource_id="r", arguments={},
            permit_id="00000000-0000-0000-0000-000000000123",
            idempotency_key="contains spaces",
        )


def test_client_rejects_authorization_response_without_verified_identity():
    import pytest
    from agent.paca_client import PACARequestError

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            self.rfile.read(int(self.headers["Content-Length"]))
            payload = {
                "permit_id": "00000000-0000-0000-0000-000000000123",
                "tenant_id": "tenant-test",
                "context_digest": "a" * 64,
                "policy_revision": "paca-test-policy-v1",
            }
            encoded = json.dumps(payload).encode()
            self.send_response(201)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(encoded)))
            self.end_headers()
            self.wfile.write(encoded)

        def log_message(self, *_args):
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        client = PACAClient(f"http://127.0.0.1:{server.server_port}", "test-token")
        with pytest.raises(PACARequestError) as error:
            client.authorize(
                action="file.read", resource_id="report-1", arguments={}
            )
        assert error.value.body == "authorization_response_missing_principal"
    finally:
        server.shutdown()
        thread.join()
        server.server_close()


def test_dpop_client_creates_fresh_proofs_for_each_request_without_bearer_fallback():
    import base64
    import hashlib

    from agent.paca_client import ES256ProofFactory

    observed = []
    coordinate = base64.urlsafe_b64encode(bytes(32)).decode().rstrip("=")
    factory = ES256ProofFactory(
        {"kty": "EC", "crv": "P-256", "x": coordinate, "y": coordinate},
        lambda signing_input: bytes(64),  # transport contract only, not a valid signature
    )

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            observed.append((self.headers["Authorization"], self.headers["DPoP"]))
            body = b'{"status":"succeeded"}'
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_args):
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    origin = f"http://127.0.0.1:{server.server_port}"
    execution_id = "00000000-0000-0000-0000-000000000123"
    try:
        client = PACAClient(origin, "test-token", proof_factory=factory)
        for _ in range(2):
            assert client.execution_status(execution_id)["status"] == "succeeded"
    finally:
        server.shutdown()
        thread.join()
        server.server_close()
    assert all(scheme == "DPoP test-token" for scheme, _ in observed)
    claims = []
    for _, proof in observed:
        part = proof.split(".")[1]
        claims.append(json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4))))
    assert claims[0]["jti"] != claims[1]["jti"]
    for claim in claims:
        assert claim["htm"] == "GET"
        assert claim["htu"] == origin + "/v1/executions/" + execution_id
        assert claim["ath"] == base64.urlsafe_b64encode(hashlib.sha256(b"test-token").digest()).decode().rstrip("=")


def test_proof_generation_failure_does_not_send_bearer_request():
    import pytest
    from agent.paca_client import PACARequestError

    client = PACAClient("http://localhost", "token", proof_factory=lambda *args: "bad")
    with pytest.raises(PACARequestError) as exc:
        client.authorize(action="file.read", resource_id="r", arguments={})
    assert exc.value.body == "dpop_proof_generation_failed"
