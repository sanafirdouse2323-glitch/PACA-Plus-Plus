from __future__ import annotations

import json
import pathlib
import secrets
import socket
import ssl
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer

from production_service.opa.remote_auth.railway_entrypoint import (
    StartupConfigurationError,
    prepare_runtime,
)
from production_service.scripts.test_mtls_opa_container import b64file, context, credentials

from paca_service.config import ConfigurationError, Settings
from paca_service.opa_tls import client_tls_context


class OpaMutualTlsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temporary = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.temporary.cleanup)
        cls.root = pathlib.Path(cls.temporary.name)
        credentials(cls.root)

    def server_env(self):
        return {
            "PACA_OPA_AUTH_MODE": "mtls",
            "PACA_OPA_CLIENT_CA_PEM_B64": b64file(self.root / "client-ca.crt"),
            "PACA_OPA_TLS_CERT_PEM_B64": b64file(self.root / "server.crt"),
            "PACA_OPA_TLS_KEY_PEM_B64": b64file(self.root / "server.key"),
        }

    def gateway_env(self):
        return {
            "PACA_DATABASE_URL": f"postgresql://paca_runtime:{secrets.token_hex(16)}@database:5432/paca",
            "PACA_TENANT_CONTEXT_HMAC_KEY": secrets.token_hex(32),
            "PACA_EXPECTED_POLICY_REVISION": "sha256:" + "a" * 64,
            "PACA_OPA_URL": "https://opa.example.test:8080",
            "PACA_OPA_TLS_CA_PEM": (self.root / "server-ca.crt").read_text(),
            "PACA_OPA_TLS_CLIENT_CERT_PEM_B64": b64file(self.root / "api.crt"),
            "PACA_OPA_TLS_CLIENT_KEY_PEM_B64": b64file(self.root / "api.key"),
            "PACA_JWT_ISSUER": "https://identity.example.org/",
            "PACA_JWT_AUDIENCE": "paca-api",
            "PACA_JWT_JWKS_URL": "https://identity.example.org/keys",
            "PACA_API_ROUTES_JSON": "{}",
        }

    def test_gateway_settings_reject_mixed_missing_and_mismatched_credentials(self):
        env = self.gateway_env()
        settings = Settings.from_env(env)
        self.assertIsNone(settings.opa_oauth_token_url)
        self.assertNotIn(env["PACA_OPA_TLS_CLIENT_KEY_PEM_B64"], repr(settings))
        for override in (
            {"PACA_OPA_TLS_CLIENT_KEY_PEM_B64": ""},
            {"PACA_OPA_TLS_CLIENT_KEY_PEM_B64": b64file(self.root / "other.key")},
            {"PACA_OPA_TLS_CA_PEM": ""},
            {"PACA_OPA_BEARER_TOKEN": "not-allowed"},
            {"PACA_OPA_URL": "http://opa:8181"},
            {
                "PACA_OPA_OAUTH_TOKEN_URL": "https://id.example.test/token",
                "PACA_OPA_OAUTH_CLIENT_ID": "fixture",
                "PACA_OPA_OAUTH_CLIENT_SECRET": secrets.token_hex(16),
                "PACA_OPA_OAUTH_AUDIENCE": "https://opa.example.test/",
            },
        ):
            with self.subTest(keys=list(override)), self.assertRaises(ConfigurationError):
                Settings.from_env({**env, **override})

    def test_server_mode_rejects_mixed_and_missing_trust(self):
        with tempfile.TemporaryDirectory() as folder:
            root = pathlib.Path(folder)
            bundle = root / "bundle"
            bundle.mkdir()
            (bundle / "data.json").write_text(json.dumps({
                "paca": {"meta": {"revision": "sha256:" + "a" * 64}}
            }))
            env = self.server_env()
            _, key, data = prepare_runtime(env, bundle, root / "runtime")
            self.assertEqual(json.loads(data.read_text()), {"paca_opa_auth": {"mode": "mtls"}})
            self.assertEqual(key.stat().st_mode & 0o777, 0o600)
            self.assertTrue((root / "runtime" / "client-ca.crt").is_file())
            for override in (
                {"PACA_OPA_AUTH_MODE": "off"},
                {"PACA_OPA_CLIENT_CA_PEM_B64": ""},
                {"PACA_OPA_CLIENT_CA_PEM_B64": b64file(self.root / "client-ca.key")},
                {"PACA_OPA_AUTH_CONFIG_JSON": "{}"},
                {"PACA_OPA_AUTH_MODE": "token"},
            ):
                with self.subTest(keys=list(override)), self.assertRaises(StartupConfigurationError):
                    prepare_runtime({**env, **override}, bundle, root / "runtime")

    def handshake(self, client: ssl.SSLContext, host: str = "127.0.0.1"):
        server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        server.load_cert_chain(self.root / "server.crt", self.root / "server.key")
        server.load_verify_locations(cafile=str(self.root / "client-ca.crt"))
        server.verify_mode = ssl.CERT_REQUIRED
        results = []
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen()
            listener.settimeout(3)

            def peer():
                try:
                    conn, _ = listener.accept()
                    with conn, server.wrap_socket(conn, server_side=True) as tls:
                        results.append(tls.getpeercert()["subject"])
                        tls.sendall(b"ok")
                except (OSError, ssl.SSLError):
                    results.append(None)

            thread = threading.Thread(target=peer, daemon=True)
            thread.start()
            try:
                with (
                    socket.create_connection(listener.getsockname(), timeout=3) as conn,
                    client.wrap_socket(conn, server_hostname=host) as tls,
                ):
                    result = tls.recv(2)
            except (OSError, ssl.SSLError):
                result = None
            thread.join(5)
            self.assertFalse(thread.is_alive())
        return result, results

    def test_real_tls_handshakes_reject_wrong_trust_and_hostname(self):
        good = context(self.root, "api")
        self.assertEqual(self.handshake(good), (b"ok", [((("commonName", "paca-api"),),)]))
        anonymous = ssl.create_default_context(cafile=str(self.root / "server-ca.crt"))
        wrong_ca = client_tls_context(
            (self.root / "untrusted-ca.crt").read_text(),
            b64file(self.root / "api.crt"), b64file(self.root / "api.key"),
        )
        for tls, host in (
            (anonymous, "127.0.0.1"), (context(self.root, "forged"), "127.0.0.1"),
            (wrong_ca, "127.0.0.1"), (good, "wrong.example.test"),
        ):
            with self.subTest(host=host):
                self.assertIsNone(self.handshake(tls, host)[0])


    def test_gateway_opa_client_uses_mtls_without_bearer(self):
        from paca_service.opa import OPAClient, PolicyEngineUnavailable

        revision = "sha256:" + "a" * 64
        requests = []

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                requests.append((self.path, self.headers.get("Authorization")))
                self.rfile.read(int(self.headers["Content-Length"]))
                body = json.dumps({
                    "result": {"allow": False, "reason": "test", "policy_revision": revision}
                }).encode()
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *_args):
                pass

        with HTTPServer(("127.0.0.1", 0), Handler) as server:
            tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            tls.minimum_version = ssl.TLSVersion.TLSv1_2
            tls.load_cert_chain(self.root / "server.crt", self.root / "server.key")
            tls.load_verify_locations(cafile=str(self.root / "client-ca.crt"))
            tls.verify_mode = ssl.CERT_REQUIRED
            server.socket = tls.wrap_socket(server.socket, server_side=True)
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                def make_client(identity):
                    return OPAClient(
                        f"https://127.0.0.1:{server.server_port}",
                        "/v1/data/paca/authz/decision", revision,
                        tls_ca_pem=(self.root / "server-ca.crt").read_text(),
                        tls_client_cert_pem_b64=b64file(self.root / f"{identity}.crt"),
                        tls_client_key_pem_b64=b64file(self.root / f"{identity}.key"),
                    )

                good = make_client("api")
                self.addCleanup(good.close)
                self.assertFalse(good.evaluate({}).allowed)
                bad = make_client("forged")
                self.addCleanup(bad.close)
                with self.assertRaises(PolicyEngineUnavailable):
                    bad.evaluate({})
                self.assertEqual(requests, [("/v1/data/paca/authz/decision", None)])
            finally:
                server.shutdown()
                thread.join(5)
