"""Tests for the temporary fail-closed maintenance listener."""

import importlib.util
import pathlib
import threading
import urllib.error
import urllib.request

MODULE_PATH = (
    pathlib.Path(__file__).resolve().parents[1]
    / "paca_service"
    / "maintenance.py"
)
SPEC = importlib.util.spec_from_file_location("paca_maintenance", MODULE_PATH)
assert SPEC is not None and SPEC.loader is not None
maintenance = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(maintenance)


def test_maintenance_listener_only_keeps_readiness_alive() -> None:
    server = maintenance.ThreadingHTTPServer(
        ("127.0.0.1", 0),
        maintenance.MaintenanceHandler,
    )
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{server.server_address[1]}"
    try:
        with urllib.request.urlopen(base + "/readyz", timeout=2) as response:
            assert response.status == 200
            assert response.headers["Cache-Control"] == "no-store"
            body = response.read().decode("utf-8")
            assert '"status":"maintenance"' in body

        head_request = urllib.request.Request(base + "/readyz", method="HEAD")
        with urllib.request.urlopen(head_request, timeout=2) as response:
            assert response.status == 200
            assert response.headers["Content-Length"] == str(len(body))
            assert response.read() == b""

        try:
            urllib.request.urlopen(base + "/readyz/enforcement", timeout=2)
        except urllib.error.HTTPError as exc:
            assert exc.code == 503
        else:
            raise AssertionError("maintenance passed enterprise enforcement readiness")

        options_request = urllib.request.Request(base + "/readyz", method="OPTIONS")
        try:
            urllib.request.urlopen(options_request, timeout=2)
        except urllib.error.HTTPError as exc:
            assert exc.code == 503
        else:
            raise AssertionError("OPTIONS /readyz must be blocked during maintenance")

        unsupported_request = urllib.request.Request(base + "/readyz", method="TRACE")
        try:
            urllib.request.urlopen(unsupported_request, timeout=2)
        except urllib.error.HTTPError as exc:
            assert exc.code == 503
        else:
            raise AssertionError("unsupported method was not blocked during maintenance")

        try:
            urllib.request.urlopen(base + "/v1/authorizations", timeout=2)
        except urllib.error.HTTPError as exc:
            assert exc.code == 503
            assert exc.headers["Cache-Control"] == "no-store"
        else:
            raise AssertionError("protected API path was not blocked during maintenance")

        request = urllib.request.Request(
            base + "/v1/authorizations",
            data=b"{}",
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            urllib.request.urlopen(request, timeout=2)
        except urllib.error.HTTPError as exc:
            assert exc.code == 503
        else:
            raise AssertionError("POST path was not blocked during maintenance")
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)
