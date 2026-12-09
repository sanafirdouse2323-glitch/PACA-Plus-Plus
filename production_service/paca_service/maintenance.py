"""Temporary fail-closed HTTP maintenance listener for schema upgrades."""

import json
import os
import urllib.parse

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


MAINTENANCE_PAYLOAD = {
    "error": "maintenance",
    "detail": "PACA++ is temporarily unavailable during a controlled schema upgrade.",
}


class MaintenanceHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def _write_response(self, status: int, payload: dict, *, include_body: bool) -> None:
        body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Connection", "close")
        self.end_headers()
        if include_body:
            self.wfile.write(body)
        self.close_connection = True

    def _respond(self) -> None:
        path = urllib.parse.urlsplit(self.path).path
        readiness_request = path == "/readyz" and self.command in {"GET", "HEAD"}
        if readiness_request:
            self._write_response(
                200,
                {"status": "maintenance", "ready": True},
                include_body=self.command != "HEAD",
            )
        else:
            self._write_response(
                503,
                MAINTENANCE_PAYLOAD,
                include_body=self.command != "HEAD",
            )

    def send_error(
        self,
        code: int,
        message: str | None = None,
        explain: str | None = None,
    ) -> None:
        # Unknown methods and malformed requests must also fail closed.
        self._write_response(
            503,
            MAINTENANCE_PAYLOAD,
            include_body=getattr(self, "command", None) != "HEAD",
        )

    def do_GET(self) -> None:
        self._respond()

    def do_HEAD(self) -> None:
        self._respond()

    def do_POST(self) -> None:
        self._respond()

    def do_PUT(self) -> None:
        self._respond()

    def do_PATCH(self) -> None:
        self._respond()

    def do_DELETE(self) -> None:
        self._respond()

    def do_OPTIONS(self) -> None:
        self._respond()

    def log_message(self, fmt: str, *args: object) -> None:
        # Avoid logging request paths, query strings, headers or bodies.
        return


def main() -> None:
    port = int(os.environ.get("PORT", "8000"))
    server = ThreadingHTTPServer(("0.0.0.0", port), MaintenanceHandler)
    server.serve_forever(poll_interval=0.25)


if __name__ == "__main__":
    main()
