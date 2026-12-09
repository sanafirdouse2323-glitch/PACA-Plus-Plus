"""Temporary fail-closed HTTP maintenance listener for schema upgrades."""

import http.server
import json
import os
import urllib.parse


class MaintenanceHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def _respond(self) -> None:
        path = urllib.parse.urlsplit(self.path).path
        if path == "/readyz":
            status = 200
            payload = {
                "status": "maintenance",
                "ready": True,
            }
        else:
            status = 503
            payload = {
                "error": "maintenance",
                "detail": "PACA++ is temporarily unavailable during a controlled schema upgrade.",
            }
        body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)
        self.close_connection = True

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
    server = http.server.ThreadingHTTPServer(("0.0.0.0", port), MaintenanceHandler)
    server.serve_forever(poll_interval=0.25)


if __name__ == "__main__":
    main()
