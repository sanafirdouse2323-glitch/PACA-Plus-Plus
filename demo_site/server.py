from __future__ import annotations

import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit


ROOT = Path(__file__).resolve().parent
ASSETS = {
    "/": (ROOT / "index.html", "text/html; charset=utf-8"),
    "/index.html": (ROOT / "index.html", "text/html; charset=utf-8"),
    "/app.js": (ROOT / "app.js", "text/javascript; charset=utf-8"),
}


class DemoHandler(BaseHTTPRequestHandler):
    server_version = "PACA-Demo"
    sys_version = ""

    def log_message(self, _format: str, *args: object) -> None:
        return

    def _headers(self, status: int, content_type: str, length: int) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(length))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'none'; style-src 'unsafe-inline'; script-src 'self'; "
            "img-src data:; connect-src 'none'; font-src 'none'; form-action 'none'; "
            "base-uri 'none'; frame-ancestors 'none'; object-src 'none'",
        )
        self.end_headers()

    def _serve(self, method: str) -> None:
        path = urlsplit(self.path).path
        if path == "/healthz":
            body = b"ok"
            self._headers(200, "text/plain; charset=utf-8", len(body))
            if method == "GET":
                self.wfile.write(body)
            return
        asset = ASSETS.get(path)
        if asset is None:
            body = b"Not found"
            self._headers(404, "text/plain; charset=utf-8", len(body))
            if method == "GET":
                self.wfile.write(body)
            return
        file_path, content_type = asset
        body = file_path.read_bytes()
        self._headers(200, content_type, len(body))
        if method == "GET":
            self.wfile.write(body)

    def do_GET(self) -> None:
        self._serve("GET")

    def do_HEAD(self) -> None:
        self._serve("HEAD")

    def do_POST(self) -> None:
        body = b"Method not allowed"
        self._headers(405, "text/plain; charset=utf-8", len(body))
        self.wfile.write(body)


def main() -> None:
    port = int(os.environ.get("PORT", "8080"))
    with ThreadingHTTPServer(("0.0.0.0", port), DemoHandler) as server:
        server.serve_forever()


if __name__ == "__main__":
    main()
