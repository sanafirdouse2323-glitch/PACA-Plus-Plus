from __future__ import annotations

import html as html_tools
import os
import re
import secrets
from importlib.resources import files

from fastapi import APIRouter
from fastapi.responses import HTMLResponse

_CSP_NONCE_PLACEHOLDER = "__PACA_CSP_NONCE__"


def create_governance_console_router(*, issuer: str = "", audience: str = "") -> APIRouter:
    """Serve the same-origin governance UI; all data remains behind authenticated APIs."""
    router = APIRouter()
    client = os.environ.get("PACA_DASHBOARD_CLIENT_ID", "").strip()
    origin = ""
    if client:
        if not re.fullmatch(r"[A-Za-z0-9_-]{8,128}", client) or not audience:
            raise ValueError("Invalid dashboard client or audience")
        if not re.fullmatch(r"https://[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)+/?", issuer):
            raise ValueError("Dashboard sign-in needs a trusted HTTPS issuer origin")
        origin = issuer.rstrip("/")

    @router.get("/governance", include_in_schema=False)
    def governance_console() -> HTMLResponse:
        nonce = secrets.token_urlsafe(18)
        template = files("paca_service").joinpath("governance.html").read_text(encoding="utf-8")
        if _CSP_NONCE_PLACEHOLDER not in template:
            raise RuntimeError("PACA++ governance console template is missing its CSP nonce marker.")
        html = template.replace(_CSP_NONCE_PLACEHOLDER, nonce)
        html = html.replace("__PACA_LOGIN_ORIGIN__", origin).replace("__PACA_PUBLIC_CLIENT__", client)
        html = html.replace("__PACA_LOGIN_AUDIENCE__", html_tools.escape(audience if client else "", quote=True))
        connect = "connect-src 'self'" + (" " + origin if origin else "")
        csp = (
            "default-src 'none'; "
            f"script-src 'nonce-{nonce}'; "
            f"style-src 'nonce-{nonce}'; "
            f"{connect}; "
            "img-src 'none'; "
            "font-src 'none'; "
            "object-src 'none'; "
            "base-uri 'none'; "
            "form-action 'none'; "
            "frame-ancestors 'none'"
        )
        return HTMLResponse(
            content=html,
            headers={
                "Cache-Control": "no-store, max-age=0",
                "Content-Security-Policy": csp,
                "X-Content-Type-Options": "nosniff",
                "X-Frame-Options": "DENY",
                "Referrer-Policy": "no-referrer",
                "Cross-Origin-Resource-Policy": "same-origin",
                "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
            },
        )

    return router
