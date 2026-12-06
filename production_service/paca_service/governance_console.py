from __future__ import annotations

import secrets
from importlib.resources import files

from fastapi import APIRouter
from fastapi.responses import HTMLResponse

_CSP_NONCE_PLACEHOLDER = "__PACA_CSP_NONCE__"


def create_governance_console_router() -> APIRouter:
    """Serve the same-origin governance UI; all data remains behind authenticated APIs."""
    router = APIRouter()

    @router.get("/governance", include_in_schema=False)
    def governance_console() -> HTMLResponse:
        nonce = secrets.token_urlsafe(18)
        template = files("paca_service").joinpath("governance.html").read_text(encoding="utf-8")
        if _CSP_NONCE_PLACEHOLDER not in template:
            raise RuntimeError("PACA++ governance console template is missing its CSP nonce marker.")
        html = template.replace(_CSP_NONCE_PLACEHOLDER, nonce)
        csp = (
            "default-src 'none'; "
            f"script-src 'nonce-{nonce}'; "
            f"style-src 'nonce-{nonce}'; "
            "connect-src 'self'; "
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
