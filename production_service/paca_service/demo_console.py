from __future__ import annotations

import secrets
from importlib.resources import files

from fastapi import APIRouter, HTTPException
from fastapi.responses import HTMLResponse

_CSP_NONCE_PLACEHOLDER = "__PACA_CSP_NONCE__"


def create_demo_console_router(enabled: bool) -> APIRouter:
    """Create the opt-in, same-origin browser console route.

    The console is a thin client for the existing authenticated gateway API.
    It does not issue identity tokens, provision resources, or bypass API auth.
    """
    router = APIRouter()

    @router.get("/demo", include_in_schema=False)
    def demo_console() -> HTMLResponse:
        if not enabled:
            # Keep the route indistinguishable from an absent feature when disabled.
            raise HTTPException(status_code=404)

        nonce = secrets.token_urlsafe(18)
        template = files("paca_service").joinpath("demo.html").read_text(encoding="utf-8")
        if _CSP_NONCE_PLACEHOLDER not in template:
            raise RuntimeError("PACA++ demo console template is missing its CSP nonce marker.")
        html = template.replace(_CSP_NONCE_PLACEHOLDER, nonce)
        csp = (
            "default-src 'none'; "
            f"script-src 'nonce-{nonce}'; "
            f"style-src 'nonce-{nonce}'; "
            "connect-src 'self'; "
            "img-src 'self' data:; "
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
