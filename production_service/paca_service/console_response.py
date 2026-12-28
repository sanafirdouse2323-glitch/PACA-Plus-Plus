"""Shared security boundary for the same-origin operator HTML consoles."""
from __future__ import annotations

import secrets
from importlib.resources import files
from typing import Literal

from fastapi.responses import HTMLResponse

_CSP_NONCE_PLACEHOLDER = "__PACA_CSP_NONCE__"


def render_console_response(
    console: Literal["demo", "governance"],
    *,
    login_origin: str = "",
    substitutions: dict[str, str] | None = None,
) -> HTMLResponse:
    """Render only the two fixed templates; callers validate login configuration."""
    if console not in ("demo", "governance"):
        raise ValueError("Unknown operator console")
    if console == "demo" and (login_origin or substitutions):
        raise ValueError("Diagnostic console cannot use external login configuration")

    nonce = secrets.token_urlsafe(18)
    template = files("paca_service").joinpath(f"{console}.html").read_text(encoding="utf-8")
    if _CSP_NONCE_PLACEHOLDER not in template:
        raise RuntimeError(f"PACA++ {console} console template is missing its CSP nonce marker.")
    html = template.replace(_CSP_NONCE_PLACEHOLDER, nonce)
    for marker, value in (substitutions or {}).items():
        html = html.replace(marker, value)

    connect = "connect-src 'self'" + (" " + login_origin if login_origin else "")
    media = "img-src 'self' data:;" if console == "demo" else "img-src 'none'; font-src 'none';"
    csp = (
        "default-src 'none'; "
        f"script-src 'nonce-{nonce}'; "
        f"style-src 'nonce-{nonce}'; "
        f"{connect}; "
        f"{media} "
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
