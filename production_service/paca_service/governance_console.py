from __future__ import annotations

import html as html_tools
import os
import re

from fastapi import APIRouter
from fastapi.responses import HTMLResponse

from .console_response import render_console_response


def create_governance_console_router(*, issuer: str = "", audience: str = "",
                                     dpop_available: bool = False) -> APIRouter:
    """Serve the same-origin governance UI; all data remains behind authenticated APIs."""
    router = APIRouter()
    client = os.environ.get("PACA_DASHBOARD_CLIENT_ID", "").strip()
    origin = ""
    dpop = os.environ.get("PACA_DASHBOARD_DPOP_ENABLED", "false").lower()
    if dpop not in {"true", "false"} or (dpop == "true" and (not client or not dpop_available)):
        raise ValueError("Dashboard DPoP requires a configured gateway origin and client")
    if client:
        if not re.fullmatch(r"[A-Za-z0-9_-]{8,128}", client) or not audience:
            raise ValueError("Invalid dashboard client or audience")
        if not re.fullmatch(r"https://[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)+/?", issuer):
            raise ValueError("Dashboard sign-in needs a trusted HTTPS issuer origin")
        origin = issuer.rstrip("/")

    @router.get("/governance", include_in_schema=False)
    def governance_console() -> HTMLResponse:
        return render_console_response(
            "governance",
            login_origin=origin,
            substitutions={
                "__PACA_LOGIN_ORIGIN__": origin,
                "__PACA_PUBLIC_CLIENT__": client,
                "__PACA_LOGIN_DPOP__": dpop,
                "__PACA_LOGIN_AUDIENCE__": html_tools.escape(audience if client else "", quote=True),
            },
        )

    return router
