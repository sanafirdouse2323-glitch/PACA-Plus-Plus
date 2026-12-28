from __future__ import annotations

from fastapi import APIRouter, HTTPException
from fastapi.responses import HTMLResponse

from .console_response import render_console_response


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

        return render_console_response("demo")

    return router
