from __future__ import annotations

import json
import logging
import re
import secrets
import time
from contextvars import ContextVar, Token
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any
from uuid import uuid4

from starlette.types import ASGIApp, Message, Receive, Scope, Send

from .metrics import observe_http_request

_TRACEPARENT_RE = re.compile(r"^00-([0-9a-f]{32})-([0-9a-f]{16})-([0-9a-f]{2})$")

@dataclass(frozen=True)
class TraceContext:
    trace_id: str
    parent_id: str
    trace_flags: str = "01"

    def to_header(self) -> str:
        return f"00-{self.trace_id}-{self.parent_id}-{self.trace_flags}"


class TraceparentParser:
    """Parse W3C version-00 trace context and create a local child context."""

    @staticmethod
    def parse_or_create(header_value: str | None) -> TraceContext:
        if isinstance(header_value, str):
            clean = header_value.strip().lower()
            match = _TRACEPARENT_RE.fullmatch(clean)
            if match:
                trace_id, parent_id, flags = match.groups()
                if trace_id != "0" * 32 and parent_id != "0" * 16:
                    return TraceContext(
                        trace_id=trace_id,
                        parent_id=secrets.token_hex(8),
                        trace_flags=flags,
                    )
        return TraceContext(
            trace_id=secrets.token_hex(16),
            parent_id=secrets.token_hex(8),
            trace_flags="01",
        )


_CURRENT_TRACE: ContextVar[TraceContext | None] = ContextVar("paca_trace_context", default=None)
_CURRENT_REQUEST_ID: ContextVar[str | None] = ContextVar("paca_request_id", default=None)


def current_traceparent_header() -> str | None:
    context = _CURRENT_TRACE.get()
    return context.to_header() if context else None


def child_traceparent_header() -> str | None:
    """Create a distinct child span context for one outbound HTTP request."""
    context = _CURRENT_TRACE.get()
    if context is None:
        return None
    child = TraceContext(
        trace_id=context.trace_id,
        parent_id=secrets.token_hex(8),
        trace_flags=context.trace_flags,
    )
    return child.to_header()


def current_trace_id() -> str | None:
    context = _CURRENT_TRACE.get()
    return context.trace_id if context else None


def current_request_id() -> str | None:
    return _CURRENT_REQUEST_ID.get()


def suppress_sensitive_access_logs() -> None:
    """Avoid raw request-target and upstream URL logging by framework clients."""
    logging.getLogger("uvicorn.access").disabled = True
    logging.getLogger("httpx").setLevel(logging.WARNING)


class JsonLogFormatter(logging.Formatter):
    """Emit allow-listed JSON fields; never serialize arbitrary LogRecord extras."""

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "timestamp": datetime.fromtimestamp(record.created, UTC).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }
        request_id = getattr(record, "request_id", None) or current_request_id()
        trace_id = getattr(record, "trace_id", None) or current_trace_id()
        if request_id:
            payload["request_id"] = request_id
        if trace_id:
            payload["trace_id"] = trace_id

        for field in ("http_method", "http_route", "http_status", "duration_ms"):
            value = getattr(record, field, None)
            if value is not None:
                payload[field] = value
        if record.exc_info and record.exc_info[0]:
            payload["exception_type"] = record.exc_info[0].__name__
        return json.dumps(payload, separators=(",", ":"), ensure_ascii=True, allow_nan=False)


class RequestObservabilityMiddleware:
    """Add request ID, W3C trace-context propagation and low-cardinality request logs.

    This provides correlation and structured request logs, not an OpenTelemetry
    SDK/exporter, distributed metrics backend or authentication/rate-limit control.
    """

    def __init__(self, app: ASGIApp) -> None:
        self.app = app
        self.logger = logging.getLogger("paca.http")

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        trace_headers = [
            value.decode("latin-1")
            for name, value in scope.get("headers", [])
            if name.lower() == b"traceparent"
        ]
        # A duplicate trace context is ambiguous; start a new local trace.
        incoming_traceparent = trace_headers[0] if len(trace_headers) == 1 else None
        trace_context = TraceparentParser.parse_or_create(incoming_traceparent)
        request_id = uuid4().hex
        state = scope.setdefault("state", {})
        state["request_id"] = request_id
        state["trace_id"] = trace_context.trace_id
        state["traceparent"] = trace_context.to_header()

        trace_token: Token[TraceContext | None] = _CURRENT_TRACE.set(trace_context)
        request_token: Token[str | None] = _CURRENT_REQUEST_ID.set(request_id)
        started = time.perf_counter()
        status_code = 500

        async def send_with_context(message: Message) -> None:
            nonlocal status_code
            if message["type"] == "http.response.start":
                status_code = int(message["status"])
                response_headers = [
                    (name, value)
                    for name, value in message.get("headers", [])
                    if name.lower() not in {b"x-request-id", b"traceparent"}
                ]
                response_headers.extend([
                    (b"x-request-id", request_id.encode("ascii")),
                    (b"traceparent", trace_context.to_header().encode("ascii")),
                ])
                message = {**message, "headers": response_headers}
            await send(message)

        try:
            await self.app(scope, receive, send_with_context)
        finally:
            duration_ms = round((time.perf_counter() - started) * 1000, 3)
            route = scope.get("route")
            route_template = getattr(route, "path", None) or "unmatched"
            try:
                observe_http_request(
                    scope.get("method", "UNKNOWN"),
                    route_template,
                    status_code,
                    duration_ms,
                )
            except Exception:
                # Metrics must never change the authorization or effect outcome.
                self.logger.exception("http_metrics_observation_failed")
            self.logger.info(
                "http_request_completed",
                extra={
                    "request_id": request_id,
                    "trace_id": trace_context.trace_id,
                    "http_method": scope.get("method", "UNKNOWN"),
                    "http_route": route_template,
                    "http_status": status_code,
                    "duration_ms": duration_ms,
                },
            )
            _CURRENT_REQUEST_ID.reset(request_token)
            _CURRENT_TRACE.reset(trace_token)
