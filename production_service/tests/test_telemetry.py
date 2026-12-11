import asyncio
import logging
from pathlib import Path
from types import SimpleNamespace

from paca_service.telemetry import (
    JsonLogFormatter,
    RequestObservabilityMiddleware,
    TraceparentParser,
    current_request_id,
    current_traceparent_header,
    suppress_sensitive_access_logs,
)


def test_valid_incoming_traceparent_creates_child_span():
    incoming = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
    context = TraceparentParser.parse_or_create(incoming)
    assert context.trace_id == "4bf92f3577b34da6a3ce929d0e0e4736"
    assert context.parent_id != "00f067aa0ba902b7"
    assert context.trace_flags == "01"


def test_missing_or_invalid_traceparent_generates_new_context():
    missing = TraceparentParser.parse_or_create(None)
    invalid = TraceparentParser.parse_or_create("not-a-traceparent")
    all_zero = TraceparentParser.parse_or_create(
        "00-00000000000000000000000000000000-00f067aa0ba902b7-01"
    )
    for context in (missing, invalid, all_zero):
        assert len(context.trace_id) == 32
        assert len(context.parent_id) == 16
        assert context.trace_id != "0" * 32


def test_request_middleware_propagates_context_and_logs_only_safe_fields(caplog):
    observed = {}
    sent = []
    incoming_trace_id = "4bf92f3577b34da6a3ce929d0e0e4736"

    async def downstream(scope, receive, send):
        observed["request_id"] = current_request_id()
        observed["traceparent"] = current_traceparent_header()
        await send({"type": "http.response.start", "status": 204, "headers": []})
        await send({"type": "http.response.body", "body": b""})

    scope = {
        "type": "http",
        "method": "GET",
        "path": "/readyz",
        "headers": [
            (
                b"traceparent",
                b"00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
            )
        ],
        "state": {},
        "route": SimpleNamespace(path="/readyz"),
    }

    async def receive():
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(message):
        sent.append(message)

    async def run():
        await RequestObservabilityMiddleware(downstream)(scope, receive, send)

    with caplog.at_level(logging.INFO, logger="paca.http"):
        asyncio.run(run())

    response_headers = {
        name.lower(): value for name, value in sent[0].get("headers", [])
    }
    assert response_headers[b"x-request-id"].decode("ascii") == observed["request_id"]
    assert response_headers[b"traceparent"].decode("ascii") == observed["traceparent"]
    assert observed["traceparent"].startswith(f"00-{incoming_trace_id}-")
    assert scope["state"]["trace_id"] == incoming_trace_id
    record = next(item for item in caplog.records if item.name == "paca.http")
    assert record.http_route == "/readyz"
    assert record.http_status == 204
    assert record.request_id == observed["request_id"]
    assert record.trace_id == incoming_trace_id
    assert not hasattr(record, "authorization")


def test_json_log_formatter_emits_allowlisted_request_fields():
    record = logging.LogRecord(
        "paca.http", logging.INFO, __file__, 1, "http_request_completed", (), None
    )
    record.request_id = "request-1"
    record.trace_id = "trace-1"
    record.http_method = "GET"
    record.http_route = "/readyz"
    record.http_status = 200
    record.duration_ms = 1.25
    record.authorization = "must-not-be-serialized"

    import json

    payload = json.loads(JsonLogFormatter().format(record))
    assert payload["request_id"] == "request-1"
    assert payload["trace_id"] == "trace-1"
    assert payload["http_route"] == "/readyz"
    assert "authorization" not in payload
    assert "must-not-be-serialized" not in JsonLogFormatter().format(record)


def test_each_outbound_child_traceparent_has_a_unique_span_id():
    from paca_service.telemetry import (
        _CURRENT_TRACE,
        TraceContext,
        child_traceparent_header,
    )

    token = _CURRENT_TRACE.set(
        TraceContext(
            trace_id="4bf92f3577b34da6a3ce929d0e0e4736",
            parent_id="fedcba0987654321",
            trace_flags="01",
        )
    )
    try:
        first = child_traceparent_header()
        second = child_traceparent_header()
    finally:
        _CURRENT_TRACE.reset(token)

    assert first is not None and second is not None
    assert first.startswith("00-4bf92f3577b34da6a3ce929d0e0e4736-")
    assert second.startswith("00-4bf92f3577b34da6a3ce929d0e0e4736-")
    assert first != second


def test_sensitive_access_loggers_are_suppressed():
    access_logger = logging.getLogger("uvicorn.access")
    httpx_logger = logging.getLogger("httpx")
    original_disabled = access_logger.disabled
    original_httpx_level = httpx_logger.level
    try:
        access_logger.disabled = False
        httpx_logger.setLevel(logging.INFO)
        suppress_sensitive_access_logs()
        assert access_logger.disabled is True
        assert httpx_logger.level == logging.WARNING
    finally:
        access_logger.disabled = original_disabled
        httpx_logger.setLevel(original_httpx_level)


def test_nginx_access_log_omits_raw_request_target():
    config_path = Path(__file__).resolve().parents[1] / "ingress" / "nginx-paca.conf"
    config = config_path.read_text(encoding="utf-8")
    start = config.index("log_format paca_edge")
    end = config.index(";", start)
    access_log_format = config[start:end]
    assert "$uri" not in access_log_format
    assert "$request_uri" not in access_log_format


def test_agent_demo_proxy_overwrites_client_forwarded_for():
    config_path = (
        Path(__file__).resolve().parents[1]
        / "agent-host-demo"
        / "nginx.conf"
    )
    config = config_path.read_text(encoding="utf-8")
    assert "proxy_set_header X-Forwarded-For $remote_addr;" in config
    assert "$proxy_add_x_forwarded_for" not in config
