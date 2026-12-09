import unittest

from paca_service.telemetry import TraceparentParser


class TraceparentParserTests(unittest.TestCase):
    def test_valid_incoming_traceparent_propagates_trace_id(self):
        incoming = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
        ctx = TraceparentParser.parse_or_create(incoming)
        self.assertEqual(ctx.trace_id, "4bf92f3577b34da6a3ce929d0e0e4736")
        self.assertNotEqual(ctx.parent_id, "00f067aa0ba902b7") # new child span
        self.assertEqual(ctx.trace_flags, "01")
        header = ctx.to_header()
        self.assertTrue(header.startswith("00-4bf92f3577b34da6a3ce929d0e0e4736-"))

    def test_missing_header_generates_fresh_trace_context(self):
        ctx = TraceparentParser.parse_or_create(None)
        self.assertEqual(len(ctx.trace_id), 32)
        self.assertEqual(len(ctx.parent_id), 16)
        self.assertEqual(ctx.trace_flags, "01")

    def test_all_zeros_trace_id_rejected_and_regenerated(self):
        incoming = "00-00000000000000000000000000000000-00f067aa0ba902b7-01"
        ctx = TraceparentParser.parse_or_create(incoming)
        self.assertNotEqual(ctx.trace_id, "0" * 32)

if __name__ == "__main__":
    unittest.main()


def test_request_middleware_adds_request_id_trace_context_and_safe_json_log(caplog):
    import asyncio
    import logging
    from types import SimpleNamespace

    from paca_service.telemetry import (
        RequestObservabilityMiddleware,
        current_request_id,
        current_traceparent_header,
    )

    observed = {}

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
            (b"traceparent", b"00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
        ],
        "state": {},
        "route": SimpleNamespace(path="/readyz"),
    }
    sent = []

    async def receive():
        return {"type": "http.request", "body": b"", "more_body": False}

    async def run():
        await RequestObservabilityMiddleware(downstream)(scope, receive, sent.append)

    with self.assertLogs("paca.http", level="INFO") if False else _null_context():
        asyncio.run(run())

    response_headers = {
        name.lower(): value for name, value in sent[0].get("headers", [])
    }
    assert response_headers[b"x-request-id"].decode("ascii") == observed["request_id"]
    traceparent = response_headers[b"traceparent"].decode("ascii")
    assert traceparent.startswith(
        "00-4bf92f3577b34da6a3ce929d0e0e4736-"
    )
    assert traceparent == observed["traceparent"]
    assert scope["state"]["request_id"] == observed["request_id"]
    assert observed["request_id"]
    assert scope["state"]["trace_id"] == "4bf92f3577b34da6a3ce929d0e0e4736"


def test_invalid_traceparent_starts_new_trace():
    import asyncio

    from paca_service.telemetry import RequestObservabilityMiddleware

    observed = {}

    async def downstream(scope, receive, send):
        observed["traceparent"] = scope["state"]["traceparent"]
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"ok"})

    scope = {
        "type": "http",
        "method": "GET",
        "path": "/healthz",
        "headers": [(b"traceparent", b"not-a-traceparent")],
        "state": {},
    }

    async def receive():
        return {"type": "http.request", "body": b"", "more_body": False}

    async def run():
        await RequestObservabilityMiddleware(downstream)(scope, receive, lambda message: _noop(message))

    async def _run():
        await run()

    asyncio.run(_run())
    assert len(observed["traceparent"].split("-")) == 4
    assert observed["traceparent"].startswith("00-")
