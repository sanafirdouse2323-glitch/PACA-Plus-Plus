from __future__ import annotations

import httpx

import paca_service.opa as opa_module
from paca_service.opa import OPAClient


def test_opa_client_propagates_request_and_trace_correlation(monkeypatch):
    observed = []
    revision = "sha256:" + "a" * 64

    def responder(request: httpx.Request) -> httpx.Response:
        observed.append(request)
        return httpx.Response(
            200,
            json={
                "result": {
                    "allow": False,
                    "reason": "test_deny",
                    "policy_revision": revision,
                }
            },
        )

    monkeypatch.setattr(opa_module, "current_request_id", lambda: "request-correlation-2")
    monkeypatch.setattr(
        opa_module,
        "current_traceparent_header",
        lambda: "00-4bf92f3577b34da6a3ce929d0e0e4736-fedcba0987654321-01",
    )
    http_client = httpx.Client(transport=httpx.MockTransport(responder))
    client = OPAClient(
        "http://opa:8181",
        "/v1/data/paca/authz/decision",
        revision,
        client=http_client,
    )
    try:
        decision = client.evaluate({"action": "test"})
    finally:
        client.close()

    assert decision.allowed is False
    assert observed[0].headers["X-Request-ID"] == "request-correlation-2"
    assert observed[0].headers["traceparent"] == (
        "00-4bf92f3577b34da6a3ce929d0e0e4736-fedcba0987654321-01"
    )
