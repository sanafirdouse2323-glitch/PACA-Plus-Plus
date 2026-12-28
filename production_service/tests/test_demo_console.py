from __future__ import annotations

import re

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from paca_service.console_response import render_console_response
from paca_service.demo_console import create_demo_console_router
from paca_service.governance_console import create_governance_console_router


def client_for(enabled: bool) -> TestClient:
    app = FastAPI()
    app.include_router(create_demo_console_router(enabled))
    return TestClient(app)


def test_demo_console_is_not_served_when_feature_flag_is_disabled():
    with client_for(False) as client:
        response = client.get("/demo")
    assert response.status_code == 404


def test_demo_console_is_same_origin_no_store_and_nonce_protected():
    with client_for(True) as client:
        response = client.get("/demo")

    assert response.status_code == 200
    assert response.headers["cache-control"] == "no-store, max-age=0"
    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["x-frame-options"] == "DENY"
    assert response.headers["referrer-policy"] == "no-referrer"
    assert response.headers["cross-origin-resource-policy"] == "same-origin"
    assert response.headers["permissions-policy"] == (
        "camera=(), microphone=(), geolocation=()"
    )

    csp = response.headers["content-security-policy"]
    nonce_match = re.search(r"script-src 'nonce-([^']+)'", csp)
    assert nonce_match is not None
    nonce = nonce_match.group(1)
    assert f"style-src 'nonce-{nonce}'" in csp
    assert "default-src 'none'" in csp
    assert "connect-src 'self'" in csp
    assert "frame-ancestors 'none'" in csp
    assert "unsafe-inline" not in csp
    assert "unsafe-eval" not in csp

    html = response.text
    assert "__PACA_CSP_NONCE__" not in html
    assert html.count(f'nonce="{nonce}"') == 2
    assert 'id="token" type="password"' in html
    assert 'credentials: "same-origin"' in html
    assert "localStorage" not in html
    assert "sessionStorage" not in html
    assert "innerHTML" not in html
    assert '"/v1/authorizations"' in html
    assert '"/v1/executions"' in html
    assert '<a href="/governance">enterprise governance dashboard</a>' in html
    # An unresolved or uncertain effect must retain the permit/idempotency identity.
    assert "executionAttempted" in html
    assert "executionSettled" in html
    assert "hasUnresolvedExecution" in html
    assert "beforeunload" in html
    assert "Do not start a new execution." in html


def test_shared_console_response_preserves_distinct_csp_and_fresh_nonces(monkeypatch):
    monkeypatch.setenv("PACA_DASHBOARD_CLIENT_ID", "public-client-123")
    app = FastAPI()
    app.include_router(create_demo_console_router(True))
    app.include_router(create_governance_console_router(issuer="https://id.example/", audience="api"))
    with TestClient(app) as client:
        demo = client.get("/demo")
        governance = client.get("/governance")
        second = client.get("/demo")
    policies = [response.headers["content-security-policy"] for response in (demo, governance, second)]
    matches = [re.search(r"script-src 'nonce-([^']+)'", policy) for policy in policies]
    assert all(match is not None for match in matches)
    assert len({match.group(1) for match in matches if match is not None}) == 3
    assert "connect-src 'self';" in policies[0]
    assert "https://id.example" not in policies[0]
    assert "connect-src 'self' https://id.example;" in policies[1]
    assert "img-src 'self' data:;" in policies[0]
    assert "img-src 'none'; font-src 'none';" in policies[1]
    for header in (
        "cache-control", "x-frame-options", "x-content-type-options", "referrer-policy",
        "cross-origin-resource-policy", "permissions-policy",
    ):
        assert demo.headers[header] == governance.headers[header]
    with pytest.raises(ValueError):
        render_console_response("demo", login_origin="https://id.example")
