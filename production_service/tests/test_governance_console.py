from __future__ import annotations

import re
from importlib.resources import files

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from paca_service.governance_console import create_governance_console_router


def test_governance_template_is_included_in_the_installable_package():
    assert files("paca_service").joinpath("governance.html").is_file()


def test_governance_console_is_same_origin_no_store_and_nonce_protected():
    app = FastAPI()
    app.include_router(create_governance_console_router())

    with TestClient(app) as client:
        response = client.get("/governance")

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
    assert "img-src 'none'" in csp
    assert "font-src 'none'" in csp
    assert "object-src 'none'" in csp
    assert "frame-ancestors 'none'" in csp
    assert "unsafe-inline" not in csp
    assert "unsafe-eval" not in csp

    html = response.text
    assert "__PACA_CSP_NONCE__" not in html
    assert html.count(f'nonce="{nonce}"') == 2
    assert 'id="token" type="password"' in html
    assert 'credentials: "same-origin"' in html
    assert 'requestJson("/v1/governance/dashboard?limit=100")' in html
    assert '"/v1/governance/report?format="' in html
    assert 'id="triageAlertSelect"' in html
    assert 'id="triageButton"' in html
    assert 'id="policiesBody"' in html
    assert 'id="policyAssignmentsBody"' in html
    assert 'renderTable("policiesBody", items.policies' in html
    assert 'renderTable("policyAssignmentsBody", items.policy_assignments' in html
    assert 'Policy metadata is unavailable in this snapshot.' in html
    assert 'if (response.status === 401) invalidateSession()' in html
    assert 'if (state.busy || !state.snapshot || !state.token || !alertId) return;' in html
    assert 'id="mitigationsBody"' in html
    assert 'id="mitigationEvidenceBody"' in html
    assert '<th>Task ID</th>' in html
    assert '<th>Evidence ID</th>' in html
    assert '<th>SHA-256</th>' in html
    assert 'renderTable("mitigationsBody", items.mitigations' in html
    assert '{key:"mitigation_id"}' in html
    assert 'renderTable("mitigationEvidenceBody", items.mitigation_evidence' in html
    assert '{key:"evidence_id"}' in html
    assert '{key:"sha256"}' in html
    assert 'renderCounts("mitigationCounts", mitigations.by_status)' in html
    assert 'renderCounts("evidenceCounts", mitigationEvidence.by_verification_status)' in html
    assert '"/v1/alerts/" + encodeURIComponent(alertId) + "/triage"' in html
    assert "No response action was performed." in html
    assert 'headers.set("Authorization", "Bearer " + token)' in html
    assert "localStorage" not in html
    assert "sessionStorage" not in html
    assert "innerHTML" not in html
    assert "document.write" not in html
    assert "replaceChildren" in html
    assert "textContent" in html
    assert "function clearSnapshotView()" in html
    assert "if (nextToken !== state.token) clearSnapshotView()" in html
    assert "Not available in this console:" in html
    assert 'id="planExercise"' in html
    assert 'id="draftInvoice"' in html
    draft = html.split('if (action === "draft") {', 1)[1].split('} else if (action === "plan")', 1)[0]
    assert 'app.status !== "pending"' in draft
    assert 'app.department_id !== "synthetic"' in draft
    assert 'post("/v1/policies",' in draft
    assert 'allowed_actions:["document.read"]' in draft
    assert 'input_action:"block",output_action:"block"' in draft
    assert draft.count("await post(") == 1
    assert "/activate" not in draft and "/review" not in draft
    assert 'requestJson("/v1/alerts/evaluate"' in html
    assert 'crypto.subtle.digest("SHA-256"' in html
    assert "This console cannot verify evidence or retrieve source artefacts" in html


def test_dashboard_login_restricts_the_issuer_and_escapes_configuration(monkeypatch):
    monkeypatch.setenv("PACA_DASHBOARD_CLIENT_ID", "public-client-123")
    for bad in ("http://id.example", "https://id.example/path", "https://id.example; *"):
        with pytest.raises(ValueError):
            create_governance_console_router(issuer=bad, audience="test")
    app = FastAPI()
    app.include_router(create_governance_console_router(issuer="https://id.example/", audience='api"<>'))
    with TestClient(app) as client:
        response = client.get("/governance")
    assert "connect-src 'self' https://id.example;" in response.headers["content-security-policy"]
    assert 'data-client="public-client-123"' in response.text
    assert 'data-audience="api&quot;&lt;&gt;"' in response.text
    assert 'code_challenge_method: "S256"' in response.text
    assert 'data?.state !== transaction' in response.text
    assert 'response_mode: "query"' in response.text
    assert "new URLSearchParams(location.search)" in response.text
    assert 'history.replaceState(null, "", "/governance")' in response.text
    assert 'response_mode: "fragment"' not in response.text
    assert 'code_verifier: verifier' in response.text
    assert "client_secret" not in response.text
    assert "sessionStorage" not in response.text
    assert "localStorage" not in response.text

def test_governance_login_requests_identity_scopes_without_action_permissions():
    html = files("paca_service").joinpath("governance.html").read_text(encoding="utf-8")
    assert 'audience: config.audience, scope: "openid profile",' in html
    for permission in (
        "document:read",
        "document:write",
        "file:read",
        "file:create",
        "tool:invoke",
    ):
        assert permission not in html


def test_console_checks_session_expiry_before_and_after_protected_network_reads():
    html = files("paca_service").joinpath("governance.html").read_text(encoding="utf-8")
    assert "scheduleSessionExpiry(nextToken)" in html
    assert "scheduleSessionExpiry(result.access_token, result.expires_in)" in html
    assert "Date.now() >= state.deadline" in html
    assert 'document.addEventListener("visibilitychange"' in html
    for start, end in (("async function requestJson(", "async function loadSnapshot("),
                       ("async function downloadReport(", 'const login = $("enterpriseLogin")')):
        section = html.split(start, 1)[1].split(end, 1)[0]
        assert section.count("ensureSession(sessionToken);") >= 3
        assert section.index("ensureSession(sessionToken);") < section.index("await fetch(")
    assert 'const blob = await response.blob();\n      ensureSession(sessionToken);' in html
    assert 'const payload = await response.json();\n    ensureSession(sessionToken);' in html


def test_dashboard_dpop_is_explicit_and_does_not_downgrade(monkeypatch):
    monkeypatch.setenv("PACA_DASHBOARD_CLIENT_ID", "public-client-123")
    monkeypatch.setenv("PACA_DASHBOARD_DPOP_ENABLED", "true")
    with pytest.raises(ValueError):
        create_governance_console_router(issuer="https://id.example/", audience="paca")
    app = FastAPI()
    app.include_router(create_governance_console_router(
        issuer="https://id.example/", audience="paca", dpop_available=True,
    ))
    with TestClient(app) as client:
        html = client.get("/governance").text
    assert 'data-dpop="true"' in html
    assert 'params.set("dpop_jkt", key.jkt)' in html
    assert 'result.token_type?.toLowerCase() !== (key ? "dpop" : "bearer")' in html
    assert 'result.error === "use_dpop_nonce"' in html
    assert 'claims.cnf?.jkt !== key.jkt' in html
    assert 'headers.set("Authorization", "DPoP " + token)' in html
    assert 'state.dpop = null' in html
    assert 'crypto.subtle.generateKey({name: "ECDSA", namedCurve: "P-256"}, false' in html
