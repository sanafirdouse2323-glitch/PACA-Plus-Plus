from __future__ import annotations

import base64
import json
import uuid

import pytest

import paca_deploy

POLICY_REVISION = "sha256:dc455a493699ee658bb49e7123619b8d3c5e8cc7ed71dde06f8d2fd7eeacf2fd"


class FakeResponse:
    def __init__(self, status: int, body: dict):
        self.status = status
        self.body = json.dumps(body).encode("utf-8")

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return False

    def read(self, size=-1):
        return self.body[:size]


class FakeOpener:
    def __init__(self, responses):
        self.responses = list(responses)
        self.requests = []

    def open(self, request, timeout):
        self.requests.append((request, timeout))
        return self.responses.pop(0)


def smoke_token(sub: str, tenant_id: str, scopes=None, roles=None) -> str:
    header = {"alg": "RS256", "typ": "JWT"}
    claims = {
        "sub": sub,
        "tenant_id": tenant_id,
        "scopes": ["file:read"] if scopes is None else scopes,
        "roles": [] if roles is None else roles,
        "iss": "https://identity.example.test/realm",
        "aud": "paca-api",
        "exp": 2_000_000_000,
        "iat": 1_999_999_900,
        "token_use": "access",
    }

    def encode(value):
        return base64.urlsafe_b64encode(
            json.dumps(value, separators=(",", ":")).encode("utf-8")
        ).decode("ascii").rstrip("=")

    # The fake transport accepts this fixture. A live API verifies the RS256
    # signature and registered claims before it authorizes the token.
    return f"{encode(header)}.{encode(claims)}.test-signature"


def valid_environment():
    return {
        "PACA_VERIFY_OWNER_TOKEN": smoke_token("owner-sub", "tenant-a"),
        "PACA_VERIFY_SAME_TENANT_NONOWNER_TOKEN": smoke_token("different-sub", "tenant-a"),
        "PACA_VERIFY_OTHER_TENANT_TOKEN": smoke_token("other-sub", "tenant-b"),
        "PACA_VERIFY_RESOURCE_ID": "smoke-file-001",
        "PACA_VERIFY_API_URL": "http://127.0.0.1:8000",
        "PACA_VERIFY_EXPECTED_POLICY_REVISION": POLICY_REVISION,
    }


@pytest.mark.parametrize("enterprise", [False, True])
def test_live_verification_checks_allow_execute_status_and_both_denials(monkeypatch, capsys, enterprise):
    permit_id = str(uuid.uuid4())
    execution_id = str(uuid.uuid4())
    opener = FakeOpener(
        [
            FakeResponse(201, {"permit_id": permit_id, "policy_revision": POLICY_REVISION}),
            FakeResponse(
                200,
                {
                    "execution_id": execution_id,
                    "status": "succeeded",
                    "result": {"content": "smoke-test-content"},
                },
            ),
            FakeResponse(200, {"status": "succeeded"}),
            FakeResponse(403, {"detail": {"code": "authorization_denied"}}),
            FakeResponse(404, {"detail": {"code": "resource_not_found"}}),
            FakeResponse(404, {"detail": {"code": "execution_not_found"}}),
        ]
    )
    monkeypatch.setattr(
        paca_deploy.urllib.request,
        "build_opener",
        lambda *_handlers: opener,
    )

    values = valid_environment()
    if enterprise:
        values["PACA_VERIFY_ENTERPRISE_POLICY_DIGEST"] = "a" * 64
        values["PACA_VERIFY_UNAPPROVED_WORKLOAD_TOKEN"] = smoke_token("pending", "tenant-a")
        opener.responses[0] = FakeResponse(201, {
            "permit_id": permit_id, "policy_revision": POLICY_REVISION,
            "enterprise_policy": {"definition_digest": "a" * 64},
        })
        values["PACA_VERIFY_UNASSIGNED_POLICY_TOKEN"] = smoke_token("unassigned", "tenant-a")
        opener.responses[:0] = [
            FakeResponse(403, {"detail": {"code": "workload_not_approved"}}),
            FakeResponse(403, {"detail": {"code": "enterprise_policy_not_assigned"}}),
        ]
    paca_deploy.verify_live_deployment(values, enterprise=enterprise)
    if enterprise:
        request, _ = opener.requests.pop(0)
        assert request.get_header("Authorization") == "Bearer " + values["PACA_VERIFY_UNAPPROVED_WORKLOAD_TOKEN"]
        request, _ = opener.requests.pop(0)
        assert request.get_header("Authorization") == "Bearer " + values["PACA_VERIFY_UNASSIGNED_POLICY_TOKEN"]
    assert len(opener.requests) == 6
    methods = [request.get_method() for request, _timeout in opener.requests]
    assert methods == ["POST", "POST", "GET", "POST", "POST", "GET"]
    assert opener.requests[0][0].full_url.endswith("/v1/authorizations")
    assert opener.requests[1][0].full_url.endswith("/v1/executions")
    assert opener.requests[2][0].full_url.endswith(f"/v1/executions/{execution_id}")
    values = valid_environment()
    assert opener.requests[3][0].get_header("Authorization") == (
        "Bearer " + values["PACA_VERIFY_SAME_TENANT_NONOWNER_TOKEN"]
    )
    assert opener.requests[4][0].get_header("Authorization") == (
        "Bearer " + values["PACA_VERIFY_OTHER_TENANT_TOKEN"]
    )
    assert "Idempotency-key" in opener.requests[1][0].headers
    output = capsys.readouterr().out
    assert "passed" in output
    assert "owner read/execution" in output
    assert "same-tenant non-owner authorization denial" in output


@pytest.mark.parametrize(
    ("token", "message"),
    [
        (smoke_token("different-sub", "tenant-a", scopes=[]), "file:read scope"),
        (smoke_token("owner-sub", "tenant-a"), "different sub claim"),
        (smoke_token("different-sub", "tenant-b"), "tenant_id"),
        (smoke_token("different-sub", "tenant-a", roles=["admin"]), "admin role"),
    ],
)
def test_live_verification_rejects_invalid_same_tenant_negative_test_identity(token, message):
    values = valid_environment()
    values["PACA_VERIFY_SAME_TENANT_NONOWNER_TOKEN"] = token
    with pytest.raises(paca_deploy.DeployError, match=message):
        paca_deploy.verify_live_deployment(values)


def test_live_verification_rejects_unexpected_forbidden_response_code(monkeypatch):
    permit_id = str(uuid.uuid4())
    execution_id = str(uuid.uuid4())
    opener = FakeOpener(
        [
            FakeResponse(201, {"permit_id": permit_id, "policy_revision": POLICY_REVISION}),
            FakeResponse(
                200,
                {
                    "execution_id": execution_id,
                    "status": "succeeded",
                    "result": {"content": "smoke-test-content"},
                },
            ),
            FakeResponse(200, {"status": "succeeded"}),
            FakeResponse(403, {"detail": {"code": "wrong_forbidden_reason"}}),
        ]
    )
    monkeypatch.setattr(
        paca_deploy.urllib.request,
        "build_opener",
        lambda *_handlers: opener,
    )
    with pytest.raises(paca_deploy.DeployError, match="authorization_denied"):
        paca_deploy.verify_live_deployment(valid_environment())


def test_live_verification_requires_all_three_identity_tokens():
    with pytest.raises(paca_deploy.DeployError, match="three PACA_VERIFY"):
        paca_deploy.verify_live_deployment({"PACA_VERIFY_RESOURCE_ID": "file-1"})


def test_live_verification_rejects_plain_http_remote_api():
    values = valid_environment()
    values["PACA_VERIFY_API_URL"] = "http://api.example.test"

    with pytest.raises(paca_deploy.DeployError, match="Use HTTPS"):
        paca_deploy.verify_live_deployment(values)


def test_live_verification_rejects_wrong_policy_revision(monkeypatch):
    permit_id = str(uuid.uuid4())
    opener = FakeOpener(
        [FakeResponse(201, {"permit_id": permit_id, "policy_revision": "unexpected"})]
    )
    monkeypatch.setattr(
        paca_deploy.urllib.request,
        "build_opener",
        lambda *_handlers: opener,
    )
    values = valid_environment()

    with pytest.raises(paca_deploy.DeployError, match="policy revision"):
        paca_deploy.verify_live_deployment(values)

@pytest.mark.parametrize(
    ("denial", "policy_denial", "returned_digest", "error", "request_count"),
    [(401, 403, None, "expected HTTP 403", 1), (403, 201, None, "expected HTTP 403", 2),
     (403, 403, None, "policy definition", 3), (403, 403, "b" * 64, "policy definition", 3)],
)
def test_enterprise_verifier_stops_before_execution(monkeypatch, denial, policy_denial, returned_digest, error, request_count):
    values = valid_environment()
    values["PACA_VERIFY_UNAPPROVED_WORKLOAD_TOKEN"] = smoke_token("pending", "tenant-a")
    values["PACA_VERIFY_ENTERPRISE_POLICY_DIGEST"] = "a" * 64
    values["PACA_VERIFY_UNASSIGNED_POLICY_TOKEN"] = smoke_token("unassigned", "tenant-a")
    opener = FakeOpener([
        FakeResponse(denial, {"detail": {"code": "workload_not_approved"}}),
        FakeResponse(policy_denial, {"detail": {"code": "enterprise_policy_not_assigned"}}),
        FakeResponse(201, {
            "permit_id": str(uuid.uuid4()), "policy_revision": POLICY_REVISION,
            "enterprise_policy": {"definition_digest": returned_digest} if returned_digest else None,
        }),
    ])
    monkeypatch.setattr(paca_deploy.urllib.request, "build_opener", lambda *_: opener)
    with pytest.raises(paca_deploy.DeployError, match=error):
        paca_deploy.verify_live_deployment(values, enterprise=True)
    assert len(opener.requests) == request_count
    assert all(req.full_url.endswith("/v1/authorizations") for req, _ in opener.requests)
