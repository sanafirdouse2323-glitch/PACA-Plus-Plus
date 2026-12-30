"""Deferred coverage for the opt-in enterprise integration; no live accounts."""
from __future__ import annotations

import time
from pathlib import Path
from threading import BoundedSemaphore
from uuid import uuid4

import httpx
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from paca_service.adapter_base import EffectOutcomeUnknown, EffectRejected, EffectRequest
from paca_service.auth import Principal
from paca_service.effect_contract import (
    lookup_proof,
    sign_lookup,
    sign_request,
    verify_lookup,
    verify_lookup_proof,
    verify_request,
)
from paca_service.effect_receiver import local_effect_endpoint
from paca_service.enterprise_effect_receiver import ReceiverConfig, lookup_endpoint
from paca_service.http_api_adapter import HttpAPIAdapter
from paca_service.http_transport import decode_strict_json


def config():
    raw = decode_strict_json(
        (Path(__file__).resolve().parents[1] / "ops/enterprise/receiver.config.example.json").read_bytes()
    )
    raw.update(cluster_id="123456", effect_key_hex="11" * 32, service_bearer_hex="22" * 32,
               lookup_key_hex="33" * 32, lookup_bearer_hex="44" * 32,
               receipt_keys_hex={"key1": "55" * 32})
    return raw


def test_owner_configuration_refuses_duplicate_route_and_key_reuse():
    raw = config()
    parsed = ReceiverConfig.parse(raw)
    assert parsed.routes[0].signature == "paca_enterprise.approve_work_item(uuid,text,text,jsonb)"
    raw["routes"].append(raw["routes"][0])
    with pytest.raises(ValueError, match="route_invalid_or_duplicate"):
        ReceiverConfig.parse(raw)
    raw["routes"].pop()
    raw["lookup_key_hex"] = raw["effect_key_hex"]
    with pytest.raises(ValueError, match="credentials_not_independent"):
        ReceiverConfig.parse(raw)


def test_lookup_nonce_tenant_and_purpose_are_bound():
    key = b"r" * 32
    execution = str(uuid4())
    envelope, signature = sign_lookup(key, execution=execution, tenant="tenant-a")
    second, _ = sign_lookup(key, execution=execution, tenant="tenant-a")
    assert envelope != second
    claims = verify_lookup(key, envelope, signature, execution=execution, tenant="tenant-a")
    assert claims["execution"] == execution
    with pytest.raises(ValueError):
        verify_lookup(key, envelope, signature, execution=execution, tenant="tenant-b")
    with pytest.raises(ValueError):
        verify_request(key, envelope, signature, method="POST", path="/wrong", arguments={})
    proof = lookup_proof(key, envelope, b"evidence")
    assert verify_lookup_proof(key, envelope, b"evidence", proof)
    assert not verify_lookup_proof(key, second, b"evidence", proof)
    assert not verify_lookup_proof(key, envelope, b"altered", proof)


def test_receiver_rejects_wrong_resource_claim_before_connection():
    parsed = ReceiverConfig.parse(config())
    route = parsed.routes[0]
    app = FastAPI()
    entered = []

    def connection():
        entered.append(True)
        raise AssertionError("unverified route reached database")

    app.add_api_route(route.path, local_effect_endpoint(
        method=route.method, path=route.path, tenant=parsed.tenant, action=route.action,
        resource="{resource_id}", key=parsed.signing, cipher=parsed.cipher,
        authenticate_service=lambda token: token == parsed.bearer.hex(),
        connection=connection, handler=lambda *_: (200, b"{}"), resource_template=True,
    ), methods=[route.method])
    execution = str(uuid4())
    path = route.path.replace("{resource_id}", "item-b")
    arguments = {"expected_revision": 1}
    envelope, signature = sign_request(
        parsed.signing, execution=execution, tenant=parsed.tenant, action=route.action,
        resource="item-a", method=route.method, path=path, arguments=arguments,
        token_expiry=int(time.time()) + 30,
    )
    headers = {
        "Authorization": "Bearer " + parsed.bearer.hex(),
        "X-PACA-Execution-ID": execution,
        "Idempotency-Key": execution,
        "X-PACA-Tenant-ID": parsed.tenant,
        "X-PACA-Effect-Envelope": envelope,
        "X-PACA-Effect-Signature": signature,
    }
    with TestClient(app) as client:
        assert client.post(path, json=arguments, headers=headers).status_code == 403
    assert not entered


def test_lookup_mutation_credential_cannot_read_receipt():
    parsed = ReceiverConfig.parse(config())
    app = FastAPI()
    entered = []

    def transaction():
        entered.append(True)
        raise AssertionError("wrong credential reached database")

    app.add_api_route("/v1/paca/receipts/{execution_id}",
                      lookup_endpoint(parsed, transaction, BoundedSemaphore(1)), methods=["GET"])
    execution = str(uuid4())
    envelope, signature = sign_lookup(parsed.lookup_key, execution=execution, tenant=parsed.tenant)
    with TestClient(app) as client:
        response = client.get("/v1/paca/receipts/" + execution, headers={
            "Authorization": "Bearer " + parsed.bearer.hex(),
            "X-PACA-Execution-ID": execution, "X-PACA-Tenant-ID": parsed.tenant,
            "X-PACA-Effect-Envelope": envelope, "X-PACA-Effect-Signature": signature,
        })
    assert response.status_code == 401
    assert not entered


def github_routes():
    return {"github.issue_status.read": {
        "method": "GET", "path": "/repos/owner/repo/issues/{resource_id}",
        "args_mode": "none", "provider": "github_issue_read",
    }}


def issue_request(resource="42", arguments=None):
    principal = Principal(subject="alice", tenant_id="tenant-a", roles=(), scopes=(), tools=())
    return EffectRequest(str(uuid4()), principal, "github.issue_status.read",
                         resource, arguments or {}, {})


def test_native_issue_profile_binds_path_and_minimizes_output():
    def transport(request):
        assert request.method == "GET"
        assert str(request.url) == "https://example.test/api/v3/repos/owner/repo/issues/42"
        assert request.headers["User-Agent"] == "PACA-Plus-Plus"
        assert "X-PACA-Tenant-ID" not in request.headers and "Idempotency-Key" not in request.headers
        return httpx.Response(200, json={
            "number": 42, "state": "open", "locked": False, "body": "untrusted text",
        })

    with httpx.Client(transport=httpx.MockTransport(transport)) as client:
        adapter = HttpAPIAdapter("https://example.test/api/v3", github_routes(), 1,
                                 bearer_token="read-only-token", client=client)
        assert adapter.execute(issue_request()) == {
            "status_code": 200, "body": {"number": 42, "state": "open", "locked": False},
        }
        with pytest.raises(EffectRejected):
            adapter.execute(issue_request("linked"))
        with pytest.raises(EffectRejected):
            adapter.execute(issue_request(arguments={"state": "closed"}))


@pytest.mark.parametrize("response", [
    {"number": 43, "state": "open", "locked": False},
    {"number": 42, "state": "open", "locked": False, "pull_request": {}},
])
def test_native_issue_profile_refuses_mismatched_or_pr_response(response):
    with httpx.Client(transport=httpx.MockTransport(
        lambda _: httpx.Response(200, json=response)
    )) as client:
        adapter = HttpAPIAdapter("https://example.test", github_routes(), 1,
                                 bearer_token="read-only-token", client=client)
        with pytest.raises(EffectOutcomeUnknown):
            adapter.execute(issue_request())


def test_native_issue_profile_cannot_enable_mutations():
    routes = github_routes()
    routes["github.issue_status.read"]["method"] = "POST"
    with pytest.raises(ValueError):
        HttpAPIAdapter("https://example.test", routes, 1, bearer_token="read-only-token")


def test_enterprise_gateway_profile_requires_signed_mutation_even_without_ha():
    routes = decode_strict_json(
        (Path(__file__).resolve().parents[1] /
         "ops/enterprise/gateway.transactional-routes.example.json").read_bytes()
    )
    with pytest.raises(ValueError, match="enterprise_transactional_requires_tls"):
        HttpAPIAdapter("https://example.test", routes, 1, bearer_token="22" * 32)
    with pytest.raises(ValueError, match="enterprise_transactional_requires_tls"):
        HttpAPIAdapter("https://example.test", routes, 1, bearer_token="11" * 32,
                       effect_key=bytes.fromhex("11" * 32))
    adapter = HttpAPIAdapter("https://example.test", routes, 1, bearer_token="22" * 32,
                             effect_key=bytes.fromhex("11" * 32))
    adapter.close()
