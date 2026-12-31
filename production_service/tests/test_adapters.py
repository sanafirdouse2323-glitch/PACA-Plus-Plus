from __future__ import annotations

import os
import subprocess
import sys
import tempfile
from dataclasses import replace
from pathlib import Path

import httpx
import pytest

from paca_service.adapters import (
    EffectOutcomeUnknown,
    EffectRejected,
    EffectRequest,
    HttpAPIAdapter,
    SandboxedFileAdapter,
    ToolRegistryAdapter,
)
from paca_service.auth import Principal
from paca_service.context import AuthorizationContextProvider, ResourceNotFound
from paca_service.service_tokens import ClientCredentialsTokenProvider


def request(
    action: str,
    resource_id: str,
    arguments: dict,
    context: dict,
    execution_id: str = "00000000-0000-0000-0000-000000000001",
) -> EffectRequest:
    principal = Principal(
        subject="alice", tenant_id="tenant-1", roles=(),
        scopes=("file:read", "file:create", "tool:invoke"), tools=("text.word_count",),
    )
    if isinstance(context.get("resource"), dict):
        context = {**context, "resource": {
            "id": resource_id, "tenant_id": principal.tenant_id, **context["resource"]
        }}
    return EffectRequest(execution_id, principal, action, resource_id, arguments, context)
def file_context(relative_path: str) -> dict:
    return {
        "resource": {
            "kind": "file",
            "attributes": {"relative_path": relative_path},
        }
    }
def test_sandboxed_file_read_and_create_are_real_operations_below_root():
    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        (root / "report.txt").write_text("alpha beta", encoding="utf-8")
        adapter = SandboxedFileAdapter(temporary)
        read = adapter.execute(
            request("file.read", "report-1", {}, file_context("report.txt"))
        )
        assert read["content"] == "alpha beta"
        assert read["bytes_read"] == 10
        created = adapter.execute(
            request("file.create", "new-1", {"content": "new report"}, file_context("new.txt"))
        )
        assert created["created"] is True
        assert (root / "new.txt").read_text(encoding="utf-8") == "new report"
def test_sandboxed_file_adapter_rejects_root_replaced_with_symlink():
    with tempfile.TemporaryDirectory() as temporary:
        parent = Path(temporary)
        root = parent / "root"
        outside = parent / "outside"
        root.mkdir()
        outside.mkdir()
        (outside / "secret.txt").write_text("outside", encoding="utf-8")

        adapter = SandboxedFileAdapter(str(root))
        moved_root = parent / "original-root"
        root.rename(moved_root)
        root.symlink_to(outside, target_is_directory=True)

        with pytest.raises(EffectRejected, match="resource_path_unavailable"):
            adapter.execute(
                request("file.read", "root-swap", {}, file_context("secret.txt"))
            )


def test_sandboxed_file_adapter_rejects_traversal_and_symlinks():
    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        outside = root.parent / (root.name + "-outside.txt")
        outside.write_text("secret", encoding="utf-8")
        try:
            (root / "link.txt").symlink_to(outside)
            adapter = SandboxedFileAdapter(temporary)
            with pytest.raises(EffectRejected, match="unsafe_resource_path"):
                adapter.execute(
                    request("file.read", "traversal", {}, file_context("../" + outside.name))
                )
            with pytest.raises(EffectRejected):
                adapter.execute(request("file.read", "symlink", {}, file_context("link.txt")))
        finally:
            outside.unlink(missing_ok=True)
def test_sandboxed_file_adapter_rejects_fifo_without_blocking():
    if not hasattr(os, "mkfifo"):
        pytest.skip("named pipes require POSIX")

    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        os.mkfifo(root / "pipe.txt")
        script = r"""
import sys
from paca_service.adapters import EffectRejected, EffectRequest, SandboxedFileAdapter
from paca_service.auth import Principal
from paca_service.context import AuthorizationContextProvider, ResourceNotFound

adapter = SandboxedFileAdapter(sys.argv[1])
principal = Principal("alice", "tenant-1", (), (), ())
request = EffectRequest(
    "00000000-0000-0000-0000-000000000001",
    principal,
    "file.read",
    "fifo",
    {},
    {"resource": {"kind": "file", "attributes": {"relative_path": "pipe.txt"}}},
)
try:
    adapter.execute(request)
except EffectRejected as exc:
    if exc.code != "resource_not_regular_file":
        raise
else:
    raise AssertionError("FIFO was not rejected")
"""
        result = subprocess.run(
            [sys.executable, "-c", script, str(root)],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        assert result.returncode == 0, result.stderr or result.stdout


def test_sandboxed_file_create_does_not_overwrite_existing_files():
    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        (root / "existing.txt").write_text("keep", encoding="utf-8")
        adapter = SandboxedFileAdapter(temporary)
        with pytest.raises(EffectRejected, match="file_already_exists"):
            adapter.execute(
                request(
                    "file.create", "existing", {"content": "overwrite"},
                    file_context("existing.txt"),
                )
            )
        assert (root / "existing.txt").read_text(encoding="utf-8") == "keep"
def test_tool_registry_only_dispatches_registered_tool_names():
    tools = ToolRegistryAdapter()
    tools.register("text.word_count", lambda data, req: {"words": len(data["text"].split())})
    ctx = {"resource": {
        "id": "tool-resource", "tenant_id": "tenant-1",
        "kind": "tool", "status": "active",
        "attributes": {"tool_name": "text.word_count"},
    }}
    assert tools.supports("tool.invoke", {"name": "text.word_count"}, ctx)
    assert not tools.supports("tool.invoke", {"name": "shell.run"}, ctx)
    result = tools.execute(
        request(
            "tool.invoke", "tool-resource",
            {"name": "text.word_count", "input": {"text": "one two three"}},
            ctx,
        )
    )
    assert result == {"words": 3}



@pytest.mark.parametrize("attributes", [
    {},
    {"tool_name": "text.different"},
    {"tool_name": ["text.word_count"]},
])
def test_tool_authorization_requires_explicit_resource_binding(attributes):
    row = {
        "resource_id": "tool-resource", "tenant_id": "tenant-1",
        "owner_id": "alice", "kind": "tool", "status": "active",
        "attributes": attributes,
    }

    class Store:
        def fetch_resource(self, tenant_id, principal_id, resource_id):
            return row

    provider = AuthorizationContextProvider(Store())
    principal = request("tool.invoke", "tool-resource", {}, {}).principal
    with pytest.raises(ResourceNotFound):
        provider.build(
            principal, "tool.invoke", "tool-resource", {"name": "text.word_count"}
        )


def test_tool_resource_binding_rejects_substitution_before_any_handler_effect():
    tools = ToolRegistryAdapter()
    effects = []
    tools.register("text.word_count", lambda data, req: effects.append(req) or {"ok": True})
    tools.register("text.other", lambda data, req: effects.append(req) or {"ok": True})
    ctx = {"resource": {
        "id": "tool-resource", "tenant_id": "tenant-1",
        "kind": "tool", "status": "active",
        "attributes": {"tool_name": "text.other"},
    }}
    args = {"name": "text.word_count", "input": {"text": "safe"}}
    assert not tools.supports("tool.invoke", args, ctx)
    with pytest.raises(EffectRejected, match="tool_resource_or_principal_mismatch"):
        tools.execute(request("tool.invoke", "tool-resource", args, ctx))
    assert effects == []


@pytest.mark.parametrize("action, resource_id, tenant, status", [
    ("file.read", "tool-resource", "tenant-1", "active"),
    ("tool.invoke", "different-resource", "tenant-1", "active"),
    ("tool.invoke", "tool-resource", "tenant-2", "active"),
    ("tool.invoke", "tool-resource", "tenant-1", "inactive"),
])
def test_tool_adapter_rechecks_action_resource_tenant_and_status(
    action, resource_id, tenant, status
):
    tools = ToolRegistryAdapter()
    effects = []
    tools.register("text.word_count", lambda data, req: effects.append(req) or {"ok": True})
    ctx = {"resource": {
        "id": "tool-resource", "tenant_id": tenant, "kind": "tool", "status": status,
        "attributes": {"tool_name": "text.word_count"},
    }}
    with pytest.raises(EffectRejected, match="tool_resource_or_principal_mismatch"):
        tools.execute(request(action, resource_id, {"name": "text.word_count"}, ctx))
    assert effects == []


@pytest.mark.parametrize("claims", [{"tools": ()}, {"scopes": ()}])
def test_tool_adapter_rechecks_verified_tool_and_scope_claims(claims):
    tools = ToolRegistryAdapter()
    effects = []
    tools.register("text.word_count", lambda data, req: effects.append(req) or {"ok": True})
    ctx = {"resource": {
        "id": "tool-resource", "tenant_id": "tenant-1",
        "kind": "tool", "status": "active",
        "attributes": {"tool_name": "text.word_count"},
    }}
    req = request("tool.invoke", "tool-resource", {"name": "text.word_count"}, ctx)
    req = replace(req, principal=replace(req.principal, **claims))
    with pytest.raises(EffectRejected, match="tool_resource_or_principal_mismatch"):
        tools.execute(req)
    assert effects == []


def test_http_adapter_uses_configured_host_and_stable_downstream_idempotency_key():
    observed = []
    def responder(req: httpx.Request) -> httpx.Response:
        observed.append(req)
        return httpx.Response(200, json={"document_id": "doc-1"})
    client = httpx.Client(transport=httpx.MockTransport(responder))
    adapter = HttpAPIAdapter(
        "https://internal.example",
        {"document.read": {"method": "GET", "path": "/v1/documents/{resource_id}", "args_mode": "query", "argument_fields": {"view": "string"}}},
        bearer_token="service-secret",
        timeout_seconds=1,
        client=client,
    )
    result = adapter.execute(
        request(
            "document.read", "doc-1", {"view": "summary"},
            {"resource": {"kind": "document"}},
        )
    )
    outgoing = observed[0]
    assert outgoing.url.host == "internal.example"
    assert outgoing.url.raw_path == b"/v1/documents/doc-1?view=summary"
    assert outgoing.headers["Idempotency-Key"] == "00000000-0000-0000-0000-000000000001"
    assert outgoing.headers["Authorization"] == "Bearer service-secret"
    assert outgoing.url.params["view"] == "summary"
    assert result["body"]["document_id"] == "doc-1"
    adapter.close()
def test_http_adapter_never_follows_redirects_and_classifies_uncertain_effects():
    redirect_client = httpx.Client(
        transport=httpx.MockTransport(lambda req: httpx.Response(302, headers={"Location": "https://evil.example"}))
    )
    adapter = HttpAPIAdapter(
        "https://internal.example",
        {"document.update": {"method": "PATCH", "path": "/v1/documents/{resource_id}", "args_mode": "json", "argument_fields": {"name": "string"}}},
        bearer_token="test-service-token",
        timeout_seconds=1,
        client=redirect_client,
    )
    with pytest.raises(EffectOutcomeUnknown, match="upstream_non_success_outcome_unknown"):
        adapter.execute(
            request("document.update", "doc-1", {"name": "x"}, {"resource": {"kind": "document"}})
        )
    adapter.close()
    def broken(req: httpx.Request) -> httpx.Response:
        return httpx.Response(503, json={"error": "server"})
    adapter = HttpAPIAdapter(
        "https://internal.example",
        {"document.update": {"method": "PATCH", "path": "/v1/documents/{resource_id}", "args_mode": "json", "argument_fields": {"name": "string"}}},
        bearer_token="test-service-token",
        timeout_seconds=1,
        client=httpx.Client(transport=httpx.MockTransport(broken)),
    )
    with pytest.raises(EffectOutcomeUnknown, match="upstream_non_success_outcome_unknown"):
        adapter.execute(
            request("document.update", "doc-1", {"name": "x"}, {"resource": {"kind": "document"}})
        )
    adapter.close()
def test_http_adapter_rejects_dot_segment_resource_ids_before_network_request():
    observed = []
    client = httpx.Client(
        transport=httpx.MockTransport(
            lambda req: observed.append(req) or httpx.Response(200, json={"ok": True})
        )
    )
    adapter = HttpAPIAdapter(
        "https://internal.example",
        {"document.read": {"method": "GET", "path": "/v1/documents/{resource_id}", "args_mode": "query", "argument_fields": {"view": "string"}}},
        bearer_token="test-service-token",
        timeout_seconds=1,
        client=client,
    )
    for resource_id in (".", ".."):
        with pytest.raises(EffectRejected, match="unsafe_upstream_resource_identifier"):
            adapter.execute(
                request("document.read", resource_id, {}, {"resource": {"kind": "document"}})
            )
    assert observed == []
    adapter.close()


@pytest.mark.parametrize(
    "resource_id",
    [
        "/", chr(92), chr(92) * 2, "%2f", "%2F", "%2e", "%2E", "%2e%2e", "%252f",
        "%252e%252e", chr(0), chr(10), chr(13), chr(127), "a/b", "a" + chr(92) + "b",
        "a／b", "a⁄b", "a∕b",
    ],
)
def test_http_adapter_rejects_non_segment_resource_ids_before_token_or_network(
    resource_id, monkeypatch
):
    observed = []
    token_calls = []
    transport = httpx.MockTransport(
        lambda req: observed.append(req) or httpx.Response(200, json={"ok": True})
    )
    token_provider = ClientCredentialsTokenProvider(
        "https://identity.example.org/oauth/token",
        "paca-api-client",
        "api-client-secret",
        client=httpx.Client(transport=transport),
    )
    monkeypatch.setattr(
        token_provider, "get_token", lambda: token_calls.append(True) or "token"
    )
    adapter = HttpAPIAdapter(
        "https://internal.example",
        {"document.read": {"method": "GET", "path": "/v1/documents/{resource_id}", "args_mode": "query", "argument_fields": {"view": "string"}}},
        timeout_seconds=1,
        client=httpx.Client(transport=transport),
        token_provider=token_provider,
    )
    try:
        with pytest.raises(EffectRejected, match="unsafe_upstream_resource_identifier"):
            adapter.execute(
                request("document.read", resource_id, {}, {"resource": {"kind": "document"}})
            )
        assert token_calls == []
        assert observed == []
    finally:
        adapter.close()


@pytest.mark.parametrize("resource_id", ["smoke-file-001", "550e8400-e29b-41d4-a716-446655440000"])
def test_http_adapter_accepts_documented_ascii_segment_identifier_formats(resource_id):
    observed = []
    client = httpx.Client(
        transport=httpx.MockTransport(
            lambda req: observed.append(req) or httpx.Response(200, json={"ok": True})
        )
    )
    adapter = HttpAPIAdapter(
        "https://internal.example",
        {"document.read": {"method": "GET", "path": "/v1/documents/{resource_id}", "args_mode": "query", "argument_fields": {"view": "string"}}},
        bearer_token="test-service-token",
        timeout_seconds=1,
        client=client,
    )
    try:
        assert adapter.execute(
            request("document.read", resource_id, {}, {"resource": {"kind": "document"}})
        )["body"] == {"ok": True}
        assert len(observed) == 1
        assert observed[0].url.path.endswith("/" + resource_id)
    finally:
        adapter.close()


def test_http_adapter_rejects_unsafe_route_configuration():
    with pytest.raises(ValueError):
        HttpAPIAdapter(
            "https://internal.example",
            {"document.read": {"method": "GET", "path": "//attacker.example/{resource_id}", "args_mode": "query", "argument_fields": {"view": "string"}}},
            bearer_token="test-service-token",
            timeout_seconds=1,
        )
    with pytest.raises(ValueError):
        HttpAPIAdapter(
            "https://internal.example",
            {"document.update": {"method": "PATCH", "path": "/v1/documents/{resource_id}", "args_mode": "query", "argument_fields": {"view": "string"}}},
            bearer_token="test-service-token",
            timeout_seconds=1,
        )
def test_http_adapter_stops_reading_when_upstream_response_exceeds_size_limit():
    class TrackingStream(httpx.SyncByteStream):
        def __init__(self):
            self.chunks_yielded = 0
        def __iter__(self):
            for _ in range(100):
                self.chunks_yielded += 1
                yield b"x" * 8
    stream = TrackingStream()
    client = httpx.Client(
        transport=httpx.MockTransport(
            lambda req: httpx.Response(
                200,
                headers={"content-type": "application/json"},
                stream=stream,
            )
        )
    )
    adapter = HttpAPIAdapter(
        "https://internal.example",
        {"document.read": {"method": "GET", "path": "/v1/documents/{resource_id}", "args_mode": "query", "argument_fields": {"view": "string"}}},
        bearer_token="test-service-token",
        timeout_seconds=1,
        client=client,
        max_response_bytes=16,
    )
    result = adapter.execute(
        request("document.read", "doc-1", {}, {"resource": {"kind": "document"}})
    )
    assert result == {"status_code": 200, "response_body_omitted": "size_limit"}
    assert stream.chunks_yielded < 100
    adapter.close()
def test_http_adapter_treats_4xx_as_unknown_unless_route_contract_proves_no_effect():
    def bad_request(req: httpx.Request) -> httpx.Response:
        return httpx.Response(400, json={"error": "bad request"})
    adapter = HttpAPIAdapter(
        "https://internal.example",
        {"document.update": {"method": "PATCH", "path": "/v1/documents/{resource_id}", "args_mode": "json", "argument_fields": {"name": "string"}}},
        bearer_token="test-service-token",
        timeout_seconds=1,
        client=httpx.Client(transport=httpx.MockTransport(bad_request)),
    )
    with pytest.raises(EffectOutcomeUnknown, match="upstream_non_success_outcome_unknown"):
        adapter.execute(
            request("document.update", "doc-1", {"name": "x"}, {"resource": {"kind": "document"}})
        )
    adapter.close()
    # Only an explicit, reviewed upstream contract may classify a 4xx as
    # proof that no effect was applied.
    adapter = HttpAPIAdapter(
        "https://internal.example",
        {
            "document.update": {
                "method": "PATCH",
                "path": "/v1/documents/{resource_id}",
                "args_mode": "json",
                "argument_fields": {"name": "string"},
                "effect_not_applied_statuses": [400, 422],
            }
        },
        bearer_token="test-service-token",
        timeout_seconds=1,
        client=httpx.Client(transport=httpx.MockTransport(bad_request)),
    )
    with pytest.raises(EffectRejected, match="documented_no_effect_status") as error:
        adapter.execute(
            request("document.update", "doc-1", {"name": "x"}, {"resource": {"kind": "document"}})
        )
    assert error.value.status_code == 400
    adapter.close()
def test_http_adapter_rejects_unsafe_transport_and_bad_no_effect_contract():
    routes = {
        "document.read": {
            "method": "GET", "path": "/v1/documents/{resource_id}", "args_mode": "query"
        }
    }
    with pytest.raises(ValueError, match="https_required"):
        HttpAPIAdapter("http://api.example", routes, timeout_seconds=1)
    redirecting_client = httpx.Client(
        transport=httpx.MockTransport(lambda req: httpx.Response(302, headers={"Location": "https://elsewhere.example"})),
        follow_redirects=True,
    )
    with pytest.raises(ValueError, match="disable redirects"):
        HttpAPIAdapter(
            "https://api.example", routes, bearer_token="test-service-token",
            timeout_seconds=1, client=redirecting_client,
        )
    redirecting_client.close()
    with pytest.raises(ValueError, match="service_credential_required"):
        HttpAPIAdapter("https://api.example", routes, timeout_seconds=1)
    with pytest.raises(ValueError, match="timeout_must_be_positive"):
        HttpAPIAdapter(
            "https://api.example", routes, bearer_token="test-service-token",
            timeout_seconds=0,
        )
    with pytest.raises(ValueError, match="effect_not_applied_statuses"):
        HttpAPIAdapter(
            "https://api.example",
            {
                "document.update": {
                    "method": "PATCH", "path": "/v1/documents/{resource_id}",
                    "args_mode": "json", "effect_not_applied_statuses": [200, 422],
                }
            },
            bearer_token="test-service-token",
            timeout_seconds=1,
        )
    with pytest.raises(ValueError, match="effect_not_applied_statuses"):
        HttpAPIAdapter(
            "https://api.example",
            {
                "document.update": {
                    "method": "PATCH", "path": "/v1/documents/{resource_id}",
                    "args_mode": "json", "effect_not_applied_statuses": [422, 422],
                }
            },
            bearer_token="test-service-token",
            timeout_seconds=1,
        )


def test_http_api_adapter_uses_automatically_refreshed_service_tokens():
    now = [100.0]
    token_calls = 0
    resource_authorizations = []

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal token_calls
        if request.url.path == "/oauth/token":
            token_calls += 1
            return httpx.Response(
                200,
                json={
                    "access_token": f"api-token-{token_calls}",
                    "token_type": "Bearer",
                    "expires_in": 100,
                },
            )
        resource_authorizations.append(request.headers.get("authorization"))
        return httpx.Response(200, json={"updated": True})

    transport = httpx.MockTransport(handler)
    token_provider = ClientCredentialsTokenProvider(
        "https://identity.example.org/oauth/token",
        "paca-api-client",
        "api-client-secret",
        client=httpx.Client(transport=transport),
        clock=lambda: now[0],
        refresh_skew_seconds=20,
    )
    adapter = HttpAPIAdapter(
        "https://api.example.org",
        {
            "document.update": {
                "method": "PATCH",
                "path": "/v1/documents/{resource_id}",
                "args_mode": "json",
                "argument_fields": {"title": "string"},
            }
        },
        timeout_seconds=1,
        client=httpx.Client(transport=transport),
        token_provider=token_provider,
    )
    try:
        assert adapter.execute(
            request(
                "document.update", "doc-1", {"title": "first"},
                {"resource": {"kind": "document"}},
            )
        )["body"] == {"updated": True}
        now[0] = 191.0
        assert adapter.execute(
            request(
                "document.update", "doc-2", {"title": "second"},
                {"resource": {"kind": "document"}},
            )
        )["body"] == {"updated": True}
        assert token_calls == 2
        assert resource_authorizations == [
            "Bearer api-token-1",
            "Bearer api-token-2",
        ]
    finally:
        adapter.close()


def test_downstream_oauth_failure_stops_before_effect_request():
    observed_effect_requests = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/oauth/token":
            return httpx.Response(503, json={"error": "temporarily_unavailable"})
        observed_effect_requests.append(request)
        return httpx.Response(200, json={"unexpected": True})

    transport = httpx.MockTransport(handler)
    token_provider = ClientCredentialsTokenProvider(
        "https://identity.example.org/oauth/token",
        "paca-api-client",
        "api-client-secret",
        client=httpx.Client(transport=transport),
    )
    adapter = HttpAPIAdapter(
        "https://api.example.org",
        {
            "document.update": {
                "method": "PATCH",
                "path": "/v1/documents/{resource_id}",
                "args_mode": "json",
                "argument_fields": {"title": "string"},
            }
        },
        timeout_seconds=1,
        client=httpx.Client(transport=transport),
        token_provider=token_provider,
    )
    try:
        with pytest.raises(EffectRejected, match="upstream_credentials_unavailable"):
            adapter.execute(
                request(
                    "document.update", "doc-1", {"title": "change"},
                    {"resource": {"kind": "document"}},
                )
            )
        assert observed_effect_requests == []
    finally:
        adapter.close()



def test_http_adapter_propagates_request_and_trace_correlation(monkeypatch):
    import paca_service.http_api_adapter as module

    observed = []

    def responder(req: httpx.Request) -> httpx.Response:
        observed.append(req)
        return httpx.Response(200, json={"ok": True})

    monkeypatch.setattr(module, "current_request_id", lambda: "request-correlation-1")
    monkeypatch.setattr(
        module,
        "child_traceparent_header",
        lambda: "00-4bf92f3577b34da6a3ce929d0e0e4736-1234567890abcdef-01",
    )
    adapter = HttpAPIAdapter(
        "https://internal.example",
        {"document.read": {"method": "GET", "path": "/v1/documents/{resource_id}", "args_mode": "query", "argument_fields": {"view": "string"}}},
        bearer_token="service-secret",
        timeout_seconds=1,
        client=httpx.Client(transport=httpx.MockTransport(responder)),
    )
    try:
        adapter.execute(
            request("document.read", "doc-1", {}, {"resource": {"kind": "document"}})
        )
    finally:
        adapter.close()

    assert observed[0].headers["X-Request-ID"] == "request-correlation-1"
    assert observed[0].headers["traceparent"] == (
        "00-4bf92f3577b34da6a3ce929d0e0e4736-1234567890abcdef-01"
    )

def test_upstream_contract_denies_unreviewed_model_arguments_before_network():
    observed = []
    adapter = HttpAPIAdapter(
        "https://internal.example", {"document.update": {
            "method": "PATCH", "path": "/documents/{resource_id}",
            "argument_fields": {"title": "string", "approved": "boolean"},
            "required_arguments": ["title"],
        }}, timeout_seconds=1, bearer_token="test-token",
        client=httpx.Client(transport=httpx.MockTransport(
            lambda req: observed.append(req) or httpx.Response(200, json={"ok": True})
        )),
    )
    try:
        for arguments in ({"title": "a", "tenant_id": "other"},
                          {"title": {"resource_id": "other"}}, {"title": 7},
                          {}, {"title": "a", "approved": 1}):
            with pytest.raises(EffectRejected, match="upstream_argument_contract"):
                adapter.execute(request("document.update", "doc", arguments,
                                        {"resource": {"kind": "document"}}))
        with pytest.raises(EffectRejected, match="binding_mismatch"):
            adapter.execute(request("document.update", "doc", {"title": "a"},
                                    {"resource": {"tenant_id": "other"}}))
        assert observed == []
        adapter.execute(request("document.update", "doc", {"title": "a", "approved": True},
                                {"resource": {"kind": "document"}}))
        assert observed[0].headers["X-PACA-Resource-ID"] == "doc"
        assert observed[0].headers["X-PACA-Tenant-ID"] == "tenant-1"
        assert observed[0].headers["X-PACA-Action"] == "document.update"
    finally:
        adapter.close()


def test_tenant_scoped_files_and_hardlinks_are_bound_to_verified_tenant(tmp_path):
    import hashlib

    tenant_dir = tmp_path / ("tenant-" + hashlib.sha256(b"tenant-1").hexdigest())
    tenant_dir.mkdir()
    (tenant_dir / "report").write_text("tenant-only")
    outside = tmp_path / "outside"
    outside.write_text("outside")
    adapter = SandboxedFileAdapter(str(tmp_path), tenant_scoped=True)
    result = adapter.execute(request("file.read", "report", {}, file_context("report")))
    assert result["content"] == "tenant-only"
    with pytest.raises(EffectRejected):
        adapter.execute(request("file.read", "report", {}, file_context("../outside")))
    os.link(outside, tenant_dir / "alias")
    with pytest.raises(EffectRejected, match="hardlink_forbidden"):
        adapter.execute(request("file.read", "alias", {}, file_context("alias")))


def test_connector_tenant_restriction_is_enforced_before_credentials_or_network():
    calls = []
    adapter = HttpAPIAdapter(
        "https://api.example", {"document.read": {
            "method": "GET", "path": "/documents/{resource_id}", "args_mode": "none",
        }}, 1, bearer_token="test-only", allowed_tenants=("other-tenant",),
        client=httpx.Client(transport=httpx.MockTransport(
            lambda req: calls.append(req) or httpx.Response(200, json={"ok": True})
        )),
    )
    with pytest.raises(EffectRejected, match="upstream_tenant_not_bound_to_connector"):
        adapter.execute(request("document.read", "doc-a", {}, {"resource": {"kind": "document"}}))
    assert calls == []
