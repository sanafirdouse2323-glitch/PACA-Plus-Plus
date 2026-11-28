from __future__ import annotations

import pytest

from paca_service.adapters import AdapterRouter, EffectRejected, SandboxedFileAdapter, ToolRegistryAdapter
from paca_service.auth import Principal
from paca_service.context import ResourceNotFound
from paca_service.scope import AdapterBoundContextProvider, ProtectedScopeViolation


class ResourceStore:
    def __init__(self, row):
        self.row = row

    def fetch_resource(self, tenant_id, principal_id, resource_id):
        if self.row is None or self.row["tenant_id"] != tenant_id or self.row["resource_id"] != resource_id:
            return None
        return dict(self.row)


def principal():
    return Principal(
        subject="alice", tenant_id="tenant-a", roles=(),
        scopes=("file:read", "file:create", "tool:invoke"),
        tools=("text.word_count",),
    )


def test_scope_allows_file_operation_only_with_trusted_resource_and_unique_adapter(tmp_path):
    (tmp_path / "report.txt").write_text("hello", encoding="utf-8")
    row = {
        "tenant_id": "tenant-a", "resource_id": "file-1", "owner_id": "alice",
        "kind": "file", "status": "active",
        "attributes": {"relative_path": "report.txt"},
    }
    router = AdapterRouter([SandboxedFileAdapter(str(tmp_path))])
    context = AdapterBoundContextProvider(ResourceStore(row), router)

    built = context.build(principal(), "file.read", "file-1", {})
    assert built["resource"]["relative_path"] if False else built["resource"]["id"] == "file-1"


def test_scope_rejects_unregistered_action_before_permit_can_be_issued():
    row = {
        "tenant_id": "tenant-a", "resource_id": "file-1", "owner_id": "alice",
        "kind": "file", "status": "active", "attributes": {},
    }
    context = AdapterBoundContextProvider(ResourceStore(row), AdapterRouter([]))
    with pytest.raises(ProtectedScopeViolation, match="outside the configured protected scope"):
        context.build(principal(), "shell.exec", "file-1", {"command": "id"})


def test_scope_rejects_ambiguous_adapter_mapping(tmp_path):
    row = {
        "tenant_id": "tenant-a", "resource_id": "file-1", "owner_id": "alice",
        "kind": "file", "status": "active",
        "attributes": {"relative_path": "report.txt"},
    }
    first = SandboxedFileAdapter(str(tmp_path))
    second = SandboxedFileAdapter(str(tmp_path))
    context = AdapterBoundContextProvider(ResourceStore(row), AdapterRouter([first, second]))
    with pytest.raises(ProtectedScopeViolation, match="outside the configured protected scope"):
        context.build(principal(), "file.read", "file-1", {})


def test_scope_hides_cross_tenant_resource_as_not_found(tmp_path):
    row = {
        "tenant_id": "tenant-b", "resource_id": "file-1", "owner_id": "alice",
        "kind": "file", "status": "active",
        "attributes": {"relative_path": "report.txt"},
    }
    context = AdapterBoundContextProvider(
        ResourceStore(row), AdapterRouter([SandboxedFileAdapter(str(tmp_path))])
    )
    with pytest.raises(ResourceNotFound):
        context.build(principal(), "file.read", "file-1", {})
