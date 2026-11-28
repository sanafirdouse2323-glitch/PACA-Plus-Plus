from __future__ import annotations

import pytest

from paca_service.adapters import AdapterRouter, SandboxedFileAdapter
from paca_service.auth import Principal
from paca_service.context import ResourceNotFound
from paca_service.scope import AdapterBoundContextProvider, ProtectedScopeViolation


class ResourceStore:
    def __init__(self, row):
        self.row = row

    def fetch_resource(self, tenant_id, principal_id, resource_id):
        if (
            self.row is None
            or self.row["tenant_id"] != tenant_id
            or self.row["resource_id"] != resource_id
        ):
            return None
        return dict(self.row)


def principal():
    return Principal(
        subject="alice",
        tenant_id="tenant-a",
        roles=(),
        scopes=("file:read", "file:create", "tool:invoke"),
        tools=("text.word_count",),
    )


def file_resource(*, tenant="tenant-a", resource_id="file-1", relative_path="report.txt"):
    return {
        "tenant_id": tenant,
        "resource_id": resource_id,
        "owner_id": "alice",
        "kind": "file",
        "status": "active",
        "attributes": {"relative_path": relative_path},
    }


def test_scope_allows_file_operation_only_with_trusted_resource_and_unique_adapter(tmp_path):
    (tmp_path / "report.txt").write_text("hello", encoding="utf-8")
    router = AdapterRouter([SandboxedFileAdapter(str(tmp_path))])
    context = AdapterBoundContextProvider(ResourceStore(file_resource()), router)

    built = context.build(principal(), "file.read", "file-1", {})

    assert built["resource"]["id"] == "file-1"
    assert built["resource"]["attributes"]["relative_path"] == "report.txt"


def test_scope_rejects_unregistered_action_before_permit_can_be_issued():
    context = AdapterBoundContextProvider(
        ResourceStore(file_resource()), AdapterRouter([])
    )
    with pytest.raises(ProtectedScopeViolation, match="outside the configured protected scope"):
        context.build(principal(), "shell.exec", "file-1", {"command": "id"})


def test_scope_rejects_ambiguous_adapter_mapping(tmp_path):
    router = AdapterRouter(
        [SandboxedFileAdapter(str(tmp_path)), SandboxedFileAdapter(str(tmp_path))]
    )
    context = AdapterBoundContextProvider(ResourceStore(file_resource()), router)
    with pytest.raises(ProtectedScopeViolation, match="outside the configured protected scope"):
        context.build(principal(), "file.read", "file-1", {})


def test_scope_hides_cross_tenant_resource_as_not_found(tmp_path):
    context = AdapterBoundContextProvider(
        ResourceStore(file_resource(tenant="tenant-b")),
        AdapterRouter([SandboxedFileAdapter(str(tmp_path))]),
    )
    with pytest.raises(ResourceNotFound):
        context.build(principal(), "file.read", "file-1", {})
