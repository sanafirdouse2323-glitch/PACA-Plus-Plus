from unittest import TestCase
from unittest.mock import Mock

from paca_service.auth import Principal
from paca_service.context import (
    AuthorizationContextProvider,
    ResourceNotFound,
    WorkloadNotApproved,
)


class ResourceContextBindingTests(TestCase):
    def setUp(self):
        self.store = Mock()
        self.principal = Principal(subject="alice", tenant_id="tenant-a", roles=(), scopes=(), tools=())
        self.row = {"tenant_id": "tenant-a", "resource_id": "resource-a", "owner_id": "alice",
                        "kind": "file", "status": "active", "attributes": {}}

    def build(self, row):
        self.store.fetch_resource.return_value = row
        provider = AuthorizationContextProvider(self.store)
        return provider.build(self.principal, "file.read", "resource-a", {})

    def test_exact_binding(self):
        result = self.build(self.row)
        self.assertEqual(result["resource"]["id"], "resource-a")
        self.store.fetch_resource.assert_called_once_with("tenant-a", "alice", "resource-a")

    def test_mismatches_are_indistinguishable_from_absent_rows(self):
        for row in (
            None, dict(self.row, tenant_id="tenant-b"),
            dict(self.row, resource_id="resource-b"),
            dict(self.row, tenant_id="tenant-b", resource_id="resource-b"),
            {k: v for k, v in self.row.items() if k != "tenant_id"},
        ):
            with self.subTest(row=row), self.assertRaisesRegex(ResourceNotFound, "^resource_not_found$"):
                self.build(row)

    def test_revocation_precedes_resource_lookup(self):
        self.store.fetch_ai_application_for_workload.return_value = {"status": "revoked"}
        provider = AuthorizationContextProvider(self.store, enforce_ai_application_registry=True)
        with self.assertRaisesRegex(WorkloadNotApproved, "^workload_revoked$"):
            provider.build(self.principal, "file.read", "resource-a", {})
        self.store.fetch_resource.assert_not_called()
