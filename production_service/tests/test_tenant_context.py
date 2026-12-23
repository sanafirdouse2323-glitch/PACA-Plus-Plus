from __future__ import annotations

from paca_service.store import PostgresStore
from paca_service.tenant_context import (
    TenantContextError,
    sign_tenant_context,
    tenant_context_message,
)

KEY = bytes.fromhex("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")


def _assert_raises(expected: type[Exception], call, *args) -> Exception:
    try:
        call(*args)
    except expected as exc:
        return exc
    raise AssertionError(f"expected {expected.__name__}")


def test_signature_is_stable_for_the_same_transaction_context():
    args = ("tenant-a", "principal-a", 1234, "987654", 1_800_000_000, 1_800_000_030, "v1")
    first = sign_tenant_context(KEY, *args)
    second = sign_tenant_context(KEY, *args)
    assert first == second
    assert len(first) == 64


def test_signature_changes_when_any_authorization_binding_changes():
    args = ["tenant-a", "principal-a", 1234, "987654", 1_800_000_000, 1_800_000_030, "v1"]
    original = sign_tenant_context(KEY, *args)
    for index, replacement in (
        (0, "tenant-b"),
        (1, "principal-b"),
        (2, 5678),
        (3, "987655"),
        (4, 1_800_000_001),
        (5, 1_800_000_031),
        (6, "v2"),
    ):
        changed = list(args)
        changed[index] = replacement
        assert sign_tenant_context(KEY, *changed) != original


def test_context_rejects_invalid_key_size_and_lifetime():
    key_error = _assert_raises(
        TenantContextError,
        sign_tenant_context,
        b"short",
        "t",
        "p",
        1,
        "1",
        100,
        130,
        "v1",
    )
    assert "32 bytes" in str(key_error)
    lifetime_error = _assert_raises(
        TenantContextError, tenant_context_message, "t", "p", 1, "1", 100, 161, "v1"
    )
    assert "lifetime" in str(lifetime_error)


def test_context_rejects_control_characters_and_invalid_transaction_ids():
    _assert_raises(
        TenantContextError,
        tenant_context_message,
        "tenant\nforged",
        "p",
        1,
        "1",
        100,
        130,
        "v1",
    )
    xid_error = _assert_raises(
        TenantContextError, tenant_context_message, "t", "p", 1, "not-an-xid", 100, 130, "v1"
    )
    assert "transaction ID" in str(xid_error)


def test_store_uses_database_clock_for_signed_tenant_context():
    class Result:
        def __init__(self, row=None):
            self.row = row

        def fetchone(self):
            return self.row

    class Connection:
        def __init__(self):
            self.calls = []

        def execute(self, query, params=None):
            self.calls.append((query, params))
            if len(self.calls) == 1:
                return Result({
                    "backend_pid": 1234,
                    "transaction_id": "987654",
                    "database_time": 1_800_000_000,
                })
            return Result()

    store = PostgresStore("postgresql://unused", KEY, "v1", pool=object())
    connection = Connection()
    store._set_tenant_context(connection, "tenant-a", "principal-a")

    identity_query, _ = connection.calls[0]
    assert "clock_timestamp()" in identity_query
    _, params = connection.calls[1]
    assert params[:7] == (
        "tenant-a",
        "principal-a",
        1234,
        "987654",
        1_800_000_000,
        1_800_000_030,
        "v1",
    )
    assert params[7] == sign_tenant_context(
        KEY,
        "tenant-a",
        "principal-a",
        1234,
        "987654",
        1_800_000_000,
        1_800_000_030,
        "v1",
    )
