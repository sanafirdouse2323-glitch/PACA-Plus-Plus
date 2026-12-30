"""Deferred unit coverage; no external connections or infrastructure."""
from pathlib import Path

import pytest

from paca_service.gateway_ha import GatewayHA, GatewayHAError


def test_gateway_ha_does_not_silently_downgrade():
    assert GatewayHA.from_env({}) is None
    for env in (
        {"PACA_GATEWAY_HA_ENABLED": "true"},
        {"PACA_GATEWAY_HA_ENABLED": "TRUE"},
        {"PACA_GATEWAY_HA_CLUSTER_ID": "1234"},
        {"PACA_GATEWAY_HA_ENABLED": "false", "PACA_GATEWAY_HA_CONFIG_FILE": ""},
        {"PACA_GATEWAY_HA_ENABLED": "true", "PACA_GATEWAY_HA_CLUSTER_ID": "1234",
         "PACA_GATEWAY_HA_TIMELINE": "00000001", "PACA_GATEWAY_HA_CONFIG_FILE": "/config",
         "PACA_CHECKPOINT_STATE_CLUSTER_ID": "1234"},
    ):
        with pytest.raises(GatewayHAError):
            GatewayHA.from_env(env)


def test_gateway_ha_rejects_unsafe_connection_options():
    ha = object.__new__(GatewayHA)
    for dsn in (
        "postgresql://paca_runtime@db/paca?sslmode=require",
        "postgresql://admin@db/paca?sslmode=verify-full&sslrootcert=/ca.crt",
        "postgresql://paca_runtime@db/paca?sslmode=verify-full&sslrootcert=/ca.crt&hostaddr=127.0.0.1",
        "postgresql://paca_runtime@db/paca?sslmode=verify-full&sslrootcert=/ca.crt&options=-csearch_path%3Devil",
    ):
        with pytest.raises(GatewayHAError):
            ha.pool(dsn)


def test_gateway_ha_same_backend_requires_same_timeline_and_address():
    before = [1, None, None, None, None, None, None, None, "00000001", "192.0.2.1", 5432]
    GatewayHA._same_backend(before, before.copy())
    for idx, value in ((0, 2), (8, "00000002"), (9, "192.0.2.2"), (10, 5433)):
        after = before.copy()
        after[idx] = value
        with pytest.raises(GatewayHAError):
            GatewayHA._same_backend(before, after)


def test_independent_packages_use_identical_authority_protocol():
    root = Path(__file__).resolve().parents[2]
    assert (root / "agent/witness_ha.py").read_bytes() == (
        root / "production_service/paca_service/ha_authority.py"
    ).read_bytes()


def test_gateway_never_retries_admitted_operation(monkeypatch):
    from contextlib import contextmanager
    from types import SimpleNamespace

    class Connection:
        closed = False

        def execute(self, _query):
            return SimpleNamespace(fetchone=lambda: {"ok": True})

        def add_notice_handler(self, _handler):
            pass

        def remove_notice_handler(self, _handler):
            pass

        def close(self):
            self.closed = True

        def commit(self):
            raise GatewayHAError("ambiguous_commit")

    class Pool:
        attempts = 0

        @contextmanager
        def connection(self):
            self.attempts += 1
            yield Connection()

    ha = object.__new__(GatewayHA)
    observed = (1, None, None, None, None, None, None, None, "00000001", "192.0.2.1", 5432)
    monkeypatch.setattr(ha, "_observe", lambda *_args, **_kwargs: observed)
    monkeypatch.setattr(ha, "_authority", lambda *_args: ("node1", 1, 1))
    pool = Pool()
    with pytest.raises(GatewayHAError, match="ambiguous_commit"):
        with ha.transaction(pool):
            assert pool.attempts == 1
    assert pool.attempts == 1


def test_repeatable_read_is_established_before_observing_backend(monkeypatch):
    from contextlib import contextmanager
    from types import SimpleNamespace

    calls = []

    class Connection:
        closed = False

        def execute(self, query):
            calls.append(query)
            return SimpleNamespace(fetchone=lambda: {"ok": True})

        def add_notice_handler(self, _handler):
            pass

        def remove_notice_handler(self, _handler):
            pass

        def close(self):
            self.closed = True

        def commit(self):
            calls.append("COMMIT")

        def rollback(self):
            calls.append("ROLLBACK")

    class Pool:
        @contextmanager
        def connection(self):
            yield Connection()

    ha = object.__new__(GatewayHA)
    observed = (1, None, None, None, None, None, None, None, "00000001", "192.0.2.1", 5432)

    def observe(_conn, *, require_sync, isolation="read committed"):
        calls.append(("observe", require_sync, isolation))
        return observed

    monkeypatch.setattr(ha, "_observe", observe)
    monkeypatch.setattr(ha, "_authority", lambda *_args: ("node1", 1, 1))
    with ha.transaction(Pool(), repeatable_read=True):
        calls.append("application")
    assert calls[0] == "SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ WRITE"
    assert calls.count(("observe", True, "repeatable read")) == 2
    assert calls.index("application") < calls.index("SELECT public.paca_ha_barrier() AS ok")
    assert calls[-1] == "ROLLBACK"


def test_bundled_context_one_transaction_and_no_resource_for_denied_workload(monkeypatch):
    from contextlib import contextmanager
    from paca_service.store import PostgresStore

    store = object.__new__(PostgresStore)
    calls = []
    application = {"tenant_id": "tenant-a", "workload_subject": "workload-a",
                   "status": "approved", "application_id": "app"}

    @contextmanager
    def transaction():
        calls.append("transaction")
        yield object()

    monkeypatch.setattr(store, "_transaction", transaction)
    monkeypatch.setattr(store, "_set_tenant_context", lambda *_: calls.append("tenant"))
    monkeypatch.setattr(store, "_read_workload", lambda *_: application)
    monkeypatch.setattr(store, "_read_active_policy", lambda *_: {"policy_id": "policy"})

    def resource(*_args):
        calls.append("resource")
        return {"resource_id": "r"}

    monkeypatch.setattr(store, "_read_resource", resource)
    result = store.fetch_authorization_context("tenant-a", "principal", "workload-a", "r",
                                               require_policy=True)
    assert result[2] == {"resource_id": "r"}
    assert calls == ["transaction", "tenant", "resource"]
    calls.clear()
    application["status"] = "revoked"
    result = store.fetch_authorization_context("tenant-a", "principal", "workload-a", "r",
                                               require_policy=True)
    assert result[1:] == (None, None)
    assert calls == ["transaction", "tenant"]
