"""Deferred regression tests for the data-plane HA transaction contract."""
from contextlib import contextmanager
from types import SimpleNamespace

import pytest

from agent.data_ha import DataHAError, DataPlaneHA


class FakeConnection:
    def __init__(self):
        self.closed = False
        self.commits = 0
        self.rollbacks = 0
        self.handler = None
        self.statements = []

    def add_notice_handler(self, handler):
        self.handler = handler

    def remove_notice_handler(self, handler):
        assert handler is self.handler
        self.handler = None

    def execute(self, statement):
        self.statements.append(statement)
        return SimpleNamespace(fetchone=lambda: (True,))

    def commit(self):
        self.commits += 1

    def rollback(self):
        self.rollbacks += 1

    def close(self):
        self.closed = True


class FakePool:
    def __init__(self, *connections):
        self.connections = iter(connections)
        self.acquired = 0

    @contextmanager
    def connection(self):
        self.acquired += 1
        yield next(self.connections)


def _row(timeline="00000001", pid=42):
    return (pid, "state", "1234", False, "on", "on", "remote_apply",
            "node2", timeline, "192.0.2.1", 5432, True,
            "state_runtime", "state_runtime", False, False, False, False, False, False,
            True, True, True, False)


def _gate(monkeypatch, rows, authorities):
    gate = object.__new__(DataPlaneHA)
    observed = iter(rows)
    epochs = iter(authorities)

    def observe(*_args, **_kwargs):
        value = next(observed)
        if isinstance(value, Exception):
            raise value
        return value

    def authority(*_args, **_kwargs):
        value = next(epochs)
        if isinstance(value, Exception):
            raise value
        return value

    monkeypatch.setattr(gate, "_observe", observe)
    monkeypatch.setattr(gate, "_authority", authority)
    return gate


def test_ha_transaction_requires_explicit_commit_and_post_commit_authority(monkeypatch):
    conn = FakeConnection()
    gate = _gate(monkeypatch, [_row(), _row(), _row()], [("node", 1), ("node", 1), ("node", 1)])
    with gate.transaction(FakePool(conn), "state", serializable=True) as actual:
        assert actual is conn
        assert conn.commits == 0
    assert conn.commits == 1
    assert conn.rollbacks == 1
    assert "SET LOCAL synchronous_commit='remote_apply'" in conn.statements


def test_ha_transaction_never_replays_after_commit_ambiguity(monkeypatch):
    first, second = FakeConnection(), FakeConnection()
    pool = FakePool(first, second)
    gate = _gate(monkeypatch, [_row(), _row(), _row()],
                 [("node", 1), ("node", 1), DataHAError("leadership_changed")])
    work = []
    with pytest.raises(DataHAError, match="leadership_changed"):
        with gate.transaction(pool, "ledger"):
            work.append("dispatch_marker")
    assert work == ["dispatch_marker"]
    assert first.commits == 1 and first.closed
    assert pool.acquired == 1 and second.commits == 0


def test_ha_transaction_retries_only_establishment(monkeypatch):
    first, second = FakeConnection(), FakeConnection()
    pool = FakePool(first, second)
    gate = _gate(monkeypatch, [DataHAError("old_primary"), _row(), _row(), _row()],
                 [("new", 2), ("new", 2), ("new", 2)])
    with gate.transaction(pool, "state") as conn:
        assert conn is second
    assert first.closed and first.commits == 0
    assert second.commits == 1 and pool.acquired == 2


def test_ha_transaction_rejects_backend_change_before_commit(monkeypatch):
    conn = FakeConnection()
    gate = _gate(monkeypatch, [_row(), _row(pid=43)], [("node", 1)])
    with pytest.raises(DataHAError, match="backend_changed"):
        with gate.transaction(FakePool(conn), "state"):
            pass
    assert conn.commits == 0 and conn.closed


def test_ha_cancelled_commit_cannot_return_success(monkeypatch):
    conn = FakeConnection()
    gate = _gate(monkeypatch, [_row(), _row()], [("node", 1), ("node", 1)])
    original_commit = conn.commit

    class Notice:
        severity_nonlocalized = "WARNING"

    def commit():
        original_commit()
        conn.handler(Notice())

    monkeypatch.setattr(conn, "commit", commit)
    with pytest.raises(DataHAError, match="acknowledgement_ambiguous"):
        with gate.transaction(FakePool(conn), "ledger"):
            pass
    assert conn.commits == 1 and conn.closed


def test_read_only_result_has_separate_wal_barrier(monkeypatch):
    conn = FakeConnection()
    gate = _gate(monkeypatch, [_row()] * 4, [("node", 1)] * 4)
    with gate.transaction(FakePool(conn), "state", serializable=True, readonly=True):
        assert conn.commits == 0
    assert conn.statements[0] == "SET TRANSACTION ISOLATION LEVEL SERIALIZABLE, READ ONLY"
    assert "SET TRANSACTION ISOLATION LEVEL READ COMMITTED, READ WRITE" in conn.statements
    assert "SELECT public.paca_data_ha_barrier() AS ok" in conn.statements
    assert conn.commits == 1 and conn.rollbacks == 2
