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
