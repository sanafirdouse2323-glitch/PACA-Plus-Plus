from threading import Event
from unittest.mock import Mock

import pytest

from paca_service.monitor import evaluate, internal_monitor


def test_off_and_invalid(monkeypatch):
    store = Mock()
    monkeypatch.delenv("PACA_INTERNAL_MONITOR_TENANT", raising=False)
    with internal_monitor(store):
        pass
    store.evaluate_security_alerts.assert_not_called()
    monkeypatch.setenv("PACA_INTERNAL_MONITOR_TENANT", "tenant-a,tenant-b")
    with pytest.raises(ValueError), internal_monitor(store):
        pass


def test_internal_only(monkeypatch):
    pytest.importorskip("fcntl")
    store = Mock()
    called = Event()
    store.evaluate_security_alerts.side_effect = lambda **kw: called.set() or 0
    monkeypatch.setenv("PACA_INTERNAL_MONITOR_TENANT", "tenant-a")
    with internal_monitor(store):
        assert called.wait(3)
    args = store.evaluate_security_alerts.call_args.kwargs
    assert args["tenant_id"] == "tenant-a"
    assert args["actor_subject"] == "service:internal-alert-monitor"
    assert (args["threshold"], args["window_seconds"]) == (5, 300)
    assert len(args["request_id"]) == 32


def test_recovery_without_exception_payload(caplog):
    store = Mock()
    store.evaluate_security_alerts.side_effect = [RuntimeError("private payload"), 0]
    assert not evaluate(store, "tenant-a")
    assert "private payload" not in caplog.text
    assert evaluate(store, "tenant-a")


def test_worker_lock(monkeypatch):
    fcntl = pytest.importorskip("fcntl")
    from paca_service import monitor

    monkeypatch.setenv("PACA_INTERNAL_MONITOR_TENANT", "tenant-a")
    ready = Event()
    store = Mock()
    store.evaluate_security_alerts.side_effect = lambda **kw: ready.set() or 0
    with internal_monitor(store):
        assert ready.wait(3)
        with open(monitor.__file__, "rb") as other, pytest.raises(BlockingIOError):
            fcntl.flock(other, fcntl.LOCK_EX | fcntl.LOCK_NB)
    with open(monitor.__file__, "rb") as other:
        fcntl.flock(other, fcntl.LOCK_EX | fcntl.LOCK_NB)


def test_unexpected_cycle_error_is_sanitized_and_retriable(caplog):
    from paca_service.monitor import supervised_cycle

    store = Mock()
    store.evaluate_security_alerts.side_effect = [KeyError("private-data"), 0]
    assert not supervised_cycle(store, "tenant-a")
    assert "internal_monitor_unexpected_failure" in caplog.text
    assert "private-data" not in caplog.text
    assert supervised_cycle(store, "tenant-a")
