from threading import Event
from unittest.mock import Mock

import pytest

from paca_service.monitor import evaluate, internal_monitor


def test_off_and_invalid(monkeypatch):
    store = Mock()
    monkeypatch.delenv("PACA_INTERNAL_MONITOR_TENANT", raising=False)
    with internal_monitor(store):
        pass
    store.evaluate_internal_security_alerts.assert_not_called()
    monkeypatch.setenv("PACA_INTERNAL_MONITOR_TENANT", "tenant-a,tenant-b")
    with pytest.raises(ValueError), internal_monitor(store):
        pass


def test_internal_only(monkeypatch):
    pytest.importorskip("fcntl")
    store = Mock()
    called = Event()
    store.evaluate_internal_security_alerts.side_effect = lambda **kw: called.set() or 0
    monkeypatch.setenv("PACA_INTERNAL_MONITOR_TENANT", "tenant-a")
    with internal_monitor(store):
        assert called.wait(3)
    args = store.evaluate_internal_security_alerts.call_args.kwargs
    assert args["tenant_id"] == "tenant-a"
    assert args["actor_subject"] == "service:internal-alert-monitor"
    assert (args["threshold"], args["window_seconds"]) == (5, 300)
    assert len(args["request_id"]) == 32


def test_recovery_without_exception_payload(caplog):
    store = Mock()
    store.evaluate_internal_security_alerts.side_effect = [RuntimeError("private payload"), 0]
    assert not evaluate(store, "tenant-a")
    assert "private payload" not in caplog.text
    assert evaluate(store, "tenant-a")


def test_worker_lock(monkeypatch):
    fcntl = pytest.importorskip("fcntl")
    from paca_service import monitor

    monkeypatch.setenv("PACA_INTERNAL_MONITOR_TENANT", "tenant-a")
    ready = Event()
    store = Mock()
    store.evaluate_internal_security_alerts.side_effect = lambda **kw: ready.set() or 0
    with internal_monitor(store):
        assert ready.wait(3)
        with open(monitor.__file__, "rb") as other, pytest.raises(BlockingIOError):
            fcntl.flock(other, fcntl.LOCK_EX | fcntl.LOCK_NB)
    with open(monitor.__file__, "rb") as other:
        fcntl.flock(other, fcntl.LOCK_EX | fcntl.LOCK_NB)


def test_unexpected_cycle_error_is_sanitized_and_retriable(caplog):
    from paca_service.monitor import supervised_cycle

    store = Mock()
    store.evaluate_internal_security_alerts.side_effect = [KeyError("private-data"), 0]
    assert not supervised_cycle(store, "tenant-a")
    assert "internal_monitor_unexpected_failure" in caplog.text
    assert "private-data" not in caplog.text
    assert supervised_cycle(store, "tenant-a")


@pytest.mark.parametrize("single,multiple", [
    ("a", "b"), ("", "a,a"), ("", "a,"), ("", "a, b"), ("", "a,b/c"),
    ("", "a,b,c,d,e,f,g,h,i"), ("", "x" * 65),
])
def test_monitor_list_rejected_before_start(monkeypatch, single, multiple):
    monkeypatch.setenv("PACA_INTERNAL_MONITOR_TENANT", single)
    monkeypatch.setenv("PACA_INTERNAL_MONITOR_TENANTS", multiple)
    with pytest.raises(ValueError), internal_monitor(Mock()):
        pass


def test_tenant_failure_recovery_and_stop(monkeypatch, caplog):
    from paca_service.monitor import monitor_round, monitor_tenants

    monkeypatch.delenv("PACA_INTERNAL_MONITOR_TENANT", raising=False)
    monkeypatch.setenv("PACA_INTERNAL_MONITOR_TENANTS", "private-a,private-b")
    failures = dict.fromkeys(monitor_tenants(), 0)
    stop = Event()
    store = Mock()
    evaluate_alerts = store.evaluate_internal_security_alerts
    evaluate_alerts.side_effect = [RuntimeError("payload"), 0] * 3 + [0, 0]
    caplog.set_level("INFO", logger="paca_service")
    for _ in range(3):
        monitor_round(store, failures, stop)
    assert failures == {"private-a": 3, "private-b": 0}
    assert caplog.text.count("internal_monitor_degraded") == 1
    monitor_round(store, failures, stop)
    assert failures == {"private-a": 0, "private-b": 0}
    assert "internal_monitor_recovered failures=3 slot=0" in caplog.text
    assert "private-" not in caplog.text and "payload" not in caplog.text
    calls = evaluate_alerts.call_args_list
    assert [c.kwargs["tenant_id"] for c in calls] == ["private-a", "private-b"] * 4
    assert len({c.kwargs["request_id"] for c in calls}) == 8
    evaluate_alerts.side_effect = lambda **kw: stop.set() or 0
    monitor_round(store, failures, stop)
    assert evaluate_alerts.call_count == 9

def test_peer_contention_does_not_clear_or_increment_failure_count(caplog):
    from paca_service.monitor import monitor_round

    store = Mock()
    store.evaluate_internal_security_alerts.return_value = None
    failures = {"tenant-a": 2}
    caplog.set_level("INFO", logger="paca_service")
    monitor_round(store, failures, Event())
    assert failures == {"tenant-a": 2}
    assert "internal_monitor_busy" in caplog.text
    assert "internal_monitor_ok" not in caplog.text


def test_monitor_receipt_requires_current_tenant_and_fresh_database_observation(monkeypatch):
    from datetime import UTC, datetime, timedelta

    from paca_service.monitor import monitor_status

    monkeypatch.delenv("PACA_INTERNAL_MONITOR_TENANTS", raising=False)
    monkeypatch.setenv("PACA_INTERNAL_MONITOR_TENANT", "tenant-a")
    now = datetime.now(UTC)
    assert monitor_status("tenant-a", None)["status"] == "not_observed"
    for age, expected in ((0, "recent"), (301, "stale"), (-1, "stale")):
        receipt = {"last_success_at": now - timedelta(seconds=age), "observed_at": now}
        assert monitor_status("tenant-a", receipt)["status"] == expected
        assert monitor_status("tenant-b", receipt)["status"] == "not_configured"


@pytest.mark.parametrize("invalid", [-1, True, "private payload", 1.5])
def test_invalid_counts_degrade_and_recover_without_exposure(invalid, caplog):
    from paca_service.monitor import monitor_round

    store = Mock()
    store.evaluate_internal_security_alerts.side_effect = [invalid, 0, 0, 0]
    failures = {"tenant-a": 2, "tenant-b": 0}
    caplog.set_level("INFO", logger="paca_service")
    monitor_round(store, failures, Event())
    assert failures == {"tenant-a": 3, "tenant-b": 0}
    assert "internal_monitor_degraded" in caplog.text
    monitor_round(store, failures, Event())
    assert failures == {"tenant-a": 0, "tenant-b": 0}
    assert "internal_monitor_recovered" in caplog.text
    assert "private payload" not in caplog.text
    assert "tenant-a" not in caplog.text
