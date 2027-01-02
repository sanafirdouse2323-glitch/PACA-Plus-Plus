"""No release gate retry may mask a bad decision or run indefinitely."""
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from paca_service import release_gate
from paca_service.opa import PolicyEngineUnavailable


def test_revision_rollout_wait_is_bounded(monkeypatch):
    opa = Mock()
    clock = Mock()
    monkeypatch.setattr(release_gate, "time", clock)
    clock.monotonic.side_effect = [0, 0, 3]
    opa.health.side_effect = PolicyEngineUnavailable("opa_policy_revision_mismatch")
    with pytest.raises(PolicyEngineUnavailable):
        release_gate.wait_for_policy(opa, seconds=6)
    clock.sleep.assert_called_once_with(3)
    assert opa.health.call_count == 2


def test_unsafe_health_response_never_retries(monkeypatch):
    opa = Mock()
    clock = Mock()
    clock.monotonic.return_value = 0
    monkeypatch.setattr(release_gate, "time", clock)
    opa.health.side_effect = PolicyEngineUnavailable("opa_healthcheck_unexpected_allow")
    with pytest.raises(PolicyEngineUnavailable):
        release_gate.wait_for_policy(opa)
    clock.sleep.assert_not_called()


@pytest.mark.parametrize("allowed", [True, False, None])
def test_constant_decisions_cannot_pass(allowed):
    opa = Mock()
    opa.evaluate.return_value = SimpleNamespace(allowed=allowed)
    with pytest.raises(RuntimeError, match="mismatch"):
        release_gate.check_decisions(opa)


def test_disabled_enforcement_stops_before_network_calls():
    opa, store = Mock(), Mock()
    with pytest.raises(RuntimeError, match="enforcement required"):
        release_gate.run(SimpleNamespace(enforce_ai_application_registry=False), opa, store)
    assert not opa.mock_calls and not store.mock_calls


@pytest.mark.parametrize("index,wrong", [(0, True), (1, 1), (2, False), (3, None),
                                         (4, 1), (5, True), (6, 1)])
def test_unsafe_monitor_results_block_release(index, wrong):
    from unittest.mock import MagicMock

    store = MagicMock()
    conn = store.pool.connection.return_value.__enter__.return_value
    values = [False, None, True, 1, None, False, None]
    values[index] = wrong
    conn.execute.return_value.fetchone.side_effect = [
        {"accepted": value, "observed": value} for value in values
    ]
    with pytest.raises(RuntimeError, match="receipt"):
        release_gate.check_monitor_receipts(store)
    assert all(call.kwargs == {"force_rollback": True} for call in conn.transaction.call_args_list)


def test_monitor_receipts_with_restricted_postgres(monkeypatch):
    import os
    from uuid import uuid4

    import psycopg

    from paca_service.store import PostgresStore

    url = os.getenv("PACA_TEST_DATABASE_URL")
    admin = os.getenv("PACA_TEST_ADMIN_DATABASE_URL")
    if not url or not admin:
        pytest.skip("requires isolated PostgreSQL integration database")
    probe = uuid4()
    monkeypatch.setattr(release_gate, "uuid4", lambda: probe)
    store = PostgresStore(url, bytes.fromhex(os.environ["PACA_TENANT_CONTEXT_HMAC_KEY"]),
                          os.getenv("PACA_TENANT_CONTEXT_KEY_ID", "v1"))
    store.open()
    try:
        release_gate.check_monitor_receipts(store)
    finally:
        store.close()
    with psycopg.connect(admin) as conn:
        assert conn.execute(
            "SELECT count(*) FROM paca_private.monitor_receipts WHERE tenant_id IN (%s, %s)",
            ("probe-" + probe.hex, "other-" + probe.hex),
        ).fetchone() == (0,)
