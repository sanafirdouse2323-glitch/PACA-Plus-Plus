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
