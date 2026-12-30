"""Configuration guard coverage; does not replace actual failover evidence."""
import pytest

from paca_service.effect_ha import EffectReceiverHA
from paca_service.gateway_ha import GatewayHAError


def test_receiver_does_not_silently_enable_or_disable_ha():
    assert EffectReceiverHA.from_env({}) is None
    with pytest.raises(GatewayHAError, match="partial_configuration"):
        EffectReceiverHA.from_env({"PACA_EFFECT_RECEIVER_HA_CLUSTER_ID": "123"})
    with pytest.raises(GatewayHAError, match="configuration_required"):
        EffectReceiverHA.from_env({"PACA_EFFECT_RECEIVER_PROFILE": "isolated-synthetic-ha"})


def test_receiver_rejects_gateway_cluster_reuse():
    with pytest.raises(GatewayHAError, match="cluster_separation_required"):
        EffectReceiverHA.from_env({
            "PACA_EFFECT_RECEIVER_PROFILE": "isolated-synthetic-ha",
            "PACA_EFFECT_RECEIVER_HA_CLUSTER_ID": "123",
            "PACA_EFFECT_RECEIVER_HA_TIMELINE": "00000001",
            "PACA_EFFECT_RECEIVER_HA_CONFIG_FILE": "/run/paca-ha-effect/authority.json",
            "PACA_GATEWAY_HA_CLUSTER_ID": "123",
        })


def test_enterprise_ha_requires_real_database_pin(monkeypatch):
    env = {
        "PACA_EFFECT_RECEIVER_PROFILE": "enterprise-transactional-ha",
        "PACA_EFFECT_RECEIVER_HA_CLUSTER_ID": "123",
        "PACA_EFFECT_RECEIVER_HA_TIMELINE": "00000001",
        "PACA_EFFECT_RECEIVER_HA_CONFIG_FILE": "/run/paca-ha-effect/authority.json",
    }
    with pytest.raises(GatewayHAError, match="database_identity_invalid"):
        EffectReceiverHA.from_env(env)
    monkeypatch.setattr("paca_service.gateway_ha.PatroniAuthority", lambda *_: object())
    env["PACA_EFFECT_RECEIVER_DATABASE_NAME"] = "customer_workflow"
    assert EffectReceiverHA.from_env(env).expected_database == "customer_workflow"
