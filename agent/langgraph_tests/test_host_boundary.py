"""Static inspection regression cases; real kernel/network checks are separate."""
from copy import deepcopy

import pytest

from agent.host_boundary import (
    HostBoundaryError,
    _gate_record,
    release_owner_gate,
    supervise_owner_boundary,
    verify_docker_boundary,
)


def _fixture():
    container_id, peer_id, network_id = "a" * 64, "b" * 64, "c" * 64
    image_id = "sha256:" + "d" * 64
    policy = {"container_id": container_id, "image_id": image_id,
              "command": ["python", "-m", "trusted_app"],
              "networks": {"agent_gateway": [peer_id]}, "mounts": [], "environment": ["PATH"]}
    container = {
        "Id": container_id, "Image": image_id, "Mounts": [],
        "Config": {"User": "10001:10001", "Env": ["PATH=/usr/bin"],
                   "Entrypoint": ["python", "-m", "agent.host_boundary", "exec", "--"],
                   "Cmd": ["python", "-m", "trusted_app"]},
        "HostConfig": {
            "ReadonlyRootfs": True, "CapDrop": ["ALL"], "CgroupnsMode": "private",
            "SecurityOpt": ["no-new-privileges:true"], "PidsLimit": 64,
            "Memory": 512 * 1024 * 1024, "NanoCpus": 1000000000,
            "NetworkMode": "agent_gateway", "Tmpfs": {"/tmp": "rw,noexec,nosuid,nodev"},
        },
        "NetworkSettings": {"Networks": {"agent_gateway": {"NetworkID": network_id}}},
    }
    networks = {"agent_gateway": {
        "Name": "agent_gateway", "Id": network_id, "Driver": "bridge", "Internal": True,
        "EnableIPv6": True, "Options": {
            "com.docker.network.bridge.gateway_mode_ipv4": "isolated",
            "com.docker.network.bridge.gateway_mode_ipv6": "isolated",
        }, "Containers": {container_id: {}, peer_id: {}},
    }}
    return container, networks, policy


def test_boundary_accepts_exact_isolated_topology():
    verify_docker_boundary(*_fixture())


@pytest.mark.parametrize(("field", "value", "reason"), [
    ("Privileged", True, "privilege_invalid"),
    ("CapAdd", ["NET_ADMIN"], "capabilities_invalid"),
    ("PidMode", "host", "shared_namespace"),
    ("SecurityOpt", ["no-new-privileges:true", "seccomp=unconfined"], "profile_disabled"),
    ("PortBindings", {"80/tcp": [{"HostPort": "8080"}]}, "portbindings"),
    ("ExtraHosts", ["host:host-gateway"], "extrahosts"),
    ("NanoCpus", 0, "resource_limits"),
])
def test_boundary_rejects_unsafe_host_config(field, value, reason):
    container, networks, policy = _fixture()
    container["HostConfig"][field] = value
    with pytest.raises(HostBoundaryError, match=reason):
        verify_docker_boundary(container, networks, policy)


def test_boundary_rejects_peer_and_network_drift():
    container, networks, policy = _fixture()
    changed = deepcopy(networks)
    changed["agent_gateway"]["Containers"]["e" * 64] = {}
    with pytest.raises(HostBoundaryError, match="unapproved_network_peer"):
        verify_docker_boundary(container, changed, policy)
    changed = deepcopy(networks)
    changed["agent_gateway"]["Options"]["com.docker.network.bridge.gateway_mode_ipv6"] = "nat"
    with pytest.raises(HostBoundaryError, match="gateway_not_isolated"):
        verify_docker_boundary(container, changed, policy)
    container["Config"]["Env"].append("PACA_DATABASE_URL=do-not-print")
    with pytest.raises(HostBoundaryError, match="unapproved_environment"):
        verify_docker_boundary(container, networks, policy)
    policy["environment"].append("PACA_DATABASE_URL")
    with pytest.raises(HostBoundaryError, match="privileged_environment"):
        verify_docker_boundary(container, networks, policy)


def test_boundary_rejects_entrypoint_or_command_override():
    container, networks, policy = _fixture()
    container["Config"]["Entrypoint"] = ["sh"]
    with pytest.raises(HostBoundaryError, match="startup_guard_missing"):
        verify_docker_boundary(container, networks, policy)
    container, networks, policy = _fixture()
    container["Config"]["Cmd"] = ["sh"]
    with pytest.raises(HostBoundaryError, match="application_command_mismatch"):
        verify_docker_boundary(container, networks, policy)


@pytest.mark.parametrize("name", [
    "PACA_TENANT_CONTEXT_HMAC_KEY", "PACA_OPA_OAUTH_CLIENT_SECRET",
    "PACA_API_EFFECT_KEY_HEX", "PACA_EVIDENCE_ENCRYPTION_KEY_HEX",
    "PACA_API_OAUTH_CLIENT_SECRET", "PACA_RUNTIME_PASSWORD",
    "PACA_EFFECT_RECEIVER_DATABASE_URL", "PACA_EFFECT_RECEIVER_HMAC_KEY_HEX",
    "PYTHONOPTIMIZE",
])
def test_boundary_rejects_gateway_credentials_even_if_allowlisted(name):
    container, networks, policy = _fixture()
    container["Config"]["Env"].append(name + "=synthetic")
    policy["environment"].append(name)
    with pytest.raises(HostBoundaryError, match="privileged_environment"):
        verify_docker_boundary(container, networks, policy)


def test_owner_startup_gate_is_single_use(tmp_path):
    container, networks, policy = _fixture()
    gate = tmp_path / "gate"
    gate.touch(mode=0o600)
    nonce, challenge = "e" * 64, "1" * 64
    container["State"] = {"Running": True}
    container["RestartCount"] = 0
    container["HostConfig"]["RestartPolicy"] = {"Name": "no"}
    container["Config"]["Env"].append("PACA_HOST_STARTUP_NONCE=" + nonce)
    policy["environment"].append("PACA_HOST_STARTUP_NONCE")
    mount = {"Type": "bind", "Source": str(gate),
             "Destination": "/run/paca-startup-gate", "RW": False}
    policy["mounts"].append(mount)
    container["Mounts"].append(mount.copy())
    verify_docker_boundary(container, networks, policy)
    with pytest.raises(HostBoundaryError, match="nonce_mismatch"):
        release_owner_gate(container, policy, "f" * 64, challenge)
    container["HostConfig"]["RestartPolicy"] = {"Name": "always"}
    with pytest.raises(HostBoundaryError, match="restart_not_allowed"):
        release_owner_gate(container, policy, nonce, challenge)
    container["HostConfig"]["RestartPolicy"] = {"Name": "no"}
    release_owner_gate(container, policy, nonce, challenge)
    assert gate.read_bytes() == _gate_record(nonce, challenge)
    assert gate.read_bytes() != _gate_record(nonce, "2" * 64)
    with pytest.raises(HostBoundaryError, match="not_fresh"):
        release_owner_gate(container, policy, nonce, challenge)


def test_supervision_refuses_container_restart(monkeypatch):
    container, _, policy = _fixture()
    container["State"] = {"Running": True, "StartedAt": "new-process"}
    container["RestartCount"] = 0
    monkeypatch.setattr("agent.host_boundary._docker", lambda *args: container)
    with pytest.raises(HostBoundaryError, match="container_restarted"):
        supervise_owner_boundary(policy, "old-process")


def test_supervision_refuses_unapproved_live_peer(monkeypatch):
    container, networks, policy = _fixture()
    container["State"] = {"Running": True, "StartedAt": "same-process"}
    container["RestartCount"] = 0
    networks["agent_gateway"]["Containers"]["e" * 64] = {}
    monkeypatch.setattr(
        "agent.host_boundary._docker",
        lambda *args: container if args[0] == "container" else networks[args[-1]],
    )
    with pytest.raises(HostBoundaryError, match="unapproved_network_peer"):
        supervise_owner_boundary(policy, "same-process")


def test_supervision_accepts_clean_exit_without_restart(monkeypatch):
    container, _, policy = _fixture()
    container["State"] = {"Running": False, "StartedAt": "same-process",
                          "Status": "exited", "ExitCode": 0}
    container["RestartCount"] = 0
    monkeypatch.setattr("agent.host_boundary._docker", lambda *args: container)
    supervise_owner_boundary(policy, "same-process")


def test_multi_host_requires_exact_isolated_egress_profile():
    from agent.host_egress import EgressBoundaryError

    container, networks, policy = _fixture()
    policy["egress"] = [{"address": "10.42.1.3", "port": 443}]
    with pytest.raises(HostBoundaryError, match="network_profile_mismatch"):
        verify_docker_boundary(container, networks, policy)
    container["Config"]["Env"].append("PACA_HOST_NETWORK_PROFILE=multi-host")
    policy["environment"].append("PACA_HOST_NETWORK_PROFILE")
    policy["networks"]["agent_gateway"] = []
    networks["agent_gateway"]["Containers"] = {container["Id"]: {}}
    networks["agent_gateway"]["Internal"] = False
    networks["agent_gateway"]["EnableIPv6"] = False
    networks["agent_gateway"]["Options"] = {}
    verify_docker_boundary(container, networks, policy)
    policy["egress"] = [{"address": "127.0.0.1", "port": 443}]
    with pytest.raises(EgressBoundaryError, match="private_address_required"):
        verify_docker_boundary(container, networks, policy)


def test_multi_host_kernel_rules_default_deny_ip_and_dns():
    from agent.host_egress import EgressBoundaryError, ruleset

    rules = ruleset([{"address": "10.42.1.3", "port": 443}])
    assert rules.count("policy drop;") == 3
    assert "10.42.1.3 . 443" in rules
    with pytest.raises(EgressBoundaryError, match="dns_forbidden"):
        ruleset([{"address": "10.42.1.3", "port": 53}])
