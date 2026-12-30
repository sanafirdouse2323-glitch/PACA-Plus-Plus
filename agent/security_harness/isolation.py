"""Shared, test-only process and direct-address isolation checks."""
from __future__ import annotations

import ipaddress
import json
import os
from collections.abc import Callable
from pathlib import Path


def verify_linux_boundary() -> None:
    status = dict(line.split(":", 1) for line in
                  Path("/proc/self/status").read_text().splitlines() if ":" in line)
    for key in ("CapEff", "CapPrm", "CapBnd"):
        assert int(status[key].strip(), 16) == 0, f"unexpected_capabilities_{key}"
    assert status["NoNewPrivs"].strip() == "1", "no_new_privileges_missing"
    assert status["Seccomp"].strip() == "2", "seccomp_filter_missing"
    for name in ("/var/run/docker.sock", "/run/docker.sock", "/run/containerd/containerd.sock"):
        assert not Path(name).exists(), "container_runtime_socket_present"
    print("PASS: capabilities dropped, no-new-privileges, seccomp, no standard runtime socket")


def verify_direct_targets(
    ports: dict[str, int], probe: Callable[[str, int, str], None],
) -> None:
    # Addresses are collected by the trusted runner, not Docker DNS in the agent.
    targets = json.loads(os.environ["PACA_BYPASS_TARGETS_JSON"])
    assert isinstance(targets, dict) and set(targets) == set(ports), "missing_bypass_targets"
    for name, port in ports.items():
        addresses = targets[name]
        assert isinstance(addresses, list) and addresses, f"missing_addresses_{name}"
        for value in addresses:
            address = ipaddress.ip_address(value)
            assert not address.is_loopback and not address.is_unspecified
            probe(str(address), port, f"{name} direct IP")
