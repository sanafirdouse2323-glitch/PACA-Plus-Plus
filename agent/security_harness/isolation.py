"""Shared, test-only process and direct-address isolation checks."""
from __future__ import annotations

import ipaddress
import json
import os
from collections.abc import Callable
from agent.host_boundary import verify_linux_boundary as verify_linux_boundary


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
