"""Owner-installed IPv4-only nftables egress for the multi-host Docker profile.

No firewall commands run inside the application or as its UID. The owner
enters a pinned, different network namespace via a descriptor, not a PID
that can be recycled. The isolated single-host profile does not use this.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
import stat
import subprocess


class EgressBoundaryError(RuntimeError):
    pass


def _require(condition, code):
    if not condition:
        raise EgressBoundaryError(code)


def normalize_egress(entries):
    _require(type(entries) is list and 1 <= len(entries) <= 64, "host_egress_policy_invalid")
    pairs = set()
    for entry in entries:
        _require(type(entry) is dict and set(entry) == {"address", "port"}
                 and type(entry["port"]) is int and 1 <= entry["port"] <= 65535,
                 "host_egress_endpoint_invalid")
        try:
            ip = ipaddress.IPv4Address(entry["address"])
        except (ValueError, TypeError):
            raise EgressBoundaryError("host_egress_ipv4_required") from None
        _require(any(ip in ipaddress.IPv4Network(net) for net in (
            "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
        )), "host_egress_private_address_required")
        _require(entry["port"] not in (53, 853), "host_egress_dns_forbidden")
        pairs.add((str(ip), entry["port"]))
    _require(len(pairs) == len(entries), "host_egress_duplicate_endpoint")
    return sorted(pairs)


def ruleset(entries):
    pairs = normalize_egress(entries)
    endpoints = ", ".join(f"{address} . {port}" for address, port in pairs)
    # No DNS, loopback bypass, forwarding, raw IPv6 or unapproved destination.
    # The app has no capabilities to create/reconfigure this namespace.
    return f"""table inet paca_host_egress {{
  set approved {{ type ipv4_addr . inet_service; elements = {{ {endpoints} }}; }}
  chain output {{
    type filter hook output priority -150; policy drop;
    ip daddr . tcp dport @approved ct state {{ new, established }} accept
  }}
  chain input {{
    type filter hook input priority -150; policy drop;
    ip saddr . tcp sport @approved ct state established accept
  }}
  chain forward {{ type filter hook forward priority -150; policy drop; }}
}}
"""


def _nft(fd, *args, data=None):
    try:
        result = subprocess.run(
            ["nsenter", f"--net=/proc/self/fd/{fd}", "--", "nft", *args],
            pass_fds=(fd,), input=data, capture_output=True, text=True,
            check=True, timeout=10,
        )
        _require(len(result.stdout) <= 131072, "host_egress_ruleset_too_large")
        return result.stdout
    except (OSError, subprocess.SubprocessError):
        raise EgressBoundaryError("host_egress_nft_unavailable") from None


def _fingerprint(fd):
    try:
        raw = json.loads(_nft(fd, "-j", "list", "table", "inet", "paca_host_egress"))
        # The metadata is a CLI version, not part of the installed rules.
        records = [item for item in raw["nftables"] if "metainfo" not in item]
        _require(bool(records), "host_egress_ruleset_missing")
        return hashlib.sha256(json.dumps(records, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    except (ValueError, KeyError, TypeError):
        raise EgressBoundaryError("host_egress_ruleset_invalid") from None


def require_local_docker():
    """Reject remote CLI contexts before touching a local process namespace."""
    try:
        endpoint = os.environ.get("DOCKER_HOST") if not os.environ.get("DOCKER_CONTEXT") else None
        if not endpoint:
            result = subprocess.run(
                ["docker", "context", "inspect", "--format", "{{.Endpoints.docker.Host}}"],
                capture_output=True, text=True, check=True, timeout=10,
            )
            endpoint = result.stdout.strip()
        _require(endpoint.startswith("unix:///"), "host_egress_local_docker_required")
        _require(stat.S_ISSOCK(os.stat(endpoint.removeprefix("unix://")).st_mode),
                 "host_egress_local_docker_required")
    except (OSError, subprocess.SubprocessError):
        raise EgressBoundaryError("host_egress_local_docker_required") from None


class OwnerEgress:
    """Lifetime-scoped owner firewall proof for one actual running namespace."""

    def __init__(self, container, entries, confirm):
        self.fd = None
        pid = container.get("State", {}).get("Pid")
        _require(os.geteuid() == 0 and type(pid) is int and pid > 1,
                 "host_egress_root_owner_required")
        require_local_docker()
        try:
            container_id = container.get("Id")
            _require(isinstance(container_id, str) and re.fullmatch(r"[0-9a-f]{64}", container_id),
                     "host_egress_container_identity_invalid")
            with open(f"/proc/{pid}/cgroup", encoding="utf-8") as handle:
                cgroup = handle.read(65536)
            _require(re.search(r"(?:/|-)" + container_id + r"(?:\.scope|/|$)", cgroup, re.MULTILINE),
                     "host_egress_container_cgroup_mismatch")
            self.fd = os.open(f"/proc/{pid}/ns/net", os.O_RDONLY | os.O_CLOEXEC)
            mine = os.stat("/proc/self/ns/net")
            self.namespace = os.fstat(self.fd)
            _require(not os.path.samestat(mine, self.namespace), "host_egress_host_namespace_forbidden")
            current = confirm()
            _require(current.get("Id") == container.get("Id") and
                     current.get("State", {}).get("Pid") == pid and
                     current.get("State", {}).get("StartedAt") == container["State"]["StartedAt"] and
                     os.path.samestat(self.namespace, os.stat(f"/proc/{pid}/ns/net")),
                     "host_egress_namespace_changed")
            # Never append to a pre-existing, untrusted PACA table.
            tables = json.loads(_nft(self.fd, "-j", "list", "tables"))["nftables"]
            _require(not any(item.get("table", {}).get("name") == "paca_host_egress"
                             for item in tables), "host_egress_table_already_exists")
            _nft(self.fd, "-f", "-", data=ruleset(entries))
            self.expected = _fingerprint(self.fd)
        except BaseException:
            self.close()
            raise

    def verify(self, container):
        pid = container.get("State", {}).get("Pid")
        _require(type(pid) is int and pid > 1 and self.fd is not None,
                 "host_egress_namespace_unavailable")
        try:
            _require(os.path.samestat(self.namespace, os.stat(f"/proc/{pid}/ns/net")),
                     "host_egress_namespace_changed")
        except OSError:
            raise EgressBoundaryError("host_egress_namespace_unavailable") from None
        _require(_fingerprint(self.fd) == self.expected, "host_egress_ruleset_drift")

    def close(self):
        # Never flush a deny-by-default policy while the workload may still run.
        if self.fd is not None:
            os.close(self.fd)
            self.fd = None
