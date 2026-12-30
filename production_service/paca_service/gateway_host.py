"""Effective Linux host checks for the opt-in gateway HA profile."""
from pathlib import Path
import os


def verify_gateway_host():
    try:
        status = dict(line.split(":", 1) for line in
                      Path("/proc/self/status").read_text().splitlines() if ":" in line)
        roots = [line.split()[5].split(",") for line in
                 Path("/proc/self/mountinfo").read_text().splitlines()
                 if line.split()[4] == "/"]
        if (os.geteuid() == 0 or os.getegid() == 0
                or any(int(status[key].strip(), 16) != 0 for key in
                       ("CapEff", "CapPrm", "CapBnd", "CapInh", "CapAmb"))
                or status["NoNewPrivs"].strip() != "1" or status["Seccomp"].strip() != "2"
                or len(roots) != 1 or "ro" not in roots[0]
                or any(Path(sock).exists() for sock in (
                    "/var/run/docker.sock", "/run/docker.sock", "/run/containerd/containerd.sock",
                    "/run/crio/crio.sock", "/var/run/crio/crio.sock"))):
            raise RuntimeError("gateway_ha_host_boundary_missing")
    except (OSError, KeyError, ValueError, IndexError):
        raise RuntimeError("gateway_ha_host_boundary_unverifiable") from None
