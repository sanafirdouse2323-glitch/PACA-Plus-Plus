"""Linux/Docker deployment guard for trusted PACA application hosts.

The Docker daemon, operator policy, peer services and application host code
are trusted. This is not a sandbox for arbitrary Python or a host firewall.
It refuses weaker declared boundaries rather than repairing them silently.
"""
from __future__ import annotations

import argparse
import fcntl
import hmac
import json
import os
import re
import secrets
import stat
import subprocess
import time
from pathlib import Path

from .host_egress import EgressBoundaryError, OwnerEgress, normalize_egress


class HostBoundaryError(RuntimeError):
    """A required host isolation property is absent or cannot be established."""


def _require(condition, reason):
    if not condition:
        raise HostBoundaryError(reason)


# These belong to the gateway, database owner, OPA, backup or effect receiver,
# never the constrained application host. Check both inspected and actual env.
_FORBIDDEN_ENV = frozenset({
    "DATABASE_URL", "PACA_DATABASE_URL", "PACA_RUNTIME_DATABASE_URL",
    "PACA_MIGRATOR_DATABASE_URL", "PACA_BACKUP_DATABASE_URL", "PACA_RUNTIME_PASSWORD",
    "PACA_TEST_ADMIN_DATABASE_URL", "PACA_BACKUP_PROVISION_URL",
    "PACA_MIGRATOR_ONETIME_VERIFIER", "PACA_OPA_BEARER_TOKEN",
    "PACA_OPA_OAUTH_CLIENT_SECRET", "PACA_OPA_TLS_CLIENT_KEY_PEM_B64",
    "PACA_OPA_AUTH_CONFIG_JSON", "PACA_OPA_TLS_KEY_PEM_B64",
    "PACA_TENANT_CONTEXT_HMAC_KEY", "PACA_API_BEARER_TOKEN",
    "PACA_API_OAUTH_CLIENT_SECRET", "PACA_API_EFFECT_KEY_HEX",
    "PACA_EVIDENCE_ENCRYPTION_KEY_HEX", "PACA_SECURITY_ANALYST_API_KEY",
    "PACA_METRICS_BEARER_TOKEN", "PACA_BACKUP_ENCRYPTION_KEY_HEX",
    "PACA_CHECKPOINT_ANCHOR_OWNER_URL", "PACA_CHECKPOINT_RETENTION_DATABASE_URL",
    "PACA_GATEWAY_HA_CONFIG_FILE", "PACA_GATEWAY_HA_CLUSTER_ID", "PACA_GATEWAY_HA_TIMELINE",
    "PACA_GATEWAY_HA_ENABLED", "AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN",
    "PGPASSWORD", "POSTGRES_PASSWORD", "LD_PRELOAD", "LD_LIBRARY_PATH",
    "PYTHONSTARTUP", "PYTHONINSPECT", "PYTHONHOME", "PYTHONUSERBASE", "PYTHONOPTIMIZE",
    "PACA_DEMO_RECEIVER_PASSWORD", "PACA_DEMO_RECEIVER_ENCRYPTION_KEY",
    "PACA_DEMO_EFFECT_DB_OWNER_PASSWORD", "PACA_DEMO_KEYCLOAK_ADMIN_PASSWORD",
    "PACA_LOCAL_RECEIPT_KEY",
    "PACA_LOCAL_RECEIPT_SIGNING_KEY",
})


def _verify_environment(names):
    names = set(names)
    _require(not (names & _FORBIDDEN_ENV) and not any(
        name.startswith("PACA_EFFECT_RECEIVER_") for name in names
    ), "host_privileged_environment")


def _read_owner_policy(path):
    # Bind validation and reading to the same descriptor, not a pre-open stat.
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC |
                           os.O_NONBLOCK), "rb") as handle:
        info = os.fstat(handle.fileno())
        _require(stat.S_ISREG(info.st_mode) and info.st_uid in (0, os.geteuid())
                 and info.st_mode & 0o022 == 0 and info.st_size <= 65536,
                 "host_policy_not_owner_controlled")
        raw = handle.read(65537)
        _require(len(raw) <= 65536, "host_policy_too_large")
    return json.loads(raw, object_pairs_hook=_unique_object)


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        _require(key not in result, "host_policy_duplicate_field")
        result[key] = value
    return result


def verify_linux_boundary():
    """Check effective kernel controls before running the trusted host app."""
    _require(os.geteuid() != 0 and os.getegid() != 0, "host_root_identity")
    _verify_environment(os.environ)
    try:
        status = dict(line.split(":", 1) for line in
                      Path("/proc/self/status").read_text().splitlines() if ":" in line)
        for key in ("CapEff", "CapPrm", "CapBnd", "CapInh", "CapAmb"):
            _require(int(status[key].strip(), 16) == 0, "host_capabilities_present")
        _require(status["NoNewPrivs"].strip() == "1", "host_no_new_privileges_missing")
        _require(status["Seccomp"].strip() == "2", "host_seccomp_filter_missing")
        root = [line.split()[5].split(",") for line in
                Path("/proc/self/mountinfo").read_text().splitlines()
                if line.split()[4] == "/"]
        _require(len(root) == 1 and "ro" in root[0], "host_rootfs_not_read_only")
    except (OSError, KeyError, ValueError, IndexError):
        raise HostBoundaryError("host_kernel_controls_unverifiable") from None
    profile = os.environ.get("PACA_HOST_NETWORK_PROFILE", "isolated")
    _require(profile in ("isolated", "multi-host"), "host_network_profile_invalid")
    # A multi-host runtime needs routable private endpoints. Its owner must
    # install the namespace default-deny firewall before releasing the gate.
    # The isolated profile continues to forbid any usable default route.
    try:
        ipv4 = Path("/proc/net/route").read_text().splitlines()[1:]
        for line in ipv4:
            fields = line.split()
            flags = int(fields[3], 16)
            _require(profile == "multi-host" or not (fields[1] == "00000000" and fields[7] == "00000000"
                          and flags & 1 and not flags & 0x200), "host_ipv4_default_route")
        ipv6 = Path("/proc/net/ipv6_route")
        if ipv6.exists():
            for line in ipv6.read_text().splitlines():
                fields = line.split()
                flags = int(fields[8], 16)
                _require(profile == "multi-host" or not (fields[0] == "0" * 32 and fields[1] == "00"
                              and flags & 1 and not flags & 0x200), "host_ipv6_default_route")
    except (OSError, ValueError, IndexError):
        raise HostBoundaryError("host_routes_unverifiable") from None
    for name in ("/var/run/docker.sock", "/run/docker.sock", "/run/containerd/containerd.sock",
                 "/run/crio/crio.sock", "/var/run/crio/crio.sock"):
        _require(not Path(name).exists(), "host_runtime_socket_present")


_GATE_PATH = "/run/paca-startup-gate"
_GATE_NONCE = re.compile(r"[0-9a-f]{64}")
_CHALLENGE_PATH = "/tmp/paca-startup-challenge"
_GATE_BYTES = 129


def _gate_record(nonce, challenge):
    _require(all(isinstance(value, str) and _GATE_NONCE.fullmatch(value) is not None
                 for value in (nonce, challenge)), "host_startup_challenge_invalid")
    return (nonce + ":" + challenge).encode("ascii")


def _new_startup_challenge():
    """Fresh process-generated challenge; cannot be replayed on restart."""
    _require(os.getpid() == 1, "host_startup_guard_must_be_pid_one")
    challenge = secrets.token_hex(32)
    fd = os.open(_CHALLENGE_PATH, os.O_WRONLY | os.O_CREAT | os.O_EXCL |
                 os.O_NOFOLLOW | os.O_CLOEXEC, 0o400)
    with os.fdopen(fd, "wb") as handle:
        handle.write(challenge.encode("ascii"))
    return challenge


def _read_startup_challenge(container_id):
    """Read only the challenge from the verified container via local Docker."""
    _require(_id(container_id), "host_container_identity_invalid")
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        try:
            result = subprocess.run(
                ["docker", "exec", container_id, "cat", _CHALLENGE_PATH],
                check=True, capture_output=True, text=True, timeout=3,
            )
            value = result.stdout
            _require(_GATE_NONCE.fullmatch(value) is not None,
                     "host_startup_challenge_invalid")
            return value
        except (OSError, subprocess.SubprocessError):
            time.sleep(0.2)
    raise HostBoundaryError("host_startup_challenge_unavailable")


def wait_for_owner_gate(timeout_seconds=90):
    """The app cannot start until the outer owner verifies the actual container."""
    nonce = os.environ.get("PACA_HOST_STARTUP_NONCE", "")
    _require(_GATE_NONCE.fullmatch(nonce) is not None, "host_startup_nonce_required")
    try:
        mounts = [line.split()[5].split(",") for line in
                  Path("/proc/self/mountinfo").read_text().splitlines()
                  if line.split()[4] == _GATE_PATH]
        _require(len(mounts) == 1 and "ro" in mounts[0], "host_startup_gate_not_read_only")
        fd = os.open(_GATE_PATH, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as handle:
            info = os.fstat(handle.fileno())
            _require(stat.S_ISREG(info.st_mode) and info.st_mode & 0o022 == 0,
                     "host_startup_gate_not_owner_controlled")
            # An already released gate cannot be used for any new process.
            _require(info.st_size == 0, "host_startup_gate_not_fresh")
            challenge = _new_startup_challenge()
            expected = _gate_record(nonce, challenge)
            deadline = time.monotonic() + timeout_seconds
            while time.monotonic() < deadline:
                handle.seek(0)
                value = handle.read(_GATE_BYTES + 1)
                if hmac.compare_digest(value, expected):
                    os.unlink(_CHALLENGE_PATH)
                    return
                _require(not value or expected.startswith(value),
                         "host_startup_gate_challenge_mismatch")
                time.sleep(0.1)
        raise HostBoundaryError("host_startup_gate_timeout")
    except (OSError, ValueError, IndexError):
        raise HostBoundaryError("host_startup_gate_unavailable") from None


def release_owner_gate(container, policy, nonce, challenge):
    """Called only after verified Docker topology; release this exact bind inode."""
    _require(isinstance(nonce, str) and _GATE_NONCE.fullmatch(nonce) is not None,
             "host_startup_nonce_invalid")
    state = container.get("State", {})
    _require(state.get("Running") is True and not state.get("Paused")
             and not state.get("Restarting"), "host_startup_guard_not_running")
    _require(container.get("RestartCount") == 0 and
             container.get("HostConfig", {}).get("RestartPolicy", {}).get("Name") in ("", "no"),
             "host_startup_restart_not_allowed")
    record = _gate_record(nonce, challenge)
    expected = "PACA_HOST_STARTUP_NONCE=" + nonce
    _require(expected in container["Config"].get("Env", []), "host_startup_nonce_mismatch")
    mounts = [record for record in policy["mounts"]
              if record.get("Destination") == _GATE_PATH]
    _require(len(mounts) == 1 and mounts[0].get("Type") == "bind"
             and mounts[0].get("RW") is False, "host_startup_gate_mount_invalid")
    source = mounts[0]["Source"]
    try:
        fd = os.open(source, os.O_WRONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            info = os.fstat(fd)
            _require(stat.S_ISREG(info.st_mode) and info.st_uid in (0, os.geteuid())
                     and info.st_nlink == 1 and info.st_mode & 0o022 == 0
                     and info.st_size == 0 and os.path.samestat(info, os.lstat(source)),
                     "host_startup_gate_not_fresh")
            written = os.write(fd, record)
            _require(written == len(record), "host_startup_gate_write_failed")
            os.fsync(fd)
        finally:
            os.close(fd)
    except OSError:
        raise HostBoundaryError("host_startup_gate_unavailable") from None

def _docker(*args):
    # Do not emit inspect JSON (which contains secrets), CLI stderr, or env values.
    try:
        result = subprocess.run(["docker", *args], check=True, capture_output=True,
                                text=True, timeout=15)
        value = json.loads(result.stdout)
        _require(type(value) is list and len(value) == 1 and type(value[0]) is dict,
                 "host_docker_inspection_invalid")
        return value[0]
    except (OSError, ValueError, subprocess.SubprocessError):
        raise HostBoundaryError("host_docker_inspection_unavailable") from None


def _id(value):
    return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def _mount_record(mount):
    return (mount["Type"], mount.get("Name") if mount["Type"] == "volume" else mount["Source"],
            mount["Destination"], mount["RW"])


def verify_docker_boundary(container, networks, policy):
    """Verify exact runtime and peer topology against owner-controlled policy.

    Inspect records are supplied by the trusted local Docker daemon. Changing
    Docker workloads or firewall policy afterwards requires re-verification.
    No untrusted data is ever evaluated as a command or a policy.
    """
    fields = {"container_id", "image_id", "command", "networks", "mounts", "environment"}
    multi_host = "egress" in policy
    _require(set(policy) == (fields | {"egress"} if multi_host else fields),
             "host_policy_fields_invalid")
    if multi_host:
        normalize_egress(policy["egress"])
    container_id = policy["container_id"]
    _require(_id(container_id) and container.get("Id") == container_id, "host_container_identity_mismatch")
    _require(isinstance(policy["image_id"], str) and
             re.fullmatch(r"sha256:[0-9a-f]{64}", policy["image_id"]) is not None and
             container.get("Image") == policy["image_id"], "host_image_identity_mismatch")
    h, cfg = container["HostConfig"], container["Config"]
    _require(cfg.get("Entrypoint") == ["python", "-m", "agent.host_boundary", "exec", "--"],
             "host_startup_guard_missing")
    _require(type(policy["command"]) is list and bool(policy["command"]) and
             all(type(item) is str and item for item in policy["command"]) and
             cfg.get("Cmd") == policy["command"], "host_application_command_mismatch")
    _require(re.fullmatch(r"[1-9][0-9]*:[1-9][0-9]*", cfg.get("User") or "") is not None,
             "host_nonroot_numeric_user_required")
    _require(h.get("ReadonlyRootfs") is True and not h.get("Privileged"), "host_rootfs_or_privilege_invalid")
    _require("ALL" in (h.get("CapDrop") or []) and not h.get("CapAdd"), "host_capabilities_invalid")
    options = h.get("SecurityOpt") or []
    _require(any(item in ("no-new-privileges", "no-new-privileges:true", "no-new-privileges=true")
                 for item in options), "host_no_new_privileges_missing")
    _require(not any("unconfined" in item or item.startswith("label=disable") for item in options),
             "host_security_profile_disabled")
    for field in ("Devices", "DeviceRequests", "DeviceCgroupRules", "VolumesFrom", "Links",
                  "ExtraHosts", "Dns", "DnsSearch", "DnsOptions", "Sysctls", "PortBindings"):
        _require(not h.get(field), "host_forbidden_runtime_setting_" + field.lower())
    _require(not h.get("PublishAllPorts"), "host_published_ports")
    _require(not h.get("Init"), "host_startup_guard_must_be_pid_one")
    _require((h.get("RestartPolicy") or {}).get("Name", "") in ("", "no"),
             "host_startup_restart_not_allowed")
    _require(all(h.get(field) in (None, "", "private") for field in
                 ("PidMode", "IpcMode", "UTSMode", "UsernsMode", "CgroupnsMode")),
             "host_shared_namespace")
    _require(h.get("CgroupnsMode") == "private", "host_private_cgroup_required")
    _require((h.get("PidsLimit") or 0) > 0 and (h.get("Memory") or 0) > 0 and
             ((h.get("NanoCpus") or 0) > 0 or (h.get("CpuQuota") or 0) > 0),
             "host_resource_limits_required")
    allowed_env = policy["environment"]
    _require(type(allowed_env) is list and all(type(name) is str and
             re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", name) for name in allowed_env),
             "host_environment_policy_invalid")
    actual_env = [item.split("=", 1)[0] for item in (cfg.get("Env") or [])]
    _require(set(actual_env) <= set(allowed_env) and len(actual_env) == len(set(actual_env)),
             "host_unapproved_environment")
    _verify_environment(actual_env)
    profiles = [item.split("=", 1)[1] for item in cfg.get("Env", [])
                if item.startswith("PACA_HOST_NETWORK_PROFILE=")]
    _require(profiles == ["multi-host"] if multi_host else profiles in ([], ["isolated"]),
             "host_network_profile_mismatch")
    approved = policy["mounts"]
    _require(type(approved) is list, "host_mount_policy_invalid")
    actual = [_mount_record(mount) for mount in container.get("Mounts", [])
              if mount["Type"] != "tmpfs"]
    expected = [_mount_record(mount) for mount in approved]
    _require(sorted(actual) == sorted(expected), "host_unapproved_mount")
    for kind, source, dest, writable in actual:
        _require(kind in ("bind", "volume") and isinstance(dest, str) and
                 dest.startswith("/run/paca-") and ".." not in Path(dest).parts,
                 "host_mount_target_invalid")
        if kind == "bind":
            # Only individual read-only files; no directories, devices or sockets.
            _require(not writable and os.path.isabs(source) and
                     stat.S_ISREG(os.lstat(source).st_mode), "host_bind_mount_invalid")
        else:
            _require(dest == "/run/paca-anchor" and writable, "host_volume_mount_invalid")
    tmpfs = h.get("Tmpfs") or {}
    _require(set(tmpfs) == {"/tmp"} and all(
        {"noexec", "nosuid", "nodev"} <= set(value.split(",")) for value in tmpfs.values()
    ), "host_tmpfs_invalid")
    # Reject alternate structured tmpfs mounts; only the checked HostConfig
    # Tmpfs entries are supported by this intentionally narrow profile.
    _require(not any(item.get("Type") == "tmpfs" for item in h.get("Mounts") or []),
             "host_unapproved_tmpfs_mount")

    expected_networks = policy["networks"]
    attached = container["NetworkSettings"]["Networks"]
    _require(type(expected_networks) is dict and bool(expected_networks) and
             set(expected_networks) == set(attached) == set(networks),
             "host_network_attachment_mismatch")
    _require(h.get("NetworkMode") in expected_networks, "host_network_mode_invalid")
    if multi_host:
        _require(len(expected_networks) == 1, "host_egress_single_network_required")
    for name, expected_peers in expected_networks.items():
        _require(type(expected_peers) is list and (not expected_peers if multi_host else bool(expected_peers)) and
                 all(_id(peer) and peer != container_id for peer in expected_peers) and
                 len(set(expected_peers)) == len(expected_peers), "host_peer_policy_invalid")
        n = networks[name]
        _require(n.get("Name") == name and n.get("Id") == attached[name].get("NetworkID") and
                 n.get("Driver") == "bridge" and n.get("Internal") is (not multi_host),
                 "host_network_bridge_profile_mismatch")
        opts = n.get("Options") or {}
        if multi_host:
            _require(n.get("EnableIPv6") is False and
                     opts.get("com.docker.network.bridge.gateway_mode_ipv4", "nat") == "nat",
                     "host_egress_bridge_invalid")
        else:
            _require(opts.get("com.docker.network.bridge.gateway_mode_ipv4") == "isolated" and
                     (not n.get("EnableIPv6") or
                      opts.get("com.docker.network.bridge.gateway_mode_ipv6") == "isolated"),
                     "host_network_gateway_not_isolated")
        members = set((n.get("Containers") or {}).keys())
        _require(container_id in members and members - {container_id} == set(expected_peers),
                 "host_unapproved_network_peer")


def inspect_owner_boundary(policy):
    _require(_id(policy["container_id"]), "host_container_identity_invalid")
    container = _docker("container", "inspect", policy["container_id"])
    networks = {name: _docker("network", "inspect", name) for name in policy["networks"]}
    verify_docker_boundary(container, networks, policy)
    return container


def supervise_owner_boundary(policy, started_at, timeout_seconds=300, egress=None):
    """Bounded owner-side drift detection, not a packet firewall."""
    deadline = time.monotonic() + timeout_seconds if timeout_seconds else None
    while deadline is None or time.monotonic() < deadline:
        container = _docker("container", "inspect", policy["container_id"])
        state = container.get("State", {})
        _require(state.get("StartedAt") == started_at and container.get("RestartCount") == 0,
                 "host_container_restarted")
        if state.get("Running") is False:
            _require(state.get("Status") == "exited" and state.get("ExitCode") == 0
                     and not state.get("OOMKilled"), "host_application_failed")
            return
        _require(state.get("Running") is True and not state.get("Paused")
                 and not state.get("Restarting"), "host_application_state_invalid")
        networks = {name: _docker("network", "inspect", name) for name in policy["networks"]}
        current = _docker("container", "inspect", policy["container_id"])
        state = current.get("State", {})
        _require(state.get("StartedAt") == started_at and current.get("RestartCount") == 0,
                 "host_container_restarted")
        if state.get("Running") is False:
            _require(state.get("Status") == "exited" and state.get("ExitCode") == 0
                     and not state.get("OOMKilled"), "host_application_failed")
            return
        _require(state.get("Running") is True and not state.get("Paused")
                 and not state.get("Restarting"), "host_application_state_invalid")
        verify_docker_boundary(current, networks, policy)
        if egress is not None:
            egress.verify(current)
        time.sleep(2)
    raise HostBoundaryError("host_supervision_timeout")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    inspect = sub.add_parser("verify-docker")
    inspect.add_argument("policy", type=Path)
    inspect.add_argument("--release-nonce")
    inspect.add_argument("--supervise", action="store_true")
    inspect.add_argument("--supervise-seconds", type=int, default=300,
                         help="0 means indefinite owner supervision")
    launch = sub.add_parser("exec")
    launch.add_argument("argv", nargs=argparse.REMAINDER)
    args = parser.parse_args()
    egress = None
    try:
        if args.command == "exec":
            command = args.argv[1:] if args.argv[:1] == ["--"] else args.argv
            _require(bool(command), "host_application_command_required")
            verify_linux_boundary()
            wait_for_owner_gate()
            verify_linux_boundary()
            os.environ.pop("PACA_HOST_STARTUP_NONCE", None)
            os.execvp(command[0], command)
        else:
            # Policy and Docker CLI must be controlled by the deployment owner,
            # not mounted inside or writable by an agent container.
            policy = _read_owner_policy(args.policy)
            _require(not args.supervise or args.release_nonce is not None,
                     "host_supervision_requires_release")
            _require(0 <= args.supervise_seconds <= 86400, "host_supervision_window_invalid")
            multi_host = "egress" in policy
            _require(not multi_host or (args.release_nonce is not None and args.supervise),
                     "host_egress_requires_supervised_release")
            container = inspect_owner_boundary(policy)
            if args.release_nonce is not None:
                started_at = container["State"]["StartedAt"]
                _require(isinstance(started_at, str) and bool(started_at),
                         "host_startup_identity_invalid")
                challenge = _read_startup_challenge(policy["container_id"])
                # Recheck after challenge collection; a stale inspect is not approval.
                container = inspect_owner_boundary(policy)
                _require(container["State"]["StartedAt"] == started_at,
                         "host_container_restarted")
                if multi_host:
                    egress = OwnerEgress(container, policy["egress"], lambda: inspect_owner_boundary(policy))
                    # Fence the actual namespace before the application can start.
                    container = inspect_owner_boundary(policy)
                    _require(container["State"]["StartedAt"] == started_at,
                             "host_container_restarted")
                    egress.verify(container)
                release_owner_gate(container, policy, args.release_nonce, challenge)
            print("PACA_HOST_BOUNDARY_VERIFIED", flush=True)
            if args.supervise:
                try:
                    supervise_owner_boundary(policy, started_at, args.supervise_seconds, egress)
                except (HostBoundaryError, EgressBoundaryError, OSError, ValueError, KeyError, TypeError, KeyboardInterrupt):
                    # The trusted owner must revoke the running workload on drift.
                    try:
                        subprocess.run(["docker", "kill", policy["container_id"]],
                                       capture_output=True, timeout=10, check=True)
                    except (OSError, subprocess.SubprocessError):
                        raise HostBoundaryError("host_supervision_stop_unconfirmed") from None
                    raise
    except (HostBoundaryError, EgressBoundaryError, OSError, ValueError, KeyError, TypeError) as exc:
        # Only fixed internal codes appear in errors, never DSNs or policy content.
        raise SystemExit(str(exc) if isinstance(exc, (HostBoundaryError, EgressBoundaryError))
                         else "host_boundary_unverifiable") from None
    finally:
        if egress is not None:
            egress.close()


if __name__ == "__main__":
    main()
