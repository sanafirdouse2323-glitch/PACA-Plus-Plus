"""Optional Patroni/etcd authority for automatic witness-primary adoption.

Only linearizable, read-only DCS transactions are used. Patroni owns election,
synchronous replica eligibility and watchdog fencing. PACA never promotes a node.
This is a trust contract with the independently administered HA infrastructure.
"""
from __future__ import annotations

import base64
import http.client
import ipaddress
import json
import os
import queue
import re
import ssl
import stat
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

_MAX_RESPONSE = 128 * 1024
_NAME = re.compile(r"[a-z][a-z0-9_]{0,31}")
_KEYS = ("initialize", "leader", "sync", "config", "failover")


class WitnessHAError(RuntimeError):
    """The independent HA authority cannot establish a safe primary."""


def _require(condition, code):
    if not condition:
        raise WitnessHAError(code)


def _positive(value):
    # etcd's protobuf JSON uses decimal strings for 64-bit fields.
    _require(type(value) in (str, int) and re.fullmatch(r"[0-9]{1,20}", str(value)) is not None,
             "checkpoint_ha_dcs_number_invalid")
    number = int(value)
    _require(number > 0, "checkpoint_ha_dcs_number_invalid")
    return number


def _protected_file(path: str, limit: int = _MAX_RESPONSE, *, secret: bool = False) -> bytes:
    _require(isinstance(path, str) and Path(path).is_absolute(),
             "checkpoint_ha_config_absolute_path_required")
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC |
                           os.O_NONBLOCK), "rb") as handle:
        info = os.fstat(handle.fileno())
        _require(stat.S_ISREG(info.st_mode) and info.st_uid in (0, os.geteuid())
                 and not info.st_mode & 0o022 and info.st_size <= limit and
                 (not secret or not info.st_mode & 0o007),
                 "checkpoint_ha_config_permissions_invalid")
        result = handle.read(limit + 1)
    _require(len(result) <= limit, "checkpoint_ha_file_too_large")
    return result


def _b64(value: str) -> str:
    return base64.b64encode(value.encode("utf-8")).decode("ascii")


def _decoded(value):
    return base64.b64decode(value, validate=True).decode("utf-8")


def _sync_names(setting: str) -> tuple[int, set[str]]:
    # Intentionally accept only simple, known Patroni member names and classic
    # priority synchronous mode. No wildcard, quorum mode or custom SQL parser.
    names = r'(?:[a-z][a-z0-9_]{0,31}|"[a-z][a-z0-9_]{0,31}")'
    pattern = rf"(?:FIRST\s+)?([1-9][0-9]*)\s*\(\s*({names}(?:\s*,\s*{names})*)\s*\)"
    match = re.fullmatch(pattern, setting.strip(), re.IGNORECASE)
    if match:
        count, raw = int(match[1]), match[2]
    else:
        _require(re.fullmatch(names, setting.strip()) is not None,
                 "checkpoint_ha_postgres_sync_names_invalid")
        count, raw = 1, setting.strip()
    parts = [name.strip().strip('"') for name in raw.split(",")]
    _require(all(_NAME.fullmatch(name) for name in parts) and len(set(parts)) == len(parts),
             "checkpoint_ha_postgres_sync_names_invalid")
    return count, set(parts)


@dataclass(frozen=True)
class LeaderEvidence:
    revision: int
    leader: str
    epoch: int
    lease: int
    standby_names: frozenset[str]
    count: int


def parse_evidence(response: dict, *, cluster_id: str, prefix: str,
                   witness_id: str, members: set[str]) -> LeaderEvidence:
    """Validate the single linearizable snapshot of Patroni's DCS keys."""
    try:
        header = response["header"]
        _require(str(_positive(header["cluster_id"])) == cluster_id,
                 "checkpoint_ha_dcs_cluster_mismatch")
        revision = _positive(header["revision"])
        _require(response.get("succeeded") is True and len(response["responses"]) == len(_KEYS),
                 "checkpoint_ha_dcs_snapshot_invalid")
        kvs = {}
        for suffix, item in zip(_KEYS, response["responses"]):
            rows = item["response_range"].get("kvs", [])
            if suffix == "failover" and not rows:
                continue
            _require(len(rows) == 1 and _decoded(rows[0]["key"]) == prefix + "/" + suffix,
                     "checkpoint_ha_dcs_key_missing")
            kvs[suffix] = rows[0]
        if "failover" in kvs:
            _require(not _decoded(kvs["failover"].get("value", "")),
                     "checkpoint_ha_manual_failover_pending")
        _require(_decoded(kvs["initialize"]["value"]) == witness_id,
                 "checkpoint_ha_witness_identity_mismatch")
        leader = _decoded(kvs["leader"]["value"])
        epoch = _positive(kvs["leader"]["create_revision"])
        lease = _positive(kvs["leader"]["lease"])
        _require(leader in members and epoch <= revision, "checkpoint_ha_leader_unknown")
        config = json.loads(_decoded(kvs["config"]["value"]))
        sync = json.loads(_decoded(kvs["sync"]["value"]))
        count = config.get("synchronous_node_count", 1)
        _require((config.get("synchronous_mode") is True or config.get("synchronous_mode") == "on") and
                 config.get("synchronous_mode_strict") is True and config.get("check_timeline") is True and
                 config.get("failsafe_mode", False) is False and config.get("pause", False) is False and
                 not config.get("standby_cluster") and
                 type(config.get("maximum_lag_on_failover")) is int and
                 config["maximum_lag_on_failover"] == 0 and
                 type(count) is int and 1 <= count < len(members),
                 "checkpoint_ha_unsafe_patroni_config")
        _require(sync.get("leader") == leader and sync.get("quorum", 0) == 0,
                 "checkpoint_ha_sync_leader_mismatch")
        names = sync.get("sync_standby", "")
        _require(type(names) is str and bool(names), "checkpoint_ha_synchronous_standby_missing")
        standbys = names.split(",")
        _require(len(standbys) == len(set(standbys)) == count and
                 set(standbys) <= members - {leader}, "checkpoint_ha_synchronous_standby_invalid")
        return LeaderEvidence(revision, leader, epoch, lease, frozenset(standbys), count)
    except (ValueError, KeyError, TypeError, AttributeError):
        raise WitnessHAError("checkpoint_ha_dcs_snapshot_invalid") from None


class PatroniAuthority:
    """Authenticate the exact SQL backend against the current DCS leader."""

    def __init__(self, config_file: str, witness_id: str, timeline_floor: str):
        try:
            cfg = json.loads(_protected_file(config_file))
            common = {"etcd_cluster_id", "prefix", "ca_file", "username", "password_file", "members"}
            mtls = {"client_cert_file", "client_key_file"}
            transport = set(cfg) & mtls
            _require(transport in (set(), mtls) and
                     set(cfg) - transport in (common | {"etcd_url"}, common | {"etcd_urls"}),
                     "checkpoint_ha_config_fields_invalid")
            urls = cfg.get("etcd_urls", [cfg.get("etcd_url")])
            _require(type(urls) is list and 1 <= len(urls) <= 3 and
                     all(type(value) is str for value in urls), "checkpoint_ha_endpoints_invalid")
            endpoints = []
            for value in urls:
                url = urlsplit(value)
                _require(url.scheme == "https" and bool(url.hostname) and
                         not url.username and not url.password and not url.query and not url.fragment and
                         url.path in ("", "/"), "checkpoint_ha_tls_url_required")
                endpoints.append((url.hostname, url.port or 2379))
            _require(len(set(endpoints)) == len(endpoints), "checkpoint_ha_endpoints_duplicate")
            self._endpoints = tuple(endpoints)
            self._endpoint_lock = threading.Lock()
            self._next_endpoint = 0
            self._idle = {endpoint: queue.LifoQueue(maxsize=4) for endpoint in endpoints}
            self._inflight = threading.BoundedSemaphore(16)
            self._closed = False
            self._cluster_id = str(_positive(cfg["etcd_cluster_id"]))
            self._prefix = cfg["prefix"]
            _require(isinstance(self._prefix, str) and
                     re.fullmatch(r"/[a-zA-Z0-9_-]+/[a-zA-Z0-9_-]+", self._prefix),
                     "checkpoint_ha_prefix_invalid")
            _require(type(cfg["members"]) is dict and 3 <= len(cfg["members"]) <= 9,
                     "checkpoint_ha_member_count_invalid")
            self._members = {}
            for name, entry in cfg["members"].items():
                _require(_NAME.fullmatch(name) is not None and type(entry) is dict and
                         set(entry) == {"address", "port"} and type(entry["port"]) is int and
                         1 <= entry["port"] <= 65535, "checkpoint_ha_member_invalid")
                address = str(ipaddress.ip_address(entry["address"]))
                peer = (address, entry["port"])
                _require(peer not in self._members, "checkpoint_ha_member_duplicate")
                self._members[peer] = name
            _require(isinstance(cfg["ca_file"], str) and Path(cfg["ca_file"]).is_absolute(),
                     "checkpoint_ha_explicit_ca_required")
            self._tls = ssl.create_default_context(cafile=cfg["ca_file"])
            self._tls.minimum_version = ssl.TLSVersion.TLSv1_2
            if transport:
                _protected_file(cfg["client_cert_file"])
                _protected_file(cfg["client_key_file"], secret=True)
                self._tls.load_cert_chain(cfg["client_cert_file"], cfg["client_key_file"])
            self._username = cfg["username"]
            _require(isinstance(self._username, str) and bool(self._username), "checkpoint_ha_identity_required")
            self._password_file = cfg["password_file"]
            self._witness_id = witness_id
            self._floor = int(timeline_floor, 16)
            self._mutex = threading.Lock()
            self._token_mutex = threading.Lock()
            self._token = None
            self._highest = 0
            self._last_epoch = None
            self._last_timeline = self._floor
        except (OSError, ValueError, KeyError, TypeError, AttributeError):
            raise WitnessHAError("checkpoint_ha_configuration_invalid") from None

    def close(self):
        with self._endpoint_lock:
            self._closed = True
            for idle in self._idle.values():
                while True:
                    try:
                        idle.get_nowait().close()
                    except queue.Empty:
                        break

    def _post(self, path, payload, token=None):
        # No cached authority verdicts. Retry only read-only DCS or token
        # acquisition RPCs, never application SQL or effects.
        _require(path in ("/v3/kv/txn", "/v3/auth/authenticate"),
                 "checkpoint_ha_dcs_path_invalid")
        if not self._inflight.acquire(blocking=False):
            raise WitnessHAError("checkpoint_ha_authority_busy")
        try:
            with self._endpoint_lock:
                _require(not self._closed, "checkpoint_ha_authority_closed")
                start = self._next_endpoint
                self._next_endpoint = (start + 1) % len(self._endpoints)
            deadline = time.monotonic() + 5
            count = max(2, len(self._endpoints))
            for attempt in range(count):
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                endpoint = self._endpoints[(start + attempt) % len(self._endpoints)]
                idle = self._idle[endpoint]
                timeout = min(3, remaining)
                try:
                    conn = idle.get_nowait()
                except queue.Empty:
                    conn = http.client.HTTPSConnection(*endpoint, context=self._tls, timeout=timeout)
                reusable = False
                try:
                    conn.timeout = timeout
                    if conn.sock is not None:
                        conn.sock.settimeout(timeout)
                    headers = {"Content-Type": "application/json", "Accept": "application/json"}
                    if token is not None:
                        headers["Authorization"] = token
                    conn.request("POST", path, body=json.dumps(payload).encode("utf-8"), headers=headers)
                    response = conn.getresponse()
                    if response.status in (401, 403):
                        return None
                    if response.status in (500, 502, 503, 504):
                        continue
                    _require(response.status == 200, "checkpoint_ha_dcs_unavailable")
                    body = response.read(_MAX_RESPONSE + 1)
                    _require(len(body) <= _MAX_RESPONSE, "checkpoint_ha_dcs_response_too_large")
                    record = json.loads(body)
                    _require(type(record) is dict, "checkpoint_ha_dcs_snapshot_invalid")
                    reusable = not response.will_close and conn.sock is not None
                    return record
                except (OSError, http.client.HTTPException):
                    # Transport failure only; another pinned endpoint may be
                    # healthy. Malformed or untrusted evidence is not retried.
                    continue
                except ValueError:
                    raise WitnessHAError("checkpoint_ha_dcs_snapshot_invalid") from None
                finally:
                    with self._endpoint_lock:
                        if reusable and not self._closed:
                            try:
                                idle.put_nowait(conn)
                            except queue.Full:
                                conn.close()
                        else:
                            conn.close()
            raise WitnessHAError("checkpoint_ha_dcs_unavailable")
        finally:
            self._inflight.release()

    def _authenticate(self):
        try:
            password = _protected_file(self._password_file, 4096, secret=True).decode("utf-8")
            _require(bool(password), "checkpoint_ha_identity_required")
            result = self._post("/v3/auth/authenticate", {"name": self._username, "password": password})
            token = None if result is None else result.get("token")
            _require(isinstance(token, str) and 0 < len(token) <= 8192 and
                     "\r" not in token and "\n" not in token, "checkpoint_ha_authentication_failed")
            self._token = token
        except (OSError, ValueError):
            raise WitnessHAError("checkpoint_ha_authentication_failed") from None

    def _get_token(self, rejected=None):
        # Single-flight refresh, not a global lock on independent DCS reads.
        if not self._token_mutex.acquire(timeout=5):
            raise WitnessHAError("checkpoint_ha_authority_busy")
        try:
            if self._token is None or self._token == rejected:
                self._authenticate()
            return self._token
        finally:
            self._token_mutex.release()

    def _evidence(self):
        request = {"compare": [], "success": [
            {"requestRange": {"key": _b64(self._prefix + "/" + suffix), "serializable": False}}
            for suffix in _KEYS
        ], "failure": []}
        token = self._get_token()
        response = self._post("/v3/kv/txn", request, token)
        if response is None:
            # Refresh only a read-only credential, once. Never retry a write.
            response = self._post("/v3/kv/txn", request, self._get_token(rejected=token))
        _require(response is not None, "checkpoint_ha_authentication_failed")
        return parse_evidence(response, cluster_id=self._cluster_id, prefix=self._prefix,
                              witness_id=self._witness_id, members=set(self._members.values()))

    def verify(self, *, address: str, port: int, timeline: str, sync_setting: str,
               expected_epoch=None):
        # Each DCS read is fresh and concurrent across worker scopes. Only the
        # process-local monotonic high-water update is serialized. A single
        # read-only refresh handles reordered concurrent responses.
        try:
            name = self._members.get((str(ipaddress.ip_address(address)), port))
            count, names = _sync_names(sync_setting)
            current = int(timeline, 16)
        except (ValueError, TypeError):
            raise WitnessHAError("checkpoint_ha_primary_identity_invalid") from None
        for attempt in range(2):
            evidence = self._evidence()
            if not self._mutex.acquire(timeout=5):
                raise WitnessHAError("checkpoint_ha_authority_busy")
            try:
                if evidence.revision < self._highest and attempt == 0:
                    continue
                _require(evidence.revision >= self._highest and current >= self._last_timeline,
                         "checkpoint_ha_authority_rollback")
                _require(name == evidence.leader and count == evidence.count and
                         names == evidence.standby_names, "checkpoint_ha_primary_or_sync_mismatch")
                epoch = (evidence.leader, evidence.epoch, evidence.lease)
                _require(expected_epoch is None or epoch == expected_epoch, "checkpoint_ha_leader_changed")
                if self._last_epoch is not None and epoch[0] != self._last_epoch[0]:
                    _require(current > self._last_timeline, "checkpoint_ha_timeline_not_advanced")
                self._highest = evidence.revision
                self._last_epoch = epoch
                self._last_timeline = current
                return epoch
            finally:
                self._mutex.release()
        raise WitnessHAError("checkpoint_ha_authority_rollback")
