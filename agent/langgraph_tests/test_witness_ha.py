"""Deferred tests for automatic failover evidence; no production endpoints."""
from __future__ import annotations

import base64
import json
import threading
from copy import deepcopy

import pytest

from agent.witness_ha import LeaderEvidence, PatroniAuthority, WitnessHAError, _sync_names, parse_evidence

PREFIX = "/service/paca_witness"
MEMBERS = {"node1", "node2", "node3"}


def _encode(value):
    return base64.b64encode(value.encode()).decode()


def _response(leader="node1", standby="node2", revision=10, epoch=5):
    records = {
        "initialize": "1234",
        "leader": leader,
        "sync": json.dumps({"leader": leader, "sync_standby": standby}),
        "config": json.dumps({"synchronous_mode": True, "synchronous_mode_strict": True,
                              "check_timeline": True, "maximum_lag_on_failover": 0,
                              "synchronous_node_count": 1, "failsafe_mode": False}),
    }
    return {"header": {"cluster_id": "5678", "revision": str(revision)},
            "succeeded": True, "responses": [
                {"response_range": {"kvs": [
                    {"key": _encode(PREFIX + "/" + key), "value": _encode(value),
                     "lease": "22", "create_revision": str(epoch)}
                ]}} for key, value in records.items()
            ] + [{"response_range": {}}]}


def _parse(response):
    return parse_evidence(response, cluster_id="5678", prefix=PREFIX,
                          witness_id="1234", members=MEMBERS)


def test_linearizable_primary_evidence():
    assert _parse(_response()) == LeaderEvidence(10, "node1", 5, 22, frozenset({"node2"}), 1)
    assert _sync_names("FIRST 1 (node2)") == (1, {"node2"})
    assert _sync_names('"node2"') == (1, {"node2"})


@pytest.mark.parametrize("key,value", [
    ("synchronous_mode", "quorum"), ("synchronous_mode_strict", False),
    ("check_timeline", False), ("maximum_lag_on_failover", 1),
    ("failsafe_mode", True), ("pause", True), ("synchronous_node_count", 2),
])
def test_reject_unsafe_patroni_configuration(key, value):
    response = _response()
    row = response["responses"][3]["response_range"]["kvs"][0]
    config = json.loads(base64.b64decode(row["value"]))
    config[key] = value
    row["value"] = _encode(json.dumps(config))
    with pytest.raises(WitnessHAError):
        _parse(response)


def test_reject_missing_lease_sync_and_manual_failover():
    response = _response()
    no_lease = deepcopy(response)
    del no_lease["responses"][1]["response_range"]["kvs"][0]["lease"]
    with pytest.raises(WitnessHAError):
        _parse(no_lease)
    with pytest.raises(WitnessHAError):
        _parse(_response(standby="node1"))
    response["responses"][4] = {"response_range": {"kvs": [{
        "key": _encode(PREFIX + "/failover"), "value": _encode('{"member":"node3"}')
    }]}}
    with pytest.raises(WitnessHAError, match="manual_failover_pending"):
        _parse(response)


def test_primary_adoption_does_not_rebind_active_session(monkeypatch):
    # Isolate the evidence decision without opening any network connection.
    authority = object.__new__(PatroniAuthority)
    authority._members = {("192.0.2.1", 5432): "node1", ("192.0.2.2", 5432): "node2",
                          ("192.0.2.3", 5432): "node3"}
    authority._mutex = threading.Lock()
    authority._highest = 0
    authority._last_timeline = 1
    authority._last_epoch = None
    monkeypatch.setattr(authority, "_evidence", lambda: _parse(_response()))
    original = authority.verify(address="192.0.2.1", port=5432, timeline="00000001",
                                sync_setting="node2")
    promoted = _parse(_response(leader="node2", standby="node3", revision=15, epoch=12))
    monkeypatch.setattr(authority, "_evidence", lambda: promoted)
    with pytest.raises(WitnessHAError):
        authority.verify(address="192.0.2.1", port=5432, timeline="00000001",
                         sync_setting="node2", expected_epoch=original)
    with pytest.raises(WitnessHAError, match="leader_changed"):
        authority.verify(address="192.0.2.2", port=5432, timeline="00000002",
                         sync_setting="node3", expected_epoch=original)
    new_epoch = authority.verify(address="192.0.2.2", port=5432, timeline="00000002",
                                 sync_setting="node3")
    assert new_epoch != original
    monkeypatch.setattr(authority, "_evidence", lambda: _parse(_response()))
    with pytest.raises(WitnessHAError, match="authority_rollback"):
        authority.verify(address="192.0.2.1", port=5432, timeline="00000001", sync_setting="node2")


def test_authority_reuses_connections_and_fails_over_read_only_rpc(monkeypatch):
    import queue
    import threading
    from agent import witness_ha

    endpoints = (("a.example", 2379), ("b.example", 2379))
    authority = object.__new__(witness_ha.PatroniAuthority)
    authority._endpoints = endpoints
    authority._endpoint_lock = threading.Lock()
    authority._next_endpoint = 0
    authority._idle = {endpoint: queue.LifoQueue(maxsize=4) for endpoint in endpoints}
    authority._inflight = threading.BoundedSemaphore(16)
    authority._closed = False
    authority._tls = object()
    connected = []

    class Response:
        status = 200
        will_close = False

        def read(self, _limit):
            return b'{"ok":true}'

    class Connection:
        def __init__(self, host, port, **_kwargs):
            self.host = host
            self.sock = self
            connected.append((host, port))

        def settimeout(self, _timeout):
            pass

        def request(self, *_args, **_kwargs):
            if self.host == "a.example":
                raise OSError("fixture transport failure")

        def getresponse(self):
            return Response()

        def close(self):
            self.sock = None

    monkeypatch.setattr(witness_ha.http.client, "HTTPSConnection", Connection)
    try:
        assert authority._post("/v3/kv/txn", {}) == {"ok": True}
        assert authority._post("/v3/kv/txn", {}) == {"ok": True}
        assert connected == list(endpoints)
    finally:
        authority.close()
