"""Deferred regressions for distributed freshness configuration and cutover."""
from __future__ import annotations

import os

import pytest

from agent.distributed_anchor import DistributedAnchor, DistributedAnchorError, require_tls_dsn
from agent.host_anchor import HostAnchor, HostAnchorError


def test_distributed_tls_and_independent_cluster_are_required():
    for dsn in (
        "postgresql://localhost/state",
        "host=database sslmode=require sslrootcert=/secure/ca.pem",
        "host=database sslmode=verify-full",
    ):
        with pytest.raises(DistributedAnchorError, match="tls_dsn_required"):
            require_tls_dsn(dsn)
    valid = "host=database sslmode=verify-full sslrootcert=/secure/ca.pem"
    require_tls_dsn(valid)
    with pytest.raises(DistributedAnchorError, match="timeline_required"):
        DistributedAnchor(valid, "a" * 64, "1234", "5678", "")
    with pytest.raises(DistributedAnchorError, match="independent_cluster"):
        DistributedAnchor(valid, "a" * 64, "1234", "1234", "00000001")


def test_local_anchor_transfer_is_irreversible_and_destination_bound(tmp_path):
    path = tmp_path / "local.sqlite"
    local = HostAnchor(path, HostAnchor.initialize(path))
    with local.locked() as conn:
        conn.execute("INSERT INTO anchors(scope,generation,digest) VALUES (?,?,?)",
                     ("fixture", 7, "a" * 64))
    rows = local.export_and_retire("witness:database:state")
    assert rows == [("fixture", 7, "a" * 64, "fresh", 0, None)]
    with pytest.raises(HostAnchorError, match="local_anchor_retired"):
        with local.locked():
            pass
    assert local.export_and_retire("witness:database:state") == rows
    with pytest.raises(HostAnchorError, match="destination_mismatch"):
        local.export_and_retire("other:database:state")


def test_distributed_backend_session_contract_if_independent_fixture_provisioned():
    from agent.distributed_anchor import anchor_from_env
    if os.environ.get("PACA_CHECKPOINT_ANCHOR_BACKEND") not in ("postgres", "postgres-ha"):
        pytest.skip("independent replicated witness fixture not provisioned")
    from uuid import uuid4
    anchor = anchor_from_env()
    scope = "fixture-" + uuid4().hex
    try:
        with anchor.session(scope) as tx:
            tx.create(scope, "a" * 64)
            assert tx.intent(scope)
            tx.commit()
            tx.begin()
            assert tx.propose(scope, "b" * 64)
            tx.commit()
            tx.begin()
            assert tx.finalize(scope, 0, "a" * 64, "b" * 64, "fresh")
        with anchor.session(scope) as tx:
            assert tx.read(scope) == (1, "b" * 64, "fresh", 0, None)
    finally:
        anchor.close()


def test_planned_failover_requires_new_timeline_and_identical_inventory():
    from agent.distributed_anchor import verify_planned_failover
    before = {"version": 1, "anchor_id": "a" * 64, "state_cluster_id": "1234",
              "witness_cluster_id": "5678", "timeline": "00000001",
              "scopes": 3, "inventory_sha256": "b" * 64}
    after = {**before, "timeline": "00000002"}
    verify_planned_failover(before, after)
    with pytest.raises(DistributedAnchorError, match="timeline_not_advanced"):
        verify_planned_failover(before, before)
    with pytest.raises(DistributedAnchorError, match="inventory_mismatch"):
        verify_planned_failover(before, {**after, "scopes": 2})
    with pytest.raises(DistributedAnchorError, match="inventory_mismatch"):
        verify_planned_failover(before, {**after, "inventory_sha256": "c" * 64})
