"""Deferred integration checks for full-record encryption and rollback fencing."""
from __future__ import annotations

import os
from uuid import uuid4

import psycopg
import pytest

from agent.checkpoint_crypto import PACACheckpointSerializer
from agent.host_anchor import HostAnchor
from agent.secure_checkpoint import CheckpointIntegrityError, SecurePostgresSaver

STATE_URL = os.environ.get("PACA_AGENT_TEST_DATABASE_URL")
ANCHOR_FILE = os.environ.get("PACA_CHECKPOINT_ANCHOR_FILE")


def saver():
    if not STATE_URL or not ANCHOR_FILE:
        pytest.skip("isolated PostgreSQL fixtures required")
    return SecurePostgresSaver(
        STATE_URL, HostAnchor.from_env(), PACACheckpointSerializer("test", {"test": b"x" * 32})
    )


def test_full_record_encryption_and_older_valid_ciphertext_rollback():
    secure = saver()
    thread = "paca-lg-" + uuid4().hex * 2
    cfg = {"configurable": {"thread_id": thread, "checkpoint_ns": ""}}
    checkpoint = {"id": str(uuid4()), "channel_values": {"secret": "primitive-secret"},
                  "channel_versions": {}, "versions_seen": {}, "v": 4}
    saved = secure.put(cfg, checkpoint, {"private": "metadata-secret"}, {})
    with psycopg.connect(STATE_URL) as conn:
        old = conn.execute(
            "SELECT envelope_type, ciphertext FROM public.paca_checkpoint_records WHERE thread_id = %s",
            (thread,),
        ).fetchone()
        assert b"primitive-secret" not in old[1] and b"metadata-secret" not in old[1]
    assert secure.get_tuple(saved).metadata["private"] == "metadata-secret"
    secure.put(cfg, checkpoint, {"private": "different-secret"}, {})
    # Simulate a checkpoint-database-only attacker restoring older valid bytes.
    with psycopg.connect(STATE_URL) as conn:
        conn.execute(
            "UPDATE public.paca_checkpoint_records SET envelope_type = %s, ciphertext = %s WHERE thread_id = %s",
            (*old, thread),
        )
    with pytest.raises(CheckpointIntegrityError, match="checkpoint_anchor_mismatch"):
        secure.get_tuple(saved)


def test_legacy_reservation_blocks_resume_until_full_import():
    secure = saver()
    thread = "paca-lg-" + uuid4().hex * 2
    cfg = {"configurable": {"thread_id": thread}}
    secure.reserve_legacy_threads([thread])
    with pytest.raises(CheckpointIntegrityError, match="checkpoint_legacy_migration_required"):
        secure.get_tuple(cfg)
    cid = str(uuid4())
    checkpoint = {"id": cid, "channel_values": {"messages": []},
                  "channel_versions": {}, "versions_seen": {}, "v": 4}
    secure.import_thread(thread, {("", cid, "checkpoint", "", 0): (checkpoint, {}, None)})
    assert secure.get_tuple(cfg).checkpoint["id"] == cid
    with pytest.raises(CheckpointIntegrityError, match="checkpoint_import_not_reserved"):
        secure.import_thread(thread, {("", cid, "checkpoint", "", 0): (checkpoint, {}, None)})


def test_offline_plaintext_migration_preserves_source_and_pending_writes():
    from agent.checkpoint_migrate import migrate_thread
    from agent.checkpoint_crypto import strict_serializer
    from langgraph.checkpoint.base import empty_checkpoint
    from langgraph.checkpoint.postgres import PostgresSaver

    secure = saver()
    thread = "paca-lg-" + uuid4().hex * 2
    cfg = {"configurable": {"thread_id": thread, "checkpoint_ns": ""}}
    checkpoint = empty_checkpoint()
    checkpoint["v"] = 4
    checkpoint["channel_values"] = {"secret": "legacy primitive"}
    checkpoint["channel_versions"] = {"secret": "0001"}
    with PostgresSaver.from_conn_string(STATE_URL) as legacy:
        legacy.serde = strict_serializer()
        legacy.setup()
        saved = legacy.put(cfg, checkpoint, {"private": "legacy metadata"}, {"secret": "0001"})
        legacy.put_writes(saved, [("secret", "legacy pending")], "task-one", "path-one")
        secure.reserve_legacy_threads([thread])
        assert migrate_thread(STATE_URL, secure, thread) == (1, 1)
        restored = secure.get_tuple(cfg)
        assert restored.checkpoint["channel_values"]["secret"] == "legacy primitive"
        assert restored.metadata["private"] == "legacy metadata"
        assert restored.pending_writes == [("task-one", "secret", "legacy pending")]
        assert legacy.get_tuple(saved).metadata["private"] == "legacy metadata"


def test_independent_anchor_detects_deleted_database_history():
    secure = saver()
    thread = "paca-lg-" + uuid4().hex * 2
    cfg = {"configurable": {"thread_id": thread}}
    checkpoint = {"id": str(uuid4()), "channel_values": {}, "v": 4}
    secure.put(cfg, checkpoint, {}, {})
    with psycopg.connect(STATE_URL) as conn:
        conn.execute("DELETE FROM public.paca_checkpoint_records WHERE thread_id=%s", (thread,))
    with pytest.raises(CheckpointIntegrityError, match="checkpoint_anchor_mismatch"):
        secure.get_tuple(cfg)


def test_interrupted_intent_remains_fenced_even_if_database_unchanged():
    secure = saver()
    thread = "paca-lg-" + uuid4().hex * 2
    cfg = {"configurable": {"thread_id": thread}}
    assert secure.get_tuple(cfg) is None
    with pytest.raises(RuntimeError, match="synthetic interruption"):
        with secure._verified(thread, mutate=True):
            raise RuntimeError("synthetic interruption")
    with pytest.raises(CheckpointIntegrityError, match="checkpoint_commit_reconciliation_required"):
        secure.get_tuple(cfg)


def test_offline_recovery_refuses_unrecorded_or_old_database_snapshot():
    secure = saver()
    thread = "paca-lg-" + uuid4().hex * 2
    cfg = {"configurable": {"thread_id": thread}}
    assert secure.get_tuple(cfg) is None
    with pytest.raises(RuntimeError):
        with secure._verified(thread, mutate=True):
            raise RuntimeError("interruption")
    with pytest.raises(CheckpointIntegrityError, match="checkpoint_recovery_not_provable"):
        secure.reconcile_committed(thread)


def test_offline_recovery_finalizes_only_pre_recorded_committed_digest():
    secure = saver()
    thread = "paca-lg-" + uuid4().hex * 2
    cfg = {"configurable": {"thread_id": thread}}
    checkpoint = {"id": str(uuid4()), "channel_values": {}, "v": 4}
    assert secure.get_tuple(cfg) is None
    with secure._anchor.locked() as conn:
        preceding = conn.execute("SELECT digest FROM anchors WHERE scope=?", (thread,)).fetchone()[0]
    secure.put(cfg, checkpoint, {}, {})
    with secure._anchor.locked() as conn:
        proposed = conn.execute("SELECT digest FROM anchors WHERE scope=?", (thread,)).fetchone()[0]
        # Synthetic crash fixture: simulate the independently recorded prior
        # generation and pre-commit proposed digest, while state is committed.
        conn.execute("UPDATE anchors SET generation=0,digest=?,in_flight=1,proposed_digest=? WHERE scope=?",
                     (preceding, proposed, thread))
    secure.reconcile_committed(thread)
    assert secure.get_tuple(cfg).checkpoint["id"] == checkpoint["id"]


def test_stale_checkpoint_parent_is_rejected_without_poisoning_anchor():
    secure = saver()
    thread = "paca-lg-" + uuid4().hex * 2
    cfg = {"configurable": {"thread_id": thread}}
    root = secure.put(cfg, {"id": "0001", "channel_values": {}, "v": 4}, {}, {})
    head = secure.put(root, {"id": "0002", "channel_values": {}, "v": 4}, {}, {})
    with pytest.raises(CheckpointIntegrityError, match="checkpoint_stale_parent"):
        secure.put(root, {"id": "0003", "channel_values": {}, "v": 4}, {}, {})
    assert secure.get_tuple(cfg).config == head


def test_record_index_checks_actual_ciphertext_against_manifest():
    from agent.secure_checkpoint import RecordIndex
    import hashlib

    key = ("", "0001", "checkpoint", "", 0)
    blob = b"verified fixture"
    index = RecordIndex(None, "fixture", {key: ("type", len(blob), hashlib.sha256(blob).digest())})
    with pytest.raises(CheckpointIntegrityError, match="payload_manifest_mismatch"):
        index._accept(key, "type", b"other data")
    index._accept(key, "type", blob)
    assert index.payload(key) == ("type", blob)
