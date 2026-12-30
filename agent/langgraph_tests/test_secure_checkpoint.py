"""Deferred integration checks for full-record encryption and rollback fencing."""
from __future__ import annotations

import os
from uuid import uuid4

import psycopg
import pytest

from agent.checkpoint_crypto import PACACheckpointSerializer
from agent.secure_checkpoint import CheckpointIntegrityError, SecurePostgresSaver

STATE_URL = os.environ.get("PACA_AGENT_TEST_DATABASE_URL")
ANCHOR_URL = os.environ.get("PACA_AGENT_LEDGER_DATABASE_URL")


def saver():
    if not STATE_URL or not ANCHOR_URL:
        pytest.skip("isolated PostgreSQL fixtures required")
    return SecurePostgresSaver(
        STATE_URL, ANCHOR_URL, PACACheckpointSerializer("test", {"test": b"x" * 32})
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
