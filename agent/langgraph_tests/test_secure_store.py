from __future__ import annotations

import os
from uuid import uuid4

import psycopg
import pytest

from agent.checkpoint_crypto import PACACheckpointSerializer
from agent.host_anchor import HostAnchor
from agent.secure_checkpoint import CheckpointIntegrityError, SecurePostgresSaver
from agent.secure_store import SecureFrameworkStore

STATE_URL = os.environ.get("PACA_AGENT_TEST_DATABASE_URL")


def saver():
    if not STATE_URL or not os.environ.get("PACA_CHECKPOINT_ANCHOR_FILE"):
        pytest.skip("isolated persistence fixtures required")
    return SecurePostgresSaver(
        STATE_URL, HostAnchor.from_env(), PACACheckpointSerializer("test", {"test": b"s" * 32})
    )


def test_framework_store_confidentiality_isolation_and_rollback():
    checkpointer = saver()
    tenant = "tenant-" + uuid4().hex
    one = SecureFrameworkStore(checkpointer, tenant, "alice")
    two = SecureFrameworkStore(checkpointer, tenant, "bob")
    one.put(("private-namespace",), "private-key", {"document": "sensitive-value"})
    assert one.get(("private-namespace",), "private-key").value == {"document": "sensitive-value"}
    assert two.get(("private-namespace",), "private-key") is None
    with psycopg.connect(STATE_URL) as conn:
        old = conn.execute(
            """SELECT namespace,checkpoint_id,envelope_type,ciphertext
               FROM public.paca_checkpoint_records WHERE thread_id=%s""", (one.storage_scope,),
        ).fetchone()
        assert old[0] != "private-namespace" and old[1] != "private-key"
        assert b"sensitive-value" not in old[3]
    one.delete(("private-namespace",), "private-key")
    assert one.get(("private-namespace",), "private-key") is None
    with psycopg.connect(STATE_URL) as conn:
        conn.execute(
            """UPDATE public.paca_checkpoint_records SET envelope_type=%s,ciphertext=%s
               WHERE thread_id=%s""", (old[2], old[3], one.storage_scope),
        )
    with pytest.raises(CheckpointIntegrityError, match="checkpoint_anchor_mismatch"):
        one.get(("private-namespace",), "private-key")


def test_framework_store_rejects_plaintext_index_and_ttl():
    store = SecureFrameworkStore(saver(), "tenant", uuid4().hex)
    with pytest.raises(ValueError, match="index_or_ttl_unsupported"):
        store.put(("notes",), "key", {"value": "secret"}, index=["value"])
    with pytest.raises(ValueError, match="exact_key_only"):
        store.search(("notes",))


def test_reviewed_legacy_store_inventory_preserves_value_and_source():
    from langgraph.store.postgres import PostgresStore
    from agent.store_migrate import migrate_store

    secure = saver()
    namespace = ("synthetic-migration", uuid4().hex)
    tenant = uuid4().hex
    # The CI fixture is dedicated, with no legacy store before this test.
    with PostgresStore.from_conn_string(STATE_URL) as legacy:
        legacy.setup()
        legacy.put(namespace, "key", {"private": "legacy fixture"})
        manifest = [{"tenant_id": tenant, "principal_id": "alice",
                     "namespace": list(namespace), "key": "key"}]
        assert migrate_store(STATE_URL, secure, manifest) == 1
        store = SecureFrameworkStore(secure, tenant, "alice")
        assert store.get(namespace, "key").value == {"private": "legacy fixture"}
        assert legacy.get(namespace, "key").value == {"private": "legacy fixture"}
