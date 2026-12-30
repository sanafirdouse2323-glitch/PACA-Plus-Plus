"""Offline copy of trusted plaintext LangGraph checkpoints into secure storage.

Run only after stopping writers, completing a backup, and reconciling unsettled
tool operations. The source is never updated or deleted by this command.
"""
from __future__ import annotations

import argparse
import os
import re

import psycopg
from psycopg.rows import dict_row

from .checkpoint_crypto import PACACheckpointSerializer, strict_serializer
from .distributed_anchor import anchor_from_env
from .data_ha import DataPlaneHA
from .secure_checkpoint import CheckpointIntegrityError, MAX_BYTES, MAX_RECORDS, SecurePostgresSaver

from langgraph.checkpoint.postgres import PostgresSaver


def migrate_thread(source_url: str, target: SecurePostgresSaver, thread: str) -> tuple[int, int]:
    if not re.fullmatch(r"paca-lg-[0-9a-f]{64}", thread):
        raise CheckpointIntegrityError("checkpoint_migration_requires_scoped_thread_id")
    codec = strict_serializer()
    records = {}
    with psycopg.connect(source_url, row_factory=dict_row) as source:
        source.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
        counts = source.execute(
            """SELECT
                 (SELECT count(*) FROM checkpoints WHERE thread_id = %(t)s) AS checkpoints,
                 (SELECT count(*) FROM checkpoint_writes WHERE thread_id = %(t)s) AS writes,
                 (SELECT count(*) FROM checkpoint_blobs WHERE thread_id = %(t)s) AS blobs,
                 (SELECT coalesce(sum(octet_length(checkpoint::text) + octet_length(metadata::text)),0)
                    FROM checkpoints WHERE thread_id = %(t)s) +
                 (SELECT coalesce(sum(octet_length(blob)),0) FROM checkpoint_writes WHERE thread_id = %(t)s) +
                 (SELECT coalesce(sum(octet_length(blob)),0) FROM checkpoint_blobs WHERE thread_id = %(t)s) AS total_bytes
            """, {"t": thread},
        ).fetchone()
        if (counts["checkpoints"] == 0 or counts["checkpoints"] + counts["writes"] + counts["blobs"] > MAX_RECORDS
                or counts["total_bytes"] > MAX_BYTES):
            raise CheckpointIntegrityError("checkpoint_migration_source_budget_or_empty")
        bad = source.execute(
            """SELECT 1 FROM (
                SELECT type FROM checkpoint_blobs WHERE thread_id = %s
                UNION ALL SELECT type FROM checkpoint_writes WHERE thread_id = %s
            ) AS types WHERE type IS NULL OR type NOT IN ('empty','null','bytes','bytearray','json','msgpack')
            LIMIT 1""", (thread, thread),
        ).fetchone()
        if bad:
            raise CheckpointIntegrityError("checkpoint_migration_source_not_reviewed_plaintext")
        legacy = PostgresSaver(source, serde=codec)
        identities = source.execute(
            "SELECT checkpoint_ns, checkpoint_id FROM checkpoints WHERE thread_id = %s ORDER BY checkpoint_ns, checkpoint_id",
            (thread,),
        ).fetchall()
        for identity in identities:
            ns, cid = identity["checkpoint_ns"], identity["checkpoint_id"]
            config = {"configurable": {"thread_id": thread, "checkpoint_ns": ns, "checkpoint_id": cid}}
            item = legacy.get_tuple(config)
            if item is None or item.checkpoint["id"] != cid or item.checkpoint["v"] < 4:
                raise CheckpointIntegrityError("checkpoint_migration_source_inconsistent")
            parent = item.parent_config["configurable"]["checkpoint_id"] if item.parent_config else None
            records[(ns, cid, "checkpoint", "", 0)] = (item.checkpoint, item.metadata, parent)
        writes = source.execute(
            """SELECT checkpoint_ns, checkpoint_id, task_id, idx, channel, task_path, type, blob
               FROM checkpoint_writes WHERE thread_id = %s
               ORDER BY checkpoint_ns, checkpoint_id, task_id, idx""", (thread,),
        ).fetchall()
        for row in writes:
            key = (row["checkpoint_ns"], row["checkpoint_id"], "write", row["task_id"], row["idx"])
            records[key] = (row["channel"], codec.loads_typed((row["type"], bytes(row["blob"]))), row["task_path"])
        if len(records) != counts["checkpoints"] + counts["writes"]:
            raise CheckpointIntegrityError("checkpoint_migration_count_mismatch")
        # Import while the read-only source snapshot is still open.
        target.import_thread(thread, records)
    return counts["checkpoints"], counts["writes"]


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    selection = parser.add_mutually_exclusive_group(required=True)
    selection.add_argument("--thread-id", action="append")
    selection.add_argument("--all", action="store_true")
    parser.add_argument("--confirm-offline-reconciled", action="store_true", required=True)
    args = parser.parse_args()
    serializer = PACACheckpointSerializer.from_file(os.environ["PACA_CHECKPOINT_KEYRING_FILE"])
    anchor = anchor_from_env()
    target = SecurePostgresSaver(os.environ["LANGGRAPH_DATABASE_URL"], anchor, serializer,
                                 data_ha=DataPlaneHA.for_anchor(anchor))
    source_url = os.environ["PACA_LEGACY_READONLY_DATABASE_URL"]
    with psycopg.connect(source_url) as source:
        source.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
        inventory = [row[0] for row in source.execute(
            "SELECT thread_id FROM checkpoints UNION SELECT thread_id FROM checkpoint_writes "
            "UNION SELECT thread_id FROM checkpoint_blobs ORDER BY thread_id"
        )]
    if not inventory or any(not re.fullmatch(r"paca-lg-[0-9a-f]{64}", thread) for thread in inventory):
        raise CheckpointIntegrityError("checkpoint_migration_unscoped_or_empty_source")
    selected = inventory if args.all else args.thread_id
    if not set(selected).issubset(inventory):
        raise CheckpointIntegrityError("checkpoint_migration_thread_not_in_inventory")
    # Fence every known legacy thread before importing even a selected subset.
    target.reserve_legacy_threads(inventory)
    for thread in selected:
        checkpoints, writes = migrate_thread(source_url, target, thread)
        print(f"Imported {checkpoints} checkpoints and {writes} writes; source retained.")


if __name__ == "__main__":
    main()
