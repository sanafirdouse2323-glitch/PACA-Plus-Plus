"""Offline framework-store migration using a reviewed ownership inventory.

Legacy namespaces have no independently verified tenant/principal binding.
The operator must supply a complete explicit mapping of every source row.
No ownership inference, plaintext fallback or source deletion is permitted.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path

import psycopg
from psycopg.rows import dict_row

from .checkpoint_crypto import PACACheckpointSerializer
from .distributed_anchor import anchor_from_env
from .data_ha import DataPlaneHA
from .secure_checkpoint import CheckpointIntegrityError, MAX_BYTES, MAX_RECORDS, SecurePostgresSaver
from .secure_store import SecureFrameworkStore


def migrate_store(source_url: str, saver: SecurePostgresSaver, manifest: list[dict]) -> int:
    if type(manifest) is not list or not 1 <= len(manifest) <= MAX_RECORDS:
        raise ValueError("framework_store_migration_inventory_invalid")
    mapping = {}
    scopes = {}
    for entry in manifest:
        if type(entry) is not dict or set(entry) != {"tenant_id", "principal_id", "namespace", "key"}:
            raise ValueError("framework_store_migration_mapping_invalid")
        if type(entry["namespace"]) is not list or any(
            type(segment) is not str or "." in segment for segment in entry["namespace"]
        ):
            raise ValueError("framework_store_migration_namespace_invalid")
        namespace = tuple(entry["namespace"])
        store = SecureFrameworkStore(saver, entry["tenant_id"], entry["principal_id"])
        key = store._key(namespace, entry["key"])
        source_key = (".".join(namespace), entry["key"])
        if source_key in mapping:
            raise ValueError("framework_store_migration_duplicate_source")
        mapping[source_key] = (store.storage_scope, key, namespace)
        scopes.setdefault(store.storage_scope, {})
    with psycopg.connect(source_url, row_factory=dict_row, connect_timeout=5) as source:
        source.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
        count = source.execute(
            """SELECT count(*) AS n, coalesce(sum(octet_length(value::text)),0) AS size
               FROM public.store"""
        ).fetchone()
        if count["n"] != len(mapping) or count["size"] > MAX_BYTES:
            raise CheckpointIntegrityError("framework_store_migration_source_budget_or_inventory_mismatch")
        if source.execute("SELECT to_regclass('public.store_vectors') AS name").fetchone()["name"]:
            if source.execute("SELECT 1 FROM public.store_vectors LIMIT 1").fetchone():
                raise CheckpointIntegrityError("framework_store_migration_vector_index_not_supported")
        rows = source.execute(
            """SELECT prefix,key,value,created_at,updated_at,expires_at,ttl_minutes
               FROM public.store ORDER BY prefix,key"""
        ).fetchall()
        if {(row["prefix"], row["key"]) for row in rows} != set(mapping):
            raise CheckpointIntegrityError("framework_store_migration_inventory_mismatch")
        for row in rows:
            scope, key, namespace = mapping[(row["prefix"], row["key"])]
            if row["expires_at"] is not None or row["ttl_minutes"] is not None:
                raise CheckpointIntegrityError("framework_store_migration_ttl_not_supported")
            value = SecureFrameworkStore._value(row["value"])
            if value is None or row["created_at"] is None or row["updated_at"] is None:
                raise CheckpointIntegrityError("framework_store_migration_source_invalid")
            scopes[scope][key] = (namespace, row["key"], value,
                                  row["created_at"].isoformat(), row["updated_at"].isoformat())
        # Fence all owner scopes before importing any of them. Source remains
        # read-only; an interrupted target commit remains fenced.
        saver.reserve_legacy_threads(list(scopes))
        for scope, records in sorted(scopes.items()):
            saver.import_thread(scope, records)
    return len(mapping)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ownership-manifest", required=True)
    parser.add_argument("--confirm-offline-reviewed", required=True, action="store_true")
    args = parser.parse_args()
    with Path(args.ownership_manifest).open("rb") as stream:
        raw = stream.read(1_048_577)
    if len(raw) > 1_048_576:
        raise ValueError("framework_store_migration_manifest_too_large")
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("framework_store_migration_duplicate_manifest_field")
            result[key] = value
        return result
    manifest = json.loads(raw, object_pairs_hook=unique)
    serializer = PACACheckpointSerializer.from_file(os.environ["PACA_CHECKPOINT_KEYRING_FILE"])
    anchor = anchor_from_env()
    saver = SecurePostgresSaver(os.environ["LANGGRAPH_DATABASE_URL"], anchor, serializer,
                                data_ha=DataPlaneHA.for_anchor(anchor))
    count = migrate_store(os.environ["PACA_LEGACY_READONLY_DATABASE_URL"], saver, manifest)
    print(f"Imported {count} framework-store records; read-only source retained.")


if __name__ == "__main__":
    main()
