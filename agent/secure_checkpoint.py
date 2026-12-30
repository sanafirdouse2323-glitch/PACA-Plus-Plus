"""Full-record encrypted LangGraph storage with independent freshness.

PostgreSQL holds encrypted payloads; a local or distributed anchor outside its
backup/restore domain serializes commits and rejects stale or altered state.
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import re
import secrets
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from typing import Any

import psycopg
from psycopg_pool import ConnectionPool

from .checkpoint_crypto import PACACheckpointSerializer
from .host_anchor import HostAnchor
from .distributed_anchor import DistributedAnchor, require_tls_dsn
from .data_ha import DataPlaneHA

from langgraph.checkpoint.base import (
    WRITES_IDX_MAP,
    BaseCheckpointSaver,
    CheckpointTuple,
    get_checkpoint_metadata,
    writes_sort_key,
)

MAX_RECORDS = 10_000
MAX_BYTES = 32 * 1024 * 1024
_EMPTY = hashlib.sha256(b"PACA++/checkpoint-manifest/v1").hexdigest()
_RECORDS = "public.paca_checkpoint_records"

# These are deliberately separate owner-only setup steps, not runtime migrations.
STATE_DDL = """
CREATE TABLE IF NOT EXISTS public.paca_checkpoint_records (
    thread_id text NOT NULL CHECK (char_length(thread_id) BETWEEN 1 AND 256),
    namespace text NOT NULL CHECK (char_length(namespace) <= 512),
    checkpoint_id text NOT NULL CHECK (char_length(checkpoint_id) BETWEEN 1 AND 256),
    kind text NOT NULL CHECK (kind IN ('checkpoint', 'write')),
    task_id text NOT NULL CHECK (char_length(task_id) <= 512),
    idx integer NOT NULL,
    envelope_type text NOT NULL CHECK (char_length(envelope_type) <= 128),
    ciphertext bytea NOT NULL CHECK (octet_length(ciphertext) BETWEEN 28 AND 33554432),
    PRIMARY KEY (thread_id, namespace, checkpoint_id, kind, task_id, idx),
    CHECK (kind <> 'checkpoint' OR (task_id = '' AND idx = 0))
)
"""
class CheckpointIntegrityError(RuntimeError):
    """Storage, anchor or migration state could not be authenticated."""


def _encode(value: Any) -> bytes:
    return json.dumps(value, ensure_ascii=True, separators=(",", ":")).encode("ascii")


def _binding(thread: str, key: tuple) -> bytes:
    return _encode(["paca-checkpoint-row-v1", thread, *key])


class RecordIndex(dict):
    """Header/digest snapshot. Fetch and authenticate only requested payloads."""

    def __init__(self, conn, scope: str, records):
        super().__init__(records)
        self.conn = conn
        self.scope = scope
        self.cache = {}
        self.total_bytes = sum(record[1] for record in records.values())
        self.by_checkpoint = {}
        for key in records:
            self.by_checkpoint.setdefault(key[:2], set()).add(key)

    def _accept(self, key, tag, blob):
        blob = bytes(blob)
        if self.get(key) != (tag, len(blob), hashlib.sha256(blob).digest()):
            raise CheckpointIntegrityError("checkpoint_payload_manifest_mismatch")
        self.cache[key] = (tag, blob)

    def payload(self, key):
        if key not in self.cache:
            row = self.conn.execute(
                f"""SELECT envelope_type,ciphertext FROM {_RECORDS}
                    WHERE thread_id=%s AND namespace=%s AND checkpoint_id=%s
                    AND kind=%s AND task_id=%s AND idx=%s""",
                (self.scope, *key),
            ).fetchone()
            if row is None:
                raise CheckpointIntegrityError("checkpoint_payload_missing")
            self._accept(key, *row)
        return self.cache[key]

    def prefetch_checkpoint(self, ns, cid):
        rows = self.conn.execute(
            f"""SELECT namespace,checkpoint_id,kind,task_id,idx,envelope_type,ciphertext
                FROM {_RECORDS} WHERE thread_id=%s AND namespace=%s AND checkpoint_id=%s""",
            (self.scope, ns, cid),
        )
        for row in rows:
            self._accept(tuple(row[:5]), row[5], row[6])

    def cache_write(self, key, payload):
        tag, blob = payload
        prior = self.get(key)
        size = self.total_bytes - (prior[1] if prior else 0) + len(blob)
        if size > MAX_BYTES or (prior is None and len(self) >= MAX_RECORDS):
            raise CheckpointIntegrityError("checkpoint_retention_budget_exceeded")
        self.total_bytes = size
        self.by_checkpoint.setdefault(key[:2], set()).add(key)
        self[key] = (tag, len(blob), hashlib.sha256(blob).digest())
        self.cache[key] = payload


def _manifest(rows: RecordIndex) -> str:
    # Preserve the v1 manifest byte format: hash actual ciphertext in PostgreSQL,
    # then authenticate each fetched payload against its verified digest.
    digest = hashlib.sha256(b"PACA++/checkpoint-manifest/v1")
    for key, (tag, length, blob_digest) in sorted(rows.items()):
        header = _encode([*key, tag, length])
        digest.update(len(header).to_bytes(8, "big"))
        digest.update(header)
        digest.update(blob_digest)
    return digest.hexdigest()


def _coordinates(config: dict) -> tuple[str, str, str | None]:
    cfg = config["configurable"]
    thread, ns, cid = cfg["thread_id"], cfg.get("checkpoint_ns", ""), cfg.get("checkpoint_id")
    if (type(thread) is not str or not thread or len(thread) > 256
            or type(ns) is not str or len(ns) > 512
            or (cid is not None and (type(cid) is not str or not cid or len(cid) > 256))):
        raise CheckpointIntegrityError("checkpoint_coordinates_invalid")
    return thread, ns, cid


def _checkpoint_coordinates(config: dict) -> tuple[str, str, str | None]:
    thread, ns, cid = _coordinates(config)
    if not re.fullmatch(r"paca-lg-[0-9a-f]{64}", thread):
        raise CheckpointIntegrityError("checkpoint_storage_scope_invalid")
    return thread, ns, cid


def _config(thread: str, ns: str, cid: str) -> dict:
    return {"configurable": {"thread_id": thread, "checkpoint_ns": ns, "checkpoint_id": cid}}


class SecurePostgresSaver(BaseCheckpointSaver[str]):
    """Public saver contract for the PACA graph; full records encrypted per row.

    A bounded manifest is verified under the independent anchor lock.
    A durable intent precedes state writes; any ambiguous outcome is fenced.
    """

    def __init__(self, state_url: str, anchor: HostAnchor | DistributedAnchor, serializer: PACACheckpointSerializer,
                 *, data_ha: DataPlaneHA | None = None):
        if not state_url or type(anchor) not in (HostAnchor, DistributedAnchor):
            raise ValueError("checkpoint_independent_host_anchor_required")
        if type(serializer) is not PACACheckpointSerializer:
            raise ValueError("checkpoint_encrypted_serializer_required")
        super().__init__(serde=serializer)
        self._state_url = state_url
        self._anchor = anchor
        self._data_ha = data_ha
        self._pool = None
        automatic = type(anchor) is DistributedAnchor and anchor.automatic_failover
        if (data_ha is not None and type(data_ha) is not DataPlaneHA) or automatic != (data_ha is not None):
            raise ValueError("checkpoint_data_ha_profile_mismatch")
        if data_ha is not None:
            if data_ha.cluster_id != anchor.state_cluster_id:
                raise ValueError("checkpoint_data_ha_cluster_mismatch")
            self._pool = data_ha.pool(state_url, "state")
            self._pool.open()
        elif type(anchor) is DistributedAnchor:
            require_tls_dsn(state_url)
            self._pool = ConnectionPool(state_url, min_size=0, max_size=8, max_waiting=32,
                                        timeout=5, max_idle=60, open=False,
                                        kwargs={"connect_timeout": 5, "target_session_attrs": "read-write",
                                                "gssencmode": "disable"})
            self._pool.open()

    @contextmanager
    def _state_connection(self, *, readonly: bool = False):
        if self._data_ha is not None:
            with self._data_ha.transaction(self._pool, "state", serializable=True, readonly=readonly) as state:
                yield state
        elif self._pool is not None:
            with self._pool.connection() as state:
                yield state
        else:
            with psycopg.connect(self._state_url, connect_timeout=5) as state:
                yield state

    @staticmethod
    def setup(state_owner_url: str) -> None:
        """Invoke only with schema-owner credentials; never initializes anchor."""
        with psycopg.connect(state_owner_url) as conn:
            conn.execute(STATE_DDL)

    @staticmethod
    def _read_rows(conn, thread: str) -> RecordIndex:
        count, size = conn.execute(
            f"SELECT count(*), coalesce(sum(octet_length(ciphertext)), 0) FROM {_RECORDS} WHERE thread_id = %s",
            (thread,),
        ).fetchone()
        if count > MAX_RECORDS or size > MAX_BYTES:
            raise CheckpointIntegrityError("checkpoint_retention_budget_exceeded")
        rows = conn.execute(
            f"""SELECT namespace, checkpoint_id, kind, task_id, idx, envelope_type,
                       octet_length(ciphertext), pg_catalog.sha256(ciphertext)
                FROM {_RECORDS} WHERE thread_id = %s""", (thread,),
        ).fetchall()
        return RecordIndex(conn, thread, {tuple(row[:5]): (row[5], row[6], bytes(row[7])) for row in rows})

    @contextmanager
    def _verified(self, thread: str, *, mutate: bool = False, importing: bool = False,
                  precondition=None, incremental=False, expected_generation=None, expected_manifest=None):
        with self._anchor.session(thread) as anchor:
            anchor.create(thread, _EMPTY)
            generation, expected, migration_state, in_flight, _proposed = anchor.read(thread)
            if in_flight:
                raise CheckpointIntegrityError("checkpoint_commit_reconciliation_required")
            if ((expected_generation is not None and generation != expected_generation)
                    or (expected_manifest is not None and expected != expected_manifest)):
                raise CheckpointIntegrityError("checkpoint_retention_plan_stale")
            if migration_state == "pending" and not importing:
                raise CheckpointIntegrityError("checkpoint_legacy_migration_required")
            if importing and migration_state != "pending":
                raise CheckpointIntegrityError("checkpoint_import_not_reserved")
            if anchor.automatic_failover and not mutate and not anchor.confirm(thread):
                raise CheckpointIntegrityError("checkpoint_witness_read_barrier_failed")
            with self._state_connection() as state:
                if self._data_ha is None:
                    state.execute("SET TRANSACTION ISOLATION LEVEL SERIALIZABLE")
                    state.execute("SET LOCAL statement_timeout = '15s'")
                    self._anchor.check_state(state)
                if incremental and mutate:
                    # The typed write path accounts for every changed row. Hold
                    # the table lock against trigger/rule DDL and reject schema
                    # side effects before relying on individual RETURNING rows.
                    state.execute(f"LOCK TABLE {_RECORDS} IN ROW EXCLUSIVE MODE")
                    safe = state.execute(
                        """SELECT EXISTS(SELECT 1 FROM pg_catalog.pg_class
                                   WHERE oid='public.paca_checkpoint_records'::regclass AND relkind='r')
                               AND NOT EXISTS(SELECT 1 FROM pg_catalog.pg_inherits
                                   WHERE inhparent='public.paca_checkpoint_records'::regclass
                                      OR inhrelid='public.paca_checkpoint_records'::regclass)
                               AND NOT EXISTS(SELECT 1 FROM pg_catalog.pg_trigger
                                   WHERE tgrelid='public.paca_checkpoint_records'::regclass AND NOT tgisinternal)
                               AND NOT EXISTS(SELECT 1 FROM pg_catalog.pg_rewrite
                                   WHERE ev_class='public.paca_checkpoint_records'::regclass)"""
                    ).fetchone()
                    if safe != (True,):
                        raise CheckpointIntegrityError("checkpoint_incremental_schema_unsafe")
                previous = self._read_rows(state, thread)
                if _manifest(previous) != expected:
                    raise CheckpointIntegrityError("checkpoint_anchor_mismatch")
                if precondition is not None:
                    precondition(previous)
                if mutate:
                    if self._data_ha is None:
                        state.execute("SET LOCAL synchronous_commit = 'on'")
                    # Durably fence before touching PostgreSQL. A crash or
                    # ambiguous outcome leaves the intent even if PostgreSQL
                    # itself is rolled back to the previous state.
                    if not anchor.intent(thread):
                        raise CheckpointIntegrityError("checkpoint_anchor_intent_conflict")
                    anchor.commit()
                yield state, previous, generation
                if mutate:
                    updated = _manifest(previous if incremental else self._read_rows(state, thread))
                    # Persist the proposed digest before the state commit.
                    # This permits a narrowly proven offline completion, not
                    # acceptance of an arbitrary post-crash snapshot.
                    anchor.begin()
                    if not anchor.propose(thread, updated):
                        raise CheckpointIntegrityError("checkpoint_anchor_proposal_conflict")
                    anchor.commit()
                    # Do not commit state if the witness session or primary changed.
                    anchor.verify()
            if mutate:
                # PostgreSQL has committed; only then advance the reference.
                anchor.begin()
                if not anchor.finalize(thread, generation, expected, updated,
                                       "imported" if importing else migration_state):
                    raise CheckpointIntegrityError("checkpoint_anchor_compare_and_swap_failed")

    def _write(self, conn, thread: str, key: tuple, value: Any, *, overwrite: bool,
               rows: RecordIndex | None = None) -> tuple[str, bytes]:
        tag, blob = self.serde.seal(value, _binding(thread, key))
        if len(blob) > MAX_BYTES:
            raise CheckpointIntegrityError("checkpoint_record_too_large")
        conflict = ("DO UPDATE SET envelope_type = EXCLUDED.envelope_type, "
                    "ciphertext = EXCLUDED.ciphertext") if overwrite else "DO NOTHING"
        returned = conn.execute(
            f"""INSERT INTO {_RECORDS}
                (thread_id, namespace, checkpoint_id, kind, task_id, idx, envelope_type, ciphertext)
                VALUES (%s,%s,%s,%s,%s,%s,%s,%s)
                ON CONFLICT (thread_id,namespace,checkpoint_id,kind,task_id,idx) {conflict}
                RETURNING envelope_type, octet_length(ciphertext), pg_catalog.sha256(ciphertext)""",
            (thread, *key, tag, blob),
        ).fetchone()
        if rows is not None:
            if returned is None:
                if overwrite or key not in rows:
                    raise CheckpointIntegrityError("checkpoint_unverified_conflict")
                return rows.payload(key)
            if (returned[0], returned[1], bytes(returned[2])) != (tag, len(blob), hashlib.sha256(blob).digest()):
                raise CheckpointIntegrityError("checkpoint_mutation_readback_mismatch")
            rows.cache_write(key, (tag, blob))
        return tag, blob

    def _decode(self, thread: str, key: tuple, rows: dict) -> Any:
        return self.serde.open(rows.payload(key), _binding(thread, key))

    def _tuple(self, thread: str, ns: str, cid: str, rows: dict) -> CheckpointTuple:
        key = (ns, cid, "checkpoint", "", 0)
        rows.prefetch_checkpoint(ns, cid)
        checkpoint, metadata, parent = self._decode(thread, key, rows)
        if checkpoint["id"] != cid:
            raise CheckpointIntegrityError("checkpoint_row_identity_mismatch")
        pending = []
        for wk in rows.by_checkpoint.get((ns, cid), ()):
            if wk[2] == "write":
                channel, value, path = self._decode(thread, wk, rows)
                pending.append((wk[3], channel, value, path, wk[4]))
        pending.sort(key=lambda row: writes_sort_key(row[3], row[0], row[4]))
        return CheckpointTuple(
            _config(thread, ns, cid), checkpoint, metadata,
            _config(thread, ns, parent) if parent is not None else None,
            [(row[0], row[1], row[2]) for row in pending],
        )

    def get_tuple(self, config):
        thread, ns, cid = _checkpoint_coordinates(config)
        with self._verified(thread) as (_, rows, _generation):
            ids = [key[1] for key in rows if key[0] == ns and key[2] == "checkpoint"]
            if cid is None:
                cid = max(ids, default=None)
            return self._tuple(thread, ns, cid, rows) if cid in ids else None

    def list(self, config, *, filter=None, before=None, limit=None) -> Iterator[CheckpointTuple]:
        if config is None:
            raise CheckpointIntegrityError("checkpoint_scoped_list_required")
        thread, ns, cid = _checkpoint_coordinates(config)
        before_id = None
        if before is not None:
            before_thread, before_ns, before_id = _checkpoint_coordinates(before)
            if (thread, ns) != (before_thread, before_ns):
                raise CheckpointIntegrityError("checkpoint_history_scope_mismatch")
        if limit is not None and (type(limit) is not int or not 0 <= limit <= MAX_RECORDS):
            raise ValueError("checkpoint_history_limit_invalid")
        results = []
        with self._verified(thread) as (_, rows, _generation):
            ids = sorted((k[1] for k in rows if k[0] == ns and k[2] == "checkpoint"
                          and (cid is None or k[1] == cid)
                          and (before_id is None or k[1] < before_id)), reverse=True)
            for checkpoint_id in ids:
                if limit is not None and len(results) >= limit:
                    break
                item = self._tuple(thread, ns, checkpoint_id, rows)
                if not filter or all(item.metadata.get(k) == v for k, v in filter.items()):
                    results.append(item)
        yield from results

    def put(self, config, checkpoint, metadata, new_versions):
        thread, ns, parent = _checkpoint_coordinates(config)
        cid = checkpoint["id"]
        _coordinates(_config(thread, ns, cid))
        data = (checkpoint, get_checkpoint_metadata(config, metadata), parent)

        def verify_head(rows):
            head = max((key[1] for key in rows if key[0] == ns and key[2] == "checkpoint"),
                       default=None)
            if cid == head:
                prior = self._decode(thread, (ns, cid, "checkpoint", "", 0), rows)
                if prior[2] != parent:
                    raise CheckpointIntegrityError("checkpoint_stale_parent")
            elif parent != head or (head is not None and cid <= head):
                raise CheckpointIntegrityError("checkpoint_stale_parent")

        with self._verified(thread, mutate=True, precondition=verify_head, incremental=True) as (conn, rows, _generation):
            self._write(conn, thread, (ns, cid, "checkpoint", "", 0), data, overwrite=True, rows=rows)
        return _config(thread, ns, cid)

    def put_writes(self, config, writes: Sequence[tuple[str, Any]], task_id: str, task_path: str = ""):
        thread, ns, cid = _checkpoint_coordinates(config)
        if cid is None or not task_id:
            raise CheckpointIntegrityError("checkpoint_write_coordinates_invalid")
        overwrite = all(channel in WRITES_IDX_MAP for channel, _ in writes)
        def verify_retained_floor(rows):
            floor = min((key[1] for key in rows if key[0] == ns and key[2] == "checkpoint"), default=None)
            if floor is not None and cid < floor:
                raise CheckpointIntegrityError("checkpoint_write_below_retained_history")

        with self._verified(thread, mutate=True, precondition=verify_retained_floor,
                            incremental=True) as (conn, rows, _generation):
            for index, (channel, value) in enumerate(writes):
                key = (ns, cid, "write", task_id, WRITES_IDX_MAP.get(channel, index))
                self._write(conn, thread, key, (channel, value, task_path), overwrite=overwrite, rows=rows)

    def get_next_version(self, current, channel):
        # Compatible with prior PostgreSQL string channel versions.
        current_v = int(str(current).split(".")[0]) if current is not None else 0
        return f"{current_v + 1:032}.{secrets.token_hex(8)}"

    async def aget_tuple(self, config):
        return await asyncio.to_thread(self.get_tuple, config)

    async def alist(self, config, *, filter=None, before=None, limit=None):
        items = await asyncio.to_thread(
            lambda: list(self.list(config, filter=filter, before=before, limit=limit))
        )
        for item in items:
            yield item

    async def aput(self, config, checkpoint, metadata, new_versions):
        return await asyncio.to_thread(self.put, config, checkpoint, metadata, new_versions)

    async def aput_writes(self, config, writes, task_id, task_path=""):
        await asyncio.to_thread(self.put_writes, config, writes, task_id, task_path)

    def __enter__(self):
        return self

    def close(self):
        if self._pool is not None:
            self._pool.close()

    def __exit__(self, *_exc):
        self.close()
        return False

    def delete_thread(self, thread_id):
        raise CheckpointIntegrityError("checkpoint_retention_requires_controlled_migration")

    def _retention_selection(self, thread, rows, keep):
        if type(keep) is not int or not 2 <= keep <= MAX_RECORDS:
            raise CheckpointIntegrityError("checkpoint_retention_keep_invalid")
        # Only a simple, linear root graph is eligible. Subgraph metadata and
        # orphan writes need framework-aware migration, not blind deletion.
        if any(key[0] != "" for key in rows):
            raise CheckpointIntegrityError("checkpoint_retention_subgraph_not_supported")
        ids = sorted(key[1] for key in rows if key[2] == "checkpoint")
        id_set = set(ids)
        if not ids or len(id_set) != len(ids) or any(key[1] not in id_set for key in rows):
            raise CheckpointIntegrityError("checkpoint_retention_orphan_or_empty_history")
        previous = None
        for cid in ids:
            checkpoint, metadata, parent = self._decode(thread, ("", cid, "checkpoint", "", 0), rows)
            if (checkpoint.get("id") != cid or parent != previous or
                    not isinstance(metadata, dict) or metadata.get("parents")):
                raise CheckpointIntegrityError("checkpoint_retention_non_linear_history")
            previous = cid
        removed = ids[:-keep]
        return removed, ids[len(removed)]

    def retention_plan(self, thread, keep):
        _checkpoint_coordinates({"configurable": {"thread_id": thread}})
        with self._verified(thread) as (_, rows, generation):
            removed, first = self._retention_selection(thread, rows, keep)
            removed_set = set(removed)
            return {"scope": thread, "keep": keep, "generation": generation,
                    "manifest": _manifest(rows), "remove_checkpoints": len(removed),
                    "remove_records": sum(key[1] in removed_set for key in rows),
                    "retained_boundary": first}

    def prune_reviewed_history(self, plan):
        """Offline maintenance only; never reset freshness or touch the effect ledger."""
        if (type(plan) is not dict or set(plan) !=
                {"scope", "keep", "generation", "manifest", "remove_checkpoints",
                 "remove_records", "retained_boundary"}):
            raise CheckpointIntegrityError("checkpoint_retention_plan_invalid")
        thread = plan["scope"]
        _checkpoint_coordinates({"configurable": {"thread_id": thread}})
        if (type(plan["generation"]) is not int or plan["generation"] < 0
                or not isinstance(plan["manifest"], str) or not re.fullmatch(r"[0-9a-f]{64}", plan["manifest"])
                or type(plan["remove_checkpoints"]) is not int or plan["remove_checkpoints"] <= 0
                or type(plan["remove_records"]) is not int or plan["remove_records"] <= 0):
            raise CheckpointIntegrityError("checkpoint_retention_plan_invalid")
        removed = []
        boundary = None

        def check(rows):
            nonlocal removed, boundary
            removed, boundary = self._retention_selection(thread, rows, plan["keep"])
            removed_set = set(removed)
            if (len(removed) != plan["remove_checkpoints"] or
                    sum(key[1] in removed_set for key in rows) != plan["remove_records"]
                    or boundary != plan["retained_boundary"]):
                raise CheckpointIntegrityError("checkpoint_retention_plan_stale")

        # Keep the full post-mutation database read here. Pruning uses only
        # the separately granted maintenance function, not runtime DELETE.
        with self._verified(thread, mutate=True, precondition=check,
                            expected_generation=plan["generation"], expected_manifest=plan["manifest"]) as (conn, rows, _):
            key = ("", boundary, "checkpoint", "", 0)
            checkpoint, metadata, _parent = self._decode(thread, key, rows)
            self._write(conn, thread, key, (checkpoint, metadata, None), overwrite=True, rows=rows)
            deleted = conn.execute(
                "SELECT public.paca_prune_checkpoint_groups(%s,%s)", (thread, removed),
            ).fetchone()
            if deleted != (plan["remove_records"],):
                raise CheckpointIntegrityError("checkpoint_retention_delete_count_mismatch")
            removed_set = set(removed)
            expected_rows = {key: value for key, value in rows.items() if key[1] not in removed_set}
            if self._read_rows(conn, thread) != expected_rows:
                raise CheckpointIntegrityError("checkpoint_retention_postcondition_failed")

    def reconcile_committed(self, scope: str) -> None:
        """Offline only: finalize a *pre-recorded* proposed state, never rebaseline."""
        _coordinates({"configurable": {"thread_id": scope}})
        with self._anchor.session(scope) as anchor:
            row = anchor.read(scope)
            if row is None:
                raise CheckpointIntegrityError("checkpoint_recovery_anchor_missing")
            generation, expected, migration, in_flight, proposed = row
            if not in_flight or not proposed or proposed == expected:
                raise CheckpointIntegrityError("checkpoint_recovery_not_provable")
            with self._state_connection(readonly=True) as state:
                if self._data_ha is None:
                    state.execute("SET TRANSACTION ISOLATION LEVEL SERIALIZABLE READ ONLY")
                    state.execute("SET LOCAL statement_timeout = '15s'")
                    self._anchor.check_state(state)
                if _manifest(self._read_rows(state, scope)) != proposed:
                    raise CheckpointIntegrityError("checkpoint_recovery_proposed_digest_mismatch")
            if not anchor.finalize(scope, generation, expected, proposed,
                                   "imported" if migration == "pending" else migration):
                raise CheckpointIntegrityError("checkpoint_anchor_compare_and_swap_failed")

    def reserve_legacy_threads(self, threads: Sequence[str]) -> None:
        """Offline inventory fence; no import begins until all scopes are reserved."""
        for thread in sorted(set(threads)):
            _coordinates({"configurable": {"thread_id": thread}})
            with self._anchor.session(thread) as anchor:
                anchor.create(thread, _EMPTY, pending=True)
                generation, digest, status, in_flight, proposed = anchor.read(thread)
                if in_flight or proposed is not None:
                    raise CheckpointIntegrityError("checkpoint_commit_reconciliation_required")
                if status == "fresh":
                    if generation != 0 or digest != _EMPTY:
                        raise CheckpointIntegrityError("checkpoint_legacy_conflicts_with_fresh_history")
                    anchor.reserve(thread)

    def import_thread(self, thread: str, records: dict[tuple, Any]) -> None:
        """One offline atomic import; refuse existing data and previous anchors."""
        _coordinates({"configurable": {"thread_id": thread}})
        if not records or len(records) > MAX_RECORDS:
            raise CheckpointIntegrityError("checkpoint_import_records_invalid")
        with self._verified(thread, mutate=True, importing=True) as (conn, previous, generation):
            if previous or generation != 0:
                raise CheckpointIntegrityError("checkpoint_import_target_not_empty")
            for key, value in sorted(records.items()):
                self._write(conn, thread, key, value, overwrite=False)
