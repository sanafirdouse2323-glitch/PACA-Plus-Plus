"""Principal-bound, encrypted exact-key LangGraph store.

Reuses the checkpoint record table and independent anchor; no plaintext
index, additional database table, vector service, or unauthenticated fallback.
"""
from __future__ import annotations

import asyncio
import hashlib
import json
from collections.abc import Iterable
from itertools import islice
from datetime import datetime, timezone
from typing import Any

from .secure_checkpoint import CheckpointIntegrityError, SecurePostgresSaver, _encode

from langgraph.store.base import BaseStore, GetOp, Item, PutOp

MAX_BATCH = 128
MAX_ITEM_BYTES = 128_000


def _identity(value: str) -> str:
    if type(value) is not str or not value.strip() or len(value) > 512 or "\x00" in value:
        raise ValueError("framework_store_scope_invalid")
    return value


class SecureFrameworkStore(BaseStore):
    """Exact-key memory for one verified tenant/principal; no semantic index."""

    def __init__(self, saver: SecurePostgresSaver, tenant_id: str, principal_id: str):
        if type(saver) is not SecurePostgresSaver:
            raise ValueError("framework_store_secure_saver_required")
        self.saver = saver
        self.scope = (_identity(tenant_id), _identity(principal_id))
        # Anchor identity salts the opaque persistent namespace and survives key
        # rotation. No plaintext tenant, namespace or logical key enters SQL.
        self.storage_scope = "paca-store-" + self._hash(["principal", *self.scope])

    def _hash(self, value: Any) -> str:
        return hashlib.sha256(_encode([self.saver._anchor.anchor_id, "paca-store-v1", value])).hexdigest()

    def _key(self, namespace: tuple[str, ...], key: str) -> tuple:
        if (not isinstance(namespace, tuple) or not 1 <= len(namespace) <= 16 or
                any(type(part) is not str or not part or len(part) > 256 or "\x00" in part
                    for part in namespace) or type(key) is not str or not key
                or len(key) > 256 or "\x00" in key):
            raise ValueError("framework_store_coordinates_invalid")
        return (self._hash(["namespace", self.storage_scope, namespace]),
                self._hash(["key", self.storage_scope, namespace, key]),
                "checkpoint", "", 0)

    @staticmethod
    def _value(value):
        if value is None:
            return None
        if type(value) is not dict or any(type(key) is not str for key in value):
            raise ValueError("framework_store_json_object_required")
        remaining_nodes = 10_000
        def validate(item, depth=0):
            nonlocal remaining_nodes
            remaining_nodes -= 1
            if remaining_nodes < 0 or depth > 32:
                raise ValueError("framework_store_json_complexity_exceeded")
            if type(item) is dict:
                if any(type(key) is not str for key in item):
                    raise ValueError("framework_store_json_object_key_invalid")
                for child in item.values():
                    validate(child, depth + 1)
            elif type(item) is list:
                for child in item:
                    validate(child, depth + 1)
            elif type(item) not in (str, int, float, bool, type(None)):
                raise ValueError("framework_store_json_type_invalid")
        try:
            validate(value)
            remaining = MAX_ITEM_BYTES
            chunks = []
            for chunk in json.JSONEncoder(ensure_ascii=True, allow_nan=False,
                                          separators=(",", ":")).iterencode(value):
                remaining -= len(chunk)
                if remaining < 0:
                    raise ValueError("framework_store_item_too_large")
                chunks.append(chunk)
            return json.loads("".join(chunks))
        except (TypeError, ValueError, OverflowError, RecursionError):
            raise ValueError("framework_store_json_invalid_or_too_large") from None

    def _decode_item(self, op, key, rows):
        if key not in rows:
            return None
        record = self.saver._decode(self.storage_scope, key, rows)
        namespace, logical_key, value, created, updated = record
        if tuple(namespace) != op.namespace or logical_key != op.key:
            raise CheckpointIntegrityError("framework_store_record_identity_mismatch")
        return Item(namespace=op.namespace, key=op.key, value=value,
                    created_at=created, updated_at=updated) if value is not None else None

    def batch(self, ops: Iterable):
        # Cap before reading the database. Unsupported operations never leave a
        # partial batch or a durable write intent.
        ops = list(islice(ops, MAX_BATCH + 1))
        if len(ops) > MAX_BATCH:
            raise ValueError("framework_store_batch_too_large")
        prepared = []
        for op in ops:
            if type(op) not in (GetOp, PutOp):
                raise ValueError("framework_store_exact_key_only")
            key = self._key(op.namespace, op.key)
            if type(op) is PutOp:
                if op.ttl is not None or op.index not in (None, False):
                    raise ValueError("framework_store_index_or_ttl_unsupported")
                value = self._value(op.value)
            else:
                value = None
            prepared.append((op, key, value))
        if not prepared:
            return []
        mutate = any(type(op) is PutOp for op, _, _ in prepared)
        results = []
        with self.saver._verified(self.storage_scope, mutate=mutate, incremental=mutate) as (conn, rows, _generation):
            for op, key, value in prepared:
                previous = self._decode_item(op, key, rows)
                if type(op) is GetOp:
                    results.append(previous)
                    continue
                now = datetime.now(timezone.utc).isoformat()
                created = previous.created_at.isoformat() if previous else now
                # Deletes are encrypted tombstones, not untracked removals.
                self.saver._write(
                    conn, self.storage_scope, key,
                    (op.namespace, op.key, value, created, now), overwrite=True, rows=rows,
                )
                results.append(None)
        return results

    async def abatch(self, ops: Iterable):
        return await asyncio.to_thread(self.batch, ops)

    def __enter__(self):
        return self

    def __exit__(self, *_exc):
        return False
