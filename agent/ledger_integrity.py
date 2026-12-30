"""Independent freshness digests for operation-journal rows.

Only fixed SQL is used. The witness stores a digest, not the receipt or permit.
The PostgreSQL engine and independently administered witness are trusted;
tampered/restored ledger contents are not. All normal writers must use the
anchored ledger interface.
"""
from __future__ import annotations

import hashlib
import json
import re

EMPTY = hashlib.sha256(b"PACA++/operation-ledger/empty/v1").hexdigest()
MAX_ROWS = 100_000
_HEX = re.compile(r"[0-9a-f]{64}")
# Keep the v1 projection stable across upgrades. PostgreSQL's jsonb text is
# deterministic within the supported database version; validate migration
# evidence before a major PostgreSQL upgrade.
_DIGEST = """
CASE WHEN result_json IS NULL OR octet_length(result_json::text) <= 1048576
THEN encode(pg_catalog.sha256(convert_to(jsonb_build_array(
    'PACA++/operation-ledger/row/v1', thread_hash::text, tool_call_hash::text,
    tool_name, action, request_fingerprint::text, permit_id::text, idempotency_key,
    status, result_json IS NULL, result_json, execution_id, dispatch_started, lease_owner::text,
    extract(epoch FROM lease_expires_at)::text, extract(epoch FROM created_at)::text,
    extract(epoch FROM updated_at)::text
)::text,'UTF8')),'hex') ELSE NULL END
"""


class LedgerIntegrityError(RuntimeError):
    """The ledger or independent freshness reference cannot be trusted."""


def _hash(value):
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _key(key):
    if (not isinstance(key, (tuple, list)) or len(key) != 2 or
            any(not isinstance(x, str) or not _HEX.fullmatch(x) for x in key)):
        raise LedgerIntegrityError("paca_ledger_scope_invalid")
    return key


def scope(database, key):
    _key(key)
    return "paca-ledger-" + _hash(ready_scope(database) + ":" + key[0] + ":" + key[1])


def ready_scope(database):
    if not isinstance(database, str) or not database or len(database) > 63:
        raise LedgerIntegrityError("paca_ledger_database_invalid")
    return "paca-ledger-ready-" + _hash("PACA++/operation-ledger/database/v1:" + database)


def database_name(conn):
    row = conn.execute("SELECT current_database() AS name").fetchone()
    return row["name"]


def row_digest(conn, key):
    _key(key)
    row = conn.execute(
        f"""SELECT {_DIGEST} AS digest FROM paca_langgraph.execution_journal
            WHERE thread_hash=%s AND tool_call_hash=%s FOR UPDATE""", key,
    ).fetchone()
    if row is None:
        return EMPTY
    value = row["digest"]
    if not isinstance(value, str) or not _HEX.fullmatch(value) or value == EMPTY:
        raise LedgerIntegrityError("paca_ledger_record_digest_invalid_or_oversized")
    return value


def inventory(conn, anchor_id):
    """Bounded offline inventory, with no raw receipt/permit/body exposure."""
    database = database_name(conn)
    rows = conn.execute(
        f"""SELECT thread_hash::text AS thread_hash, tool_call_hash::text AS call_hash,
                   {_DIGEST} AS digest, lease_owner IS NOT NULL AS leased
            FROM paca_langgraph.execution_journal
            ORDER BY thread_hash COLLATE "C",tool_call_hash COLLATE "C" LIMIT %s""", (MAX_ROWS + 1,),
    ).fetchall()
    if len(rows) > MAX_ROWS:
        raise LedgerIntegrityError("paca_ledger_inventory_budget_exceeded")
    entries = []
    for row in rows:
        if row["leased"]:
            raise LedgerIntegrityError("paca_ledger_inventory_requires_lease_reconciliation")
        entries.append([row["thread_hash"], row["call_hash"], row["digest"]])
    result = {"version": 1, "anchor_id": anchor_id, "database": database, "records": entries}
    manifest_digest(result)
    return result


def manifest_digest(manifest):
    if (type(manifest) is not dict or set(manifest) != {"version", "anchor_id", "database", "records"}
            or type(manifest["version"]) is not int or manifest["version"] != 1
            or type(manifest["records"]) is not list or len(manifest["records"]) > MAX_ROWS):
        raise LedgerIntegrityError("paca_ledger_manifest_invalid")
    ready_scope(manifest["database"])
    if not isinstance(manifest["anchor_id"], str) or not _HEX.fullmatch(manifest["anchor_id"]):
        raise LedgerIntegrityError("paca_ledger_manifest_anchor_invalid")
    previous = None
    for item in manifest["records"]:
        if type(item) is not list or len(item) != 3:
            raise LedgerIntegrityError("paca_ledger_manifest_invalid")
        key = item[:2]
        _key(key)
        if previous is not None and key <= previous:
            raise LedgerIntegrityError("paca_ledger_manifest_order_invalid")
        if not isinstance(item[2], str) or not _HEX.fullmatch(item[2]) or item[2] == EMPTY:
            raise LedgerIntegrityError("paca_ledger_manifest_digest_invalid")
        previous = key
    return _hash("PACA++/operation-ledger/migration/v1:" +
                 json.dumps(manifest, sort_keys=True, separators=(",", ":"), ensure_ascii=True))
