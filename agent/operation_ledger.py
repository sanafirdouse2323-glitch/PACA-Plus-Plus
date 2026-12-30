"""Transactional operation journal for PACA++-guarded LangGraph tools.

The journal is deliberately separate from LangGraph's checkpointer and BaseStore:
it serializes one protected effect across workers, stores the PACA permit before
execution, and keeps the original idempotency key available after process restart.
"""
from __future__ import annotations

import hashlib
import json
import math
import threading
import time
from contextlib import contextmanager
from dataclasses import dataclass, replace
from typing import Any
from uuid import UUID, uuid4

import psycopg
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb
from psycopg_pool import ConnectionPool, PoolTimeout

from .data_ha import DataHAError, DataPlaneHA


class OperationLedgerError(RuntimeError):
    """The durable operation ledger could not safely record or recover an operation."""


class OperationInProgress(OperationLedgerError):
    """Another worker currently owns the short execution lease for this operation."""


@dataclass(frozen=True)
class OperationRecord:
    tool_name: str
    action: str
    request_fingerprint: str
    permit_id: str
    idempotency_key: str
    status: str
    result: dict[str, Any] | None = None
    execution_id: str | None = None
    dispatch_started: bool = False


@dataclass(frozen=True)
class ExecutionClaim:
    record: OperationRecord
    token: str | None


def _legacy_identity(thread_id: str, tool_call_id: str) -> tuple[str, str]:
    """Return the pre-v2 unscoped key so upgrades can fail closed on old rows."""
    if (
        not isinstance(thread_id, str)
        or not thread_id
        or len(thread_id) > 256
        or "\x00" in thread_id
    ):
        raise OperationLedgerError("langgraph_thread_id_required")
    if (
        not isinstance(tool_call_id, str)
        or not tool_call_id
        or len(tool_call_id) > 128
        or "\x00" in tool_call_id
    ):
        raise OperationLedgerError("langgraph_tool_call_id_required")
    return (
        hashlib.sha256(thread_id.encode("utf-8")).hexdigest(),
        hashlib.sha256(tool_call_id.encode("utf-8")).hexdigest(),
    )


def _identity(
    tenant_id: str, principal_id: str, thread_id: str, tool_call_id: str
) -> tuple[str, str]:
    """Hash verified gateway identity into the journal namespace."""
    for name, value in (("tenant", tenant_id), ("principal", principal_id)):
        if (
            not isinstance(value, str)
            or not value.strip()
            or len(value) > 256
            or "\x00" in value
        ):
            raise OperationLedgerError(f"langgraph_{name}_identity_required")
    if (
        not isinstance(thread_id, str)
        or not thread_id
        or len(thread_id) > 256
        or "\x00" in thread_id
    ):
        raise OperationLedgerError("langgraph_thread_id_required")
    if (
        not isinstance(tool_call_id, str)
        or not tool_call_id
        or len(tool_call_id) > 128
        or "\x00" in tool_call_id
    ):
        raise OperationLedgerError("langgraph_tool_call_id_required")
    scoped_thread = f"paca-langgraph-journal-v2\0{tenant_id}\0{principal_id}\0{thread_id}"
    return (
        hashlib.sha256(scoped_thread.encode("utf-8")).hexdigest(),
        hashlib.sha256(tool_call_id.encode("utf-8")).hexdigest(),
    )


def _validate_record(
    record: OperationRecord,
    *,
    tool_name: str,
    action: str,
    request_fingerprint: str,
    idempotency_key: str,
) -> OperationRecord:
    if (
        record.tool_name != tool_name
        or record.action != action
        or record.request_fingerprint != request_fingerprint
        or record.idempotency_key != idempotency_key
    ):
        raise OperationLedgerError("paca_execution_journal_conflict")
    try:
        canonical_permit = str(UUID(record.permit_id))
    except (ValueError, TypeError, AttributeError) as exc:
        raise OperationLedgerError("paca_execution_journal_has_invalid_permit") from exc
    if canonical_permit != record.permit_id:
        raise OperationLedgerError("paca_execution_journal_has_noncanonical_permit")
    if record.status not in {"authorized", "succeeded", "failed", "unknown"}:
        raise OperationLedgerError("paca_execution_journal_has_invalid_status")
    if not isinstance(record.dispatch_started, bool):
        raise OperationLedgerError("paca_execution_journal_dispatch_state_invalid")
    if record.result is not None:
        try:
            json.dumps(record.result, allow_nan=False, separators=(",", ":"))
        except (TypeError, ValueError) as exc:
            raise OperationLedgerError("paca_execution_journal_result_invalid") from exc
    return record


class InMemoryOperationLedger:
    """Thread-safe test double. Never use this for a multi-process deployment."""

    def __init__(self, *, claim_ttl_seconds: float = 120.0) -> None:
        if (
            isinstance(claim_ttl_seconds, bool)
            or not isinstance(claim_ttl_seconds, (int, float))
            or not math.isfinite(claim_ttl_seconds)
            or claim_ttl_seconds <= 0
        ):
            raise ValueError("claim_ttl_seconds_must_be_positive")
        self.claim_ttl_seconds = float(claim_ttl_seconds)
        self._records: dict[tuple[str, str], OperationRecord] = {}
        self._leases: dict[tuple[str, str], tuple[str, float]] = {}
        self._lock = threading.RLock()

    def get(self, tenant_id: str, principal_id: str, thread_id: str, tool_call_id: str) -> OperationRecord | None:
        key = _identity(tenant_id, principal_id, thread_id, tool_call_id)
        with self._lock:
            return self._records.get(key)

    def save_authorization(
        self,
        *,
        tenant_id: str,
        principal_id: str,
        thread_id: str,
        tool_call_id: str,
        tool_name: str,
        action: str,
        request_fingerprint: str,
        permit_id: str,
        idempotency_key: str,
    ) -> OperationRecord:
        key = _identity(tenant_id, principal_id, thread_id, tool_call_id)
        candidate = OperationRecord(
            tool_name, action, request_fingerprint, permit_id, idempotency_key, "authorized"
        )
        _validate_record(
            candidate,
            tool_name=tool_name,
            action=action,
            request_fingerprint=request_fingerprint,
            idempotency_key=idempotency_key,
        )
        with self._lock:
            existing = self._records.get(key)
            if existing is None:
                self._records[key] = candidate
                return candidate
            return _validate_record(
                existing,
                tool_name=tool_name,
                action=action,
                request_fingerprint=request_fingerprint,
                idempotency_key=idempotency_key,
            )

    def refresh_authorization(
        self, *, tenant_id: str, principal_id: str, thread_id: str,
        tool_call_id: str, permit_id: str
    ) -> OperationRecord:
        """Replace a permit only while no protected request has been dispatched."""
        key = _identity(tenant_id, principal_id, thread_id, tool_call_id)
        try:
            canonical_permit = str(UUID(permit_id))
        except (ValueError, TypeError, AttributeError) as exc:
            raise OperationLedgerError("paca_execution_journal_has_invalid_permit") from exc
        if canonical_permit != permit_id:
            raise OperationLedgerError("paca_execution_journal_has_noncanonical_permit")
        with self._lock:
            current = self._records.get(key)
            if current is None:
                raise OperationLedgerError("paca_execution_journal_missing")
            if current.status != "authorized" or current.dispatch_started:
                return current
            lease = self._leases.get(key)
            if lease is not None and lease[1] > time.monotonic():
                return current
            updated = replace(current, permit_id=canonical_permit)
            self._records[key] = updated
            return updated

    def mark_dispatch_started(
        self, *, tenant_id: str, principal_id: str, thread_id: str,
        tool_call_id: str, claim_token: str
    ) -> OperationRecord:
        """Persist the no-more-permit-refresh boundary before sending the request."""
        key = _identity(tenant_id, principal_id, thread_id, tool_call_id)
        with self._lock:
            lease = self._leases.get(key)
            if lease is None or lease[0] != claim_token or lease[1] <= time.monotonic():
                raise OperationLedgerError("paca_execution_journal_lease_lost")
            current = self._records.get(key)
            if current is None or current.status != "authorized":
                raise OperationLedgerError("paca_execution_journal_state_conflict")
            updated = replace(current, dispatch_started=True)
            self._records[key] = updated
            return updated

    def claim_execution(
        self,
        *,
        tenant_id: str,
        principal_id: str,
        thread_id: str,
        tool_call_id: str,
        tool_name: str,
        action: str,
        request_fingerprint: str,
        idempotency_key: str,
    ) -> ExecutionClaim:
        key = _identity(tenant_id, principal_id, thread_id, tool_call_id)
        with self._lock:
            record = self._records.get(key)
            if record is None:
                raise OperationLedgerError("paca_execution_journal_missing")
            record = _validate_record(
                record,
                tool_name=tool_name,
                action=action,
                request_fingerprint=request_fingerprint,
                idempotency_key=idempotency_key,
            )
            if record.status != "authorized":
                return ExecutionClaim(record, None)
            lease = self._leases.get(key)
            now = time.monotonic()
            if lease is not None and lease[1] > now:
                raise OperationInProgress("paca_operation_in_progress")
            token = str(uuid4())
            self._leases[key] = (token, now + self.claim_ttl_seconds)
            return ExecutionClaim(record, token)

    def complete_execution(
        self,
        *,
        tenant_id: str,
        principal_id: str,
        thread_id: str,
        tool_call_id: str,
        claim_token: str,
        status: str,
        result: dict[str, Any],
        execution_id: str | None,
    ) -> OperationRecord:
        if status not in {"succeeded", "failed", "unknown"}:
            raise ValueError("invalid_terminal_operation_status")
        try:
            json.dumps(result, allow_nan=False, separators=(",", ":"))
        except (TypeError, ValueError) as exc:
            raise OperationLedgerError("paca_execution_journal_result_invalid") from exc
        key = _identity(tenant_id, principal_id, thread_id, tool_call_id)
        with self._lock:
            lease = self._leases.get(key)
            if lease is None or lease[0] != claim_token or lease[1] <= time.monotonic():
                raise OperationLedgerError("paca_execution_journal_lease_lost")
            current = self._records.get(key)
            if current is None or current.status != "authorized":
                raise OperationLedgerError("paca_execution_journal_state_conflict")
            updated = replace(
                current, status=status, result=dict(result), execution_id=execution_id
            )
            self._records[key] = updated
            self._leases.pop(key, None)
            return updated

    def release_execution(
        self, *, tenant_id: str, principal_id: str, thread_id: str, tool_call_id: str, claim_token: str
    ) -> None:
        key = _identity(tenant_id, principal_id, thread_id, tool_call_id)
        with self._lock:
            lease = self._leases.get(key)
            if lease is not None and lease[0] == claim_token:
                self._leases.pop(key, None)


class PostgresOperationLedger:
    """PostgreSQL transactional journal for multi-worker agent deployments.

    Apply agent/migrations/0001-operation-ledger.sql with a migration role first.
    Give the runtime role only USAGE on schema paca_langgraph and SELECT/INSERT/
    UPDATE on its execution_journal table. The database should be dedicated to
    LangGraph persistence and must not be the PACA service's signing-key database.
    """

    def __init__(
        self,
        database_url: str | None = None,
        *,
        pool: ConnectionPool | None = None,
        claim_ttl_seconds: float = 120.0,
        data_ha: DataPlaneHA | None = None,
    ) -> None:
        if (database_url is None) == (pool is None):
            raise ValueError("provide_exactly_one_of_database_url_or_pool")
        if (
            isinstance(claim_ttl_seconds, bool)
            or not isinstance(claim_ttl_seconds, (int, float))
            or not math.isfinite(claim_ttl_seconds)
            or claim_ttl_seconds <= 0
        ):
            raise ValueError("claim_ttl_seconds_must_be_positive")
        self.claim_ttl_seconds = float(claim_ttl_seconds)
        self._owns_pool = pool is None
        self.data_ha = data_ha
        if data_ha is not None:
            if type(data_ha) is not DataPlaneHA or pool is not None:
                raise ValueError("paca_ledger_ha_owned_pool_required")
            if not 60 <= self.claim_ttl_seconds <= 600:
                raise ValueError("paca_ledger_ha_claim_ttl_out_of_range")
            self.pool = data_ha.pool(database_url, "ledger", row_factory=dict_row)
            return
        self.pool = pool or ConnectionPool(
            conninfo=database_url,
            min_size=1,
            max_size=8,
            timeout=10,
            max_waiting=32,
            kwargs={"row_factory": dict_row},
            open=False,
        )

    def open(self) -> None:
        self.pool.open(wait=True)

    def close(self) -> None:
        if self._owns_pool:
            self.pool.close()

    @contextmanager
    def _transaction(self):
        if self.data_ha is not None:
            try:
                with self.data_ha.transaction(self.pool, "ledger") as conn:
                    yield conn
            except (DataHAError, psycopg.Error, PoolTimeout) as exc:
                raise OperationLedgerError("paca_ledger_ha_transaction_unconfirmed") from exc
        else:
            with self.pool.connection() as conn, conn.transaction():
                yield conn

    def _confirm_visible(self, conn, thread_hash, call_hash):
        # Existing rows may be visible after a cancelled synchronous commit.
        # Force a new replicated WAL record before returning an unchanged row.
        if self.data_ha is not None:
            changed = conn.execute(
                "UPDATE paca_langgraph.execution_journal SET updated_at=updated_at "
                "WHERE thread_hash=%s AND tool_call_hash=%s", (thread_hash, call_hash),
            ).rowcount
            if changed != 1:
                raise OperationLedgerError("paca_ledger_read_barrier_failed")

    def ping(self) -> None:
        with self._transaction() as conn:
            row = conn.execute(
                "SELECT 1 FROM paca_langgraph.execution_journal LIMIT 1"
            ).fetchone()
            del row

    @staticmethod
    def _reject_legacy_identity(conn: Any, thread_id: str, tool_call_id: str) -> None:
        """Block unsafe replay of journal rows created before identity scoping."""
        legacy_thread_hash, legacy_call_hash = _legacy_identity(thread_id, tool_call_id)
        legacy = conn.execute(
            """
            SELECT 1 FROM paca_langgraph.execution_journal
            WHERE thread_hash = %s AND tool_call_hash = %s
            LIMIT 1
            """,
            (legacy_thread_hash, legacy_call_hash),
        ).fetchone()
        if legacy is not None:
            raise OperationLedgerError(
                "paca_legacy_execution_journal_requires_reconciliation"
            )

    @staticmethod
    def _row(row: dict[str, Any]) -> OperationRecord:
        return OperationRecord(
            tool_name=row["tool_name"],
            action=row["action"],
            request_fingerprint=row["request_fingerprint"].strip(),
            permit_id=str(row["permit_id"]),
            idempotency_key=row["idempotency_key"],
            status=row["status"],
            result=row["result_json"],
            execution_id=row["execution_id"],
            dispatch_started=row["dispatch_started"],
        )

    def get(self, tenant_id: str, principal_id: str, thread_id: str, tool_call_id: str) -> OperationRecord | None:
        thread_hash, call_hash = _identity(tenant_id, principal_id, thread_id, tool_call_id)
        with self._transaction() as conn:
            self._reject_legacy_identity(conn, thread_id, tool_call_id)
            if self.data_ha is not None:
                # A single SQL statement obtains the record and its durability barrier.
                row = conn.execute(
                    """UPDATE paca_langgraph.execution_journal SET updated_at=updated_at
                       WHERE thread_hash=%s AND tool_call_hash=%s
                       RETURNING tool_name,action,request_fingerprint,permit_id,idempotency_key,
                                 status,result_json,execution_id,dispatch_started""",
                    (thread_hash, call_hash),
                ).fetchone()
            else:
                row = conn.execute(
                    """SELECT tool_name,action,request_fingerprint,permit_id,idempotency_key,
                              status,result_json,execution_id,dispatch_started
                       FROM paca_langgraph.execution_journal
                       WHERE thread_hash=%s AND tool_call_hash=%s""",
                    (thread_hash, call_hash),
                ).fetchone()
        return self._row(row) if row else None

    def prepare_authorization(
        self, *, tenant_id: str, principal_id: str, thread_id: str, tool_call_id: str,
        tool_name: str, action: str, request_fingerprint: str, permit_id: str, idempotency_key: str,
    ) -> OperationRecord:
        """One HA transaction replaces get + save/refresh without weakening the fence."""
        thread_hash, call_hash = _identity(tenant_id, principal_id, thread_id, tool_call_id)
        candidate = OperationRecord(tool_name, action, request_fingerprint, permit_id,
                                    idempotency_key, "authorized")
        _validate_record(candidate, tool_name=tool_name, action=action,
                         request_fingerprint=request_fingerprint, idempotency_key=idempotency_key)
        with self._transaction() as conn:
            self._reject_legacy_identity(conn, thread_id, tool_call_id)
            row = conn.execute(
                """INSERT INTO paca_langgraph.execution_journal AS journal
                       (thread_hash,tool_call_hash,tool_name,action,request_fingerprint,
                        permit_id,idempotency_key,status)
                   VALUES (%s,%s,%s,%s,%s,%s,%s,'authorized')
                   ON CONFLICT (thread_hash,tool_call_hash) DO UPDATE SET
                       permit_id=CASE WHEN journal.status='authorized'
                           AND NOT journal.dispatch_started
                           AND (journal.lease_owner IS NULL OR journal.lease_expires_at<=clock_timestamp())
                           THEN EXCLUDED.permit_id ELSE journal.permit_id END,
                       updated_at=CASE WHEN journal.status='authorized'
                           AND NOT journal.dispatch_started AND journal.permit_id<>EXCLUDED.permit_id
                           AND (journal.lease_owner IS NULL OR journal.lease_expires_at<=clock_timestamp())
                           THEN now() ELSE journal.updated_at END
                   WHERE journal.tool_name=EXCLUDED.tool_name AND journal.action=EXCLUDED.action
                       AND journal.request_fingerprint=EXCLUDED.request_fingerprint
                       AND journal.idempotency_key=EXCLUDED.idempotency_key
                   RETURNING tool_name,action,request_fingerprint,permit_id,idempotency_key,
                             status,result_json,execution_id,dispatch_started""",
                (thread_hash, call_hash, tool_name, action, request_fingerprint, UUID(permit_id), idempotency_key),
            ).fetchone()
            if row is None:
                raise OperationLedgerError("paca_execution_journal_conflict")
        return _validate_record(self._row(row), tool_name=tool_name, action=action,
                                request_fingerprint=request_fingerprint, idempotency_key=idempotency_key)

    def save_authorization(
        self,
        *,
        tenant_id: str,
        principal_id: str,
        thread_id: str,
        tool_call_id: str,
        tool_name: str,
        action: str,
        request_fingerprint: str,
        permit_id: str,
        idempotency_key: str,
    ) -> OperationRecord:
        thread_hash, call_hash = _identity(tenant_id, principal_id, thread_id, tool_call_id)
        candidate = OperationRecord(
            tool_name, action, request_fingerprint, permit_id, idempotency_key, "authorized"
        )
        _validate_record(
            candidate,
            tool_name=tool_name,
            action=action,
            request_fingerprint=request_fingerprint,
            idempotency_key=idempotency_key,
        )
        with self._transaction() as conn:
            self._reject_legacy_identity(conn, thread_id, tool_call_id)
            inserted = conn.execute(
                """
                INSERT INTO paca_langgraph.execution_journal
                    (thread_hash, tool_call_hash, tool_name, action,
                     request_fingerprint, permit_id, idempotency_key, status)
                VALUES (%s, %s, %s, %s, %s, %s, %s, 'authorized')
                ON CONFLICT (thread_hash, tool_call_hash) DO NOTHING
                RETURNING tool_name, action, request_fingerprint, permit_id,
                          idempotency_key, status, result_json, execution_id, dispatch_started
                """,
                (
                    thread_hash, call_hash, tool_name, action,
                    request_fingerprint, UUID(permit_id), idempotency_key,
                ),
            ).fetchone()
            row = inserted or conn.execute(
                """
                SELECT tool_name, action, request_fingerprint, permit_id,
                       idempotency_key, status, result_json, execution_id, dispatch_started
                FROM paca_langgraph.execution_journal
                WHERE thread_hash = %s AND tool_call_hash = %s
                FOR UPDATE
                """,
                (thread_hash, call_hash),
            ).fetchone()
            if row is not None and inserted is None:
                self._confirm_visible(conn, thread_hash, call_hash)
        if row is None:
            raise OperationLedgerError("paca_execution_journal_write_missing")
        return _validate_record(
            self._row(row),
            tool_name=tool_name,
            action=action,
            request_fingerprint=request_fingerprint,
            idempotency_key=idempotency_key,
        )

    def refresh_authorization(
        self, *, tenant_id: str, principal_id: str, thread_id: str,
        tool_call_id: str, permit_id: str
    ) -> OperationRecord:
        """Refresh a not-yet-dispatched permit without changing operation identity."""
        thread_hash, call_hash = _identity(tenant_id, principal_id, thread_id, tool_call_id)
        try:
            permit_uuid = UUID(permit_id)
        except (ValueError, TypeError, AttributeError) as exc:
            raise OperationLedgerError("paca_execution_journal_has_invalid_permit") from exc
        if str(permit_uuid) != permit_id:
            raise OperationLedgerError("paca_execution_journal_has_noncanonical_permit")
        with self._transaction() as conn:
            self._reject_legacy_identity(conn, thread_id, tool_call_id)
            row = conn.execute(
                """
                SELECT tool_name, action, request_fingerprint, permit_id,
                       idempotency_key, status, result_json, execution_id,
                       dispatch_started, lease_owner, lease_expires_at
                FROM paca_langgraph.execution_journal
                WHERE thread_hash = %s AND tool_call_hash = %s
                FOR UPDATE
                """,
                (thread_hash, call_hash),
            ).fetchone()
            if row is None:
                raise OperationLedgerError("paca_execution_journal_missing")
            current = _validate_record(
                self._row(row),
                tool_name=row["tool_name"],
                action=row["action"],
                request_fingerprint=row["request_fingerprint"].strip(),
                idempotency_key=row["idempotency_key"],
            )
            if current.status != "authorized" or current.dispatch_started:
                self._confirm_visible(conn, thread_hash, call_hash)
                return current
            updated = conn.execute(
                """
                UPDATE paca_langgraph.execution_journal
                SET permit_id = %s, updated_at = now()
                WHERE thread_hash = %s AND tool_call_hash = %s
                  AND status = 'authorized' AND dispatch_started = FALSE
                  AND (lease_owner IS NULL OR lease_expires_at <= clock_timestamp())
                RETURNING tool_name, action, request_fingerprint, permit_id,
                          idempotency_key, status, result_json, execution_id,
                          dispatch_started
                """,
                (permit_uuid, thread_hash, call_hash),
            ).fetchone()
            if updated is None:
                self._confirm_visible(conn, thread_hash, call_hash)
            return self._row(updated) if updated else current

    def mark_dispatch_started(
        self, *, tenant_id: str, principal_id: str, thread_id: str,
        tool_call_id: str, claim_token: str
    ) -> OperationRecord:
        """Persist the no-more-permit-refresh boundary before sending the request."""
        thread_hash, call_hash = _identity(tenant_id, principal_id, thread_id, tool_call_id)
        with self._transaction() as conn:
            self._reject_legacy_identity(conn, thread_id, tool_call_id)
            row = conn.execute(
                """
                UPDATE paca_langgraph.execution_journal
                SET dispatch_started = TRUE, updated_at = now()
                WHERE thread_hash = %s AND tool_call_hash = %s
                  AND lease_owner = %s AND lease_expires_at > clock_timestamp()
                  AND status = 'authorized'
                RETURNING tool_name, action, request_fingerprint, permit_id,
                          idempotency_key, status, result_json, execution_id,
                          dispatch_started
                """,
                (thread_hash, call_hash, UUID(claim_token)),
            ).fetchone()
        if row is None:
            raise OperationLedgerError("paca_execution_journal_lease_lost")
        return self._row(row)

    def claim_execution(
        self,
        *,
        tenant_id: str,
        principal_id: str,
        thread_id: str,
        tool_call_id: str,
        tool_name: str,
        action: str,
        request_fingerprint: str,
        idempotency_key: str,
        mark_dispatch: bool = False,
    ) -> ExecutionClaim:
        thread_hash, call_hash = _identity(tenant_id, principal_id, thread_id, tool_call_id)
        if type(mark_dispatch) is not bool:
            raise ValueError("paca_ledger_dispatch_option_invalid")
        token = str(uuid4())
        started_at = time.monotonic()
        with self._transaction() as conn:
            self._reject_legacy_identity(conn, thread_id, tool_call_id)
            claimed = conn.execute(
                """
                UPDATE paca_langgraph.execution_journal
                SET lease_owner = %s,
                    lease_expires_at = clock_timestamp() + (%s * interval '1 second'),
                    dispatch_started = dispatch_started OR %s,
                    updated_at = now()
                WHERE thread_hash = %s AND tool_call_hash = %s
                  AND tool_name = %s AND action = %s
                  AND request_fingerprint = %s AND idempotency_key = %s
                  AND status = 'authorized'
                  AND (lease_owner IS NULL OR lease_expires_at <= clock_timestamp())
                RETURNING tool_name, action, request_fingerprint, permit_id,
                          idempotency_key, status, result_json, execution_id, dispatch_started
                """,
                (
                    UUID(token), self.claim_ttl_seconds, mark_dispatch, thread_hash, call_hash,
                    tool_name, action, request_fingerprint, idempotency_key,
                ),
            ).fetchone()
            row = None
            if not claimed:
                row = conn.execute(
                    """
                    SELECT tool_name, action, request_fingerprint, permit_id,
                           idempotency_key, status, result_json, execution_id, dispatch_started,
                           lease_owner, lease_expires_at
                    FROM paca_langgraph.execution_journal
                    WHERE thread_hash = %s AND tool_call_hash = %s
                    FOR UPDATE
                    """,
                    (thread_hash, call_hash),
                ).fetchone()
                if row is not None and row["status"] != "authorized":
                    self._confirm_visible(conn, thread_hash, call_hash)
        if claimed:
            # The SQL lease started after started_at. A conservative monotonic
            # bound prevents dispatch after a long synchronous acknowledgement.
            if mark_dispatch and time.monotonic() - started_at >= self.claim_ttl_seconds - 5:
                raise OperationLedgerError("paca_execution_journal_lease_ack_too_late")
            return ExecutionClaim(self._row(claimed), token)
        if row is None:
            raise OperationLedgerError("paca_execution_journal_missing")
        record = _validate_record(
            self._row(row),
            tool_name=tool_name,
            action=action,
            request_fingerprint=request_fingerprint,
            idempotency_key=idempotency_key,
        )
        if record.status == "authorized" and row["lease_owner"] is not None:
            raise OperationInProgress("paca_operation_in_progress")
        if record.status == "authorized":
            raise OperationLedgerError("paca_execution_journal_claim_failed")
        return ExecutionClaim(record, None)

    def complete_execution(
        self,
        *,
        tenant_id: str,
        principal_id: str,
        thread_id: str,
        tool_call_id: str,
        claim_token: str,
        status: str,
        result: dict[str, Any],
        execution_id: str | None,
    ) -> OperationRecord:
        if status not in {"succeeded", "failed", "unknown"}:
            raise ValueError("invalid_terminal_operation_status")
        try:
            json.dumps(result, allow_nan=False, separators=(",", ":"))
        except (TypeError, ValueError) as exc:
            raise OperationLedgerError("paca_execution_journal_result_invalid") from exc
        thread_hash, call_hash = _identity(tenant_id, principal_id, thread_id, tool_call_id)
        with self._transaction() as conn:
            self._reject_legacy_identity(conn, thread_id, tool_call_id)
            row = conn.execute(
                """
                UPDATE paca_langgraph.execution_journal
                SET status = %s, result_json = %s, execution_id = %s,
                    lease_owner = NULL, lease_expires_at = NULL, updated_at = now()
                WHERE thread_hash = %s AND tool_call_hash = %s
                  AND lease_owner = %s AND lease_expires_at > clock_timestamp()
                  AND status = 'authorized'
                RETURNING tool_name, action, request_fingerprint, permit_id,
                          idempotency_key, status, result_json, execution_id, dispatch_started
                """,
                (
                    status, Jsonb(result), execution_id, thread_hash, call_hash, UUID(claim_token)
                ),
            ).fetchone()
        if row is None:
            raise OperationLedgerError("paca_execution_journal_lease_lost")
        return self._row(row)

    def release_execution(
        self, *, tenant_id: str, principal_id: str, thread_id: str, tool_call_id: str, claim_token: str
    ) -> None:
        thread_hash, call_hash = _identity(tenant_id, principal_id, thread_id, tool_call_id)
        with self._transaction() as conn:
            self._reject_legacy_identity(conn, thread_id, tool_call_id)
            conn.execute(
                """
                UPDATE paca_langgraph.execution_journal
                SET lease_owner = NULL, lease_expires_at = NULL, updated_at = now()
                WHERE thread_hash = %s AND tool_call_hash = %s
                  AND lease_owner = %s AND status = 'authorized'
                """,
                (thread_hash, call_hash, UUID(claim_token)),
            )
