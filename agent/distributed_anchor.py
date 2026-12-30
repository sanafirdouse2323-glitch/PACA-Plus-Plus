"""Multi-host freshness witness using independently controlled PostgreSQL.

The trusted witness is a separate PostgreSQL cluster with synchronous replica
acknowledgement and fenced primary failover. No local fallback or application
consensus protocol. Witness administrators and its freshness remain trusted.
"""
from __future__ import annotations

import argparse
import hashlib
import os
import re
import secrets
from contextlib import contextmanager

import psycopg
from psycopg.conninfo import conninfo_to_dict
from psycopg_pool import ConnectionPool

from .anchor_protocol import AnchorTransaction
from .host_anchor import HostAnchor

_DDL = """
CREATE SCHEMA paca_anchor;
REVOKE ALL ON SCHEMA paca_anchor FROM PUBLIC;
CREATE TABLE paca_anchor.anchor_identity (
    singleton integer PRIMARY KEY CHECK (singleton=1),
    schema_version integer NOT NULL CHECK (schema_version=1),
    anchor_id text NOT NULL,
    state_cluster_id text NOT NULL,
    witness_cluster_id text NOT NULL
);
CREATE TABLE paca_anchor.anchors (
    scope text PRIMARY KEY CHECK (char_length(scope) BETWEEN 1 AND 256),
    generation bigint NOT NULL CHECK (generation>=0),
    digest text NOT NULL CHECK (char_length(digest)=64),
    migration_state text NOT NULL DEFAULT 'fresh'
        CHECK (migration_state IN ('fresh','pending','imported')),
    in_flight integer NOT NULL DEFAULT 0 CHECK (in_flight IN (0,1)),
    proposed_digest text CHECK (proposed_digest IS NULL OR char_length(proposed_digest)=64)
);
"""


class DistributedAnchorError(RuntimeError):
    """The shared freshness witness is not safe or reachable."""


def _cluster_id(value: str) -> str:
    if not isinstance(value, str) or not re.fullmatch(r"[0-9]{1,20}", value):
        raise DistributedAnchorError("checkpoint_cluster_identity_invalid")
    return value


def require_tls_dsn(dsn: str) -> None:
    try:
        options = conninfo_to_dict(dsn)
        if (options.get("sslmode") != "verify-full" or not options.get("host")
                or not options.get("sslrootcert") or options.get("service")
                or options.get("hostaddr")):
            raise ValueError("explicit authenticated TLS required")
    except (ValueError, TypeError, psycopg.Error):
        raise DistributedAnchorError("checkpoint_distributed_tls_dsn_required") from None


def _identity(conn):
    row = conn.execute(
        "SELECT system_identifier::text FROM pg_catalog.pg_control_system()"
    ).fetchone()
    return _cluster_id(row[0])


def _require_tls(conn):
    if conn.execute("SELECT ssl FROM pg_catalog.pg_stat_ssl WHERE pid=pg_backend_pid()").fetchone() != (True,):
        raise DistributedAnchorError("checkpoint_distributed_tls_connection_required")


def _configure(conn):
    _require_tls(conn)
    conn.execute("SET statement_timeout='15s'")
    conn.execute("SET lock_timeout='5s'")
    conn.execute("SET synchronous_commit='remote_apply'")
    row = conn.execute(
        """SELECT pg_is_in_recovery(), current_setting('fsync'),
                  current_setting('full_page_writes'), current_setting('synchronous_standby_names'),
                  current_setting('synchronous_commit')"""
    ).fetchone()
    if row[0] or row[1:3] != ("on", "on") or not row[3].strip() or row[4] != "remote_apply":
        raise DistributedAnchorError("checkpoint_witness_synchronous_primary_required")


def _connect(dsn):
    require_tls_dsn(dsn)
    # Explicit options override ambient libpq defaults. A transaction-pooling
    # proxy is not supported because session locks must remain on one backend.
    return psycopg.connect(dsn, autocommit=True, connect_timeout=5,
                           target_session_attrs="read-write", gssencmode="disable")


class DistributedAnchor:
    def __init__(self, dsn: str, anchor_id: str, state_cluster_id: str, witness_cluster_id: str):
        require_tls_dsn(dsn)
        if not isinstance(anchor_id, str) or not re.fullmatch(r"[0-9a-f]{64}", anchor_id):
            raise DistributedAnchorError("checkpoint_anchor_identity_required")
        self.dsn = dsn
        self.anchor_id = anchor_id
        self.state_cluster_id = _cluster_id(state_cluster_id)
        self.witness_cluster_id = _cluster_id(witness_cluster_id)
        if self.state_cluster_id == self.witness_cluster_id:
            raise DistributedAnchorError("checkpoint_witness_must_be_independent_cluster")
        self._pool = ConnectionPool(dsn, min_size=0, max_size=8, max_waiting=32, timeout=5,
                                    max_idle=60, open=False, kwargs={"autocommit": True,
                                    "connect_timeout": 5, "target_session_attrs": "read-write",
                                    "gssencmode": "disable"})
        self._pool.open()

    def close(self):
        self._pool.close()

    @classmethod
    def from_env(cls):
        return cls(os.environ["PACA_CHECKPOINT_ANCHOR_DATABASE_URL"],
                   os.environ["PACA_CHECKPOINT_ANCHOR_ID"],
                   os.environ["PACA_CHECKPOINT_STATE_CLUSTER_ID"],
                   os.environ["PACA_CHECKPOINT_WITNESS_CLUSTER_ID"])

    def check_state(self, conn):
        _require_tls(conn)
        if conn.execute("SELECT pg_is_in_recovery()").fetchone() != (False,):
            raise DistributedAnchorError("checkpoint_state_primary_required")
        if _identity(conn) != self.state_cluster_id:
            raise DistributedAnchorError("checkpoint_state_cluster_identity_mismatch")

    @contextmanager
    def session(self, scope: str):
        lock = int.from_bytes(hashlib.sha256(
            ("paca-anchor-v1:" + self.anchor_id + ":" + scope).encode()
        ).digest()[:8], "big", signed=True)
        with self._pool.connection() as conn:
            _configure(conn)
            if _identity(conn) != self.witness_cluster_id:
                raise DistributedAnchorError("checkpoint_witness_cluster_identity_mismatch")
            identity = conn.execute(
                "SELECT schema_version,anchor_id,state_cluster_id,witness_cluster_id "
                "FROM paca_anchor.anchor_identity WHERE singleton=1"
            ).fetchone()
            if identity != (1, self.anchor_id, self.state_cluster_id, self.witness_cluster_id):
                raise DistributedAnchorError("checkpoint_anchor_identity_mismatch")
            backend_pid = conn.execute("SELECT pg_backend_pid()").fetchone()[0]
            notices = []

            def notice_handler(diag):
                if diag.severity_nonlocalized in ("WARNING", "ERROR", "FATAL", "PANIC"):
                    notices.append(True)

            def guard():
                if conn.execute("SELECT pg_backend_pid()").fetchone() != (backend_pid,):
                    raise DistributedAnchorError("checkpoint_witness_session_changed")
                # PostgreSQL can warn after a locally committed transaction
                # whose synchronous acknowledgement was interrupted.
                if notices:
                    raise DistributedAnchorError("checkpoint_witness_acknowledgement_ambiguous")
            conn.add_notice_handler(notice_handler)
            try:
                conn.execute("SELECT pg_advisory_lock(%s)", (lock,))
                guard()
                tx = AnchorTransaction(conn, distributed=True, commit_guard=guard)
                tx.begin()
                yield tx
                tx.commit()
            except BaseException:
                # Disconnect rather than attempting to reuse a possibly
                # ambiguous session. Durable intent fences a stale writer.
                conn.close()
                raise
            finally:
                if not conn.closed:
                    conn.remove_notice_handler(notice_handler)
                    try:
                        if conn.execute("SELECT pg_advisory_unlock(%s)", (lock,)).fetchone() != (True,):
                            raise DistributedAnchorError("checkpoint_witness_lock_lost")
                    except BaseException:
                        conn.close()
                        raise

    @staticmethod
    def initialize(owner_dsn: str, state_cluster_id: str, *, local: HostAnchor | None = None):
        """Owner-only bootstrap or offline transfer. Never overwrite a witness."""
        state_cluster_id = _cluster_id(state_cluster_id)
        with _connect(owner_dsn) as conn:
            _configure(conn)
            witness_id = _identity(conn)
            if witness_id == state_cluster_id:
                raise DistributedAnchorError("checkpoint_witness_must_be_independent_cluster")
            database = conn.execute("SELECT current_database()").fetchone()[0]
            if conn.execute("SELECT to_regnamespace('paca_anchor')").fetchone()[0] is not None:
                raise DistributedAnchorError("checkpoint_witness_already_initialized")
            destination = f"{witness_id}:{database}:{state_cluster_id}"
            # This is deliberately irreversible in the running local profile.
            rows = local.export_and_retire(destination) if local is not None else []
            anchor_id = local.anchor_id if local is not None else secrets.token_hex(32)
            notices = []
            def notice_handler(diag):
                if diag.severity_nonlocalized in ("WARNING", "ERROR", "FATAL", "PANIC"):
                    notices.append(True)
            conn.add_notice_handler(notice_handler)
            conn.execute("BEGIN")
            try:
                conn.execute(_DDL)
                conn.execute(
                    "INSERT INTO paca_anchor.anchor_identity VALUES (1,1,%s,%s,%s)",
                    (anchor_id, state_cluster_id, witness_id),
                )
                if rows:
                    with conn.cursor() as cursor:
                        cursor.executemany("INSERT INTO paca_anchor.anchors VALUES (%s,%s,%s,%s,%s,%s)", rows)
                conn.execute("COMMIT")
                if notices:
                    raise DistributedAnchorError("checkpoint_witness_acknowledgement_ambiguous")
            except BaseException:
                conn.close()
                raise
            return anchor_id, witness_id


def anchor_from_env():
    profile = os.environ.get("PACA_CHECKPOINT_ANCHOR_BACKEND", "local")
    if profile == "local":
        if os.environ.get("PACA_CHECKPOINT_ANCHOR_DATABASE_URL"):
            raise DistributedAnchorError("checkpoint_anchor_backend_ambiguous")
        return HostAnchor.from_env()
    if profile == "postgres":
        if os.environ.get("PACA_CHECKPOINT_ANCHOR_FILE"):
            raise DistributedAnchorError("checkpoint_anchor_backend_ambiguous")
        return DistributedAnchor.from_env()
    raise DistributedAnchorError("checkpoint_anchor_backend_invalid")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--state-cluster-id", required=True)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--confirm-new-trust-domain", action="store_true")
    mode.add_argument("--transfer-retire-local", action="store_true")
    args = parser.parse_args()
    anchor_id, witness_id = DistributedAnchor.initialize(
        os.environ["PACA_CHECKPOINT_ANCHOR_OWNER_URL"], args.state_cluster_id,
        local=HostAnchor.from_env() if args.transfer_retire_local else None,
    )
    print(f"PACA_CHECKPOINT_ANCHOR_ID={anchor_id}")
    print(f"PACA_CHECKPOINT_WITNESS_CLUSTER_ID={witness_id}")


if __name__ == "__main__":
    main()
