"""Multi-host freshness witness using independently controlled PostgreSQL.

The trusted witness is a separate PostgreSQL cluster with synchronous replica
acknowledgement and fenced primary failover. No local fallback or application
consensus protocol. Witness administrators and its freshness remain trusted.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import secrets
from contextlib import contextmanager
from pathlib import Path

import psycopg
from psycopg.conninfo import conninfo_to_dict
from psycopg_pool import ConnectionPool

from .anchor_protocol import AnchorTransaction
from .host_anchor import HostAnchor
from .witness_ha import PatroniAuthority, WitnessHAError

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


def _timeline(value: str) -> str:
    # PostgreSQL WAL filenames encode the current timeline in eight hex digits.
    if not isinstance(value, str) or not re.fullmatch(r"[0-9A-F]{8}", value) or value == "00000000":
        raise DistributedAnchorError("checkpoint_witness_timeline_required")
    return value


def _current_timeline(conn):
    row = conn.execute(
        "SELECT left(pg_catalog.pg_walfile_name(pg_catalog.pg_current_wal_insert_lsn()),8)"
    ).fetchone()
    return _timeline(row[0])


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
    def __init__(self, dsn: str, anchor_id: str, state_cluster_id: str, witness_cluster_id: str,
                 witness_timeline: str, *, ha_config_file: str | None = None):
        require_tls_dsn(dsn)
        if not isinstance(anchor_id, str) or not re.fullmatch(r"[0-9a-f]{64}", anchor_id):
            raise DistributedAnchorError("checkpoint_anchor_identity_required")
        self.dsn = dsn
        self.anchor_id = anchor_id
        self.state_cluster_id = _cluster_id(state_cluster_id)
        self.witness_cluster_id = _cluster_id(witness_cluster_id)
        if self.state_cluster_id == self.witness_cluster_id:
            raise DistributedAnchorError("checkpoint_witness_must_be_independent_cluster")
        self.witness_timeline = _timeline(witness_timeline)
        self._ha = (PatroniAuthority(ha_config_file, self.witness_cluster_id, self.witness_timeline)
                    if ha_config_file is not None else None)
        if self._ha is not None:
            options = conninfo_to_dict(dsn)
            if (not options.get("user") or not options.get("dbname") or
                    not os.path.isabs(options.get("sslrootcert", "")) or
                    options.get("options") or options.get("replication")):
                self._ha.close()
                raise DistributedAnchorError("checkpoint_witness_runtime_identity_required")
            self._runtime_identity = (options["user"], options["dbname"])
        self._pool = ConnectionPool(dsn, min_size=0, max_size=8, max_waiting=32, timeout=5,
                                    max_idle=60, open=False, kwargs={"autocommit": True,
                                    "connect_timeout": 5, "target_session_attrs": "read-write",
                                    "gssencmode": "disable"})
        self._pool.open()

    @property
    def automatic_failover(self):
        return self._ha is not None

    def close(self):
        self._pool.close()
        if self._ha is not None:
            self._ha.close()

    @classmethod
    def from_env(cls, *, automatic: bool = False):
        return cls(os.environ["PACA_CHECKPOINT_ANCHOR_DATABASE_URL"],
                   os.environ["PACA_CHECKPOINT_ANCHOR_ID"],
                   os.environ["PACA_CHECKPOINT_STATE_CLUSTER_ID"],
                   os.environ["PACA_CHECKPOINT_WITNESS_CLUSTER_ID"],
                   os.environ["PACA_CHECKPOINT_WITNESS_TIMELINE"],
                   ha_config_file=os.environ["PACA_CHECKPOINT_WITNESS_HA_CONFIG_FILE"] if automatic else None)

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
        for attempt in range(2 if self._ha is not None else 1):
            with self._pool.connection() as conn:
                started = False
                try:
                    with self._session_on_connection(conn, lock) as tx:
                        started = True
                        yield tx
                    return
                except BaseException as exc:
                    # Reject stale pooled connections. Only connection/authority
                    # establishment may be retried, before yielding the lock
                    # or allowing any application write. Never retry an intent.
                    conn.close()
                    if (started or self._ha is None or attempt or not isinstance(
                            exc, (WitnessHAError, DistributedAnchorError, psycopg.OperationalError))):
                        raise
        raise DistributedAnchorError("checkpoint_witness_reconnect_failed")

    @contextmanager
    def _session_on_connection(self, conn, lock):
        _configure(conn)
        if _identity(conn) != self.witness_cluster_id:
            raise DistributedAnchorError("checkpoint_witness_cluster_identity_mismatch")
        timeline = _current_timeline(conn)
        if self._ha is None and timeline != self.witness_timeline:
            raise DistributedAnchorError("checkpoint_witness_timeline_changed")
        epoch = None
        if self._ha is not None:
            role = conn.execute(
                """SELECT current_user::text,session_user::text,current_database(),
                          NOT (rolsuper OR rolcreaterole OR rolcreatedb OR rolreplication OR rolbypassrls),
                          NOT EXISTS (SELECT 1 FROM pg_catalog.pg_auth_members WHERE member=pg_roles.oid),
                          NOT has_database_privilege(current_user,current_database(),'CREATE,TEMP'),
                          NOT has_schema_privilege(current_user,'public','CREATE'),
                          NOT has_schema_privilege(current_user,'paca_anchor','CREATE'),
                          has_table_privilege(current_user,'paca_anchor.anchor_identity','SELECT'),
                          NOT (has_table_privilege(current_user,'paca_anchor.anchor_identity','INSERT,UPDATE,DELETE,TRUNCATE,TRIGGER')
                               OR has_any_column_privilege(current_user,'paca_anchor.anchor_identity','INSERT,UPDATE')),
                          NOT has_table_privilege(current_user,'paca_anchor.anchors','DELETE,TRUNCATE,TRIGGER')
                   FROM pg_catalog.pg_roles WHERE rolname=current_user"""
            ).fetchone()
            expected_role, expected_db = self._runtime_identity
            if role != (expected_role, expected_role, expected_db) + (True,) * 8:
                raise DistributedAnchorError("checkpoint_witness_runtime_privileges_invalid")
            row = conn.execute(
                "SELECT host(inet_server_addr()),inet_server_port(),current_setting('synchronous_standby_names')"
            ).fetchone()
            epoch = self._ha.verify(address=row[0], port=row[1], timeline=timeline, sync_setting=row[2])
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
            # A pooler or lost session must never continue under a new lock.
            # The bigint lock is represented as two unsigned halves in pg_locks.
            row = conn.execute(
                """SELECT pg_backend_pid(), pg_is_in_recovery(),
                          current_setting('synchronous_commit'),
                          current_setting('synchronous_standby_names'),
                          current_setting('fsync'), current_setting('full_page_writes'),
                          left(pg_catalog.pg_walfile_name(pg_catalog.pg_current_wal_insert_lsn()),8),
                          EXISTS (SELECT 1 FROM pg_catalog.pg_locks
                            WHERE locktype='advisory' AND pid=pg_backend_pid()
                            AND classid::bigint=%s AND objid::bigint=%s
                            AND objsubid=1 AND mode='ExclusiveLock' AND granted)
                """, ((lock >> 32) & 0xffffffff, lock & 0xffffffff)
            ).fetchone()
            if row[0] != backend_pid or not row[7]:
                raise DistributedAnchorError("checkpoint_witness_lock_lost")
            if row[1] or row[2] != "remote_apply" or not row[3].strip() or row[4:6] != ("on", "on"):
                raise DistributedAnchorError("checkpoint_witness_synchronous_primary_required")
            if _timeline(row[6]) != timeline:
                raise DistributedAnchorError("checkpoint_witness_timeline_changed")
            # PostgreSQL can warn after a locally committed transaction
            # whose synchronous acknowledgement was interrupted.
            if notices:
                raise DistributedAnchorError("checkpoint_witness_acknowledgement_ambiguous")

        def after_commit():
            if self._ha is None:
                return
            row = conn.execute(
                "SELECT host(inet_server_addr()),inet_server_port(),current_setting('synchronous_standby_names')"
            ).fetchone()
            self._ha.verify(address=row[0], port=row[1], timeline=timeline,
                            sync_setting=row[2], expected_epoch=epoch)
            # Ensure the same backend and lock survived the authority call.
            guard()

        conn.add_notice_handler(notice_handler)
        try:
            conn.execute("SELECT pg_advisory_lock(%s)", (lock,))
            guard()
            tx = AnchorTransaction(conn, distributed=True, commit_guard=guard,
                                   after_commit_guard=after_commit if self._ha is not None else None,
                                   automatic_failover=self._ha is not None)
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
                timeline = _current_timeline(conn)
                if notices:
                    raise DistributedAnchorError("checkpoint_witness_acknowledgement_ambiguous")
            except BaseException:
                conn.close()
                raise
            return anchor_id, witness_id, timeline


def snapshot_failover_evidence(owner_dsn: str, state_cluster_id: str, anchor_id: str,
                               witness_cluster_id: str) -> dict:
    """Offline, quiesced witness inventory. Never modifies the witness."""
    state_cluster_id = _cluster_id(state_cluster_id)
    witness_cluster_id = _cluster_id(witness_cluster_id)
    with _connect(owner_dsn) as conn:
        _configure(conn)
        if _identity(conn) != witness_cluster_id:
            raise DistributedAnchorError("checkpoint_witness_cluster_identity_mismatch")
        timeline = _current_timeline(conn)
        conn.execute("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY")
        identity = conn.execute(
            "SELECT schema_version,anchor_id,state_cluster_id,witness_cluster_id "
            "FROM paca_anchor.anchor_identity WHERE singleton=1"
        ).fetchone()
        if identity != (1, anchor_id, state_cluster_id, witness_cluster_id):
            raise DistributedAnchorError("checkpoint_anchor_identity_mismatch")
        digest = hashlib.sha256(b"PACA++/witness-failover-inventory/v1")
        count = 0
        with conn.cursor(name="paca_witness_inventory") as cursor:
            cursor.execute(
                "SELECT scope,generation,digest,migration_state,in_flight,proposed_digest "
                "FROM paca_anchor.anchors ORDER BY scope COLLATE \"C\""
            )
            for row in cursor:
                if row[4] or row[5] is not None or row[3] == "pending":
                    raise DistributedAnchorError("checkpoint_failover_requires_reconciliation")
                value = json.dumps(row, ensure_ascii=True, separators=(",", ":")).encode("ascii")
                digest.update(len(value).to_bytes(8, "big"))
                digest.update(value)
                count += 1
        conn.execute("COMMIT")
        if _current_timeline(conn) != timeline:
            raise DistributedAnchorError("checkpoint_witness_timeline_changed")
        return {"version": 1, "anchor_id": anchor_id, "state_cluster_id": state_cluster_id,
                "witness_cluster_id": witness_cluster_id, "timeline": timeline,
                "scopes": count, "inventory_sha256": digest.hexdigest()}


def verify_planned_failover(before: dict, after: dict) -> None:
    """Compare independent pre-promotion evidence after all writers are stopped."""
    fields = {"version", "anchor_id", "state_cluster_id", "witness_cluster_id",
              "timeline", "scopes", "inventory_sha256"}
    if type(before) is not dict or type(after) is not dict or set(before) != fields or set(after) != fields:
        raise DistributedAnchorError("checkpoint_failover_evidence_invalid")
    if before["version"] != 1 or after["version"] != 1:
        raise DistributedAnchorError("checkpoint_failover_evidence_invalid")
    if int(_timeline(after["timeline"]), 16) <= int(_timeline(before["timeline"]), 16):
        raise DistributedAnchorError("checkpoint_failover_timeline_not_advanced")
    if any(before[key] != after[key] for key in fields - {"timeline"}):
        raise DistributedAnchorError("checkpoint_failover_inventory_mismatch")


def anchor_from_env():
    profile = os.environ.get("PACA_CHECKPOINT_ANCHOR_BACKEND", "local")
    if profile == "local":
        if (os.environ.get("PACA_CHECKPOINT_ANCHOR_DATABASE_URL") or
                os.environ.get("PACA_CHECKPOINT_WITNESS_HA_CONFIG_FILE")):
            raise DistributedAnchorError("checkpoint_anchor_backend_ambiguous")
        return HostAnchor.from_env()
    if profile in ("postgres", "postgres-ha"):
        if (os.environ.get("PACA_CHECKPOINT_ANCHOR_FILE") or
                (profile == "postgres" and os.environ.get("PACA_CHECKPOINT_WITNESS_HA_CONFIG_FILE"))):
            raise DistributedAnchorError("checkpoint_anchor_backend_ambiguous")
        return DistributedAnchor.from_env(automatic=profile == "postgres-ha")
    raise DistributedAnchorError("checkpoint_anchor_backend_invalid")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--state-cluster-id", required=True)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--confirm-new-trust-domain", action="store_true")
    mode.add_argument("--transfer-retire-local", action="store_true")
    mode.add_argument("--snapshot-failover-evidence", action="store_true")
    mode.add_argument("--verify-failover-evidence", type=Path)
    args = parser.parse_args()
    if args.snapshot_failover_evidence or args.verify_failover_evidence:
        if args.verify_failover_evidence and args.verify_failover_evidence.stat().st_mode & 0o022:
            raise DistributedAnchorError("checkpoint_failover_evidence_writable")
        evidence = snapshot_failover_evidence(
            os.environ["PACA_CHECKPOINT_ANCHOR_OWNER_URL"], args.state_cluster_id,
            os.environ["PACA_CHECKPOINT_ANCHOR_ID"], os.environ["PACA_CHECKPOINT_WITNESS_CLUSTER_ID"],
        )
        if args.verify_failover_evidence:
            verify_planned_failover(json.loads(args.verify_failover_evidence.read_text()), evidence)
        elif evidence["timeline"] != _timeline(os.environ["PACA_CHECKPOINT_WITNESS_TIMELINE"]):
            raise DistributedAnchorError("checkpoint_witness_timeline_changed")
        print(json.dumps(evidence, sort_keys=True))
        return
    anchor_id, witness_id, timeline = DistributedAnchor.initialize(
        os.environ["PACA_CHECKPOINT_ANCHOR_OWNER_URL"], args.state_cluster_id,
        local=HostAnchor.from_env() if args.transfer_retire_local else None,
    )
    print(f"PACA_CHECKPOINT_ANCHOR_ID={anchor_id}")
    print(f"PACA_CHECKPOINT_WITNESS_CLUSTER_ID={witness_id}")
    print(f"PACA_CHECKPOINT_WITNESS_TIMELINE={timeline}")


if __name__ == "__main__":
    main()
