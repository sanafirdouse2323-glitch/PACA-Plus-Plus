"""Shared HA data-cluster transaction gate for state and operation ledger.

The two application databases may share one HA PostgreSQL cluster, but use
distinct roles/databases and a separate witness cluster. No transaction or
protected effect is retried after an ambiguous commit.
"""
from __future__ import annotations

import os
import re
from contextlib import contextmanager

import psycopg
from psycopg.conninfo import conninfo_to_dict
from psycopg.rows import tuple_row
from psycopg_pool import ConnectionPool, PoolTimeout

from .distributed_anchor import require_tls_dsn
from .witness_ha import PatroniAuthority, WitnessHAError


class DataHAError(RuntimeError):
    """The HA data transaction cannot be safely acknowledged."""


class DataPlaneHA:
    def __init__(self, *, cluster_id: str, timeline_floor: str, config_file: str,
                 state_database: str, ledger_database: str, state_role: str, ledger_role: str):
        if not isinstance(cluster_id, str) or not re.fullmatch(r"[0-9]{1,20}", cluster_id):
            raise DataHAError("paca_data_ha_cluster_invalid")
        if (not isinstance(timeline_floor, str) or not re.fullmatch(r"[0-9A-F]{8}", timeline_floor)
                or timeline_floor == "00000000"):
            raise DataHAError("paca_data_ha_timeline_invalid")
        if (not all(isinstance(name, str) and re.fullmatch(r"[a-z][a-z0-9_]{0,62}", name)
                    for name in (state_database, ledger_database)) or state_database == ledger_database):
            raise DataHAError("paca_data_ha_database_separation_required")
        if (not all(isinstance(name, str) and re.fullmatch(r"[a-z][a-z0-9_]{0,62}", name)
                    for name in (state_role, ledger_role)) or state_role == ledger_role):
            raise DataHAError("paca_data_ha_role_separation_required")
        self.cluster_id = cluster_id
        self.databases = {"state": state_database, "ledger": ledger_database}
        self.roles = {"state": state_role, "ledger": ledger_role}
        self.authority = PatroniAuthority(config_file, cluster_id, timeline_floor)

    @classmethod
    def from_env(cls):
        return cls(cluster_id=os.environ["PACA_CHECKPOINT_STATE_CLUSTER_ID"],
                   timeline_floor=os.environ["PACA_DATA_HA_TIMELINE"],
                   config_file=os.environ["PACA_DATA_HA_CONFIG_FILE"],
                   state_database=os.environ["PACA_DATA_STATE_DATABASE"],
                   ledger_database=os.environ["PACA_DATA_LEDGER_DATABASE"],
                   state_role=os.environ["PACA_DATA_STATE_ROLE"],
                   ledger_role=os.environ["PACA_DATA_LEDGER_ROLE"])

    @classmethod
    def for_anchor(cls, anchor):
        return cls.from_env() if getattr(anchor, "automatic_failover", False) else None

    def pool(self, dsn: str, role: str, *, row_factory=tuple_row):
        require_tls_dsn(dsn)
        try:
            options = conninfo_to_dict(dsn)
            if (options.get("dbname") != self.databases[role] or
                    options.get("user") != self.roles[role] or options.get("replication")
                    or options.get("options") or not os.path.isabs(options.get("sslrootcert", ""))):
                raise DataHAError("paca_data_ha_dsn_identity_invalid")
        except (KeyError, ValueError, psycopg.Error):
            raise DataHAError("paca_data_ha_dsn_identity_invalid") from None
        return ConnectionPool(dsn, min_size=0, max_size=8, max_waiting=32,
                              timeout=5, max_idle=60, open=False,
                              kwargs={"row_factory": row_factory, "autocommit": False,
                                      "connect_timeout": 5, "target_session_attrs": "read-write",
                                      "gssencmode": "disable"})

    def _observe(self, conn, role: str, *, require_sync: bool):
        table = "public.paca_checkpoint_records" if role == "state" else "paca_langgraph.execution_journal"
        with conn.cursor(row_factory=tuple_row) as cursor:
            row = cursor.execute(
                """SELECT pg_backend_pid(), current_database(),
                          (SELECT system_identifier::text FROM pg_catalog.pg_control_system()),
                          pg_is_in_recovery(), current_setting('fsync'),
                          current_setting('full_page_writes'), current_setting('synchronous_commit'),
                          current_setting('synchronous_standby_names'),
                          left(pg_catalog.pg_walfile_name(pg_catalog.pg_current_wal_insert_lsn()),8),
                          host(inet_server_addr()), inet_server_port(),
                          (SELECT ssl FROM pg_catalog.pg_stat_ssl WHERE pid=pg_backend_pid()),
                          current_user::text, session_user::text,
                          (SELECT rolsuper OR rolcreaterole OR rolcreatedb OR rolreplication OR rolbypassrls
                             FROM pg_catalog.pg_roles WHERE rolname=current_user),
                          EXISTS (SELECT 1 FROM pg_catalog.pg_auth_members
                                  WHERE member=(SELECT oid FROM pg_catalog.pg_roles WHERE rolname=current_user)),
                          has_database_privilege(current_user,current_database(),'CREATE,TEMP'),
                          has_database_privilege(current_user,%s,'CONNECT'),
                          COALESCE(has_schema_privilege(current_user,to_regnamespace('public'),'CREATE'),false),
                          COALESCE(has_schema_privilege(current_user,to_regnamespace('paca_langgraph'),'CREATE'),false),
                          has_table_privilege(current_user,to_regclass(%s),'SELECT'),
                          has_table_privilege(current_user,to_regclass(%s),'INSERT'),
                          has_table_privilege(current_user,to_regclass(%s),'UPDATE'),
                          has_table_privilege(current_user,to_regclass(%s),'DELETE,TRUNCATE,TRIGGER,REFERENCES'),
                          has_function_privilege(current_user,'public.paca_data_ha_barrier()','EXECUTE'),
                          has_schema_privilege(current_user,'paca_data_ha','USAGE,CREATE')
                """, (self.databases["ledger" if role == "state" else "state"], table, table, table, table)
            ).fetchone()
        if (row is None or row[1] != self.databases[role] or row[2] != self.cluster_id or
                row[3] or row[4:6] != ("on", "on") or
                (require_sync and row[6] != "remote_apply") or not row[7].strip() or row[11] is not True):
            raise DataHAError("paca_data_ha_backend_identity_or_durability_invalid")
        if row[12:14] != (self.roles[role], self.roles[role]) or row[14:20] != (False, False, False, False, False, False) or row[20:26] != (True, True, True, False, True, False):
            raise DataHAError("paca_data_ha_runtime_role_privilege_invalid")
        if not re.fullmatch(r"[0-9A-F]{8}", row[8]) or row[8] == "00000000":
            raise DataHAError("paca_data_ha_timeline_invalid")
        return row

    @staticmethod
    def _same_backend(before, after):
        if (before[0], before[8], before[9], before[10]) != (after[0], after[8], after[9], after[10]):
            raise DataHAError("paca_data_ha_backend_changed")

    def _authority(self, row, epoch=None):
        try:
            return self.authority.verify(address=row[9], port=row[10], timeline=row[8],
                                         sync_setting=row[7], expected_epoch=epoch)
        except WitnessHAError as exc:
            raise DataHAError(str(exc)) from None

    @staticmethod
    def _barrier(conn):
        row = conn.execute("SELECT public.paca_data_ha_barrier() AS ok").fetchone()
        if row not in ((True,), {"ok": True}):
            raise DataHAError("paca_data_ha_barrier_failed")

    @contextmanager
    def transaction(self, pool, role: str, *, serializable: bool = False, readonly: bool = False):
        # A read can see a locally committed but unacknowledged write.
        # Every result must be behind a synchronous WAL barrier. For read-only
        # callers preserve true READ ONLY and use a separate barrier transaction.
        for attempt in range(2):
            started = False
            try:
                with pool.connection() as conn:
                    notices = []

                    def notice_handler(diag):
                        if diag.severity_nonlocalized in ("WARNING", "ERROR", "FATAL", "PANIC"):
                            notices.append(True)

                    conn.add_notice_handler(notice_handler)
                    try:
                        isolation = "SERIALIZABLE" if serializable else "READ COMMITTED"
                        mode = "READ ONLY" if readonly else "READ WRITE"
                        conn.execute(f"SET TRANSACTION ISOLATION LEVEL {isolation}, {mode}")
                        conn.execute("SET LOCAL statement_timeout='15s'")
                        conn.execute("SET LOCAL lock_timeout='5s'")
                        conn.execute("SET LOCAL idle_in_transaction_session_timeout='20s'")
                        conn.execute("SET LOCAL synchronous_commit='remote_apply'")
                        before = self._observe(conn, role, require_sync=True)
                        epoch = self._authority(before)
                        started = True
                        yield conn
                        if readonly:
                            observed = self._observe(conn, role, require_sync=True)
                            self._same_backend(before, observed)
                            self._authority(observed, epoch)
                            if notices:
                                raise DataHAError("paca_data_ha_acknowledgement_ambiguous")
                            conn.rollback()
                            conn.execute("SET TRANSACTION ISOLATION LEVEL READ COMMITTED, READ WRITE")
                            conn.execute("SET LOCAL statement_timeout='15s'")
                            conn.execute("SET LOCAL lock_timeout='5s'")
                            conn.execute("SET LOCAL synchronous_commit='remote_apply'")
                        self._barrier(conn)
                        precommit = self._observe(conn, role, require_sync=True)
                        self._same_backend(before, precommit)
                        self._authority(precommit, epoch)
                        if notices:
                            raise DataHAError("paca_data_ha_acknowledgement_ambiguous")
                        conn.commit()
                        if notices:
                            raise DataHAError("paca_data_ha_acknowledgement_ambiguous")
                        conn.execute("SET TRANSACTION ISOLATION LEVEL READ COMMITTED, READ ONLY")
                        conn.execute("SET LOCAL statement_timeout='5s'")
                        after = self._observe(conn, role, require_sync=False)
                        self._same_backend(before, after)
                        self._authority(after, epoch)
                        if notices:
                            raise DataHAError("paca_data_ha_acknowledgement_ambiguous")
                        conn.rollback()
                        return
                    except BaseException:
                        conn.close()
                        raise
                    finally:
                        if not conn.closed:
                            conn.remove_notice_handler(notice_handler)
            except (DataHAError, psycopg.OperationalError, PoolTimeout):
                if started or attempt:
                    raise
        raise DataHAError("paca_data_ha_reconnect_failed")
