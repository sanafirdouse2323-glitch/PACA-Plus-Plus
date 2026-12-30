"""Optional fail-closed gateway PostgreSQL HA transaction gate.

Patroni owns promotion and fencing. Do not retry a transaction once application
SQL has been admitted. A WAL barrier also covers otherwise read-only operations.
"""
from __future__ import annotations

import os
import re
from contextlib import contextmanager

import psycopg
from psycopg.conninfo import conninfo_to_dict
from psycopg.rows import dict_row, tuple_row
from psycopg_pool import ConnectionPool, PoolTimeout

from .ha_authority import PatroniAuthority, WitnessHAError


class GatewayHAError(RuntimeError):
    """Gateway database authority or commit acknowledgement is unconfirmed."""


class GatewayHA:
    runtime_role = "paca_runtime"
    pool_row_factory = staticmethod(dict_row)

    def __init__(self, *, cluster_id: str, timeline_floor: str, config_file: str):
        if not re.fullmatch(r"[0-9]{1,20}", cluster_id):
            raise GatewayHAError("gateway_ha_cluster_invalid")
        if not re.fullmatch(r"[0-9A-F]{8}", timeline_floor) or timeline_floor == "00000000":
            raise GatewayHAError("gateway_ha_timeline_invalid")
        if not os.path.isabs(config_file):
            raise GatewayHAError("gateway_ha_absolute_config_required")
        self.cluster_id = cluster_id
        self.authority = PatroniAuthority(config_file, cluster_id, timeline_floor)

    @classmethod
    def from_env(cls, env=None):
        env = os.environ if env is None else env
        keys = ("PACA_GATEWAY_HA_CLUSTER_ID", "PACA_GATEWAY_HA_TIMELINE",
                "PACA_GATEWAY_HA_CONFIG_FILE")
        enabled = env.get("PACA_GATEWAY_HA_ENABLED", "false")
        if enabled not in ("true", "false"):
            raise GatewayHAError("gateway_ha_enabled_invalid")
        if enabled == "false":
            if any(key in env for key in keys):
                raise GatewayHAError("gateway_ha_partial_configuration")
            return None
        if not all(env.get(key) for key in keys):
            raise GatewayHAError("gateway_ha_configuration_required")
        # The gateway must never share the agent/witness database trust domain.
        if env[keys[0]] in (env.get("PACA_CHECKPOINT_STATE_CLUSTER_ID"),
                            env.get("PACA_CHECKPOINT_WITNESS_CLUSTER_ID")):
            raise GatewayHAError("gateway_ha_cluster_separation_required")
        return cls(cluster_id=env[keys[0]], timeline_floor=env[keys[1]],
                   config_file=env[keys[2]])

    def pool(self, dsn, *, max_size=12):
        try:
            options = conninfo_to_dict(dsn)
            if (options.get("sslmode") != "verify-full" or not options.get("host")
                    or not os.path.isabs(options.get("sslrootcert", ""))
                    or options.get("service") or options.get("hostaddr")
                    or options.get("replication") or options.get("options")
                    or options.get("user") != self.runtime_role
                    or not re.fullmatch(r"[a-z][a-z0-9_]{0,62}", options.get("dbname", ""))):
                raise GatewayHAError("gateway_ha_dsn_identity_invalid")
            self.database = options["dbname"]
        except (ValueError, TypeError, psycopg.Error):
            raise GatewayHAError("gateway_ha_dsn_identity_invalid") from None
        return ConnectionPool(dsn, min_size=0, max_size=max_size, max_waiting=max_size * 4,
                              timeout=5, max_idle=60, open=False,
                              kwargs={"row_factory": self.pool_row_factory, "autocommit": False,
                                      "connect_timeout": 5, "target_session_attrs": "read-write",
                                      "gssencmode": "disable"})

    def _observe(self, conn, *, require_sync, isolation="read committed"):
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
                          has_schema_privilege(current_user,'public','CREATE'),
                          has_schema_privilege(current_user,'paca_private','USAGE,CREATE'),
                          (has_table_privilege(current_user,'public.authz_permits','UPDATE,DELETE,TRUNCATE') OR
                           has_any_column_privilege(current_user,'public.authz_permits','UPDATE')),
                          (has_table_privilege(current_user,'public.authz_executions','UPDATE,DELETE,TRUNCATE') OR
                           has_any_column_privilege(current_user,'public.authz_executions','UPDATE')),
                          (has_table_privilege(current_user,'public.audit_events','UPDATE,DELETE,TRUNCATE') OR
                           has_any_column_privilege(current_user,'public.audit_events','UPDATE')),
                          has_table_privilege(current_user,(
                              SELECT c.oid FROM pg_catalog.pg_class c
                              JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
                              WHERE n.nspname='paca_private' AND c.relname='tenant_context_keys'
                          ),'SELECT'),
                          has_function_privilege(current_user,'public.paca_ha_barrier()','EXECUTE'),
                          current_setting('transaction_isolation')
                """
            ).fetchone()
        if (row is None or row[1:3] != (self.database, self.cluster_id)
                or row[3] is not False or row[4:6] != ("on", "on")
                or (require_sync and row[6] != "remote_apply")
                or not row[7].strip() or row[11] is not True
                or not re.fullmatch(r"[0-9A-F]{8}", row[8]) or row[8] == "00000000"):
            raise GatewayHAError("gateway_ha_backend_identity_or_durability_invalid")
        if (row[12:14] != ("paca_runtime", "paca_runtime")
                or row[14:23] != (False,) * 9 or row[23] is not True
                or row[24] != isolation):
            raise GatewayHAError("gateway_ha_runtime_role_invalid")
        return row

    @staticmethod
    def _same_backend(before, after):
        if (before[0], before[8:11]) != (after[0], after[8:11]):
            raise GatewayHAError("gateway_ha_backend_changed")

    def _authority(self, row, epoch=None):
        try:
            return self.authority.verify(address=row[9], port=row[10], timeline=row[8],
                                         sync_setting=row[7], expected_epoch=epoch)
        except WitnessHAError:
            raise GatewayHAError("gateway_ha_authority_unconfirmed") from None

    @contextmanager
    def transaction(self, pool, *, rollback_only=False, repeatable_read=False):
        # Connection establishment may be retried once; no caller SQL or
        # external effect is ever automatically retried.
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
                        isolation = "repeatable read" if repeatable_read else "read committed"
                        conn.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ WRITE" if repeatable_read
                                     else "SET TRANSACTION ISOLATION LEVEL READ COMMITTED, READ WRITE")
                        conn.execute("SET LOCAL search_path=pg_catalog,public")
                        conn.execute("SET LOCAL row_security=on")
                        conn.execute("SET LOCAL statement_timeout='15s'")
                        conn.execute("SET LOCAL lock_timeout='5s'")
                        conn.execute("SET LOCAL idle_in_transaction_session_timeout='20s'")
                        conn.execute("SET LOCAL synchronous_commit='remote_apply'")
                        before = self._observe(conn, require_sync=True, isolation=isolation)
                        epoch = self._authority(before)
                        started = True
                        yield conn
                        if rollback_only:
                            conn.rollback()
                        else:
                            # A read can see an earlier commit whose standby
                            # acknowledgement was interrupted. Force WAL after
                            # that visibility before returning even a replay.
                            if conn.execute("SELECT public.paca_ha_barrier() AS ok").fetchone() not in ({"ok": True}, (True,)):
                                raise GatewayHAError("gateway_ha_barrier_failed")
                            precommit = self._observe(conn, require_sync=True, isolation=isolation)
                            self._same_backend(before, precommit)
                            self._authority(precommit, epoch)
                            if notices:
                                raise GatewayHAError("gateway_ha_acknowledgement_ambiguous")
                            conn.commit()
                        if notices:
                            raise GatewayHAError("gateway_ha_acknowledgement_ambiguous")
                        conn.execute("SET TRANSACTION ISOLATION LEVEL READ COMMITTED, READ ONLY")
                        conn.execute("SET LOCAL statement_timeout='5s'")
                        after = self._observe(conn, require_sync=False)
                        self._same_backend(before, after)
                        self._authority(after, epoch)
                        if notices:
                            raise GatewayHAError("gateway_ha_acknowledgement_ambiguous")
                        conn.rollback()
                        return
                    except BaseException:
                        conn.close()
                        raise
                    finally:
                        if not conn.closed:
                            conn.remove_notice_handler(notice_handler)
            except (GatewayHAError, psycopg.OperationalError, PoolTimeout):
                if started or attempt:
                    raise
        raise GatewayHAError("gateway_ha_reconnect_failed")
