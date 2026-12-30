"""HA receiver gate for a dedicated downstream PostgreSQL trust domain."""
from __future__ import annotations

import os
import re

from psycopg.rows import tuple_row

from .gateway_ha import GatewayHA, GatewayHAError


class EffectReceiverHA(GatewayHA):
    """Reuse the gateway's acknowledged transaction and fencing protocol."""
    runtime_role = "paca_effect_receiver"
    pool_row_factory = staticmethod(tuple_row)

    def __init__(self, *, cluster_id, timeline_floor, config_file, expected_database="paca_effects"):
        if not isinstance(expected_database, str) or not re.fullmatch(r"[a-z][a-z0-9_]{0,62}", expected_database):
            raise GatewayHAError("effect_ha_database_identity_invalid")
        self.expected_database = expected_database
        super().__init__(cluster_id=cluster_id, timeline_floor=timeline_floor, config_file=config_file)

    @classmethod
    def from_env(cls, env=None):
        env = os.environ if env is None else env
        keys = ("PACA_EFFECT_RECEIVER_HA_CLUSTER_ID", "PACA_EFFECT_RECEIVER_HA_TIMELINE",
                "PACA_EFFECT_RECEIVER_HA_CONFIG_FILE")
        profile = env.get("PACA_EFFECT_RECEIVER_PROFILE")
        if profile not in {"isolated-synthetic-ha", "enterprise-transactional-ha"}:
            if any(key in env for key in keys):
                raise GatewayHAError("effect_ha_partial_configuration")
            return None
        if not all(env.get(key) for key in keys):
            raise GatewayHAError("effect_ha_configuration_required")
        if env[keys[0]] in (env.get("PACA_GATEWAY_HA_CLUSTER_ID"),
                            env.get("PACA_CHECKPOINT_STATE_CLUSTER_ID"),
                            env.get("PACA_CHECKPOINT_WITNESS_CLUSTER_ID")):
            raise GatewayHAError("effect_ha_cluster_separation_required")
        database = env.get("PACA_EFFECT_RECEIVER_DATABASE_NAME") if profile == "enterprise-transactional-ha" else "paca_effects"
        return cls(cluster_id=env[keys[0]], timeline_floor=env[keys[1]],
                   config_file=env[keys[2]], expected_database=database)

    def pool(self, dsn, *, max_size=4):
        pool = super().pool(dsn, max_size=max_size)
        if self.database != self.expected_database:
            raise GatewayHAError("effect_ha_database_identity_invalid")
        return pool

    def _observe(self, conn, *, require_sync, isolation="read committed"):
        row = conn.execute(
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
                      has_schema_privilege(current_user,'paca_effect_receiver','CREATE'),
                      has_schema_privilege(current_user,'paca_effect_ha','USAGE,CREATE'),
                      has_table_privilege(current_user,'paca_effect_receiver.receipts','DELETE,TRUNCATE,TRIGGER'),
                      has_function_privilege(current_user,'public.paca_ha_barrier()','EXECUTE'),
                      current_setting('transaction_isolation')"""
        ).fetchone()
        if (row is None or row[1:3] != (self.expected_database, self.cluster_id)
                or row[3] is not False or row[4:6] != ("on", "on")
                or (require_sync and row[6] != "remote_apply")
                or not row[7].strip() or row[11] is not True
                or not re.fullmatch(r"[0-9A-F]{8}", row[8]) or row[8] == "00000000"):
            raise GatewayHAError("effect_ha_backend_identity_or_durability_invalid")
        if (row[12:14] != (self.runtime_role, self.runtime_role)
                or row[14:21] != (False,) * 7 or row[21] is not True
                or row[22] != isolation):
            raise GatewayHAError("effect_ha_runtime_role_invalid")
        return row
