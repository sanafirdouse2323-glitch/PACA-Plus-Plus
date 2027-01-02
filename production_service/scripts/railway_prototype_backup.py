"""Encrypted one-shot PostgreSQL backup and isolated restore check for PACA++ prototype."""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import pwd
import re
import shutil
import signal
import socket
import stat
import subprocess
import tarfile
import tempfile
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path, PurePosixPath
from urllib.parse import parse_qsl, quote, unquote, urlencode, urlsplit, urlunsplit
from uuid import uuid4

import boto3
from botocore.config import Config
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

MAGIC = b"PACAENC1"
AAD_PREFIX = b"PACA-PROTOTYPE-POSTGRES-BACKUP-V1\x00"

# PostgreSQL child processes receive only the environment needed to run the
# binaries and authenticate to the explicitly supplied database URI. In
# particular, object-store credentials and PACA key material stay in this
# process and are never inherited by pg_dump/psql/pg_restore.
_SUBPROCESS_ENV_KEYS = {
    "PATH", "HOME", "USER", "LOGNAME", "LANG", "LC_ALL", "LC_CTYPE", "TZ",
    "TMPDIR", "TMP", "TEMP", "SYSTEMROOT", "PGPASSWORD",
}


def _subprocess_environment(source: dict[str, str]) -> dict[str, str]:
    return {
        name: value
        for name, value in source.items()
        if name in _SUBPROCESS_ENV_KEYS
    }



# The standalone backup image deliberately cannot import the operator evaluator.
# Keep the two credential-name contracts aligned through an offline regression case.
_NON_BACKUP_CREDENTIAL_NAMES = frozenset({
    "PACA_DATABASE_URL", "PACA_RUNTIME_DATABASE_URL",
    "PACA_MIGRATOR_DATABASE_URL", "PACA_TENANT_CONTEXT_HMAC_KEY",
    "PACA_RUNTIME_PASSWORD", "PACA_EVIDENCE_ENCRYPTION_KEY_HEX",
    "PACA_METRICS_BEARER_TOKEN", "PACA_OPA_BEARER_TOKEN",
    "PACA_OPA_OAUTH_CLIENT_SECRET", "PACA_API_BEARER_TOKEN",
    "PACA_API_OAUTH_CLIENT_SECRET", "PACA_OPA_TLS_CLIENT_KEY_PEM_B64",
    "PACA_OPA_TLS_KEY_PEM_B64", "PACA_SECURITY_ANALYST_API_KEY",
    "PACA_BACKUP_PROVISION_URL", "PACA_MIGRATOR_ONETIME_VERIFIER",
    "PACA_TEST_ADMIN_DATABASE_URL",
})


BACKUP_PREFIX_ENV = "PACA_BACKUP_PREFIX"
BACKUP_NAMESPACE_SWITCH_APPROVED_ENV = "PACA_BACKUP_NAMESPACE_SWITCH_APPROVED"
LEGACY_BACKUP_PREFIX = "paca-prototype"
# Preserve the current scheduled-runner namespace until an explicit two-variable opt-in.
DEFAULT_BACKUP_PREFIX = LEGACY_BACKUP_PREFIX


def backup_namespace(value: str | None = None) -> str:
    """Resolve an explicit namespace, retaining legacy behavior without rollout approval.

    Switching to the PACA++ namespace requires both PACA_BACKUP_PREFIX and
    PACA_BACKUP_NAMESPACE_SWITCH_APPROVED=true after historical-backup
    reconciliation and restore review. A pre-existing prefix variable alone
    cannot silently change the scheduled runner's destination.
    """
    if value is not None:
        namespace = value
    else:
        approval = os.environ.get(BACKUP_NAMESPACE_SWITCH_APPROVED_ENV, "").strip().lower()
        if approval not in {"", "true", "false"}:
            raise RuntimeError("backup namespace switch approval must be true or false")
        if approval == "true":
            namespace = os.environ.get(BACKUP_PREFIX_ENV, DEFAULT_BACKUP_PREFIX)
        else:
            namespace = DEFAULT_BACKUP_PREFIX
    namespace = namespace.strip()
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,30}", namespace):
        raise RuntimeError("backup namespace must be a lowercase identifier of 1..31 characters")
    return namespace


def backup_object_keys(timestamp: str, namespace: str | None = None) -> tuple[str, str]:
    """Return collision-resistant object keys under one deployment namespace."""
    if not re.fullmatch(r"[0-9]{8}T[0-9]{6}Z", timestamp):
        raise RuntimeError("backup timestamp has an invalid format")
    prefix = backup_namespace(namespace)
    backup_key = f"{prefix}/postgres-{timestamp}-{uuid4().hex}.pacaenc"
    return backup_key, f"{backup_key}.evidence.pacaenc"


def backup_failure_report(
    error: BaseException,
    backup_object_key: str,
    evidence_object_key: str,
    backup_put_returned_success: bool,
    evidence_put_returned_success: bool,
) -> dict[str, object]:
    """Describe a failed attempt without deleting potentially recoverable objects."""
    return {
        "event": "PACA_PROTOTYPE_BACKUP_RESTORE_FAILED",
        "error_type": type(error).__name__,
        "backup_object_key": backup_object_key,
        "recovery_evidence_object_key": evidence_object_key,
        "backup_put_returned_success": backup_put_returned_success,
        "recovery_evidence_put_returned_success": evidence_put_returned_success,
        "automatic_object_deletion_attempted": False,
        "operator_action": (
            "Inspect both object keys and the backup contents before retrying; "
            "retain any uploaded backup until recovery has been independently verified."
        ),
    }

DATABASE_AUDIT_SQL = r"""
BEGIN READ ONLY;
SET LOCAL statement_timeout = '10s';
SELECT jsonb_build_object(
    'database', current_database(),
    'server_version_num', current_setting('server_version_num'),
    'current_user', current_user,
    'runtime_role', COALESCE(
        (
            SELECT jsonb_build_object(
                'exists', TRUE,
                'login', rolcanlogin,
                'superuser', rolsuper,
                'create_role', rolcreaterole,
                'create_database', rolcreatedb,
                'inherit', rolinherit,
                'bypass_rls', rolbypassrls,
                'replication', rolreplication,
                'valid_until', rolvaliduntil
            )
            FROM pg_roles
            WHERE rolname = 'paca_runtime'
        ),
        jsonb_build_object('exists', FALSE)
    ),
    'runtime_memberships', (
        SELECT COALESCE(
            jsonb_agg(parent.rolname ORDER BY parent.rolname),
            '[]'::jsonb
        )
        FROM pg_auth_members AS membership
        JOIN pg_roles AS member ON member.oid = membership.member
        JOIN pg_roles AS parent ON parent.oid = membership.roleid
        WHERE member.rolname = 'paca_runtime'
    ),
    'runtime_database_privileges', jsonb_build_object(
        'connect', CASE WHEN to_regrole('paca_runtime') IS NOT NULL
            THEN has_database_privilege('paca_runtime', current_database(), 'CONNECT')
            ELSE FALSE END,
        'create', CASE WHEN to_regrole('paca_runtime') IS NOT NULL
            THEN has_database_privilege('paca_runtime', current_database(), 'CREATE')
            ELSE FALSE END,
        'temporary', CASE WHEN to_regrole('paca_runtime') IS NOT NULL
            THEN has_database_privilege('paca_runtime', current_database(), 'TEMPORARY')
            ELSE FALSE END
    ),
    'schemas', (
        SELECT COALESCE(
            jsonb_agg(
                jsonb_build_object(
                    'name', requested.name,
                    'exists', ns.oid IS NOT NULL,
                    'owner', CASE WHEN ns.oid IS NOT NULL
                        THEN pg_get_userbyid(ns.nspowner) ELSE NULL END,
                    'runtime_usage', CASE
                        WHEN ns.oid IS NOT NULL AND to_regrole('paca_runtime') IS NOT NULL
                        THEN has_schema_privilege('paca_runtime', ns.oid, 'USAGE')
                        ELSE FALSE END,
                    'runtime_create', CASE
                        WHEN ns.oid IS NOT NULL AND to_regrole('paca_runtime') IS NOT NULL
                        THEN has_schema_privilege('paca_runtime', ns.oid, 'CREATE')
                        ELSE FALSE END
                )
                ORDER BY requested.name
            ),
            '[]'::jsonb
        )
        FROM (VALUES ('public'), ('paca_private')) AS requested(name)
        LEFT JOIN pg_namespace AS ns ON ns.nspname = requested.name
    ),
    'required_tables', (
        SELECT COALESCE(
            jsonb_object_agg(
                requested.name,
                to_regclass(format('public.%I', requested.name)) IS NOT NULL
            ),
            '{}'::jsonb
        )
        FROM unnest(ARRAY[
            'protected_resources',
            'authz_permits',
            'authz_executions',
            'audit_events',
            'ai_applications',
            'ai_application_reviews',
            'ai_risks',
            'ai_risk_history',
            'ai_risks_legacy',
            'ai_risk_history_legacy',
            'ai_risk_mitigations',
            'ai_risk_mitigation_history',
            'ai_risk_mitigation_evidence',
            'ai_risk_mitigation_evidence_history',
            'security_alerts',
            'security_alert_history',
            'security_incidents',
            'security_incident_history',
            'ai_application_policies',
            'ai_application_policy_versions',
            'ai_application_policy_history'
        ]::text[]) AS requested(name)
    ),
    'tables', (
        SELECT COALESCE(
            jsonb_agg(
                jsonb_build_object(
                    'schema', n.nspname,
                    'name', c.relname,
                    'owner', pg_get_userbyid(c.relowner),
                    'rls_enabled', c.relrowsecurity,
                    'rls_forced', c.relforcerowsecurity,
                    'runtime_select', CASE WHEN to_regrole('paca_runtime') IS NOT NULL
                        THEN has_table_privilege('paca_runtime', c.oid, 'SELECT')
                        ELSE FALSE END,
                    'runtime_insert', CASE WHEN to_regrole('paca_runtime') IS NOT NULL
                        THEN has_table_privilege('paca_runtime', c.oid, 'INSERT')
                        ELSE FALSE END,
                    'runtime_update', CASE WHEN to_regrole('paca_runtime') IS NOT NULL
                        THEN has_table_privilege('paca_runtime', c.oid, 'UPDATE')
                        ELSE FALSE END,
                    'runtime_delete', CASE WHEN to_regrole('paca_runtime') IS NOT NULL
                        THEN has_table_privilege('paca_runtime', c.oid, 'DELETE')
                        ELSE FALSE END,
                    'runtime_truncate', CASE WHEN to_regrole('paca_runtime') IS NOT NULL
                        THEN has_table_privilege('paca_runtime', c.oid, 'TRUNCATE')
                        ELSE FALSE END
                )
                ORDER BY n.nspname, c.relname
            ),
            '[]'::jsonb
        )
        FROM pg_class AS c
        JOIN pg_namespace AS n ON n.oid = c.relnamespace
        WHERE n.nspname IN ('public', 'paca_private')
          AND c.relkind IN ('r', 'p')
    ),
    'tenant_context_key_store', jsonb_build_object(
        'exists', to_regclass('paca_private.tenant_context_keys') IS NOT NULL,
        'row_count', (
            SELECT count(*) FROM paca_private.tenant_context_keys
        ),
        'enabled_count', (
            SELECT count(*) FROM paca_private.tenant_context_keys WHERE enabled
        ),
        'enabled_key_ids', (
            SELECT COALESCE(jsonb_agg(key_id ORDER BY key_id), '[]'::jsonb)
            FROM paca_private.tenant_context_keys WHERE enabled
        ),
        'key_ids', (
            SELECT COALESCE(jsonb_agg(key_id ORDER BY key_id), '[]'::jsonb)
            FROM paca_private.tenant_context_keys
        ),
        'key_fingerprints_sha256', (
            SELECT COALESCE(
                jsonb_object_agg(key_id, encode(digest(key_material, 'sha256'), 'hex')),
                '{}'::jsonb
            )
            FROM paca_private.tenant_context_keys
        ),
        'runtime_can_select', CASE WHEN to_regrole('paca_runtime') IS NOT NULL
            THEN has_table_privilege('paca_runtime', 'paca_private.tenant_context_keys', 'SELECT')
            ELSE FALSE END
    ),
    'functions', (
        SELECT COALESCE(
            jsonb_agg(
                jsonb_build_object(
                    'name', p.proname,
                    'arguments', pg_get_function_identity_arguments(p.oid),
                    'owner', pg_get_userbyid(p.proowner),
                    'security_definer', p.prosecdef,
                    'runtime_execute', CASE WHEN to_regrole('paca_runtime') IS NOT NULL
                        THEN has_function_privilege('paca_runtime', p.oid, 'EXECUTE')
                        ELSE FALSE END
                )
                ORDER BY p.proname, pg_get_function_identity_arguments(p.oid)
            ),
            '[]'::jsonb
        )
        FROM pg_proc AS p
        JOIN pg_namespace AS n ON n.oid = p.pronamespace
        WHERE n.nspname = 'public'
          AND p.proname LIKE 'paca_%'
    ),
    'row_security_policy_counts', (
        SELECT COALESCE(
            jsonb_object_agg(policy_counts.tablename, policy_counts.policy_count),
            '{}'::jsonb
        )
        FROM (
            SELECT tablename, count(*) AS policy_count
            FROM pg_policies
            WHERE schemaname = 'public'
            GROUP BY tablename
        ) AS policy_counts
    ),
    'extensions', (
        SELECT COALESCE(
            jsonb_agg(jsonb_build_object('name', extname, 'version', extversion) ORDER BY extname),
            '[]'::jsonb
        )
        FROM pg_extension
        WHERE extname IN ('pgcrypto')
    )
)::text;
COMMIT;
"""



BACKUP_IDENTITY_AUDIT_SQL = r"""
BEGIN READ ONLY;
SET LOCAL statement_timeout = '10s';
SELECT jsonb_build_object(
    'database', current_database(),
    'server_version_num', current_setting('server_version_num')::integer,
    'current_user', current_user,
    'session_user', session_user,
    'role', (
        SELECT jsonb_build_object(
            'login', rolcanlogin,
            'superuser', rolsuper,
            'create_role', rolcreaterole,
            'create_database', rolcreatedb,
            'inherit', rolinherit,
            'bypass_rls', rolbypassrls,
            'replication', rolreplication
        )
        FROM pg_roles
        WHERE rolname = 'paca_backup'
    ),
    'effective_memberships', CASE WHEN to_regrole('paca_backup') IS NOT NULL THEN (
        SELECT COALESCE(jsonb_agg(role.rolname ORDER BY role.rolname), '[]'::jsonb)
        FROM pg_roles AS role
        WHERE role.rolname <> 'paca_backup'
          AND pg_has_role('paca_backup', role.oid, 'MEMBER')
    ) ELSE '[]'::jsonb END,
    'pg_read_all_data_inherited', CASE WHEN to_regrole('paca_backup') IS NOT NULL
        THEN pg_has_role('paca_backup', 'pg_read_all_data', 'USAGE')
        ELSE FALSE END,
    'pg_read_all_data_set_role_allowed', CASE WHEN to_regrole('paca_backup') IS NOT NULL
        THEN pg_has_role('paca_backup', 'pg_read_all_data', 'SET')
        ELSE TRUE END,
    'pg_read_all_data_admin_option', CASE WHEN to_regrole('paca_backup') IS NOT NULL
        THEN pg_has_role('paca_backup', 'pg_read_all_data', 'MEMBER WITH ADMIN OPTION')
        ELSE TRUE END,
    'databases', (
        SELECT COALESCE(
            jsonb_agg(
                jsonb_build_object(
                    'name', db.datname,
                    'allow_connections', db.datallowconn,
                    'connect', CASE WHEN to_regrole('paca_backup') IS NOT NULL
                        THEN has_database_privilege('paca_backup', db.oid, 'CONNECT')
                        ELSE FALSE END,
                    'create', CASE WHEN to_regrole('paca_backup') IS NOT NULL
                        THEN has_database_privilege('paca_backup', db.oid, 'CREATE')
                        ELSE FALSE END,
                    'temporary', CASE WHEN to_regrole('paca_backup') IS NOT NULL
                        THEN has_database_privilege('paca_backup', db.oid, 'TEMPORARY')
                        ELSE FALSE END
                )
                ORDER BY db.datname
            ),
            '[]'::jsonb
        )
        FROM pg_database AS db
        WHERE NOT db.datistemplate
    ),
    'non_connectable_database_count', (
        SELECT count(*)
        FROM pg_database AS db
        WHERE NOT db.datistemplate AND NOT db.datallowconn
    ),
    'database_privileges', jsonb_build_object(
        'connect', CASE WHEN to_regrole('paca_backup') IS NOT NULL
            THEN has_database_privilege('paca_backup', current_database(), 'CONNECT')
            ELSE FALSE END,
        'create', CASE WHEN to_regrole('paca_backup') IS NOT NULL
            THEN has_database_privilege('paca_backup', current_database(), 'CREATE')
            ELSE FALSE END,
        'temporary', CASE WHEN to_regrole('paca_backup') IS NOT NULL
            THEN has_database_privilege('paca_backup', current_database(), 'TEMPORARY')
            ELSE FALSE END
    ),
    'schema_count', (
        SELECT count(*)
        FROM pg_namespace AS ns
        WHERE ns.nspname NOT IN ('pg_catalog', 'information_schema')
          AND ns.nspname NOT LIKE 'pg_%'
    ),
    'schema_usage_missing', (
        SELECT count(*)
        FROM pg_namespace AS ns
        WHERE ns.nspname NOT IN ('pg_catalog', 'information_schema')
          AND ns.nspname NOT LIKE 'pg_%'
          AND CASE WHEN to_regrole('paca_backup') IS NOT NULL
              THEN NOT has_schema_privilege('paca_backup', ns.oid, 'USAGE')
              ELSE TRUE END
    ),
    'schema_create_grants', (
        SELECT count(*)
        FROM pg_namespace AS ns
        WHERE ns.nspname NOT IN ('pg_catalog', 'information_schema')
          AND ns.nspname NOT LIKE 'pg_%'
          AND CASE WHEN to_regrole('paca_backup') IS NOT NULL
              THEN has_schema_privilege('paca_backup', ns.oid, 'CREATE')
              ELSE TRUE END
    ),
    'relation_count', (
        SELECT count(*)
        FROM pg_class AS rel
        JOIN pg_namespace AS ns ON ns.oid = rel.relnamespace
        WHERE ns.nspname NOT IN ('pg_catalog', 'information_schema')
          AND ns.nspname NOT LIKE 'pg_%'
          AND rel.relkind IN ('r', 'p', 'v', 'm', 'f')
    ),
    'relation_select_missing', (
        SELECT count(*)
        FROM pg_class AS rel
        JOIN pg_namespace AS ns ON ns.oid = rel.relnamespace
        WHERE ns.nspname NOT IN ('pg_catalog', 'information_schema')
          AND ns.nspname NOT LIKE 'pg_%'
          AND rel.relkind IN ('r', 'p', 'v', 'm', 'f')
          AND CASE WHEN to_regrole('paca_backup') IS NOT NULL
              THEN NOT has_table_privilege('paca_backup', rel.oid, 'SELECT')
              ELSE TRUE END
    ),
    'relation_write_privileges', (
        SELECT count(*)
        FROM pg_class AS rel
        JOIN pg_namespace AS ns ON ns.oid = rel.relnamespace
        WHERE ns.nspname NOT IN ('pg_catalog', 'information_schema')
          AND ns.nspname NOT LIKE 'pg_%'
          AND rel.relkind IN ('r', 'p', 'v', 'm', 'f')
          AND CASE WHEN to_regrole('paca_backup') IS NOT NULL
              THEN (
                  has_table_privilege('paca_backup', rel.oid, 'INSERT')
                  OR has_table_privilege('paca_backup', rel.oid, 'UPDATE')
                  OR has_table_privilege('paca_backup', rel.oid, 'DELETE')
                  OR has_table_privilege('paca_backup', rel.oid, 'TRUNCATE')
                  OR has_table_privilege('paca_backup', rel.oid, 'REFERENCES')
                  OR has_table_privilege('paca_backup', rel.oid, 'TRIGGER')
                  OR has_table_privilege('paca_backup', rel.oid, 'MAINTAIN')
                  OR has_any_column_privilege('paca_backup', rel.oid, 'INSERT')
                  OR has_any_column_privilege('paca_backup', rel.oid, 'UPDATE')
                  OR has_any_column_privilege('paca_backup', rel.oid, 'REFERENCES')
              )
              ELSE TRUE END
    ),
    'relation_maintain_privileges', (
        SELECT count(*)
        FROM pg_class AS rel
        JOIN pg_namespace AS ns ON ns.oid = rel.relnamespace
        WHERE ns.nspname NOT IN ('pg_catalog', 'information_schema')
          AND ns.nspname NOT LIKE 'pg_%'
          AND rel.relkind IN ('r', 'p', 'v', 'm', 'f')
          AND CASE WHEN to_regrole('paca_backup') IS NOT NULL
              THEN has_table_privilege('paca_backup', rel.oid, 'MAINTAIN')
              ELSE TRUE END
    ),
    'foreign_table_count', (
        SELECT count(*)
        FROM pg_class AS rel
        JOIN pg_namespace AS ns ON ns.oid = rel.relnamespace
        WHERE rel.relkind = 'f'
          AND ns.nspname NOT IN ('pg_catalog', 'information_schema')
          AND ns.nspname NOT LIKE 'pg_%'
    ),
    'sequence_count', (
        SELECT count(*)
        FROM pg_class AS seq
        JOIN pg_namespace AS ns ON ns.oid = seq.relnamespace
        WHERE seq.relkind = 'S'
          AND ns.nspname NOT IN ('pg_catalog', 'information_schema')
          AND ns.nspname NOT LIKE 'pg_%'
    ),
    'sequence_select_missing', (
        SELECT count(*)
        FROM pg_class AS seq
        JOIN pg_namespace AS ns ON ns.oid = seq.relnamespace
        WHERE seq.relkind = 'S'
          AND ns.nspname NOT IN ('pg_catalog', 'information_schema')
          AND ns.nspname NOT LIKE 'pg_%'
          AND CASE WHEN seq.relkind = 'S' AND to_regrole('paca_backup') IS NOT NULL
              THEN NOT has_sequence_privilege('paca_backup', seq.oid, 'SELECT')
              ELSE TRUE END
    ),
    'sequence_write_privileges', (
        SELECT count(*)
        FROM pg_class AS seq
        JOIN pg_namespace AS ns ON ns.oid = seq.relnamespace
        WHERE seq.relkind = 'S'
          AND ns.nspname NOT IN ('pg_catalog', 'information_schema')
          AND ns.nspname NOT LIKE 'pg_%'
          AND CASE WHEN seq.relkind = 'S' AND to_regrole('paca_backup') IS NOT NULL
              THEN (
                  has_sequence_privilege('paca_backup', seq.oid, 'USAGE')
                  OR has_sequence_privilege('paca_backup', seq.oid, 'UPDATE')
              )
              ELSE TRUE END
    ),
    'large_object_count', (
        SELECT count(*) FROM pg_largeobject_metadata
    ),
    'large_object_select_missing', (
        SELECT count(*)
        FROM pg_largeobject_metadata AS large_object
        WHERE CASE WHEN to_regrole('paca_backup') IS NOT NULL
            THEN NOT has_largeobject_privilege('paca_backup', large_object.oid, 'SELECT')
            ELSE TRUE END
    ),
    'large_object_update_privileges', (
        SELECT count(*)
        FROM pg_largeobject_metadata AS large_object
        WHERE CASE WHEN to_regrole('paca_backup') IS NOT NULL
            THEN has_largeobject_privilege('paca_backup', large_object.oid, 'UPDATE')
            ELSE TRUE END
    ),
    'security_definer_execute_count', (
        SELECT count(*)
        FROM pg_proc AS proc
        JOIN pg_namespace AS ns ON ns.oid = proc.pronamespace
        WHERE proc.prosecdef
          AND ns.nspname NOT IN ('pg_catalog', 'information_schema')
          AND ns.nspname NOT LIKE 'pg_%'
          AND CASE WHEN to_regrole('paca_backup') IS NOT NULL
              THEN has_function_privilege('paca_backup', proc.oid, 'EXECUTE')
              ELSE TRUE END
    ),
    'grant_option_count', (
        SELECT count(*)
        FROM pg_database AS db
        CROSS JOIN LATERAL aclexplode(db.datacl) AS acl
        WHERE db.datallowconn AND NOT db.datistemplate
          AND acl.grantee IN (
              0,
              COALESCE(to_regrole('paca_backup')::oid, 0),
              COALESCE(to_regrole('pg_read_all_data')::oid, 0)
          )
          AND acl.is_grantable
    ) + (
        SELECT count(*)
        FROM pg_namespace AS ns
        CROSS JOIN LATERAL aclexplode(ns.nspacl) AS acl
        WHERE ns.nspname NOT IN ('pg_catalog', 'information_schema')
          AND ns.nspname NOT LIKE 'pg_%'
          AND acl.grantee IN (
              0,
              COALESCE(to_regrole('paca_backup')::oid, 0),
              COALESCE(to_regrole('pg_read_all_data')::oid, 0)
          )
          AND acl.is_grantable
    ) + (
        SELECT count(*)
        FROM pg_class AS rel
        JOIN pg_namespace AS ns ON ns.oid = rel.relnamespace
        CROSS JOIN LATERAL aclexplode(rel.relacl) AS acl
        WHERE ns.nspname NOT IN ('pg_catalog', 'information_schema')
          AND ns.nspname NOT LIKE 'pg_%'
          AND rel.relkind IN ('r', 'p', 'v', 'm', 'S')
          AND acl.grantee IN (
              0,
              COALESCE(to_regrole('paca_backup')::oid, 0),
              COALESCE(to_regrole('pg_read_all_data')::oid, 0)
          )
          AND acl.is_grantable
    ) + (
        SELECT count(*)
        FROM pg_attribute AS attribute
        JOIN pg_class AS rel ON rel.oid = attribute.attrelid
        JOIN pg_namespace AS ns ON ns.oid = rel.relnamespace
        CROSS JOIN LATERAL aclexplode(
            attribute.attacl
        ) AS acl
        WHERE attribute.attnum > 0
          AND NOT attribute.attisdropped
          AND ns.nspname NOT IN ('pg_catalog', 'information_schema')
          AND ns.nspname NOT LIKE 'pg_%'
          AND rel.relkind IN ('r', 'p', 'v', 'm')
          AND acl.grantee IN (
              0,
              COALESCE(to_regrole('paca_backup')::oid, 0),
              COALESCE(to_regrole('pg_read_all_data')::oid, 0)
          )
          AND acl.is_grantable
    ) + (
        SELECT count(*)
        FROM pg_proc AS proc
        JOIN pg_namespace AS ns ON ns.oid = proc.pronamespace
        CROSS JOIN LATERAL aclexplode(
            proc.proacl
        ) AS acl
        WHERE ns.nspname NOT IN ('pg_catalog', 'information_schema')
          AND ns.nspname NOT LIKE 'pg_%'
          AND acl.grantee IN (
              0,
              COALESCE(to_regrole('paca_backup')::oid, 0),
              COALESCE(to_regrole('pg_read_all_data')::oid, 0)
          )
          AND acl.is_grantable
    ) + (
        SELECT count(*)
        FROM pg_largeobject_metadata AS large_object
        CROSS JOIN LATERAL aclexplode(
            large_object.lomacl
        ) AS acl
        WHERE acl.grantee IN (
              0,
              COALESCE(to_regrole('paca_backup')::oid, 0),
              COALESCE(to_regrole('pg_read_all_data')::oid, 0)
          )
          AND acl.is_grantable
    ),
    'owned_object_count', (
        SELECT
            (SELECT count(*) FROM pg_database
             WHERE datdba = to_regrole('paca_backup'))
          + (SELECT count(*) FROM pg_namespace
             WHERE nspowner = to_regrole('paca_backup'))
          + (SELECT count(*) FROM pg_class
             WHERE relowner = to_regrole('paca_backup'))
          + (SELECT count(*) FROM pg_proc
             WHERE proowner = to_regrole('paca_backup'))
          + (SELECT count(*) FROM pg_type
             WHERE typowner = to_regrole('paca_backup'))
          + (SELECT count(*) FROM pg_largeobject_metadata
             WHERE lomowner = to_regrole('paca_backup'))
          + (SELECT count(*) FROM pg_extension
             WHERE extowner = to_regrole('paca_backup'))
          + (SELECT count(*) FROM pg_foreign_server
             WHERE srvowner = to_regrole('paca_backup'))
          + (SELECT count(*) FROM pg_foreign_data_wrapper
             WHERE fdwowner = to_regrole('paca_backup'))
          + (SELECT count(*) FROM pg_tablespace
             WHERE spcowner = to_regrole('paca_backup'))
          + (SELECT count(*) FROM pg_publication
             WHERE pubowner = to_regrole('paca_backup'))
          + (SELECT count(*) FROM pg_language
             WHERE lanowner = to_regrole('paca_backup'))
          + (SELECT count(*) FROM pg_event_trigger
             WHERE evtowner = to_regrole('paca_backup'))
    )
)::text;
COMMIT;
"""


def terminate_for_cleanup(signum: int, _frame) -> None:
    """Turn orchestrator termination into a catchable cleanup path."""
    raise KeyboardInterrupt(f"received termination signal {signum}")


def required(name: str) -> str:
    value = os.environ.get(name, "")
    if not value:
        raise RuntimeError(f"required configuration missing: {name}")
    return value


def validate_backup_database_identity(database_url: str) -> None:
    """Require the dedicated, non-application backup login; never fall back to admin DSNs."""
    parts = urlsplit(database_url)
    if (
        parts.scheme not in {"postgres", "postgresql"}
        or not parts.hostname
        or not parts.username
        or not parts.password
        or not parts.path
        or parts.path == "/"
    ):
        raise RuntimeError("backup_database_url_invalid")
    if unquote(parts.username) != "paca_backup":
        raise RuntimeError("backup_database_role_mismatch")


def run(args: list[str], *, stdout=None, env: dict[str, str] | None = None) -> subprocess.CompletedProcess:
    source_env = env.copy() if env is not None else os.environ.copy()
    process_env = _subprocess_environment(source_env)
    safe_args = list(args)
    extracted_password: str | None = None
    password_variants: set[str] = set()
    for index, argument in enumerate(safe_args):
        if not isinstance(argument, str) or not argument.startswith(("postgres://", "postgresql://")):
            continue
        parts = urlsplit(argument)
        if parts.password is None:
            continue
        hostname = parts.hostname or ""
        if not hostname:
            raise RuntimeError("PostgreSQL connection URL is invalid")
        host = f"[{hostname}]" if ":" in hostname else hostname
        if parts.port is not None:
            host = f"{host}:{parts.port}"
        username = quote(unquote(parts.username or ""), safe="")
        netloc = f"{username}@{host}" if username else host
        safe_args[index] = urlunsplit((parts.scheme, netloc, parts.path, parts.query, parts.fragment))
        password = unquote(parts.password)
        if extracted_password is not None and extracted_password != password:
            raise RuntimeError("one subprocess command cannot use multiple PostgreSQL passwords")
        extracted_password = password
        password_variants.add(password)
        password_variants.add(quote(password, safe=""))
    if extracted_password is not None:
        configured_password = process_env.get("PGPASSWORD")
        if configured_password and configured_password != extracted_password:
            raise RuntimeError("PostgreSQL URL password conflicts with the selected subprocess environment")
        process_env["PGPASSWORD"] = extracted_password
    try:
        return subprocess.run(
            safe_args, check=True, stdout=stdout if stdout is not None else subprocess.PIPE,
            stderr=subprocess.PIPE, text=stdout is None, env=process_env,
        )
    except subprocess.CalledProcessError as exc:
        detail = exc.stderr
        if isinstance(detail, bytes):
            detail = detail.decode("utf-8", errors="replace")
        detail = detail if isinstance(detail, str) else ""
        for variable in (
            "PGPASSWORD",
            "PACA_BACKUP_ENCRYPTION_KEY_HEX",
            "PACA_BACKUP_EXPORT_KEY_HEX",
            "PACA_TENANT_CONTEXT_HMAC_KEY",
            "AWS_SECRET_ACCESS_KEY",
        ):
            secret = process_env.get(variable, "")
            if secret:
                password_variants.add(secret)
                password_variants.add(quote(secret, safe=""))
        for secret in sorted(password_variants, key=len, reverse=True):
            if secret:
                detail = detail.replace(secret, "[REDACTED]")
        safe_detail = detail.strip()[:2000]
        suffix = f": {safe_detail}" if safe_detail else ""
        raise RuntimeError(f"subprocess failed with exit code {exc.returncode}{suffix}") from None


def require_binary(name: str) -> None:
    if shutil.which(name) is None:
        raise RuntimeError(f"required binary unavailable: {name}")


def postgres_os_command(args: list[str]) -> list[str]:
    if os.geteuid() == 0:
        setpriv = shutil.which("setpriv")
        if not setpriv:
            raise RuntimeError("setpriv is required to isolate the PostgreSQL restore")
        return [
            setpriv, "--reuid=postgres", "--regid=postgres", "--init-groups",
            "--no-new-privs", "--", *args,
        ]
    return args


def load_encryption_key(key_hex: str) -> bytes:
    if not re.fullmatch(r"[0-9a-fA-F]{64}", key_hex):
        raise RuntimeError("backup encryption key must be exactly 32 bytes (64 hexadecimal characters)")
    return bytes.fromhex(key_hex)


def write_ca_certificate(pem: str, path: Path) -> Path:
    if not re.search(
        rb"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----",
        pem.encode("utf-8"),
        flags=re.DOTALL,
    ):
        raise RuntimeError("DB_CA_PEM must contain a PEM-encoded CA certificate")
    path.write_text(pem, encoding="utf-8")
    os.chmod(path, 0o600)
    return path


def isolated_restore_environment() -> dict[str, str]:
    # Do not pass the source database DSN, S3 credentials, or encryption key
    # into the temporary local PostgreSQL processes.
    env = {
        "PATH": os.environ.get("PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"),
        "HOME": os.environ.get("HOME", "/tmp"),
    }
    for name in ("LANG", "LC_ALL", "LC_CTYPE", "TZ"):
        if name in os.environ:
            env[name] = os.environ[name]
    if os.geteuid() == 0:
        postgres = pwd.getpwnam("postgres")
        env.update({"HOME": postgres.pw_dir, "USER": "postgres", "LOGNAME": "postgres"})
    return env


def secure_database_uri(base_url: str, ca_path: str) -> str:
    parts = urlsplit(base_url)
    if parts.scheme not in {"postgres", "postgresql"} or not parts.hostname:
        raise RuntimeError("DATABASE_URL is not a valid PostgreSQL URI")
    query = [
        (key, value)
        for key, value in parse_qsl(parts.query, keep_blank_values=True)
        if key.lower() not in {"sslmode", "sslrootcert"}
    ]
    query.extend([("sslmode", "verify-full"), ("sslrootcert", ca_path)])
    return urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(query), ""))


def database_uri(base_url: str, database: str, ca_path: str) -> str:
    secure_url = secure_database_uri(base_url, ca_path)
    parts = urlsplit(secure_url)
    return urlunsplit((parts.scheme, parts.netloc, "/" + quote(database, safe=""), parts.query, ""))


def scalar(db_url: str, sql: str, *, env: dict[str, str] | None = None) -> str:
    result = run([
        "psql", "--no-psqlrc", "--tuples-only", "--no-align",
        "--set=ON_ERROR_STOP=1", "--dbname", db_url, "-c", sql,
    ], env=env)
    return result.stdout.strip()


def object_count(db_url: str, *, env: dict[str, str] | None = None) -> int:
    return int(scalar(db_url, """
        SELECT count(*)
        FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
        WHERE n.nspname <> 'information_schema'
          AND n.nspname NOT LIKE 'pg_%'
          AND c.relkind IN ('r','p','v','m','S','f')
    """, env=env))


RUNTIME_AUDIT_SQL = r"""
BEGIN READ ONLY;
SET LOCAL statement_timeout = '10s';
SELECT jsonb_build_object(
    'current_user', current_user,
    'session_user', session_user,
    'role', (
        SELECT jsonb_build_object(
            'login', rolcanlogin,
            'superuser', rolsuper,
            'create_role', rolcreaterole,
            'create_database', rolcreatedb,
            'inherit', rolinherit,
            'bypass_rls', rolbypassrls,
            'replication', rolreplication
        )
        FROM pg_roles WHERE rolname = current_user
    ),
    'database_create', has_database_privilege(current_user, current_database(), 'CREATE'),
    'public_schema_usage', has_schema_privilege(current_user, 'public', 'USAGE'),
    'public_schema_create', has_schema_privilege(current_user, 'public', 'CREATE'),
    'private_schema_usage', has_schema_privilege(current_user, 'paca_private', 'USAGE'),
    'private_key_select', COALESCE((
        SELECT CASE
            WHEN has_schema_privilege(current_user, private_schema.oid, 'USAGE') THEN
                COALESCE((
                    SELECT has_table_privilege(current_user, private_table.oid, 'SELECT')
                    FROM pg_class AS private_table
                    WHERE private_table.relnamespace = private_schema.oid
                      AND private_table.relname = 'tenant_context_keys'
                      AND private_table.relkind IN ('r', 'p')
                ), FALSE)
            ELSE FALSE
        END
        FROM pg_namespace AS private_schema
        WHERE private_schema.nspname = 'paca_private'
    ), FALSE),
    'row_security_setting', current_setting('row_security'),
    'memberships', (
        SELECT COALESCE(jsonb_agg(parent.rolname ORDER BY parent.rolname), '[]'::jsonb)
        FROM pg_auth_members AS membership
        JOIN pg_roles AS member ON member.oid = membership.member
        JOIN pg_roles AS parent ON parent.oid = membership.roleid
        WHERE member.rolname = current_user
    )
)::text;
COMMIT;
"""

def audit_pre_upgrade_privileges_read_only(database_url: str, ca_pem: str) -> dict[str, object]:
    """Run the checked-in, read-only ACL/ownership inventory as a trusted administrator."""
    sql_path = Path(__file__).with_name("audit_pre_upgrade_privileges.sql")
    if not sql_path.is_file():
        raise RuntimeError("read-only pre-upgrade privilege inventory SQL is unavailable")
    sql_text = sql_path.read_text(encoding="utf-8")
    if (
        "BEGIN TRANSACTION READ ONLY;" not in sql_text
        or not sql_text.rstrip().endswith("COMMIT;")
    ):
        raise RuntimeError("pre-upgrade privilege inventory is not an explicitly read-only transaction")

    with tempfile.TemporaryDirectory(prefix="paca-preupgrade-audit-") as temporary:
        ca_path = write_ca_certificate(ca_pem, Path(temporary) / "railway-postgres-ca.pem")
        secure_url = secure_database_uri(database_url, str(ca_path))
        identity_result = run([
            "psql", "--no-psqlrc", "--quiet", "--tuples-only", "--no-align",
            "--set=ON_ERROR_STOP=1", "--dbname", secure_url, "-c",
            """
            SELECT jsonb_build_object(
                'database', current_database(),
                'current_user', current_user,
                'session_user', session_user,
                'superuser', COALESCE(
                    (SELECT rolsuper FROM pg_roles WHERE rolname = current_user),
                    FALSE
                )
            )::text;
            """,
        ])
        identity_lines = [
            line.strip()
            for line in identity_result.stdout.splitlines()
            if line.strip().startswith("{") and line.strip().endswith("}")
        ]
        if len(identity_lines) != 1:
            raise RuntimeError("pre-upgrade privilege audit returned an unexpected identity result")
        try:
            identity = json.loads(identity_lines[0])
        except json.JSONDecodeError:
            raise RuntimeError("pre-upgrade privilege audit returned an invalid identity document") from None
        if not isinstance(identity, dict):
            raise TypeError("pre-upgrade privilege audit returned an invalid identity document")
        if (
            identity.get("current_user") != identity.get("session_user")
            or identity.get("current_user") == "paca_runtime"
            or identity.get("superuser") is not True
        ):
            raise RuntimeError(
                "pre-upgrade privilege audit requires a direct trusted superuser session; "
                "no inventory was run"
            )

        inventory_result = run([
            "psql", "--no-psqlrc", "--quiet", "--set=ON_ERROR_STOP=1",
            "--dbname", secure_url, "--file", str(sql_path),
        ])
        inventory = inventory_result.stdout
        if not isinstance(inventory, str) or not inventory.strip():
            raise RuntimeError("pre-upgrade privilege inventory returned no output")
        if len(inventory) > 500_000:
            raise RuntimeError(
                "pre-upgrade privilege inventory exceeds the safe log-output limit; "
                "no inventory was reported"
            )

        return {
            "event": "PACA_PROTOTYPE_PREUPGRADE_PRIVILEGE_AUDIT_PASS",
            "database": identity.get("database"),
            "migration_operator": identity.get("current_user"),
            "session_identity": identity.get("session_user"),
            "operator_superuser": True,
            "inventory_sql_sha256": hashlib.sha256(sql_text.encode("utf-8")).hexdigest(),
            "inventory_scope": (
                "all login roles and memberships; database, schema, relation, routine, type, large-object and default ACLs; "
                "object ownership; RLS policies, constraints, non-internal triggers and sequence dependencies; "
                "view dependencies; current database sessions"
            ),
            "inventory_output_sha256": hashlib.sha256(inventory.encode("utf-8")).hexdigest(),
            "inventory_output": inventory.strip(),
            "changes_applied": False,
            "sensitive_key_material_returned": False,
            "connection_credentials_returned": False,
        }



def audit_backup_identity_read_only(database_url: str, ca_pem: str) -> dict[str, object]:
    """Verify the dedicated backup login has only enumerated read access in every database.

    The approved profile is intentionally powerful in confidentiality terms:
    BYPASSRLS plus pg_read_all_data can read every tenant's rows. It must be
    isolated as a backup-only identity and must never be used by the API.
    """
    with tempfile.TemporaryDirectory(prefix="paca-backup-identity-audit-") as temporary:
        ca_path = write_ca_certificate(ca_pem, Path(temporary) / "railway-postgres-ca.pem")
        secure_url = secure_database_uri(database_url, str(ca_path))

        def inspect_database(target_url: str) -> dict[str, object]:
            result = run([
                "psql", "--no-psqlrc", "--quiet", "--tuples-only", "--no-align",
                "--set=ON_ERROR_STOP=1", "--dbname", target_url, "-c",
                BACKUP_IDENTITY_AUDIT_SQL,
            ])
            output = [
                line.strip()
                for line in result.stdout.splitlines()
                if line.strip().startswith("{") and line.strip().endswith("}")
            ]
            if len(output) != 1:
                raise RuntimeError("backup identity audit returned an unexpected result shape")
            try:
                report = json.loads(output[0])
            except json.JSONDecodeError:
                raise RuntimeError("backup identity audit returned invalid JSON") from None
            if not isinstance(report, dict):
                raise TypeError("backup identity audit returned an invalid document")
            return report

        first = inspect_database(secure_url)
        role = first.get("role")
        if first.get("current_user") != "paca_backup" or first.get("session_user") != "paca_backup":
            raise RuntimeError("backup database URL must authenticate directly as paca_backup")
        if not isinstance(role, dict):
            raise TypeError("dedicated paca_backup role metadata is not an object")
        if first.get("server_version_num", 0) < 180000:
            raise RuntimeError("dedicated backup audit requires PostgreSQL 18 or newer")
        if (
            role.get("login") is not True
            or role.get("superuser") is not False
            or role.get("create_role") is not False
            or role.get("create_database") is not False
            or role.get("inherit") is not True
            or role.get("bypass_rls") is not True
            or role.get("replication") is not False
        ):
            raise RuntimeError("paca_backup role attributes do not match the constrained read-only profile")
        if (
            first.get("effective_memberships") != ["pg_read_all_data"]
            or first.get("pg_read_all_data_inherited") is not True
            or first.get("pg_read_all_data_set_role_allowed") is not False
            or first.get("pg_read_all_data_admin_option") is not False
        ):
            raise RuntimeError(
                "paca_backup must inherit only pg_read_all_data without SET ROLE or admin option"
            )

        if first.get("non_connectable_database_count") != 0:
            raise RuntimeError("backup identity audit found non-template databases with connections disabled")

        databases = first.get("databases")
        if not isinstance(databases, list) or not databases:
            raise RuntimeError("backup identity audit found no connectable non-template databases")
        names: list[str] = []
        for database in databases:
            if not isinstance(database, dict):
                raise TypeError("backup identity audit database inventory entry is not an object")
            name = database.get("name")
            if not isinstance(name, str) or not name or name in names:
                raise RuntimeError("backup identity audit found an invalid or duplicate database name")
            if (
                database.get("allow_connections") is not True
                or database.get("connect") is not True
                or database.get("create") is not False
                or not isinstance(database.get("temporary"), bool)
            ):
                raise RuntimeError("paca_backup database CONNECT/CREATE privileges are unsafe")
            names.append(name)

        current_database = first.get("database")
        if current_database not in names:
            raise RuntimeError("backup identity audit connection database is outside the dump inventory")

        database_inventory = {
            entry["name"]: entry for entry in databases
        }
        temporary_database_privilege_databases = sorted(
            name for name, entry in database_inventory.items()
            if entry["temporary"] is True
        )
        inspected: list[dict[str, object]] = []
        for name in sorted(names):
            report = first if name == current_database else inspect_database(
                database_uri(secure_url, name, str(ca_path))
            )
            if report.get("database") != name:
                raise RuntimeError("backup identity audit connected to an unexpected database")
            if report.get("current_user") != "paca_backup" or report.get("session_user") != "paca_backup":
                raise RuntimeError("backup identity changed across database connections")
            db_privileges = report.get("database_privileges")
            if (
                not isinstance(db_privileges, dict)
                or db_privileges.get("connect") is not True
                or db_privileges.get("create") is not False
                or not isinstance(db_privileges.get("temporary"), bool)
                or db_privileges.get("temporary") is not database_inventory[name]["temporary"]
            ):
                raise RuntimeError(f"paca_backup database privileges are unsafe or inconsistent in {name}")
            required_zero_counts = (
                "schema_usage_missing",
                "schema_create_grants",
                "relation_select_missing",
                "relation_write_privileges",
                "relation_maintain_privileges",
                "foreign_table_count",
                "sequence_select_missing",
                "sequence_write_privileges",
                "large_object_select_missing",
                "large_object_update_privileges",
                "security_definer_execute_count",
                "grant_option_count",
                "owned_object_count",
            )
            if any(report.get(field) != 0 for field in required_zero_counts):
                raise RuntimeError(f"paca_backup read/write privileges are incomplete or unsafe in {name}")
            inspected.append({
                "database": name,
                "schemas_checked": report.get("schema_count"),
                "relations_checked": report.get("relation_count"),
                "sequences_checked": report.get("sequence_count"),
                "large_objects_checked": report.get("large_object_count"),
            })

        return {
            "event": "PACA_PROTOTYPE_BACKUP_IDENTITY_AUDIT_PASS",
            "backup_role": "paca_backup",
            "effective_memberships": ["pg_read_all_data"],
            "bypass_rls_enabled": True,
            "tested_databases": inspected,
            "temporary_database_privilege_databases": temporary_database_privilege_databases,
            "temporary_database_privilege_is_session_scoped": True,
            "all_tenant_data_readable": True,
            "persistent_database_write_privileges_detected": False,
            "security_definer_functions_executable": False,
            "changes_applied": False,
            "credentials_returned": False,
            "risk_statement": (
                "BYPASSRLS and pg_read_all_data permit reading data across tenant boundaries; "
                "keep this credential isolated to the backup runner and restrict access to its encrypted outputs."
            ),
        }


def audit_database_read_only(
    database_url: str,
    ca_pem: str,
    expected_hmac_key: str,
    expected_key_id: str,
    runtime_database_url: str,
) -> dict:
    """Inspect admin catalogs and the real API runtime login without writes."""
    if not re.fullmatch(r"[0-9a-fA-F]{64}", expected_hmac_key):
        raise RuntimeError("expected HMAC key must be exactly 32 bytes of hexadecimal")
    if not re.fullmatch(r"[A-Za-z0-9._-]{1,32}", expected_key_id):
        raise RuntimeError("expected HMAC key ID is invalid")
    with tempfile.TemporaryDirectory(prefix="paca-db-audit-") as temporary:
        ca_path = write_ca_certificate(ca_pem, Path(temporary) / "railway-postgres-ca.pem")
        secure_url = secure_database_uri(database_url, str(ca_path))
        result = run([
            "psql", "--no-psqlrc", "--quiet", "--tuples-only", "--no-align",
            "--set=ON_ERROR_STOP=1", "--dbname", secure_url, "-c", DATABASE_AUDIT_SQL,
        ])
        output = [
            line.strip()
            for line in result.stdout.splitlines()
            if line.strip().startswith("{") and line.strip().endswith("}")
        ]
        if len(output) != 1:
            raise RuntimeError("read-only database audit returned an unexpected result shape")
        try:
            report = json.loads(output[0])
        except json.JSONDecodeError:
            raise RuntimeError("read-only database audit returned invalid JSON") from None
        if not isinstance(report, dict):
            raise TypeError("read-only database audit returned an invalid document")
        key_store = report.get("tenant_context_key_store")
        if not isinstance(key_store, dict):
            raise TypeError("tenant context key-store metadata has an invalid type")
        fingerprints = key_store.pop("key_fingerprints_sha256", {})
        enabled_key_ids = key_store.pop("enabled_key_ids", [])
        expected_fingerprint = hashlib.sha256(bytes.fromhex(expected_hmac_key)).hexdigest()
        key_store["configured_key_id"] = expected_key_id
        key_store["configured_key_is_only_enabled_key"] = (
            key_store.get("enabled_count") == 1
            and enabled_key_ids == [expected_key_id]
        )
        key_store["configured_key_matches_database"] = (
            key_store["configured_key_is_only_enabled_key"]
            and isinstance(fingerprints, dict)
            and fingerprints.get(expected_key_id) == expected_fingerprint
        )
        if not key_store["configured_key_matches_database"]:
            raise RuntimeError("API HMAC key is not the only enabled database key or its fingerprint does not match")
        runtime_url = secure_database_uri(runtime_database_url, str(ca_path))
        runtime_result = run([
            "psql", "--no-psqlrc", "--quiet", "--tuples-only", "--no-align",
            "--set=ON_ERROR_STOP=1", "--dbname", runtime_url, "-c", RUNTIME_AUDIT_SQL,
        ])
        runtime_output = [
            line.strip()
            for line in runtime_result.stdout.splitlines()
            if line.strip().startswith("{") and line.strip().endswith("}")
        ]
        if len(runtime_output) != 1:
            raise RuntimeError("runtime-role audit returned an unexpected result shape")
        try:
            runtime_report = json.loads(runtime_output[0])
        except json.JSONDecodeError:
            raise RuntimeError("runtime-role audit returned invalid JSON") from None
        if not isinstance(runtime_report, dict):
            raise TypeError("runtime-role audit returned an invalid document")
        report["api_runtime_connection"] = runtime_report
        report["api_runtime_connection"]["authenticated_as_runtime_role"] = (
            runtime_report.get("current_user") == "paca_runtime"
            and runtime_report.get("session_user") == "paca_runtime"
        )
        report["api_runtime_connection"]["private_key_store_is_inaccessible"] = (
            runtime_report.get("private_schema_usage") is False
            and runtime_report.get("private_key_select") is False
        )
        runtime_role = runtime_report.get("role")
        report["api_runtime_connection"]["role_is_least_privilege"] = (
            isinstance(runtime_role, dict)
            and all(
                runtime_role.get(flag) is False
                for flag in ("superuser", "create_role", "create_database", "bypass_rls", "replication")
            )
            and runtime_report.get("database_create") is False
            and runtime_report.get("public_schema_create") is False
            and runtime_report.get("memberships") == []
            and runtime_report.get("row_security_setting") == "on"
        )
        if not report["api_runtime_connection"]["authenticated_as_runtime_role"]:
            raise RuntimeError("API database URL did not authenticate as paca_runtime")
        if not report["api_runtime_connection"]["private_key_store_is_inaccessible"]:
            raise RuntimeError("API runtime connection can access the private tenant-key store")
        if not report["api_runtime_connection"]["role_is_least_privilege"]:
            raise RuntimeError("API runtime database role does not satisfy the least-privilege checks")
        report["event"] = "PACA_PROTOTYPE_DATABASE_READONLY_AUDIT"
        report["sensitive_key_material_returned"] = False
        report["hmac_key_material_returned"] = False
        return report



def wrap_backup_encryption_key(key: bytes, public_key_pem: str) -> dict:
    """Wrap the existing backup key to a separately held RSA private key."""
    try:
        public_key = serialization.load_pem_public_key(public_key_pem.encode("utf-8"))
    except (TypeError, ValueError):
        raise RuntimeError("backup escrow public key is not valid PEM") from None
    if not isinstance(public_key, rsa.RSAPublicKey) or public_key.key_size < 3072:
        raise RuntimeError("backup escrow public key must be RSA with at least 3072 bits")
    public_der = public_key.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    ciphertext = public_key.encrypt(
        key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=b"PACA-PROTOTYPE-BACKUP-KEY-ESCROW-V1",
        ),
    )
    return {
        "event": "PACA_PROTOTYPE_BACKUP_KEY_ESCROW_WRAPPED",
        "format": "paca-backup-key-escrow-v1",
        "algorithm": "RSA-OAEP-SHA256",
        "public_key_fingerprint_sha256": hashlib.sha256(public_der).hexdigest(),
        "wrapped_key_base64": base64.b64encode(ciphertext).decode("ascii"),
        "created_at": datetime.now(UTC).isoformat(),
        "note": "The wrapped value is not the plaintext backup key. Keep the matching private PEM offline and separate from the backup bucket.",
    }


def backup_key_challenge_proof(key: bytes, challenge_hex: str) -> str:
    """Prove a locally unwrapped escrow key matches the configured backup key."""
    if not re.fullmatch(r"[0-9a-fA-F]{64}", challenge_hex):
        raise RuntimeError("backup escrow challenge must be exactly 32 bytes of hexadecimal")
    challenge = bytes.fromhex(challenge_hex)
    message = b"PACA-BACKUP-ESCROW-CHECK-V1\x00" + challenge
    return hmac.new(key, message, hashlib.sha256).hexdigest()


def decrypt_encrypted_object(payload: bytes, key: bytes, object_key: str) -> bytes:
    if not payload.startswith(MAGIC) or len(payload) < len(MAGIC) + 12 + 16:
        raise RuntimeError("encrypted backup object has an invalid envelope")
    nonce_start = len(MAGIC)
    nonce = payload[nonce_start:nonce_start + 12]
    ciphertext = payload[nonce_start + 12:]
    try:
        return AESGCM(key).decrypt(
            nonce, ciphertext, AAD_PREFIX + object_key.encode("utf-8")
        )
    except InvalidTag:
        raise RuntimeError("encrypted backup object failed authentication") from None


def create_s3_client(bucket: str, endpoint: str, access_key: str, secret_key: str):
    endpoint_parts = urlsplit(endpoint)
    if (
        endpoint_parts.scheme.lower() != "https"
        or not endpoint_parts.hostname
        or endpoint_parts.username is not None
        or endpoint_parts.password is not None
        or endpoint_parts.query
        or endpoint_parts.fragment
    ):
        raise RuntimeError(
            "S3_ENDPOINT must be an HTTPS URL without embedded credentials, query or fragment"
        )
    return boto3.client(
        "s3", endpoint_url=endpoint,
        region_name=os.environ.get("AWS_DEFAULT_REGION") or "auto",
        aws_access_key_id=access_key, aws_secret_access_key=secret_key,
        config=Config(signature_version="s3v4", s3={"addressing_style": "virtual"},
                      retries={"max_attempts": 3, "mode": "standard"}),
    )


def safe_extract_archive(bundle: tarfile.TarFile, destination: Path) -> None:
    """Extract only regular files/directories without links or path traversal.

    This avoids relying on Python 3.12's tarfile extraction filter and keeps
    the same safety rules on the Python 3.11 runtime used by the runner image.
    """
    destination.mkdir(parents=True, exist_ok=True, mode=0o700)
    root = destination.resolve(strict=True)
    seen: set[str] = set()

    for member in bundle.getmembers():
        name = member.name
        if not name or "\x00" in name or "\\" in name:
            raise RuntimeError("backup archive contains an invalid member path")
        normalized_name = name.removesuffix("/")
        parts = normalized_name.split("/")
        if (
            not normalized_name
            or normalized_name.startswith("/")
            or any(part in {"", ".", ".."} for part in parts)
        ):
            raise RuntimeError("backup archive contains an unsafe member path")
        relative = PurePosixPath(normalized_name)
        key = relative.as_posix()
        if key in seen:
            raise RuntimeError("backup archive contains duplicate member paths")
        seen.add(key)

        target = root.joinpath(*relative.parts)
        parent = target.parent
        parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        if not parent.resolve(strict=True).is_relative_to(root):
            raise RuntimeError("backup archive member escaped the restore directory")

        if member.isdir():
            if target.exists() and not target.is_dir():
                raise RuntimeError("backup archive directory conflicts with an existing file")
            target.mkdir(parents=True, exist_ok=True, mode=0o700)
            os.chmod(target, 0o700)
            continue
        if not member.isfile():
            # Refuse symbolic/hard links, devices, FIFOs and all other special
            # entries. The PACA archive only needs plain database dump files.
            raise RuntimeError("backup archive contains an unsupported member type")
        if target.exists():
            raise RuntimeError("backup archive file conflicts with an existing path")
        source = bundle.extractfile(member)
        if source is None:
            raise RuntimeError("backup archive file could not be read")
        with source, target.open("xb") as output:
            shutil.copyfileobj(source, output)
        os.chmod(target, 0o600)




def _check_restore_receipt(manifest: dict, receipt: dict) -> bool:
    """Bind every restored database to the authenticated manifest before reporting."""
    error = "restored database inventory differs from backup manifest"
    rows = receipt.get("restored_databases")
    sources = {entry["name"]: entry for entry in manifest["databases"]}
    if (receipt.get("globals_export_present") is not True or not sources
            or len(sources) != len(manifest["databases"])
            or not isinstance(rows, list) or len(rows) != len(sources)):
        raise RuntimeError(error)
    full = manifest["format"] == "paca-postgresql-prototype-backup-v2"
    for row in rows:
        name = row.get("database") if isinstance(row, dict) else None
        if not isinstance(name, str) or name not in sources:
            raise RuntimeError(error)
        source = sources.pop(name)
        if (type(row.get("user_objects")) is not int
                or row["user_objects"] != source["user_object_count"]
                or row.get("data_integrity_verified") is not full):
            raise RuntimeError(error)
        if full:
            fingerprint = source["data_fingerprint"]
            if (row.get("verification_level") != "snapshot_consistent_logical_data"
                    or type(row.get("row_count")) is not int
                    or row["row_count"] != fingerprint["row_count"]
                    or row.get("data_fingerprint_sha256") != fingerprint["sha256"]):
                raise RuntimeError(error)
        elif row.get("verification_level") != "object_inventory_only":
            raise RuntimeError(error)
    return full


def rehearse_orphan_restore(
    s3, bucket: str, key: bytes, object_key: str, namespace: str | None = None,
) -> dict:
    """Read-only storage rehearsal. Use an isolated runner with list/get access only."""
    return _reconcile_orphan_backup(
        s3, bucket, key, object_key, namespace, lambda _stage: None, read_only=True,
    )


def reconcile_orphan_backup(
    s3, bucket: str, key: bytes, object_key: str, namespace: str | None = None
) -> dict:
    """Reconcile one retained backup, with bounded, non-sensitive failure diagnostics."""
    stage = "namespace_validation"

    def advance(next_stage: str) -> None:
        nonlocal stage
        stage = next_stage

    try:
        return _reconcile_orphan_backup(s3, bucket, key, object_key, namespace, advance)
    except (Exception, KeyboardInterrupt) as exc:
        # Do not emit exception messages, archive contents, object keys, database
        # identifiers, or subprocess stderr. Keep the original failure semantics.
        print(json.dumps({
            "event": "PACA_BACKUP_RECONCILIATION_FAILED",
            "stage": stage,
            "error_type": type(exc).__name__,
        }, separators=(",", ":"), sort_keys=True), flush=True)
        raise


def _reconcile_orphan_backup(
    s3, bucket: str, key: bytes, object_key: str, namespace: str | None,
    advance: Callable[[str], None], *, read_only: bool = False,
) -> dict:
    """Create an authenticated sidecar for one retained backup that lacks evidence.

    Legacy v1 archives can only be verified at object-inventory level because
    they do not contain a source data fingerprint. The sidecar records that
    limitation explicitly; it never upgrades an inventory-only restore into a
    full data-integrity PASS and never deletes or overwrites an existing object.
    """
    prefix = backup_namespace(namespace)
    if not isinstance(object_key, str) or not re.fullmatch(
        re.escape(prefix) + r"/postgres-[0-9]{8}T[0-9]{6}Z(?:-[0-9a-f]{32})?\.pacaenc",
        object_key,
    ):
        raise RuntimeError("orphan backup object key is outside the approved PACA backup namespace")
    advance("object_inventory")
    evidence_key = object_key + ".evidence.pacaenc"
    listed_keys: set[str] = set()
    continuation_token = None
    while True:
        request = {"Bucket": bucket, "Prefix": f"{prefix}/"}
        if continuation_token:
            request["ContinuationToken"] = continuation_token
        page = s3.list_objects_v2(**request)
        listed_keys.update(
            entry["Key"] for entry in page.get("Contents", [])
            if isinstance(entry.get("Key"), str)
        )
        if not page.get("IsTruncated"):
            break
        continuation_token = page.get("NextContinuationToken")
        if not continuation_token:
            raise RuntimeError("bucket listing was truncated without a continuation token")
    if object_key not in listed_keys:
        raise RuntimeError("requested orphan backup object does not exist")
    if evidence_key in listed_keys:
        raise RuntimeError("recovery evidence already exists; refusing to overwrite it")

    advance("download_and_checksum")
    backup_response = s3.get_object(Bucket=bucket, Key=object_key)
    backup_ciphertext = backup_response["Body"].read()
    encrypted_sha = hashlib.sha256(backup_ciphertext).hexdigest()
    metadata_sha = backup_response.get("Metadata", {}).get("sha256")
    if metadata_sha and metadata_sha != encrypted_sha:
        raise RuntimeError("orphan backup object metadata checksum mismatch")
    advance("archive_authentication")
    plaintext = decrypt_encrypted_object(backup_ciphertext, key, object_key)
    plaintext_sha = hashlib.sha256(plaintext).hexdigest()

    advance("archive_extraction")
    with tempfile.TemporaryDirectory(prefix="paca-orphan-reconcile-") as temporary:
        root = Path(temporary)
        archive_path = root / "downloaded-backup.tar.gz"
        archive_path.write_bytes(plaintext)
        restore_dir = root / "restored"
        restore_dir.mkdir(mode=0o700)
        with tarfile.open(archive_path, "r:gz") as archive:
            safe_extract_archive(archive, restore_dir)
        advance("manifest_validation")
        manifest_path = restore_dir / "manifest.json"
        if not manifest_path.is_file():
            raise RuntimeError("orphan backup archive is missing its manifest")
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        databases = validate_restore_manifest(restore_dir, manifest)
        advance("isolated_restore")
        restore_result = restore_test(restore_dir, manifest)

    advance("restore_result_validation")
    full_integrity = _check_restore_receipt(manifest, restore_result)
    if read_only:
        return {
            "event": "PACA_ARCHIVE_REHEARSAL",
            "encrypted_sha256": encrypted_sha,
            "database_count": len(databases),
            "data_integrity_verified": full_integrity,
            "verification_level": (
                "snapshot_consistent_logical_data" if full_integrity else "object_inventory_only"
            ),
        }
    evidence_event = (
        "PACA_PROTOTYPE_BACKUP_RESTORE_PASS"
        if full_integrity
        else "PACA_PROTOTYPE_BACKUP_RESTORE_INVENTORY_ONLY"
    )
    evidence = {
        "event": evidence_event,
        "object_key": object_key,
        "encrypted_sha256": encrypted_sha,
        "plaintext_archive_sha256": plaintext_sha,
        "database_count": len(databases),
        "databases": [
            {"name": entry["name"], "user_object_count": entry["user_object_count"]}
            for entry in databases
        ],
        "server_version": manifest.get("server_version"),
        "downloaded_and_decrypted": True,
        "restore_test": restore_result,
        "reconciled_orphan": True,
        "data_integrity_verified": full_integrity,
        "verification_level": (
            "snapshot_consistent_logical_data" if full_integrity else "object_inventory_only"
        ),
        "verified_at": datetime.now(UTC).isoformat(),
    }
    advance("evidence_encryption")
    evidence_plain = json.dumps(
        evidence, separators=(",", ":"), sort_keys=True,
    ).encode("utf-8")
    nonce = os.urandom(12)
    encrypted_evidence = MAGIC + nonce + AESGCM(key).encrypt(
        nonce, evidence_plain, AAD_PREFIX + evidence_key.encode("utf-8"),
    )
    evidence_sha = hashlib.sha256(encrypted_evidence).hexdigest()
    advance("evidence_conditional_write")
    s3.put_object(
        Bucket=bucket,
        Key=evidence_key,
        Body=encrypted_evidence,
        ContentType="application/octet-stream",
        IfNoneMatch="*",
        Metadata={
            "paca-format": "aes-256-gcm-evidence-v1",
            "sha256": evidence_sha,
            "verification-level": evidence["verification_level"],
        },
    )
    advance("evidence_readback")
    downloaded_evidence = s3.get_object(Bucket=bucket, Key=evidence_key)["Body"].read()
    if hashlib.sha256(downloaded_evidence).hexdigest() != evidence_sha:
        raise RuntimeError("reconciled recovery evidence checksum mismatch")
    decrypted_evidence = decrypt_encrypted_object(downloaded_evidence, key, evidence_key)
    if decrypted_evidence != evidence_plain:
        raise RuntimeError("reconciled recovery evidence authentication failed")
    return {
        **evidence,
        "evidence_object_key": evidence_key,
        "evidence_encrypted_sha256": evidence_sha,
    }


def audit_stored_backups(s3, bucket: str, key: bytes, namespace: str | None = None) -> dict:
    """Authenticate backup/evidence pairs from the existing bucket and restore them again."""
    prefix = backup_namespace(namespace) + "/"
    object_keys: set[str] = set()
    continuation_token = None
    while True:
        request = {"Bucket": bucket, "Prefix": prefix}
        if continuation_token:
            request["ContinuationToken"] = continuation_token
        page = s3.list_objects_v2(**request)
        object_keys.update(
            entry["Key"] for entry in page.get("Contents", [])
            if isinstance(entry.get("Key"), str)
        )
        if not page.get("IsTruncated"):
            break
        continuation_token = page.get("NextContinuationToken")
        if not continuation_token:
            raise RuntimeError("bucket listing was truncated without a continuation token")

    evidence_keys = sorted(
        name for name in object_keys if name.endswith(".evidence.pacaenc")
    )
    orphan_backup_keys = sorted(
        name for name in object_keys
        if name.endswith(".pacaenc") and not name.endswith(".evidence.pacaenc")
        and name + ".evidence.pacaenc" not in object_keys
    )
    if not evidence_keys:
        report = {
            "event": "PACA_PROTOTYPE_BACKUP_AUDIT_EMPTY",
            "objects_seen": len(object_keys),
            "backup_objects_without_evidence": orphan_backup_keys,
        }
        print(json.dumps(report, separators=(",", ":"), sort_keys=True), flush=True)
        raise RuntimeError("no authenticated recovery-evidence sidecar exists in the backup prefix")

    audited = []
    for evidence_key in evidence_keys:
        backup_key = evidence_key.removesuffix(".evidence.pacaenc")
        if backup_key not in object_keys:
            raise RuntimeError("recovery-evidence sidecar has no matching backup object")

        evidence_response = s3.get_object(Bucket=bucket, Key=evidence_key)
        evidence_ciphertext = evidence_response["Body"].read()
        evidence_sha = hashlib.sha256(evidence_ciphertext).hexdigest()
        evidence_metadata_sha = evidence_response.get("Metadata", {}).get("sha256")
        if evidence_metadata_sha and evidence_metadata_sha != evidence_sha:
            raise RuntimeError("recovery-evidence object metadata checksum mismatch")
        evidence_plaintext = decrypt_encrypted_object(evidence_ciphertext, key, evidence_key)
        evidence = json.loads(evidence_plaintext.decode("utf-8"))
        if (
            evidence.get("event") not in {
                "PACA_PROTOTYPE_BACKUP_RESTORE_PASS",
                "PACA_PROTOTYPE_BACKUP_RESTORE_INVENTORY_ONLY",
            }
            or evidence.get("object_key") != backup_key
            or evidence.get("downloaded_and_decrypted") is not True
        ):
            raise RuntimeError("recovery-evidence contents do not prove a successful backup/restore")

        backup_response = s3.get_object(Bucket=bucket, Key=backup_key)
        backup_ciphertext = backup_response["Body"].read()
        backup_sha = hashlib.sha256(backup_ciphertext).hexdigest()
        if backup_sha != evidence.get("encrypted_sha256"):
            raise RuntimeError("backup object checksum does not match recovery evidence")
        backup_metadata_sha = backup_response.get("Metadata", {}).get("sha256")
        if backup_metadata_sha and backup_metadata_sha != backup_sha:
            raise RuntimeError("backup object metadata checksum mismatch")

        plaintext = decrypt_encrypted_object(backup_ciphertext, key, backup_key)
        plaintext_sha = hashlib.sha256(plaintext).hexdigest()
        if plaintext_sha != evidence.get("plaintext_archive_sha256"):
            raise RuntimeError("backup plaintext checksum does not match recovery evidence")

        with tempfile.TemporaryDirectory(prefix="paca-backup-audit-") as temporary:
            root = Path(temporary)
            archive_path = root / "downloaded-backup.tar.gz"
            archive_path.write_bytes(plaintext)
            restore_dir = root / "restored"
            restore_dir.mkdir(mode=0o700)
            with tarfile.open(archive_path, "r:gz") as archive:
                safe_extract_archive(archive, restore_dir)
            manifest_path = restore_dir / "manifest.json"
            globals_path = restore_dir / "globals.sql"
            if not manifest_path.is_file() or not globals_path.is_file():
                raise RuntimeError("backup archive is missing its manifest or cluster globals")
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            if (
                manifest.get("format") not in {
                    "paca-postgresql-prototype-backup-v1",
                    "paca-postgresql-prototype-backup-v2",
                }
                or not isinstance(manifest.get("databases"), list)
                or not manifest["databases"]
                or len(manifest["databases"]) != evidence.get("database_count")
            ):
                raise RuntimeError("backup manifest does not match recovery evidence")
            for entry in manifest["databases"]:
                archive_name = entry.get("archive")
                if (
                    not isinstance(archive_name, str)
                    or Path(archive_name).name != archive_name
                    or not archive_name.endswith(".dump")
                    or not (restore_dir / archive_name).is_file()
                ):
                    raise RuntimeError("backup manifest contains an invalid database archive reference")
            restore_result = restore_test(restore_dir, manifest)
            expected = [database["name"] for database in manifest["databases"]]
            restored = [database.get("database") for database in restore_result["restored_databases"]]
            if (len(set(expected)) != len(expected) or len(restored) != len(expected)
                    or set(restored) != set(expected)):
                raise RuntimeError("restored database inventory differs from backup manifest")
            _check_restore_receipt(manifest, restore_result)
            audited.append({
                "object_key": backup_key,
                "evidence_key": evidence_key,
                "encrypted_sha256": backup_sha,
                "evidence_encrypted_sha256": evidence_sha,
                "database_count": len(manifest["databases"]),
                "manifest_format": manifest.get("format"),
                "restore_test": restore_result,
            })

    # An empty inventory is not evidence of a complete restore. Require at
    # least one audited backup and at least one verified restored database
    # for every backup before emitting a full data-integrity PASS.
    # An unpaired encrypted backup is still part of the bucket inventory.
    # It has no authenticated restore evidence, so the inventory as a whole
    # cannot be represented as fully integrity-verified. Preserve it for
    # operator investigation; this audit is read-only and never deletes it.
    audit_incomplete = bool(orphan_backup_keys) or not audited or any(
        not item["restore_test"].get("restored_databases")
        or not all(
            database.get("data_integrity_verified") is True
            for database in item["restore_test"]["restored_databases"]
        )
        for item in audited
    )
    current_recovery_points = [
        item for item in audited
        if item.get("manifest_format") == "paca-postgresql-prototype-backup-v2"
    ]
    current_recovery_points_verified = bool(current_recovery_points) and not orphan_backup_keys and all(
        item["restore_test"].get("restored_databases")
        and all(
            database.get("data_integrity_verified") is True
            for database in item["restore_test"]["restored_databases"]
        )
        for item in current_recovery_points
    )
    historical_inventory_only_count = sum(
        1 for item in audited
        if item.get("manifest_format") == "paca-postgresql-prototype-backup-v1"
        or any(
            database.get("data_integrity_verified") is not True
            for database in item["restore_test"].get("restored_databases", [])
        )
    )
    report = {
        "event": (
            "PACA_PROTOTYPE_BACKUP_AUDIT_PASS"
            if not audit_incomplete
            else (
                "PACA_PROTOTYPE_BACKUP_AUDIT_CURRENT_RECOVERY_POINTS_PASS"
                if current_recovery_points_verified
                else "PACA_PROTOTYPE_BACKUP_AUDIT_INCOMPLETE"
            )
        ),
        "full_data_integrity_verified": not audit_incomplete,
        "current_recovery_points_verified": current_recovery_points_verified,
        "historical_inventory_only_backup_count": historical_inventory_only_count,
        "audited_backup_count": len(audited),
        "orphan_backup_objects_without_evidence": orphan_backup_keys,
        "audited_backups": audited,
        "verified_at": datetime.now(UTC).isoformat(),
    }
    print(json.dumps(report, separators=(",", ":"), sort_keys=True), flush=True)
    return report




def set_fingerprint_session_settings(connection) -> None:
    """Normalize PostgreSQL output settings before deterministic serialization."""
    for statement in (
        "SET LOCAL row_security = off",
        "SET LOCAL TIME ZONE 'UTC'",
        "SET LOCAL DateStyle = 'ISO, YMD'",
        "SET LOCAL IntervalStyle = 'iso_8601'",
        "SET LOCAL extra_float_digits = 3",
        "SET LOCAL bytea_output = 'hex'",
    ):
        connection.execute(statement)


def open_exported_snapshot(database_url: str):
    """Open a repeatable-read snapshot that pg_dump and fingerprints can share."""
    import psycopg

    connection = psycopg.connect(database_url, autocommit=True)
    try:
        connection.execute("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY")
        # A backup must never silently fingerprint only rows visible through RLS.
        # PostgreSQL raises an error for a role that cannot disable row security.
        set_fingerprint_session_settings(connection)
        snapshot_id = connection.execute("SELECT pg_export_snapshot()").fetchone()[0]
        return connection, snapshot_id
    except BaseException:
        connection.close()
        raise



def snapshot_object_count(connection) -> int:
    """Count user objects inside the same exported MVCC snapshot."""
    return int(connection.execute(
        """
        SELECT count(*)
        FROM pg_class AS c
        JOIN pg_namespace AS n ON n.oid = c.relnamespace
        WHERE n.nspname NOT IN ('information_schema')
          AND n.nspname NOT LIKE 'pg_%%'
          AND c.relkind IN ('r', 'p', 'v', 'm', 'S', 'f')
        """
    ).fetchone()[0])


def hash_copy_rows(copy, digest) -> None:
    """Hash COPY output one parsed row at a time, without buffering a whole table."""
    while True:
        row = copy.read_row()
        if row is None:
            break
        payload = json.dumps(
            row, ensure_ascii=False, separators=(",", ":"),
        ).encode("utf-8")
        digest.update(len(payload).to_bytes(8, "big"))
        digest.update(payload)


def sequence_state_snapshot(connection) -> tuple[tuple[object, ...], ...]:
    """Read non-MVCC sequence state for a before/after backup consistency fence."""
    from psycopg import sql

    sequences = connection.execute(
        """
        SELECT n.nspname, c.relname, s.seqstart, s.seqincrement,
               s.seqmax, s.seqmin, s.seqcache, s.seqcycle
        FROM pg_class AS c
        JOIN pg_namespace AS n ON n.oid = c.relnamespace
        JOIN pg_sequence AS s ON s.seqrelid = c.oid
        WHERE c.relkind = 'S'
          AND n.nspname NOT IN ('pg_catalog', 'information_schema')
          AND n.nspname NOT LIKE 'pg_toast%%'
          AND n.nspname NOT LIKE 'pg_temp_%%'
          AND n.nspname NOT LIKE 'pg_toast_temp_%%'
        ORDER BY n.nspname COLLATE "C", c.relname COLLATE "C"
        """
    ).fetchall()
    states = []
    with connection.cursor() as cursor:
        for schema_name, relation_name, *definition in sequences:
            relation = sql.SQL("{}.{}").format(
                sql.Identifier(schema_name), sql.Identifier(relation_name)
            )
            state = cursor.execute(
                sql.SQL("SELECT last_value, is_called FROM {}").format(relation)
            ).fetchone()
            states.append((schema_name, relation_name, *definition, *state))
    return tuple(states)


def fingerprint_database(connection) -> dict[str, object]:
    """Stream a deterministic logical data fingerprint from the active snapshot.

    Scope is explicit: non-system ordinary tables (including unlogged tables,
    partition leaves, and ordinary-inheritance members), materialized views,
    sequence definitions/current state, and large-object metadata/pages.
    Tables are read with ONLY so inheritance and partition hierarchies are not
    double-counted. Foreign tables are rejected because pg_dump does not copy
    their remote contents. Unsupported value types or inaccessible data fail
    closed rather than producing a partial digest.
    """
    from psycopg import sql

    digest = hashlib.sha256()
    digest.update(b"PACA-POSTGRES-LOGICAL-DATASET-V1\\x00")

    foreign_count = connection.execute(
        """
        SELECT count(*)
        FROM pg_class AS c
        JOIN pg_namespace AS n ON n.oid = c.relnamespace
        WHERE c.relkind = 'f'
          AND n.nspname NOT IN ('pg_catalog', 'information_schema')
          AND n.nspname NOT LIKE 'pg_toast%%'
          AND n.nspname NOT LIKE 'pg_temp_%%'
          AND n.nspname NOT LIKE 'pg_toast_temp_%%'
        """
    ).fetchone()[0]
    if foreign_count:
        raise RuntimeError("backup fingerprint refuses databases containing foreign tables")

    relations = connection.execute(
        """
        SELECT n.nspname, c.relname, c.relkind
        FROM pg_class AS c
        JOIN pg_namespace AS n ON n.oid = c.relnamespace
        WHERE c.relkind IN ('r', 'm')
          AND c.relpersistence IN ('p', 'u')
          AND n.nspname NOT IN ('pg_catalog', 'information_schema')
          AND n.nspname NOT LIKE 'pg_toast%%'
          AND n.nspname NOT LIKE 'pg_temp_%%'
          AND n.nspname NOT LIKE 'pg_toast_temp_%%'
        ORDER BY n.nspname COLLATE "C", c.relname COLLATE "C", c.relkind
        """
    ).fetchall()

    row_count = 0
    relation_digests = []
    with connection.cursor() as cursor:
        for schema_name, relation_name, relation_kind in relations:
            identity = json.dumps(
                [schema_name, relation_name, relation_kind],
                ensure_ascii=False, separators=(",", ":"),
            ).encode("utf-8")
            digest.update(len(identity).to_bytes(8, "big"))
            digest.update(identity)
            relation = sql.SQL("{}.{}").format(
                sql.Identifier(schema_name), sql.Identifier(relation_name)
            )
            count = cursor.execute(
                sql.SQL("SELECT count(*) FROM ONLY {}").format(relation)
            ).fetchone()[0]
            row_count += count
            digest.update(int(count).to_bytes(8, "big", signed=False))
            copy_query = sql.SQL(
                'COPY (SELECT to_jsonb(t)::text FROM ONLY {} AS t '
                'ORDER BY (to_jsonb(t)::text) COLLATE "C") TO STDOUT'
            ).format(relation)
            with cursor.copy(copy_query) as copy:
                hash_copy_rows(copy, digest)
            relation_digests.append({
                "schema": schema_name,
                "name": relation_name,
                "kind": relation_kind,
                "row_count": int(count),
            })

        sequence_rows = cursor.execute(
            """
            SELECT n.nspname, c.relname, s.seqstart, s.seqincrement,
                   s.seqmax, s.seqmin, s.seqcache, s.seqcycle
            FROM pg_class AS c
            JOIN pg_namespace AS n ON n.oid = c.relnamespace
            JOIN pg_sequence AS s ON s.seqrelid = c.oid
            WHERE c.relkind = 'S'
              AND n.nspname NOT IN ('pg_catalog', 'information_schema')
              AND n.nspname NOT LIKE 'pg_toast%%'
              AND n.nspname NOT LIKE 'pg_temp_%%'
              AND n.nspname NOT LIKE 'pg_toast_temp_%%'
            ORDER BY n.nspname COLLATE "C", c.relname COLLATE "C"
            """
        ).fetchall()
        for sequence in sequence_rows:
            schema_name, relation_name, *definition = sequence
            relation = sql.SQL("{}.{}").format(
                sql.Identifier(schema_name), sql.Identifier(relation_name)
            )
            state = cursor.execute(
                sql.SQL("SELECT last_value, is_called FROM {}").format(relation)
            ).fetchone()
            payload = json.dumps(
                [schema_name, relation_name, definition, state],
                separators=(",", ":"), ensure_ascii=False,
            ).encode("utf-8")
            digest.update(b"SEQUENCE\\x00")
            digest.update(len(payload).to_bytes(8, "big"))
            digest.update(payload)

        large_object_count = cursor.execute(
            "SELECT count(*) FROM pg_largeobject_metadata"
        ).fetchone()[0]
        digest.update(b"LARGE-OBJECT-METADATA\\x00")
        metadata_query = (
            "COPY (SELECT oid, lomowner::regrole::text, COALESCE(lomacl::text, '') "
            "FROM pg_largeobject_metadata ORDER BY oid) TO STDOUT"
        )
        with cursor.copy(metadata_query) as copy:
            hash_copy_rows(copy, digest)

        digest.update(b"LARGE-OBJECT-PAGES\\x00")
        pages_query = (
            "COPY (SELECT loid, pageno, encode(data, 'hex') "
            "FROM pg_largeobject ORDER BY loid, pageno) TO STDOUT"
        )
        with cursor.copy(pages_query) as copy:
            hash_copy_rows(copy, digest)

    return {
        "algorithm": "sha256-paca-postgres-logical-dataset-v1",
        "sha256": digest.hexdigest(),
        "relation_count": len(relation_digests),
        "row_count": row_count,
        "sequence_count": len(sequence_rows),
        "large_object_count": int(large_object_count),
        "relations": relation_digests,
        "scope": (
            "non-system ordinary and unlogged tables read with ONLY; materialized views; "
            "sequence definitions and current state; large-object metadata and pages; "
            "foreign tables are rejected; system and temporary schemas are excluded"
        ),
    }


def fingerprint_database_url(database_url: str) -> dict[str, object]:
    """Fingerprint a database URL using one read-only PostgreSQL transaction."""
    import psycopg

    with psycopg.connect(database_url, autocommit=True) as connection:
        connection.execute("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY")
        set_fingerprint_session_settings(connection)
        result = fingerprint_database(connection)
        connection.execute("ROLLBACK")
        return result


def _regular_restore_input(path: Path) -> bool:
    """Require a nonempty, single-link file in the private restore directory."""
    try:
        info = path.lstat()
    except OSError:
        return False
    return stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_size > 0


def _validate_source_fingerprint(value: dict) -> None:
    """Reject inconsistent v2 evidence before creating a temporary database."""
    error = "invalid backup source data fingerprint"
    digest = value.get("sha256")
    relations = value.get("relations")
    if (
        value.get("algorithm") != "sha256-paca-postgres-logical-dataset-v1"
        or not isinstance(digest, str)
        or not re.fullmatch(r"[0-9a-f]{64}", digest)
        or not isinstance(relations, list)
        or not all(isinstance(item, dict) for item in relations)
    ):
        raise RuntimeError(error)
    for field in ("relation_count", "row_count", "sequence_count", "large_object_count"):
        if type(value.get(field)) is not int or value[field] < 0:
            raise RuntimeError(error)
    seen = set()
    total = 0
    for relation in relations:
        key = (relation.get("schema"), relation.get("name"))
        rows = relation.get("row_count")
        if (not all(isinstance(part, str) and part for part in key)
                or key in seen or type(rows) is not int or rows < 0):
            raise RuntimeError(error)
        seen.add(key)
        total += rows
    if value["relation_count"] != len(seen) or value["row_count"] != total:
        raise RuntimeError(error)


def validate_restore_manifest(bundle_dir: Path, manifest: dict) -> list[dict]:
    """Reject incomplete or ambiguous restore instructions before starting PostgreSQL."""
    if not isinstance(manifest, dict):
        raise TypeError("backup manifest must be an object")
    manifest_format = manifest.get("format")
    if manifest_format not in {
        "paca-postgresql-prototype-backup-v1",
        "paca-postgresql-prototype-backup-v2",
    }:
        raise RuntimeError("backup manifest format is unsupported")
    databases = manifest.get("databases")
    if not isinstance(databases, list) or not databases:
        raise RuntimeError("backup manifest must contain at least one database")
    globals_path = bundle_dir / "globals.sql"
    if not _regular_restore_input(globals_path):
        raise RuntimeError("cluster role/grant export is missing or empty")

    seen_names: set[str] = set()
    seen_archives: set[str] = set()
    for entry in databases:
        if not isinstance(entry, dict):
            raise TypeError("backup manifest contains an invalid database entry")
        name = entry.get("name")
        archive_name = entry.get("archive")
        object_count = entry.get("user_object_count")
        if not isinstance(name, str) or not name or name in seen_names:
            raise RuntimeError("backup manifest contains an invalid or duplicate database name")
        if (
            not isinstance(archive_name, str)
            or Path(archive_name).name != archive_name
            or not archive_name.endswith(".dump")
            or archive_name in seen_archives
        ):
            raise RuntimeError("backup manifest contains an invalid or duplicate database archive reference")
        if (
            not isinstance(object_count, int)
            or isinstance(object_count, bool)
            or object_count < 0
        ):
            raise RuntimeError("backup manifest contains an invalid object inventory count")
        archive_path = bundle_dir / archive_name
        if not _regular_restore_input(archive_path):
            raise RuntimeError("backup manifest references a missing or empty database archive")
        if (
            manifest_format == "paca-postgresql-prototype-backup-v2"
            and not isinstance(entry.get("data_fingerprint"), dict)
        ):
            raise RuntimeError("version 2 backup is missing its source data fingerprint")
        seen_names.add(name)
        seen_archives.add(archive_name)
    if manifest_format == "paca-postgresql-prototype-backup-v2":
        for entry in databases:
            _validate_source_fingerprint(entry["data_fingerprint"])
    return databases


def restore_test(bundle_dir: Path, manifest: dict) -> dict:
    databases = validate_restore_manifest(bundle_dir, manifest)
    # The temporary restore runs over a private Unix socket, not the remote
    # Railway endpoint. Do not inherit the source database's TLS requirements.
    restore_env = isolated_restore_environment()
    root = Path(tempfile.mkdtemp(prefix="paca-restore-test-"))
    data_dir, socket_dir = root / "data", root / "socket"
    data_dir.mkdir(mode=0o700)
    socket_dir.mkdir(mode=0o700)
    if os.geteuid() == 0:
        postgres = pwd.getpwnam("postgres")
        for path in (root, data_dir, socket_dir):
            os.chown(path, postgres.pw_uid, postgres.pw_gid)
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    try:
        # PG18 checks GRANTED BY against the bootstrap role (OID 10). Keep
        # that identity in the disposable cluster and replay every grant.
        admin = "paca_restore_admin"
        globals_path = bundle_dir / "globals.sql"
        if "bootstrap_role" in manifest:
            admin = manifest["bootstrap_role"]
            if not isinstance(admin, str) or not re.fullmatch(r"[a-z_][a-z0-9_]{0,62}", admin):
                raise RuntimeError("unsupported PostgreSQL bootstrap role name")
            lines = globals_path.read_bytes().splitlines(keepends=True)
            declarations = [
                line for line in lines
                if line.rstrip(b"\r\n") in (f"CREATE ROLE {admin};".encode(), f'CREATE ROLE "{admin}";'.encode())
            ]
            if len(declarations) != 1:
                raise RuntimeError("expected exactly one bootstrap role declaration")
            # initdb already created this role. Preserve the original archive.
            lines.remove(declarations[0])
            globals_path = root / "restore-globals.sql"
            globals_path.write_bytes(b"".join(lines))
        run(postgres_os_command(["initdb", "-D", str(data_dir), f"--username={admin}",
             "--auth-local=trust", "--auth-host=reject", "--no-instructions"]), env=restore_env)
        run(postgres_os_command(["pg_ctl", "-D", str(data_dir),
             "-l", str(root / "postgres.log"), "-o",
             f"-h '' -p {port} -k {socket_dir} -F", "-w", "-t", "60", "start"]),
            env=restore_env)
        run(["psql", "--no-psqlrc", "--set=ON_ERROR_STOP=1",
             "--host", str(socket_dir), "--port", str(port),
             "--username", admin, "--dbname", "postgres",
             "--file", str(globals_path)], env=restore_env)
        restored = []
        for index, entry in enumerate(databases):
            target = f"paca_restore_{index:03d}"
            run(["createdb", "--host", str(socket_dir), "--port", str(port),
                 "--username", admin, target], env=restore_env)
            run(["pg_restore", "--exit-on-error",
                 "--host", str(socket_dir), "--port", str(port), "--username",
                 admin, "--dbname", target, str(bundle_dir / entry["archive"])], env=restore_env)
            target_url = (
                f"postgresql://{admin}@/{target}?host="
                f"{quote(str(socket_dir), safe='')}&port={port}&sslmode=disable"
            )
            restored_count = object_count(target_url, env=restore_env)
            if restored_count != entry["user_object_count"]:
                raise RuntimeError("restored object inventory differs from source")
            result_entry = {
                "database": entry["name"],
                "user_objects": restored_count,
                "data_integrity_verified": False,
                "verification_level": "object_inventory_only",
            }
            expected_fingerprint = entry.get("data_fingerprint")
            if manifest.get("format") == "paca-postgresql-prototype-backup-v2":
                actual_fingerprint = fingerprint_database_url(target_url)
                if actual_fingerprint != expected_fingerprint:
                    raise RuntimeError("restored database data fingerprint differs from source")
                result_entry.update({
                    "data_integrity_verified": True,
                    "verification_level": "snapshot_consistent_logical_data",
                    "data_fingerprint_sha256": actual_fingerprint["sha256"],
                    "row_count": actual_fingerprint["row_count"],
                })
            restored.append(result_entry)
        return {"restored_databases": restored, "globals_export_present": True}
    finally:
        if data_dir.exists():
            subprocess.run(postgres_os_command(["pg_ctl", "-D", str(data_dir), "-m", "immediate",
                               "-w", "-t", "10", "stop"]),
                           check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                           env=restore_env)
        shutil.rmtree(root, ignore_errors=True)


def main() -> None:
    # Ensure a normal Railway stop takes the backup cleanup path.
    signal.signal(signal.SIGTERM, terminate_for_cleanup)
    preupgrade_audit_only = os.environ.get(
        "PACA_PREUPGRADE_PRIVILEGE_AUDIT_ONLY", ""
    ).strip().lower()
    database_audit_only = os.environ.get("PACA_DATABASE_AUDIT_ONLY", "").strip().lower()
    backup_identity_audit_only = os.environ.get(
        "PACA_BACKUP_IDENTITY_AUDIT_ONLY", ""
    ).strip().lower()
    if preupgrade_audit_only not in {"", "true", "false"}:
        raise RuntimeError("PACA_PREUPGRADE_PRIVILEGE_AUDIT_ONLY must be true or false")
    if database_audit_only not in {"", "true", "false"}:
        raise RuntimeError("PACA_DATABASE_AUDIT_ONLY must be true or false")
    if backup_identity_audit_only not in {"", "true", "false"}:
        raise RuntimeError("PACA_BACKUP_IDENTITY_AUDIT_ONLY must be true or false")
    if sum(value == "true" for value in (
        preupgrade_audit_only, database_audit_only, backup_identity_audit_only
    )) > 1:
        raise RuntimeError("select only one read-only database audit mode")
    if preupgrade_audit_only == "true" or database_audit_only == "true":
        raise RuntimeError(
            "administrator database audits must run outside the backup runner"
        )
    # Resolve every maintenance selector before reading any credentials or
    # choosing a path. An ambient setting must never silently win precedence.
    escrow_only = os.environ.get("PACA_BACKUP_ESCROW_ONLY", "").strip().lower()
    audit_only = os.environ.get("PACA_BACKUP_AUDIT_ONLY", "").strip().lower()
    reconcile_orphan_key = os.environ.get("PACA_BACKUP_RECONCILE_ORPHAN_KEY", "").strip()
    if escrow_only not in {"", "true", "false"}:
        raise RuntimeError("PACA_BACKUP_ESCROW_ONLY must be true or false")
    if audit_only not in {"", "true", "false"}:
        raise RuntimeError("PACA_BACKUP_AUDIT_ONLY must be true or false")
    if sum((
        backup_identity_audit_only == "true",
        escrow_only == "true",
        audit_only == "true",
        bool(reconcile_orphan_key),
    )) > 1:
        raise RuntimeError("select only one backup maintenance mode")
    if "DATABASE_URL" in os.environ:
        raise RuntimeError("administrator DATABASE_URL is forbidden in backup runner")
    # Backup reads every tenant; do not combine this identity with gateway,
    # migration or signing credentials, even when a variable is empty.
    if any(name in os.environ for name in _NON_BACKUP_CREDENTIAL_NAMES):
        raise RuntimeError("non_backup_credentials_not_allowed_in_backup_runner")
    if backup_identity_audit_only == "true":
        audit_url = required("PACA_BACKUP_DATABASE_URL")
        validate_backup_database_identity(audit_url)
        identity_audit = audit_backup_identity_read_only(
            audit_url,
            required("DB_CA_PEM"),
        )
        print(json.dumps(identity_audit, separators=(",", ":"), sort_keys=True), flush=True)
        return

    # The encryption key is deliberately stored as a Railway service secret,
    # separately from the S3 backup object. Never print or archive the key.
    key = load_encryption_key(required("PACA_BACKUP_ENCRYPTION_KEY_HEX"))
    if escrow_only == "true":
        escrow = wrap_backup_encryption_key(key, required("PACA_BACKUP_ESCROW_PUBLIC_KEY_PEM"))
        escrow["key_check_challenge_hmac_sha256"] = backup_key_challenge_proof(
            key, required("PACA_BACKUP_ESCROW_CHALLENGE_HEX")
        )
        print(json.dumps(escrow, separators=(",", ":"), sort_keys=True), flush=True)
        return

    namespace = backup_namespace()
    database_url: str | None = None
    if audit_only != "true" and not reconcile_orphan_key:
        database_url = required("PACA_BACKUP_DATABASE_URL")
        validate_backup_database_identity(database_url)
        # Verify current grants on every scheduled run, before object storage.
        identity = audit_backup_identity_read_only(database_url, required("DB_CA_PEM"))
        inventory = identity["tested_databases"]
        if not isinstance(inventory, list) or not inventory:
            raise RuntimeError("empty backup identity inventory")
        audited = {item["database"] for item in inventory}

    bucket, endpoint = required("S3_BUCKET"), required("S3_ENDPOINT")
    access_key, secret_key = required("AWS_ACCESS_KEY_ID"), required("AWS_SECRET_ACCESS_KEY")
    s3 = create_s3_client(bucket, endpoint, access_key, secret_key)
    if reconcile_orphan_key:
        report = reconcile_orphan_backup(s3, bucket, key, reconcile_orphan_key, namespace)
        print(json.dumps(report, separators=(",", ":"), sort_keys=True), flush=True)
        return
    if audit_only == "true":
        audit_stored_backups(s3, bucket, key, namespace)
        return

    ca_pem = required("DB_CA_PEM")
    if database_url is None:
        raise RuntimeError("backup_database_url_not_initialized")

    for binary in ("pg_dump", "pg_dumpall", "psql", "pg_restore", "initdb", "pg_ctl", "createdb"):
        require_binary(binary)

    timestamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    object_key, evidence_key = backup_object_keys(timestamp, namespace)
    work = Path(tempfile.mkdtemp(prefix="paca-encrypted-backup-"))
    backup_put_returned_success = False
    evidence_put_returned_success = False
    # The S3 client was created above so audit and backup modes share the
    # exact same endpoint, credentials and addressing configuration.
    try:
        ca_path = write_ca_certificate(ca_pem, work / "railway-postgres-ca.pem")
        database_url = secure_database_uri(database_url, str(ca_path))
        listed = run([
            "psql", "--no-psqlrc", "--tuples-only", "--no-align",
            "--set=ON_ERROR_STOP=1", "--dbname", database_url, "-c",
            "SELECT datname FROM pg_database WHERE datallowconn AND NOT datistemplate ORDER BY datname",
        ])
        names = [line.strip() for line in listed.stdout.splitlines() if line.strip()]
        if not names:
            raise RuntimeError("no connectable PostgreSQL databases found")

        if set(names) != audited or len(names) != len(audited):
            raise RuntimeError("database inventory changed after backup identity audit")
        databases = []
        for index, name in enumerate(names):
            archive = f"database-{index:03d}.dump"
            source_url = database_uri(database_url, name, str(ca_path))
            source_connection, snapshot_id = open_exported_snapshot(source_url)
            try:
                # Sequence state is not MVCC-versioned. Fence the dump and
                # fingerprint with before/after reads; any observed sequence
                # advance makes this backup attempt fail closed.
                sequence_state_before = sequence_state_snapshot(source_connection)
                run(["pg_dump", "--format=custom", "--compress=0", "--snapshot", snapshot_id,
                     "--file", str(work / archive), "--dbname", source_url])
                sequence_state_after_dump = sequence_state_snapshot(source_connection)
                if sequence_state_after_dump != sequence_state_before:
                    raise RuntimeError(
                        "PostgreSQL sequence state changed during pg_dump; refusing backup"
                    )
                data_fingerprint = fingerprint_database(source_connection)
                sequence_state_after_fingerprint = sequence_state_snapshot(source_connection)
                if sequence_state_after_fingerprint != sequence_state_after_dump:
                    raise RuntimeError(
                        "PostgreSQL sequence state changed during fingerprinting; refusing backup"
                    )
                databases.append({
                    "name": name, "archive": archive,
                    "archive_bytes": (work / archive).stat().st_size,
                    "user_object_count": snapshot_object_count(source_connection),
                    "data_fingerprint": data_fingerprint,
                })
            finally:
                source_connection.execute("ROLLBACK")
                source_connection.close()

        globals_path = work / "globals.sql"
        with globals_path.open("wb") as output:
            run(["pg_dumpall", "--globals-only", "--no-role-passwords",
                 "--dbname", database_url], stdout=output)
        if globals_path.stat().st_size == 0:
            raise RuntimeError("PostgreSQL cluster role/grant export is empty")

        manifest = {
            "format": "paca-postgresql-prototype-backup-v2",
            "created_at": datetime.now(UTC).isoformat(),
            "server_version": scalar(database_url, "SHOW server_version"),
            "bootstrap_role": scalar(database_url, "SELECT rolname FROM pg_roles WHERE oid = 10"),
            "databases": databases,
            "globals_file": "globals.sql",
        }
        (work / "manifest.json").write_text(
            json.dumps(manifest, sort_keys=True, separators=(",", ":")) + "\n",
            encoding="utf-8",
        )
        bundle_path = work / "backup.tar.gz"
        with tarfile.open(bundle_path, "w:gz") as bundle:
            bundle.add(work / "manifest.json", arcname="manifest.json")
            bundle.add(globals_path, arcname="globals.sql")
            for entry in databases:
                bundle.add(work / entry["archive"], arcname=entry["archive"])
        plaintext = bundle_path.read_bytes()
        plaintext_sha = hashlib.sha256(plaintext).hexdigest()
        nonce = os.urandom(12)
        encrypted = MAGIC + nonce + AESGCM(key).encrypt(
            nonce, plaintext, AAD_PREFIX + object_key.encode("utf-8")
        )
        encrypted_sha = hashlib.sha256(encrypted).hexdigest()

        s3.put_object(Bucket=bucket, Key=object_key, Body=encrypted,
                      ContentType="application/octet-stream",
                      Metadata={"paca-format": "aes-256-gcm-v1",
                                "sha256": encrypted_sha, "created-at": timestamp})
        backup_put_returned_success = True
        downloaded = s3.get_object(Bucket=bucket, Key=object_key)["Body"].read()
        if hashlib.sha256(downloaded).hexdigest() != encrypted_sha or not downloaded.startswith(MAGIC):
            raise RuntimeError("downloaded encrypted object checksum/envelope check failed")
        nonce2 = downloaded[len(MAGIC):len(MAGIC) + 12]
        decrypted = AESGCM(key).decrypt(
            nonce2, downloaded[len(MAGIC) + 12:],
            AAD_PREFIX + object_key.encode("utf-8"),
        )
        if hashlib.sha256(decrypted).hexdigest() != plaintext_sha:
            raise RuntimeError("decrypted archive checksum mismatch")

        restored_tar = work / "downloaded-backup.tar.gz"
        restored_tar.write_bytes(decrypted)
        restore_dir = work / "restored"
        restore_dir.mkdir()
        with tarfile.open(restored_tar, "r:gz") as bundle:
            safe_extract_archive(bundle, restore_dir)
        verified_manifest = json.loads((restore_dir / "manifest.json").read_text(encoding="utf-8"))
        restore_result = restore_test(restore_dir, verified_manifest)
        _check_restore_receipt(verified_manifest, restore_result)
        restored_databases = restore_result.get("restored_databases", [])
        if (
            restore_result.get("globals_export_present") is not True
            or len(restored_databases) != len(databases)
            or {entry.get("database") for entry in restored_databases} != set(names)
            or any(
                entry.get("data_integrity_verified") is not True
                or entry.get("verification_level") != "snapshot_consistent_logical_data"
                for entry in restored_databases
            )
        ):
            raise RuntimeError("scheduled backup lacks full restored data integrity evidence")
        evidence = {
            "event": "PACA_PROTOTYPE_BACKUP_RESTORE_PASS",
            "object_key": object_key,
            "encrypted_sha256": encrypted_sha,
            "plaintext_archive_sha256": plaintext_sha,
            "database_count": len(databases),
            "databases": [
                {
                    "name": entry["name"], "user_object_count": entry["user_object_count"],
                    "row_count": entry["data_fingerprint"]["row_count"],
                    "data_fingerprint_sha256": entry["data_fingerprint"]["sha256"],
                }
                for entry in databases
            ],
            "server_version": manifest["server_version"],
            "downloaded_and_decrypted": True,
            "restore_test": restore_result,
            # Conservative lower bound: taken before any source snapshot.
            "backup_started_at": datetime.strptime(timestamp, "%Y%m%dT%H%M%SZ").replace(
                tzinfo=UTC
            ).isoformat(),
            "verified_at": datetime.now(UTC).isoformat(),
        }
        evidence_plain = json.dumps(
            evidence, separators=(",", ":"), sort_keys=True,
        ).encode("utf-8")
        evidence_nonce = os.urandom(12)
        evidence_encrypted = MAGIC + evidence_nonce + AESGCM(key).encrypt(
            evidence_nonce, evidence_plain,
            AAD_PREFIX + evidence_key.encode("utf-8"),
        )
        evidence_sha = hashlib.sha256(evidence_encrypted).hexdigest()
        s3.put_object(
            Bucket=bucket, Key=evidence_key, Body=evidence_encrypted,
            ContentType="application/octet-stream",
            Metadata={"paca-format": "aes-256-gcm-evidence-v1", "sha256": evidence_sha},
        )
        evidence_put_returned_success = True
        evidence_downloaded = s3.get_object(
            Bucket=bucket, Key=evidence_key,
        )["Body"].read()
        if hashlib.sha256(evidence_downloaded).hexdigest() != evidence_sha:
            raise RuntimeError("recovery evidence object checksum mismatch")
        evidence_nonce_check = evidence_downloaded[len(MAGIC):len(MAGIC) + 12]
        evidence_plain_check = AESGCM(key).decrypt(
            evidence_nonce_check, evidence_downloaded[len(MAGIC) + 12:],
            AAD_PREFIX + evidence_key.encode("utf-8"),
        )
        if evidence_plain_check != evidence_plain:
            raise RuntimeError("downloaded recovery evidence authentication failed")
        print(json.dumps({
            **evidence,
            "encrypted_bytes": len(encrypted),
            "evidence_object_key": evidence_key,
            "evidence_encrypted_sha256": evidence_sha,
        }, separators=(",", ":"), sort_keys=True), flush=True)
    except BaseException as exc:
        print(json.dumps(
            backup_failure_report(
                exc,
                object_key,
                evidence_key,
                backup_put_returned_success,
                evidence_put_returned_success,
            ),
            separators=(",", ":"),
            sort_keys=True,
        ), flush=True)
        raise
    finally:
        shutil.rmtree(work, ignore_errors=True)


def run_cli() -> int:
    # Configuration and storage initialization can fail before an object key
    # exists. Emit one terminal signal for all unsuccessful runner modes.
    try:
        main()
    except (Exception, KeyboardInterrupt) as exc:
        print(json.dumps({
            "event": "PACA_BACKUP_RUNNER_FAILED",
            "error_type": type(exc).__name__,
        }, separators=(",", ":")), flush=True)
        raise SystemExit(1) from exc
    return 0


if __name__ == "__main__":
    raise SystemExit(run_cli())
