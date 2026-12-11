"""Controlled one-shot Railway PostgreSQL schema preflight and migration."""

import hashlib
import json
import os
import pathlib
import re
import subprocess
import tempfile
import urllib.parse

ROLE_NAME = "paca_runtime"
EXPECTED_DATABASE = "railway"
APPLY_CONFIRMATION = "APPLY_PACA_SCHEMA_MIGRATIONS"

# The order is a contract shared with DEPLOYMENT.md and the Compose mounts.
MIGRATIONS = (
    ("schema", "/app/migrations/schema.sql"),
    ("security_monitoring", "/app/migrations/security_monitoring.sql"),
    ("incident_management", "/app/migrations/incident_management.sql"),
    ("enterprise_policy", "/app/migrations/enterprise_policy.sql"),
    ("policy_inheritance", "/app/migrations/policy_inheritance.sql"),
    ("risk_mitigation", "/app/migrations/risk_mitigation.sql"),
    ("tenant_directory", "/app/migrations/tenant_directory.sql"),
    ("evidence_vault", "/app/migrations/evidence_vault.sql"),
    ("runtime_grants", "/app/migrations/runtime_grants.sql"),
)

BASE_ENV_KEYS = {
    "PATH", "HOME", "USER", "LOGNAME", "LANG", "LC_ALL", "LC_CTYPE",
    "TZ", "TMPDIR", "TMP", "TEMP", "SYSTEMROOT",
}
EXTRA_ENV_KEYS = {
    "POSTGRES_USER",
    "POSTGRES_DB",
    "PACA_RUNTIME_PASSWORD",
    "PACA_TENANT_CONTEXT_HMAC_KEY",
    "PACA_TENANT_CONTEXT_KEY_ID",
}

ADMIN_IDENTITY_SQL = r"""
BEGIN READ ONLY;
SET LOCAL statement_timeout = '10s';
SELECT jsonb_build_object(
    'database', current_database(),
    'current_user', current_user,
    'session_user', session_user,
    'admin_is_superuser', COALESCE((SELECT rolsuper FROM pg_roles WHERE rolname = current_user), FALSE),
    'runtime_sessions', (
        SELECT count(*) FROM pg_stat_activity
        WHERE datname = current_database() AND usename = 'paca_runtime'
          AND pid <> pg_backend_pid()
    ),
    'runtime_role', (
        SELECT jsonb_build_object(
            'exists', TRUE,
            'login', rolcanlogin,
            'superuser', rolsuper,
            'createdb', rolcreatedb,
            'createrole', rolcreaterole,
            'inherit', rolinherit,
            'bypass_rls', rolbypassrls,
            'replication', rolreplication
        )
        FROM pg_roles
        WHERE rolname = 'paca_runtime'
    ),
    'runtime_role_exists', EXISTS (
        SELECT 1 FROM pg_roles WHERE rolname = 'paca_runtime'
    ),
    'runtime_memberships', (
        SELECT count(*)
        FROM pg_auth_members AS membership
        JOIN pg_roles AS member ON member.oid = membership.member
        WHERE member.rolname = 'paca_runtime'
    )
)::text;
COMMIT;
"""

LEGACY_ROW_COUNTS_SQL = r"""
BEGIN READ ONLY;
SET LOCAL statement_timeout = '120s';
SELECT jsonb_build_object(
    'incidents', (SELECT count(*) FROM public.incidents),
    'policy_assignments', (SELECT count(*) FROM public.policy_assignments),
    'policy_versions', (SELECT count(*) FROM public.policy_versions)
)::text;
COMMIT;
"""

# Detect the historical text-ID registry shape before schema.sql renames it.
# These checks are catalogue-only and never infer a table's shape from its name.
LEGACY_REGISTRY_SHAPE_SQL = r"""
BEGIN READ ONLY;
SET LOCAL statement_timeout = '10s';
WITH column_shapes AS (
    SELECT table_name,
           jsonb_object_agg(column_name, jsonb_build_object(
               'type', udt_name, 'nullable', is_nullable = 'YES'
           )) AS columns
    FROM information_schema.columns
    WHERE table_schema = 'public'
      AND table_name IN ('ai_applications', 'ai_application_reviews', 'ai_risks',
                         'ai_risks_legacy', 'ai_risk_history', 'ai_risk_history_legacy')
    GROUP BY table_name
)
SELECT jsonb_build_object(
    'ai_applications_old_shape', EXISTS (
        SELECT 1 FROM information_schema.columns WHERE table_schema='public'
          AND table_name='ai_applications' AND column_name='application_id' AND udt_name='text'
    ),
    'ai_applications_legacy_exists', to_regclass('public.ai_applications_legacy') IS NOT NULL,
    'ai_application_reviews_old_shape', (
        EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema='public'
                AND table_name='ai_application_reviews' AND column_name='application_id' AND udt_name='text')
        OR EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema='public'
                   AND table_name='ai_application_reviews' AND column_name='reviewer_id')
    ),
    'ai_application_reviews_legacy_exists', to_regclass('public.ai_application_reviews_legacy') IS NOT NULL,
    'ai_risks_exists', to_regclass('public.ai_risks') IS NOT NULL,
    'ai_risks_old_shape', (
        COALESCE((SELECT columns = '{"risk_id":{"type":"uuid","nullable":false},"tenant_id":{"type":"text","nullable":false},"application_id":{"type":"text","nullable":false},"title":{"type":"text","nullable":false},"severity":{"type":"text","nullable":false},"likelihood":{"type":"text","nullable":false},"impact":{"type":"text","nullable":false},"mitigation":{"type":"text","nullable":false},"owner_id":{"type":"text","nullable":false},"residual_risk":{"type":"text","nullable":false},"status":{"type":"text","nullable":false},"created_at":{"type":"timestamptz","nullable":false},"updated_at":{"type":"timestamptz","nullable":false}}'::jsonb FROM column_shapes WHERE table_name='ai_risks'), FALSE)
        AND EXISTS (SELECT 1 FROM pg_constraint AS pk WHERE pk.contype='p' AND pk.conrelid=to_regclass('public.ai_risks') AND pk.conkey=ARRAY[(SELECT attnum FROM pg_attribute WHERE attrelid=pk.conrelid AND attname='risk_id' AND NOT attisdropped)]::smallint[])
    ),
    'ai_risks_legacy_exists', to_regclass('public.ai_risks_legacy') IS NOT NULL,
    'ai_risks_legacy_shape_valid', (
        COALESCE((SELECT columns = '{"risk_id":{"type":"uuid","nullable":false},"tenant_id":{"type":"text","nullable":false},"application_id":{"type":"text","nullable":false},"title":{"type":"text","nullable":false},"severity":{"type":"text","nullable":false},"likelihood":{"type":"text","nullable":false},"impact":{"type":"text","nullable":false},"mitigation":{"type":"text","nullable":false},"owner_id":{"type":"text","nullable":false},"residual_risk":{"type":"text","nullable":false},"status":{"type":"text","nullable":false},"created_at":{"type":"timestamptz","nullable":false},"updated_at":{"type":"timestamptz","nullable":false}}'::jsonb FROM column_shapes WHERE table_name='ai_risks_legacy'), FALSE)
        AND EXISTS (SELECT 1 FROM pg_constraint AS pk WHERE pk.contype='p' AND pk.conrelid=to_regclass('public.ai_risks_legacy') AND pk.conkey=ARRAY[(SELECT attnum FROM pg_attribute WHERE attrelid=pk.conrelid AND attname='risk_id' AND NOT attisdropped)]::smallint[])
    ),
    'ai_risks_current_shape', (
        COALESCE((SELECT columns = '{"tenant_id":{"type":"text","nullable":false},"risk_id":{"type":"uuid","nullable":false},"application_id":{"type":"uuid","nullable":false},"category":{"type":"text","nullable":false},"title":{"type":"text","nullable":false},"description":{"type":"text","nullable":false},"likelihood":{"type":"int2","nullable":false},"impact":{"type":"int2","nullable":false},"mitigation_plan":{"type":"text","nullable":false},"owner_subject":{"type":"text","nullable":false},"review_due_at":{"type":"timestamptz","nullable":true},"status":{"type":"text","nullable":false},"residual_likelihood":{"type":"int2","nullable":true},"residual_impact":{"type":"int2","nullable":true},"version":{"type":"int4","nullable":false},"created_by":{"type":"text","nullable":false},"created_at":{"type":"timestamptz","nullable":false},"updated_at":{"type":"timestamptz","nullable":false}}'::jsonb FROM column_shapes WHERE table_name='ai_risks'), FALSE)
        AND EXISTS (SELECT 1 FROM pg_constraint AS pk WHERE pk.contype='p' AND pk.conrelid=to_regclass('public.ai_risks') AND pk.conkey=ARRAY[(SELECT attnum FROM pg_attribute WHERE attrelid=pk.conrelid AND attname='tenant_id' AND NOT attisdropped), (SELECT attnum FROM pg_attribute WHERE attrelid=pk.conrelid AND attname='risk_id' AND NOT attisdropped)]::smallint[])
        AND EXISTS (SELECT 1 FROM pg_constraint AS fk WHERE fk.contype='f' AND fk.conrelid=to_regclass('public.ai_risks') AND fk.confrelid=to_regclass('public.ai_applications') AND fk.convalidated AND fk.conkey=ARRAY[(SELECT attnum FROM pg_attribute WHERE attrelid=fk.conrelid AND attname='tenant_id' AND NOT attisdropped), (SELECT attnum FROM pg_attribute WHERE attrelid=fk.conrelid AND attname='application_id' AND NOT attisdropped)]::smallint[] AND fk.confkey=ARRAY[(SELECT attnum FROM pg_attribute WHERE attrelid=fk.confrelid AND attname='tenant_id' AND NOT attisdropped), (SELECT attnum FROM pg_attribute WHERE attrelid=fk.confrelid AND attname='application_id' AND NOT attisdropped)]::smallint[])
    ),
    'ai_risks_legacy_application_fk_valid', (
        (
            NOT (EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema='public'
                         AND table_name='ai_risks' AND column_name='application_id' AND udt_name='text'))
            OR EXISTS (
                SELECT 1 FROM pg_constraint AS risk_application_fk
                WHERE risk_application_fk.contype='f'
                  AND risk_application_fk.conrelid=to_regclass('public.ai_risks')
                  AND risk_application_fk.confrelid=CASE
                      WHEN EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema='public'
                                   AND table_name='ai_applications' AND column_name='application_id' AND udt_name='text')
                      THEN to_regclass('public.ai_applications')
                      ELSE to_regclass('public.ai_applications_legacy')
                  END
                  AND risk_application_fk.convalidated
                  AND risk_application_fk.conkey=ARRAY[
                      (SELECT attnum FROM pg_attribute WHERE attrelid=risk_application_fk.conrelid AND attname='tenant_id' AND NOT attisdropped),
                      (SELECT attnum FROM pg_attribute WHERE attrelid=risk_application_fk.conrelid AND attname='application_id' AND NOT attisdropped)
                  ]::smallint[]
                  AND risk_application_fk.confkey=ARRAY[
                      (SELECT attnum FROM pg_attribute WHERE attrelid=risk_application_fk.confrelid AND attname='tenant_id' AND NOT attisdropped),
                      (SELECT attnum FROM pg_attribute WHERE attrelid=risk_application_fk.confrelid AND attname='application_id' AND NOT attisdropped)
                  ]::smallint[]
            )
        )
        AND (
            to_regclass('public.ai_risks_legacy') IS NULL
            OR EXISTS (SELECT 1 FROM pg_constraint AS fk WHERE fk.contype='f' AND fk.conrelid=to_regclass('public.ai_risks_legacy') AND fk.confrelid=to_regclass('public.ai_applications_legacy') AND fk.convalidated AND fk.conkey=ARRAY[(SELECT attnum FROM pg_attribute WHERE attrelid=fk.conrelid AND attname='tenant_id' AND NOT attisdropped), (SELECT attnum FROM pg_attribute WHERE attrelid=fk.conrelid AND attname='application_id' AND NOT attisdropped)]::smallint[] AND fk.confkey=ARRAY[(SELECT attnum FROM pg_attribute WHERE attrelid=fk.confrelid AND attname='tenant_id' AND NOT attisdropped), (SELECT attnum FROM pg_attribute WHERE attrelid=fk.confrelid AND attname='application_id' AND NOT attisdropped)]::smallint[])
        )
    ),
    'ai_risk_history_exists', to_regclass('public.ai_risk_history') IS NOT NULL,
    'ai_risk_history_old_shape', (
        COALESCE((SELECT columns = '{"history_id":{"type":"int8","nullable":false},"tenant_id":{"type":"text","nullable":false},"risk_id":{"type":"uuid","nullable":false},"severity":{"type":"text","nullable":false},"likelihood":{"type":"text","nullable":false},"impact":{"type":"text","nullable":false},"mitigation":{"type":"text","nullable":false},"residual_risk":{"type":"text","nullable":false},"status":{"type":"text","nullable":false},"reviewer_id":{"type":"text","nullable":false},"created_at":{"type":"timestamptz","nullable":false}}'::jsonb OR columns = '{"history_id":{"type":"uuid","nullable":false},"tenant_id":{"type":"text","nullable":false},"risk_id":{"type":"uuid","nullable":false},"severity":{"type":"text","nullable":false},"likelihood":{"type":"text","nullable":false},"impact":{"type":"text","nullable":false},"mitigation":{"type":"text","nullable":false},"residual_risk":{"type":"text","nullable":false},"status":{"type":"text","nullable":false},"reviewer_id":{"type":"text","nullable":false},"created_at":{"type":"timestamptz","nullable":false}}'::jsonb FROM column_shapes WHERE table_name='ai_risk_history'), FALSE)
        AND EXISTS (SELECT 1 FROM pg_constraint AS pk WHERE pk.contype='p' AND pk.conrelid=to_regclass('public.ai_risk_history') AND pk.conkey=ARRAY[(SELECT attnum FROM pg_attribute WHERE attrelid=pk.conrelid AND attname='history_id' AND NOT attisdropped)]::smallint[])
        AND EXISTS (SELECT 1 FROM pg_constraint AS fk WHERE fk.contype='f' AND fk.conrelid=to_regclass('public.ai_risk_history') AND fk.confrelid=to_regclass('public.ai_risks') AND fk.convalidated AND fk.conkey=ARRAY[(SELECT attnum FROM pg_attribute WHERE attrelid=fk.conrelid AND attname='risk_id' AND NOT attisdropped)]::smallint[] AND fk.confkey=ARRAY[(SELECT attnum FROM pg_attribute WHERE attrelid=fk.confrelid AND attname='risk_id' AND NOT attisdropped)]::smallint[])
    ),
    'ai_risk_history_legacy_exists', to_regclass('public.ai_risk_history_legacy') IS NOT NULL,
    'ai_risk_history_legacy_shape_valid', (
        COALESCE((SELECT columns = '{"history_id":{"type":"int8","nullable":false},"tenant_id":{"type":"text","nullable":false},"risk_id":{"type":"uuid","nullable":false},"severity":{"type":"text","nullable":false},"likelihood":{"type":"text","nullable":false},"impact":{"type":"text","nullable":false},"mitigation":{"type":"text","nullable":false},"residual_risk":{"type":"text","nullable":false},"status":{"type":"text","nullable":false},"reviewer_id":{"type":"text","nullable":false},"created_at":{"type":"timestamptz","nullable":false}}'::jsonb OR columns = '{"history_id":{"type":"uuid","nullable":false},"tenant_id":{"type":"text","nullable":false},"risk_id":{"type":"uuid","nullable":false},"severity":{"type":"text","nullable":false},"likelihood":{"type":"text","nullable":false},"impact":{"type":"text","nullable":false},"mitigation":{"type":"text","nullable":false},"residual_risk":{"type":"text","nullable":false},"status":{"type":"text","nullable":false},"reviewer_id":{"type":"text","nullable":false},"created_at":{"type":"timestamptz","nullable":false}}'::jsonb FROM column_shapes WHERE table_name='ai_risk_history_legacy'), FALSE)
        AND EXISTS (SELECT 1 FROM pg_constraint AS pk WHERE pk.contype='p' AND pk.conrelid=to_regclass('public.ai_risk_history_legacy') AND pk.conkey=ARRAY[(SELECT attnum FROM pg_attribute WHERE attrelid=pk.conrelid AND attname='history_id' AND NOT attisdropped)]::smallint[])
        AND EXISTS (SELECT 1 FROM pg_constraint AS fk WHERE fk.contype='f' AND fk.conrelid=to_regclass('public.ai_risk_history_legacy') AND fk.confrelid=to_regclass('public.ai_risks_legacy') AND fk.convalidated AND fk.conkey=ARRAY[(SELECT attnum FROM pg_attribute WHERE attrelid=fk.conrelid AND attname='risk_id' AND NOT attisdropped)]::smallint[] AND fk.confkey=ARRAY[(SELECT attnum FROM pg_attribute WHERE attrelid=fk.confrelid AND attname='risk_id' AND NOT attisdropped)]::smallint[])
    ),
    'ai_risk_history_current_shape', (
        COALESCE((SELECT columns = '{"history_id":{"type":"int8","nullable":false},"tenant_id":{"type":"text","nullable":false},"risk_id":{"type":"uuid","nullable":false},"actor_subject":{"type":"text","nullable":false},"event_type":{"type":"text","nullable":false},"rationale":{"type":"text","nullable":false},"previous_state":{"type":"jsonb","nullable":true},"new_state":{"type":"jsonb","nullable":false},"occurred_at":{"type":"timestamptz","nullable":false}}'::jsonb FROM column_shapes WHERE table_name='ai_risk_history'), FALSE)
        AND EXISTS (SELECT 1 FROM pg_constraint AS pk WHERE pk.contype='p' AND pk.conrelid=to_regclass('public.ai_risk_history') AND pk.conkey=ARRAY[(SELECT attnum FROM pg_attribute WHERE attrelid=pk.conrelid AND attname='history_id' AND NOT attisdropped)]::smallint[])
        AND EXISTS (SELECT 1 FROM pg_constraint AS fk WHERE fk.contype='f' AND fk.conrelid=to_regclass('public.ai_risk_history') AND fk.confrelid=to_regclass('public.ai_risks') AND fk.convalidated AND fk.conkey=ARRAY[(SELECT attnum FROM pg_attribute WHERE attrelid=fk.conrelid AND attname='tenant_id' AND NOT attisdropped), (SELECT attnum FROM pg_attribute WHERE attrelid=fk.conrelid AND attname='risk_id' AND NOT attisdropped)]::smallint[] AND fk.confkey=ARRAY[(SELECT attnum FROM pg_attribute WHERE attrelid=fk.confrelid AND attname='tenant_id' AND NOT attisdropped), (SELECT attnum FROM pg_attribute WHERE attrelid=fk.confrelid AND attname='risk_id' AND NOT attisdropped)]::smallint[])
    )
)::text;
COMMIT;
"""

RISK_HISTORY_SCHEMA_DIAGNOSTIC_SQL = r"""
BEGIN READ ONLY;
SET LOCAL statement_timeout = '10s';
SELECT jsonb_build_object(
    'ai_risks_columns', COALESCE((
        SELECT jsonb_agg(jsonb_build_object(
            'name', column_name,
            'type', udt_name,
            'nullable', is_nullable = 'YES'
        ) ORDER BY ordinal_position)
        FROM information_schema.columns
        WHERE table_schema = 'public' AND table_name = 'ai_risks'
    ), '[]'::jsonb),
    'ai_risk_history_columns', COALESCE((
        SELECT jsonb_agg(jsonb_build_object(
            'name', column_name,
            'type', udt_name,
            'nullable', is_nullable = 'YES'
        ) ORDER BY ordinal_position)
        FROM information_schema.columns
        WHERE table_schema = 'public' AND table_name = 'ai_risk_history'
    ), '[]'::jsonb),
    'ai_risks_constraints', COALESCE((
        SELECT jsonb_agg(jsonb_build_object(
            'name', conname,
            'type', contype,
            'validated', convalidated,
            'definition', pg_get_constraintdef(oid)
        ) ORDER BY conname)
        FROM pg_constraint
        WHERE conrelid = to_regclass('public.ai_risks')
    ), '[]'::jsonb),
    'ai_risk_history_constraints', COALESCE((
        SELECT jsonb_agg(jsonb_build_object(
            'name', conname,
            'type', contype,
            'validated', convalidated,
            'definition', pg_get_constraintdef(oid)
        ) ORDER BY conname)
        FROM pg_constraint
        WHERE conrelid = to_regclass('public.ai_risk_history')
    ), '[]'::jsonb)
)::text;
COMMIT;
"""


POSTFLIGHT_SQL = r"""
\getenv paca_hmac_key PACA_TENANT_CONTEXT_HMAC_KEY
\getenv paca_key_id PACA_TENANT_CONTEXT_KEY_ID
BEGIN READ ONLY;
SET LOCAL statement_timeout = '120s';
WITH risk_column_shapes AS (
    SELECT table_name,
           jsonb_object_agg(column_name, jsonb_build_object(
               'type', udt_name, 'nullable', is_nullable = 'YES'
           )) AS columns
    FROM information_schema.columns
    WHERE table_schema='public'
      AND table_name IN ('ai_risks','ai_risks_legacy','ai_risk_history','ai_risk_history_legacy')
    GROUP BY table_name
)
SELECT jsonb_build_object(
    'database', current_database(),
    'admin_user', current_user,
    'admin_is_superuser', COALESCE((SELECT rolsuper FROM pg_roles WHERE rolname = current_user), FALSE),
    'legacy_operational_relations_missing', (
        SELECT COALESCE(jsonb_agg(required.table_name ORDER BY required.table_name), '[]'::jsonb)
        FROM (VALUES
            ('incidents'),
            ('policy_assignments'),
            ('policy_versions')
        ) AS required(table_name)
        LEFT JOIN pg_class AS relation
          ON relation.relnamespace = 'public'::regnamespace
         AND relation.relname = required.table_name
         AND relation.relkind IN ('r', 'p')
        WHERE relation.oid IS NULL
    ),
    'legacy_row_counts', jsonb_build_object(
        'incidents', (SELECT count(*) FROM public.incidents),
        'policy_assignments', (SELECT count(*) FROM public.policy_assignments),
        'policy_versions', (SELECT count(*) FROM public.policy_versions),
        /* __OPTIONAL_LEGACY_REGISTRY_ROW_COUNTS__ */
    ),
    'legacy_registry_relations_present', (
        SELECT COALESCE(jsonb_agg(relation.relname ORDER BY relation.relname), '[]'::jsonb)
        FROM pg_class AS relation
        JOIN pg_namespace AS ns ON ns.oid = relation.relnamespace
        WHERE ns.nspname = 'public'
          AND relation.relname IN (
              'ai_applications_legacy',
              'ai_application_reviews_legacy',
              'ai_risks_legacy',
              'ai_risk_history_legacy'
          )
          AND relation.relkind IN ('r', 'p', 'v', 'm', 'f')
    ),
    'risk_registry_schema_valid', (
        COALESCE((SELECT columns='{"tenant_id":{"type":"text","nullable":false},"risk_id":{"type":"uuid","nullable":false},"application_id":{"type":"uuid","nullable":false},"category":{"type":"text","nullable":false},"title":{"type":"text","nullable":false},"description":{"type":"text","nullable":false},"likelihood":{"type":"int2","nullable":false},"impact":{"type":"int2","nullable":false},"mitigation_plan":{"type":"text","nullable":false},"owner_subject":{"type":"text","nullable":false},"review_due_at":{"type":"timestamptz","nullable":true},"status":{"type":"text","nullable":false},"residual_likelihood":{"type":"int2","nullable":true},"residual_impact":{"type":"int2","nullable":true},"version":{"type":"int4","nullable":false},"created_by":{"type":"text","nullable":false},"created_at":{"type":"timestamptz","nullable":false},"updated_at":{"type":"timestamptz","nullable":false}}'::jsonb FROM risk_column_shapes WHERE table_name='ai_risks'),FALSE)
        AND EXISTS (SELECT 1 FROM pg_constraint AS pk WHERE pk.contype='p' AND pk.conrelid=to_regclass('public.ai_risks') AND pk.conkey=ARRAY[(SELECT attnum FROM pg_attribute WHERE attrelid=pk.conrelid AND attname='tenant_id' AND NOT attisdropped), (SELECT attnum FROM pg_attribute WHERE attrelid=pk.conrelid AND attname='risk_id' AND NOT attisdropped)]::smallint[])
        AND EXISTS (SELECT 1 FROM pg_constraint AS fk WHERE fk.contype='f' AND fk.conrelid=to_regclass('public.ai_risks') AND fk.confrelid=to_regclass('public.ai_applications') AND fk.convalidated AND fk.conkey=ARRAY[(SELECT attnum FROM pg_attribute WHERE attrelid=fk.conrelid AND attname='tenant_id' AND NOT attisdropped), (SELECT attnum FROM pg_attribute WHERE attrelid=fk.conrelid AND attname='application_id' AND NOT attisdropped)]::smallint[] AND fk.confkey=ARRAY[(SELECT attnum FROM pg_attribute WHERE attrelid=fk.confrelid AND attname='tenant_id' AND NOT attisdropped), (SELECT attnum FROM pg_attribute WHERE attrelid=fk.confrelid AND attname='application_id' AND NOT attisdropped)]::smallint[])
        AND COALESCE((SELECT columns='{"history_id":{"type":"int8","nullable":false},"tenant_id":{"type":"text","nullable":false},"risk_id":{"type":"uuid","nullable":false},"actor_subject":{"type":"text","nullable":false},"event_type":{"type":"text","nullable":false},"rationale":{"type":"text","nullable":false},"previous_state":{"type":"jsonb","nullable":true},"new_state":{"type":"jsonb","nullable":false},"occurred_at":{"type":"timestamptz","nullable":false}}'::jsonb FROM risk_column_shapes WHERE table_name='ai_risk_history'),FALSE)
        AND EXISTS (SELECT 1 FROM pg_constraint AS pk WHERE pk.contype='p' AND pk.conrelid=to_regclass('public.ai_risk_history') AND pk.conkey=ARRAY[(SELECT attnum FROM pg_attribute WHERE attrelid=pk.conrelid AND attname='history_id' AND NOT attisdropped)]::smallint[])
        AND EXISTS (SELECT 1 FROM pg_constraint AS fk WHERE fk.contype='f' AND fk.conrelid=to_regclass('public.ai_risk_history') AND fk.confrelid=to_regclass('public.ai_risks') AND fk.convalidated AND fk.conkey=ARRAY[(SELECT attnum FROM pg_attribute WHERE attrelid=fk.conrelid AND attname='tenant_id' AND NOT attisdropped), (SELECT attnum FROM pg_attribute WHERE attrelid=fk.conrelid AND attname='risk_id' AND NOT attisdropped)]::smallint[] AND fk.confkey=ARRAY[(SELECT attnum FROM pg_attribute WHERE attrelid=fk.confrelid AND attname='tenant_id' AND NOT attisdropped), (SELECT attnum FROM pg_attribute WHERE attrelid=fk.confrelid AND attname='risk_id' AND NOT attisdropped)]::smallint[])
        AND (
            to_regclass('public.ai_risks_legacy') IS NULL
            OR (
                COALESCE((SELECT columns='{"risk_id":{"type":"uuid","nullable":false},"tenant_id":{"type":"text","nullable":false},"application_id":{"type":"text","nullable":false},"title":{"type":"text","nullable":false},"severity":{"type":"text","nullable":false},"likelihood":{"type":"text","nullable":false},"impact":{"type":"text","nullable":false},"mitigation":{"type":"text","nullable":false},"owner_id":{"type":"text","nullable":false},"residual_risk":{"type":"text","nullable":false},"status":{"type":"text","nullable":false},"created_at":{"type":"timestamptz","nullable":false},"updated_at":{"type":"timestamptz","nullable":false}}'::jsonb FROM risk_column_shapes WHERE table_name='ai_risks_legacy'),FALSE)
                AND EXISTS (SELECT 1 FROM pg_constraint AS pk WHERE pk.contype='p' AND pk.conrelid=to_regclass('public.ai_risks_legacy') AND pk.conkey=ARRAY[(SELECT attnum FROM pg_attribute WHERE attrelid=pk.conrelid AND attname='risk_id' AND NOT attisdropped)]::smallint[])
                AND EXISTS (SELECT 1 FROM pg_constraint AS fk WHERE fk.contype='f' AND fk.conrelid=to_regclass('public.ai_risks_legacy') AND fk.confrelid=to_regclass('public.ai_applications_legacy') AND fk.convalidated AND fk.conkey=ARRAY[(SELECT attnum FROM pg_attribute WHERE attrelid=fk.conrelid AND attname='tenant_id' AND NOT attisdropped), (SELECT attnum FROM pg_attribute WHERE attrelid=fk.conrelid AND attname='application_id' AND NOT attisdropped)]::smallint[] AND fk.confkey=ARRAY[(SELECT attnum FROM pg_attribute WHERE attrelid=fk.confrelid AND attname='tenant_id' AND NOT attisdropped), (SELECT attnum FROM pg_attribute WHERE attrelid=fk.confrelid AND attname='application_id' AND NOT attisdropped)]::smallint[])
            )
        )
        AND (
            to_regclass('public.ai_risk_history_legacy') IS NULL
            OR (
                COALESCE((SELECT columns='{"history_id":{"type":"int8","nullable":false},"tenant_id":{"type":"text","nullable":false},"risk_id":{"type":"uuid","nullable":false},"severity":{"type":"text","nullable":false},"likelihood":{"type":"text","nullable":false},"impact":{"type":"text","nullable":false},"mitigation":{"type":"text","nullable":false},"residual_risk":{"type":"text","nullable":false},"status":{"type":"text","nullable":false},"reviewer_id":{"type":"text","nullable":false},"created_at":{"type":"timestamptz","nullable":false}}'::jsonb OR columns='{"history_id":{"type":"uuid","nullable":false},"tenant_id":{"type":"text","nullable":false},"risk_id":{"type":"uuid","nullable":false},"severity":{"type":"text","nullable":false},"likelihood":{"type":"text","nullable":false},"impact":{"type":"text","nullable":false},"mitigation":{"type":"text","nullable":false},"residual_risk":{"type":"text","nullable":false},"status":{"type":"text","nullable":false},"reviewer_id":{"type":"text","nullable":false},"created_at":{"type":"timestamptz","nullable":false}}'::jsonb FROM risk_column_shapes WHERE table_name='ai_risk_history_legacy'),FALSE)
                AND EXISTS (SELECT 1 FROM pg_constraint AS pk WHERE pk.contype='p' AND pk.conrelid=to_regclass('public.ai_risk_history_legacy') AND pk.conkey=ARRAY[(SELECT attnum FROM pg_attribute WHERE attrelid=pk.conrelid AND attname='history_id' AND NOT attisdropped)]::smallint[])
                AND EXISTS (SELECT 1 FROM pg_constraint AS fk WHERE fk.contype='f' AND fk.conrelid=to_regclass('public.ai_risk_history_legacy') AND fk.confrelid=to_regclass('public.ai_risks_legacy') AND fk.convalidated AND fk.conkey=ARRAY[(SELECT attnum FROM pg_attribute WHERE attrelid=fk.conrelid AND attname='risk_id' AND NOT attisdropped)]::smallint[] AND fk.confkey=ARRAY[(SELECT attnum FROM pg_attribute WHERE attrelid=fk.confrelid AND attname='risk_id' AND NOT attisdropped)]::smallint[])
            )
        )
    ),
    'legacy_runtime_table_privileges', (
        SELECT COALESCE(jsonb_agg(relation.relname ORDER BY relation.relname), '[]'::jsonb)
        FROM pg_class AS relation
        JOIN pg_namespace AS ns ON ns.oid = relation.relnamespace
        WHERE ns.nspname = 'public'
          AND relation.relname IN (
              'ai_applications_legacy',
              'ai_application_reviews_legacy',
              'ai_risks_legacy',
              'ai_risk_history_legacy',
              'incidents',
              'policy_assignments',
              'policy_versions'
          )
          AND relation.relkind IN ('r', 'p', 'v', 'm', 'f')
          AND (
              has_table_privilege('paca_runtime', relation.oid, 'SELECT')
              OR has_table_privilege('paca_runtime', relation.oid, 'INSERT')
              OR has_table_privilege('paca_runtime', relation.oid, 'UPDATE')
              OR has_table_privilege('paca_runtime', relation.oid, 'DELETE')
              OR has_table_privilege('paca_runtime', relation.oid, 'TRUNCATE')
              OR has_table_privilege('paca_runtime', relation.oid, 'REFERENCES')
              OR has_table_privilege('paca_runtime', relation.oid, 'TRIGGER')
          )
    ),
    'legacy_runtime_column_privileges', (
        SELECT COALESCE(jsonb_agg(relation.relname ORDER BY relation.relname), '[]'::jsonb)
        FROM pg_class AS relation
        JOIN pg_namespace AS ns ON ns.oid = relation.relnamespace
        WHERE ns.nspname = 'public'
          AND relation.relname IN (
              'ai_applications_legacy',
              'ai_application_reviews_legacy',
              'ai_risks_legacy',
              'ai_risk_history_legacy',
              'incidents',
              'policy_assignments',
              'policy_versions'
          )
          AND relation.relkind IN ('r', 'p', 'v', 'm', 'f')
          AND (
              has_any_column_privilege('paca_runtime', relation.oid, 'SELECT')
              OR has_any_column_privilege('paca_runtime', relation.oid, 'INSERT')
              OR has_any_column_privilege('paca_runtime', relation.oid, 'UPDATE')
              OR has_any_column_privilege('paca_runtime', relation.oid, 'REFERENCES')
          )
    ),
    'legacy_relations_owned_by_runtime', (
        SELECT COALESCE(jsonb_agg(relation.relname ORDER BY relation.relname), '[]'::jsonb)
        FROM pg_class AS relation
        JOIN pg_namespace AS ns ON ns.oid = relation.relnamespace
        JOIN pg_roles AS owner_role ON owner_role.oid = relation.relowner
        WHERE ns.nspname = 'public'
          AND relation.relname IN (
              'ai_applications_legacy',
              'ai_application_reviews_legacy',
              'ai_risks_legacy',
              'ai_risk_history_legacy',
              'incidents',
              'policy_assignments',
              'policy_versions'
          )
          AND owner_role.rolname = 'paca_runtime'
    ),
    'legacy_runtime_sequence_privileges', (
        SELECT COALESCE(
            jsonb_agg(legacy_sequence.relname ORDER BY legacy_sequence.sequence_schema, legacy_sequence.relname),
            '[]'::jsonb
        )
        FROM (
            SELECT DISTINCT
                sequence_relation.oid,
                sequence_relation.relkind,
                sequence_ns.nspname AS sequence_schema,
                sequence_relation.relname,
                sequence_relation.relowner
            FROM pg_class AS sequence_relation
            JOIN pg_namespace AS sequence_ns
              ON sequence_ns.oid = sequence_relation.relnamespace
            JOIN pg_depend AS ownership_dependency
              ON ownership_dependency.classid = 'pg_class'::regclass
             AND ownership_dependency.objid = sequence_relation.oid
             AND ownership_dependency.refclassid = 'pg_class'::regclass
             AND ownership_dependency.deptype IN ('a', 'i')
            JOIN pg_class AS owning_relation
              ON owning_relation.oid = ownership_dependency.refobjid
            JOIN pg_namespace AS owning_ns
              ON owning_ns.oid = owning_relation.relnamespace
            WHERE sequence_relation.relkind = 'S'
              AND owning_ns.nspname = 'public'
              AND owning_relation.relname IN ('ai_applications_legacy',
            'ai_application_reviews_legacy',
              'ai_risks_legacy',
              'ai_risk_history_legacy',
            'incidents',
            'policy_assignments',
            'policy_versions')
            UNION
            SELECT DISTINCT
                sequence_relation.oid,
                sequence_relation.relkind,
                sequence_ns.nspname AS sequence_schema,
                sequence_relation.relname,
                sequence_relation.relowner
            FROM pg_class AS sequence_relation
            JOIN pg_namespace AS sequence_ns
              ON sequence_ns.oid = sequence_relation.relnamespace
            JOIN pg_depend AS default_dependency
              ON default_dependency.classid = 'pg_attrdef'::regclass
             AND default_dependency.refclassid = 'pg_class'::regclass
             AND default_dependency.refobjid = sequence_relation.oid
            JOIN pg_attrdef AS column_default
              ON column_default.oid = default_dependency.objid
            JOIN pg_class AS default_relation
              ON default_relation.oid = column_default.adrelid
            JOIN pg_namespace AS default_ns
              ON default_ns.oid = default_relation.relnamespace
            WHERE sequence_relation.relkind = 'S'
              AND default_ns.nspname = 'public'
              AND default_relation.relname IN ('ai_applications_legacy',
            'ai_application_reviews_legacy',
              'ai_risks_legacy',
              'ai_risk_history_legacy',
            'incidents',
            'policy_assignments',
            'policy_versions')
        ) AS legacy_sequence

        WHERE CASE WHEN legacy_sequence.relkind = 'S' THEN (
            has_sequence_privilege('paca_runtime', legacy_sequence.oid, 'USAGE')
            OR has_sequence_privilege('paca_runtime', legacy_sequence.oid, 'SELECT')
            OR has_sequence_privilege('paca_runtime', legacy_sequence.oid, 'UPDATE')
        ) ELSE FALSE END
    ),
    'legacy_sequences_owned_by_runtime', (
        SELECT COALESCE(
            jsonb_agg(legacy_sequence.relname ORDER BY legacy_sequence.sequence_schema, legacy_sequence.relname),
            '[]'::jsonb
        )
        FROM (
            SELECT DISTINCT
                sequence_relation.oid,
                sequence_relation.relkind,
                sequence_ns.nspname AS sequence_schema,
                sequence_relation.relname,
                sequence_relation.relowner
            FROM pg_class AS sequence_relation
            JOIN pg_namespace AS sequence_ns
              ON sequence_ns.oid = sequence_relation.relnamespace
            JOIN pg_depend AS ownership_dependency
              ON ownership_dependency.classid = 'pg_class'::regclass
             AND ownership_dependency.objid = sequence_relation.oid
             AND ownership_dependency.refclassid = 'pg_class'::regclass
             AND ownership_dependency.deptype IN ('a', 'i')
            JOIN pg_class AS owning_relation
              ON owning_relation.oid = ownership_dependency.refobjid
            JOIN pg_namespace AS owning_ns
              ON owning_ns.oid = owning_relation.relnamespace
            WHERE sequence_relation.relkind = 'S'
              AND owning_ns.nspname = 'public'
              AND owning_relation.relname IN ('ai_applications_legacy',
            'ai_application_reviews_legacy',
              'ai_risks_legacy',
              'ai_risk_history_legacy',
            'incidents',
            'policy_assignments',
            'policy_versions')
            UNION
            SELECT DISTINCT
                sequence_relation.oid,
                sequence_relation.relkind,
                sequence_ns.nspname AS sequence_schema,
                sequence_relation.relname,
                sequence_relation.relowner
            FROM pg_class AS sequence_relation
            JOIN pg_namespace AS sequence_ns
              ON sequence_ns.oid = sequence_relation.relnamespace
            JOIN pg_depend AS default_dependency
              ON default_dependency.classid = 'pg_attrdef'::regclass
             AND default_dependency.refclassid = 'pg_class'::regclass
             AND default_dependency.refobjid = sequence_relation.oid
            JOIN pg_attrdef AS column_default
              ON column_default.oid = default_dependency.objid
            JOIN pg_class AS default_relation
              ON default_relation.oid = column_default.adrelid
            JOIN pg_namespace AS default_ns
              ON default_ns.oid = default_relation.relnamespace
            WHERE sequence_relation.relkind = 'S'
              AND default_ns.nspname = 'public'
              AND default_relation.relname IN ('ai_applications_legacy',
            'ai_application_reviews_legacy',
              'ai_risks_legacy',
              'ai_risk_history_legacy',
            'incidents',
            'policy_assignments',
            'policy_versions')
        ) AS legacy_sequence

        JOIN pg_roles AS owner_role ON owner_role.oid = legacy_sequence.relowner
        WHERE owner_role.rolname = 'paca_runtime'
    ),
    'active_public_table_privileges', (
        SELECT COALESCE(jsonb_agg(relation.relname ORDER BY relation.relname), '[]'::jsonb)
        FROM pg_class AS relation
        JOIN pg_namespace AS ns ON ns.oid = relation.relnamespace
        CROSS JOIN LATERAL aclexplode(COALESCE(relation.relacl, acldefault('r', relation.relowner))) AS acl
        WHERE ns.nspname = 'public'
          AND relation.relname IN (
              'protected_resources',
              'authz_permits',
              'authz_executions',
              'audit_events',
              'ai_applications',
              'ai_application_reviews',
              'ai_risks',
              'ai_risk_history',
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
              'ai_application_policy_history',
              'ai_policy_scope_assignments',
              'ai_tenant_directory_members',
              'ai_tenant_directory_settings',
              'ai_tenant_directory_history',
              'ai_risk_mitigation_evidence_blobs'
          )
          AND relation.relkind IN ('r', 'p')
          AND acl.grantee = 0
          AND acl.privilege_type IN ('SELECT', 'INSERT', 'UPDATE', 'DELETE', 'TRUNCATE', 'REFERENCES', 'TRIGGER')
    ),
    'active_public_column_privileges', (
        SELECT COALESCE(jsonb_agg(DISTINCT relation.relname ORDER BY relation.relname), '[]'::jsonb)
        FROM pg_class AS relation
        JOIN pg_namespace AS ns ON ns.oid = relation.relnamespace
        JOIN pg_attribute AS attribute
          ON attribute.attrelid = relation.oid
         AND attribute.attnum > 0
         AND NOT attribute.attisdropped
        CROSS JOIN LATERAL aclexplode(COALESCE(attribute.attacl, '{}'::aclitem[])) AS acl
        WHERE ns.nspname = 'public'
          AND relation.relname IN (
              'protected_resources',
              'authz_permits',
              'authz_executions',
              'audit_events',
              'ai_applications',
              'ai_application_reviews',
              'ai_risks',
              'ai_risk_history',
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
              'ai_application_policy_history',
              'ai_policy_scope_assignments',
              'ai_tenant_directory_members',
              'ai_tenant_directory_settings',
              'ai_tenant_directory_history',
              'ai_risk_mitigation_evidence_blobs'
          )
          AND relation.relkind IN ('r', 'p')
          AND acl.grantee = 0
          AND acl.privilege_type IN ('SELECT', 'INSERT', 'UPDATE', 'REFERENCES')
    ),
    'active_runtime_select_privileges_missing', (
        SELECT COALESCE(jsonb_agg(required.table_name ORDER BY required.table_name), '[]'::jsonb)
        FROM (VALUES
            ('protected_resources'),
            ('ai_applications'),
            ('ai_application_reviews'),
            ('ai_risks'),
            ('ai_risk_history'),
            ('ai_risk_mitigations'),
            ('ai_risk_mitigation_history'),
            ('ai_risk_mitigation_evidence'),
            ('ai_risk_mitigation_evidence_history'),
            ('security_alerts'),
            ('security_alert_history'),
            ('security_incidents'),
            ('security_incident_history'),
            ('ai_application_policies'),
            ('ai_application_policy_versions'),
            ('ai_application_policy_history'),
            ('ai_policy_scope_assignments'),
            ('ai_tenant_directory_members'),
            ('ai_tenant_directory_settings'),
            ('ai_tenant_directory_history'),
            ('ai_risk_mitigation_evidence_blobs')
        ) AS required(table_name)
        LEFT JOIN pg_class AS relation
          ON relation.relnamespace = 'public'::regnamespace
         AND relation.relname = required.table_name
         AND relation.relkind IN ('r', 'p')
        WHERE relation.oid IS NULL
           OR NOT has_table_privilege('paca_runtime', relation.oid, 'SELECT')
    ),
    'active_runtime_table_write_privileges', (
        SELECT COALESCE(jsonb_agg(relation.relname ORDER BY relation.relname), '[]'::jsonb)
        FROM pg_class AS relation
        JOIN pg_namespace AS ns ON ns.oid = relation.relnamespace
        WHERE ns.nspname = 'public'
          AND relation.relname IN (
              'protected_resources',
              'ai_applications',
              'ai_application_reviews',
              'ai_risks',
              'ai_risk_history',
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
              'ai_application_policy_history',
              'ai_policy_scope_assignments',
              'ai_tenant_directory_members',
              'ai_tenant_directory_settings',
              'ai_tenant_directory_history',
              'ai_risk_mitigation_evidence_blobs'
          )
          AND relation.relkind IN ('r', 'p')
          AND (
              has_table_privilege('paca_runtime', relation.oid, 'INSERT')
              OR has_table_privilege('paca_runtime', relation.oid, 'UPDATE')
              OR has_table_privilege('paca_runtime', relation.oid, 'DELETE')
              OR has_table_privilege('paca_runtime', relation.oid, 'TRUNCATE')
              OR has_table_privilege('paca_runtime', relation.oid, 'REFERENCES')
              OR has_table_privilege('paca_runtime', relation.oid, 'TRIGGER')
          )
    ),
    'active_runtime_column_privileges', (
        SELECT COALESCE(jsonb_agg(relation.relname ORDER BY relation.relname), '[]'::jsonb)
        FROM pg_class AS relation
        JOIN pg_namespace AS ns ON ns.oid = relation.relnamespace
        WHERE ns.nspname = 'public'
          AND relation.relname IN (
              'protected_resources',
              'ai_applications',
              'ai_application_reviews',
              'ai_risks',
              'ai_risk_history',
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
              'ai_application_policy_history',
              'ai_policy_scope_assignments',
              'ai_tenant_directory_members',
              'ai_tenant_directory_settings',
              'ai_tenant_directory_history',
              'ai_risk_mitigation_evidence_blobs'
          )
          AND relation.relkind IN ('r', 'p')
          AND (
              has_any_column_privilege('paca_runtime', relation.oid, 'INSERT')
              OR has_any_column_privilege('paca_runtime', relation.oid, 'UPDATE')
              OR has_any_column_privilege('paca_runtime', relation.oid, 'REFERENCES')
          )
    ),
    'active_relations_owned_by_runtime', (
        SELECT COALESCE(jsonb_agg(relation.relname ORDER BY relation.relname), '[]'::jsonb)
        FROM pg_class AS relation
        JOIN pg_namespace AS ns ON ns.oid = relation.relnamespace
        JOIN pg_roles AS owner_role ON owner_role.oid = relation.relowner
        WHERE ns.nspname = 'public'
          AND relation.relname IN (
              'protected_resources',
              'ai_applications',
              'ai_application_reviews',
              'ai_risks',
              'ai_risk_history',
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
              'ai_application_policy_history',
              'ai_policy_scope_assignments',
              'ai_tenant_directory_members',
              'ai_tenant_directory_settings',
              'ai_tenant_directory_history',
              'ai_risk_mitigation_evidence_blobs'
          )
          AND owner_role.rolname = 'paca_runtime'
    ),
    'active_public_sequence_privileges', (
        SELECT COALESCE(jsonb_agg(sequence_relation.relname ORDER BY sequence_relation.relname), '[]'::jsonb)
        FROM pg_class AS sequence_relation
        JOIN pg_namespace AS ns ON ns.oid = sequence_relation.relnamespace
        CROSS JOIN LATERAL aclexplode(COALESCE(sequence_relation.relacl, acldefault('S', sequence_relation.relowner))) AS acl
        WHERE ns.nspname = 'public'
          AND sequence_relation.relkind = 'S'
          AND sequence_relation.relname IN (
              'audit_events_event_id_seq',
              'ai_application_reviews_review_id_seq',
              'ai_risk_history_history_id_seq',
              'ai_risk_mitigation_history_history_id_seq',
              'ai_risk_mitigation_evidence_history_history_id_seq',
              'security_alert_history_history_id_seq',
              'ai_application_policy_history_history_id_seq',
              'security_incident_history_history_id_seq',
              'ai_tenant_directory_history_history_id_seq'
          )
          AND acl.grantee = 0
          AND acl.privilege_type IN ('USAGE', 'SELECT', 'UPDATE')
    ),
    'active_runtime_sequence_privileges', (
        SELECT COALESCE(jsonb_agg(sequence_relation.relname ORDER BY sequence_relation.relname), '[]'::jsonb)
        FROM pg_class AS sequence_relation
        JOIN pg_namespace AS ns ON ns.oid = sequence_relation.relnamespace
        WHERE ns.nspname = 'public'
          AND sequence_relation.relkind = 'S'
          AND sequence_relation.relname IN (
              'audit_events_event_id_seq',
              'ai_application_reviews_review_id_seq',
              'ai_risk_history_history_id_seq',
              'ai_risk_mitigation_history_history_id_seq',
              'ai_risk_mitigation_evidence_history_history_id_seq',
              'security_alert_history_history_id_seq',
              'ai_application_policy_history_history_id_seq',
              'security_incident_history_history_id_seq',
              'ai_tenant_directory_history_history_id_seq'
          )
          AND owner_role.rolname = 'paca_runtime'
    ),
    'active_required_sequences_missing', (
        SELECT COALESCE(jsonb_agg(required.sequence_name ORDER BY required.sequence_name), '[]'::jsonb)
        FROM (VALUES
            ('audit_events_event_id_seq'),
            ('ai_application_reviews_review_id_seq'),
            ('ai_risk_history_history_id_seq'),
            ('ai_risk_mitigation_history_history_id_seq'),
            ('ai_risk_mitigation_evidence_history_history_id_seq'),
            ('security_alert_history_history_id_seq'),
            ('ai_application_policy_history_history_id_seq'),
            ('security_incident_history_history_id_seq'),
            ('ai_tenant_directory_history_history_id_seq')
        ) AS required(sequence_name)
        LEFT JOIN pg_class AS sequence_relation
          ON sequence_relation.relnamespace = 'public'::regnamespace
         AND sequence_relation.relname = required.sequence_name
         AND sequence_relation.relkind = 'S'
        WHERE sequence_relation.oid IS NULL
    ),
    'runtime_role', (
        SELECT jsonb_build_object(
            'exists', TRUE,
            'login', rolcanlogin,
            'superuser', rolsuper,
            'createdb', rolcreatedb,
            'createrole', rolcreaterole,
            'inherit', rolinherit,
            'bypass_rls', rolbypassrls,
            'replication', rolreplication
        )
        FROM pg_roles
        WHERE rolname = 'paca_runtime'
    ),
    'runtime_memberships', (
        SELECT count(*)
        FROM pg_auth_members AS membership
        JOIN pg_roles AS member ON member.oid = membership.member
        WHERE member.rolname = 'paca_runtime'
    ),
    'required_tables_missing', (
        SELECT COALESCE(jsonb_agg(required.table_name ORDER BY required.table_name), '[]'::jsonb)
        FROM (VALUES
            ('protected_resources'),
            ('authz_permits'),
            ('authz_executions'),
            ('audit_events'),
            ('ai_applications'),
            ('ai_application_reviews'),
            ('ai_risks'),
            ('ai_risk_history'),
            ('security_alerts'),
            ('security_alert_history'),
            ('security_incidents'),
            ('security_incident_history'),
            ('ai_application_policies'),
            ('ai_application_policy_versions'),
            ('ai_application_policy_history'),
            ('ai_policy_scope_assignments'),
            ('ai_risk_mitigations'),
            ('ai_risk_mitigation_history'),
            ('ai_risk_mitigation_evidence'),
            ('ai_risk_mitigation_evidence_history'),
            ('ai_tenant_directory_members'),
            ('ai_tenant_directory_settings'),
            ('ai_tenant_directory_history'),
            ('ai_risk_mitigation_evidence_blobs')
        ) AS required(table_name)
        LEFT JOIN pg_class AS relation
          ON relation.relnamespace = 'public'::regnamespace
         AND relation.relname = required.table_name
         AND relation.relkind IN ('r', 'p')
        WHERE relation.oid IS NULL
    ),
    'tables_without_rls', (
        SELECT COALESCE(jsonb_agg(required.table_name ORDER BY required.table_name), '[]'::jsonb)
        FROM (VALUES
            ('protected_resources'),
            ('authz_permits'),
            ('authz_executions'),
            ('audit_events'),
            ('ai_applications'),
            ('ai_application_reviews'),
            ('ai_risks'),
            ('ai_risk_history'),
            ('security_alerts'),
            ('security_alert_history'),
            ('security_incidents'),
            ('security_incident_history'),
            ('ai_application_policies'),
            ('ai_application_policy_versions'),
            ('ai_application_policy_history'),
            ('ai_policy_scope_assignments'),
            ('ai_risk_mitigations'),
            ('ai_risk_mitigation_history'),
            ('ai_risk_mitigation_evidence'),
            ('ai_risk_mitigation_evidence_history'),
            ('ai_tenant_directory_members'),
            ('ai_tenant_directory_settings'),
            ('ai_tenant_directory_history'),
            ('ai_risk_mitigation_evidence_blobs')
        ) AS required(table_name)
        JOIN pg_class AS relation
          ON relation.relnamespace = 'public'::regnamespace
         AND relation.relname = required.table_name
         AND relation.relkind IN ('r', 'p')
        WHERE NOT relation.relrowsecurity
    ),
    'hmac_key_store', (
        SELECT jsonb_build_object(
            'exists', count(*) > 0,
            'enabled_count', count(*) FILTER (WHERE enabled),
            'configured_key_exists', COALESCE(bool_or(
                key_id = :'paca_key_id'
                AND enabled
                AND public.paca_constant_time_equal(
                    key_material,
                    decode(:'paca_hmac_key', 'hex')
                )
            ), FALSE),
            'configured_key_only_enabled', count(*) FILTER (WHERE enabled) = 1
                AND COALESCE(bool_or(
                    key_id = :'paca_key_id'
                    AND enabled
                    AND public.paca_constant_time_equal(
                        key_material,
                        decode(:'paca_hmac_key', 'hex')
                    )
                ), FALSE)
        )
        FROM paca_private.tenant_context_keys
    )
)::text;
COMMIT;
"""

RUNTIME_POSTFLIGHT_SQL = r"""
BEGIN READ ONLY;
SET LOCAL statement_timeout = '10s';
SELECT jsonb_build_object(
    'current_user', current_user,
    'session_user', session_user,
    'role_memberships', (
        SELECT count(*)
        FROM pg_auth_members AS membership
        JOIN pg_roles AS member ON member.oid = membership.member
        WHERE member.rolname = current_user
    ),
    'legacy_runtime_table_privileges', (
        SELECT COALESCE(jsonb_agg(relation.relname ORDER BY relation.relname), '[]'::jsonb)
        FROM pg_class AS relation
        JOIN pg_namespace AS ns ON ns.oid = relation.relnamespace
        WHERE ns.nspname = 'public'
          AND relation.relname IN (
              'ai_applications_legacy',
              'ai_application_reviews_legacy',
              'ai_risks_legacy',
              'ai_risk_history_legacy',
              'incidents',
              'policy_assignments',
              'policy_versions'
          )
          AND relation.relkind IN ('r', 'p', 'v', 'm', 'f')
          AND (
              has_table_privilege(current_user, relation.oid, 'SELECT')
              OR has_table_privilege(current_user, relation.oid, 'INSERT')
              OR has_table_privilege(current_user, relation.oid, 'UPDATE')
              OR has_table_privilege(current_user, relation.oid, 'DELETE')
              OR has_table_privilege(current_user, relation.oid, 'TRUNCATE')
              OR has_table_privilege(current_user, relation.oid, 'REFERENCES')
              OR has_table_privilege(current_user, relation.oid, 'TRIGGER')
          )
    ),
    'legacy_runtime_column_privileges', (
        SELECT COALESCE(jsonb_agg(relation.relname ORDER BY relation.relname), '[]'::jsonb)
        FROM pg_class AS relation
        JOIN pg_namespace AS ns ON ns.oid = relation.relnamespace
        WHERE ns.nspname = 'public'
          AND relation.relname IN (
              'ai_applications_legacy',
              'ai_application_reviews_legacy',
              'ai_risks_legacy',
              'ai_risk_history_legacy',
              'incidents',
              'policy_assignments',
              'policy_versions'
          )
          AND relation.relkind IN ('r', 'p', 'v', 'm', 'f')
          AND (
              has_any_column_privilege(current_user, relation.oid, 'SELECT')
              OR has_any_column_privilege(current_user, relation.oid, 'INSERT')
              OR has_any_column_privilege(current_user, relation.oid, 'UPDATE')
              OR has_any_column_privilege(current_user, relation.oid, 'REFERENCES')
          )
    ),
    'legacy_relations_owned_by_runtime', (
        SELECT COALESCE(jsonb_agg(relation.relname ORDER BY relation.relname), '[]'::jsonb)
        FROM pg_class AS relation
        JOIN pg_namespace AS ns ON ns.oid = relation.relnamespace
        JOIN pg_roles AS owner_role ON owner_role.oid = relation.relowner
        WHERE ns.nspname = 'public'
          AND relation.relname IN (
              'ai_applications_legacy',
              'ai_application_reviews_legacy',
              'ai_risks_legacy',
              'ai_risk_history_legacy',
              'incidents',
              'policy_assignments',
              'policy_versions'
          )
          AND owner_role.rolname = current_user
    ),
    'legacy_runtime_sequence_privileges', (
        SELECT COALESCE(
            jsonb_agg(legacy_sequence.relname ORDER BY legacy_sequence.sequence_schema, legacy_sequence.relname),
            '[]'::jsonb
        )
        FROM (
            SELECT DISTINCT
                sequence_relation.oid,
                sequence_relation.relkind,
                sequence_ns.nspname AS sequence_schema,
                sequence_relation.relname,
                sequence_relation.relowner
            FROM pg_class AS sequence_relation
            JOIN pg_namespace AS sequence_ns
              ON sequence_ns.oid = sequence_relation.relnamespace
            JOIN pg_depend AS ownership_dependency
              ON ownership_dependency.classid = 'pg_class'::regclass
             AND ownership_dependency.objid = sequence_relation.oid
             AND ownership_dependency.refclassid = 'pg_class'::regclass
             AND ownership_dependency.deptype IN ('a', 'i')
            JOIN pg_class AS owning_relation
              ON owning_relation.oid = ownership_dependency.refobjid
            JOIN pg_namespace AS owning_ns
              ON owning_ns.oid = owning_relation.relnamespace
            WHERE sequence_relation.relkind = 'S'
              AND owning_ns.nspname = 'public'
              AND owning_relation.relname IN ('ai_applications_legacy',
            'ai_application_reviews_legacy',
              'ai_risks_legacy',
              'ai_risk_history_legacy',
            'incidents',
            'policy_assignments',
            'policy_versions')
            UNION
            SELECT DISTINCT
                sequence_relation.oid,
                sequence_relation.relkind,
                sequence_ns.nspname AS sequence_schema,
                sequence_relation.relname,
                sequence_relation.relowner
            FROM pg_class AS sequence_relation
            JOIN pg_namespace AS sequence_ns
              ON sequence_ns.oid = sequence_relation.relnamespace
            JOIN pg_depend AS default_dependency
              ON default_dependency.classid = 'pg_attrdef'::regclass
             AND default_dependency.refclassid = 'pg_class'::regclass
             AND default_dependency.refobjid = sequence_relation.oid
            JOIN pg_attrdef AS column_default
              ON column_default.oid = default_dependency.objid
            JOIN pg_class AS default_relation
              ON default_relation.oid = column_default.adrelid
            JOIN pg_namespace AS default_ns
              ON default_ns.oid = default_relation.relnamespace
            WHERE sequence_relation.relkind = 'S'
              AND default_ns.nspname = 'public'
              AND default_relation.relname IN ('ai_applications_legacy',
            'ai_application_reviews_legacy',
              'ai_risks_legacy',
              'ai_risk_history_legacy',
            'incidents',
            'policy_assignments',
            'policy_versions')
        ) AS legacy_sequence

        WHERE CASE WHEN legacy_sequence.relkind = 'S' THEN (
            has_sequence_privilege(current_user, legacy_sequence.oid, 'USAGE')
            OR has_sequence_privilege(current_user, legacy_sequence.oid, 'SELECT')
            OR has_sequence_privilege(current_user, legacy_sequence.oid, 'UPDATE')
        ) ELSE FALSE END
    ),
    'legacy_sequences_owned_by_runtime', (
        SELECT COALESCE(
            jsonb_agg(legacy_sequence.relname ORDER BY legacy_sequence.sequence_schema, legacy_sequence.relname),
            '[]'::jsonb
        )
        FROM (
            SELECT DISTINCT
                sequence_relation.oid,
                sequence_relation.relkind,
                sequence_ns.nspname AS sequence_schema,
                sequence_relation.relname,
                sequence_relation.relowner
            FROM pg_class AS sequence_relation
            JOIN pg_namespace AS sequence_ns
              ON sequence_ns.oid = sequence_relation.relnamespace
            JOIN pg_depend AS ownership_dependency
              ON ownership_dependency.classid = 'pg_class'::regclass
             AND ownership_dependency.objid = sequence_relation.oid
             AND ownership_dependency.refclassid = 'pg_class'::regclass
             AND ownership_dependency.deptype IN ('a', 'i')
            JOIN pg_class AS owning_relation
              ON owning_relation.oid = ownership_dependency.refobjid
            JOIN pg_namespace AS owning_ns
              ON owning_ns.oid = owning_relation.relnamespace
            WHERE sequence_relation.relkind = 'S'
              AND owning_ns.nspname = 'public'
              AND owning_relation.relname IN ('ai_applications_legacy',
            'ai_application_reviews_legacy',
              'ai_risks_legacy',
              'ai_risk_history_legacy',
            'incidents',
            'policy_assignments',
            'policy_versions')
            UNION
            SELECT DISTINCT
                sequence_relation.oid,
                sequence_relation.relkind,
                sequence_ns.nspname AS sequence_schema,
                sequence_relation.relname,
                sequence_relation.relowner
            FROM pg_class AS sequence_relation
            JOIN pg_namespace AS sequence_ns
              ON sequence_ns.oid = sequence_relation.relnamespace
            JOIN pg_depend AS default_dependency
              ON default_dependency.classid = 'pg_attrdef'::regclass
             AND default_dependency.refclassid = 'pg_class'::regclass
             AND default_dependency.refobjid = sequence_relation.oid
            JOIN pg_attrdef AS column_default
              ON column_default.oid = default_dependency.objid
            JOIN pg_class AS default_relation
              ON default_relation.oid = column_default.adrelid
            JOIN pg_namespace AS default_ns
              ON default_ns.oid = default_relation.relnamespace
            WHERE sequence_relation.relkind = 'S'
              AND default_ns.nspname = 'public'
              AND default_relation.relname IN ('ai_applications_legacy',
            'ai_application_reviews_legacy',
              'ai_risks_legacy',
              'ai_risk_history_legacy',
            'incidents',
            'policy_assignments',
            'policy_versions')
        ) AS legacy_sequence

        JOIN pg_roles AS owner_role ON owner_role.oid = legacy_sequence.relowner
        WHERE owner_role.rolname = current_user
    ),
    'active_public_table_privileges', (
        SELECT COALESCE(jsonb_agg(relation.relname ORDER BY relation.relname), '[]'::jsonb)
        FROM pg_class AS relation
        JOIN pg_namespace AS ns ON ns.oid = relation.relnamespace
        CROSS JOIN LATERAL aclexplode(COALESCE(relation.relacl, acldefault('r', relation.relowner))) AS acl
        WHERE ns.nspname = 'public'
          AND relation.relname IN (
              'protected_resources',
              'authz_permits',
              'authz_executions',
              'audit_events',
              'ai_applications',
              'ai_application_reviews',
              'ai_risks',
              'ai_risk_history',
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
              'ai_application_policy_history',
              'ai_policy_scope_assignments',
              'ai_tenant_directory_members',
              'ai_tenant_directory_settings',
              'ai_tenant_directory_history',
              'ai_risk_mitigation_evidence_blobs'
          )
          AND relation.relkind IN ('r', 'p')
          AND acl.grantee = 0
          AND acl.privilege_type IN ('SELECT', 'INSERT', 'UPDATE', 'DELETE', 'TRUNCATE', 'REFERENCES', 'TRIGGER')
    ),
    'active_public_column_privileges', (
        SELECT COALESCE(jsonb_agg(DISTINCT relation.relname ORDER BY relation.relname), '[]'::jsonb)
        FROM pg_class AS relation
        JOIN pg_namespace AS ns ON ns.oid = relation.relnamespace
        JOIN pg_attribute AS attribute
          ON attribute.attrelid = relation.oid
         AND attribute.attnum > 0
         AND NOT attribute.attisdropped
        CROSS JOIN LATERAL aclexplode(COALESCE(attribute.attacl, '{}'::aclitem[])) AS acl
        WHERE ns.nspname = 'public'
          AND relation.relname IN (
              'protected_resources',
              'authz_permits',
              'authz_executions',
              'audit_events',
              'ai_applications',
              'ai_application_reviews',
              'ai_risks',
              'ai_risk_history',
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
              'ai_application_policy_history',
              'ai_policy_scope_assignments',
              'ai_tenant_directory_members',
              'ai_tenant_directory_settings',
              'ai_tenant_directory_history',
              'ai_risk_mitigation_evidence_blobs'
          )
          AND relation.relkind IN ('r', 'p')
          AND acl.grantee = 0
          AND acl.privilege_type IN ('SELECT', 'INSERT', 'UPDATE', 'REFERENCES')
    ),
    'active_runtime_select_privileges_missing', (
        SELECT COALESCE(jsonb_agg(required.table_name ORDER BY required.table_name), '[]'::jsonb)
        FROM (VALUES
            ('protected_resources'),
            ('ai_applications'),
            ('ai_application_reviews'),
            ('ai_risks'),
            ('ai_risk_history'),
            ('ai_risk_mitigations'),
            ('ai_risk_mitigation_history'),
            ('ai_risk_mitigation_evidence'),
            ('ai_risk_mitigation_evidence_history'),
            ('security_alerts'),
            ('security_alert_history'),
            ('security_incidents'),
            ('security_incident_history'),
            ('ai_application_policies'),
            ('ai_application_policy_versions'),
            ('ai_application_policy_history'),
            ('ai_policy_scope_assignments'),
            ('ai_tenant_directory_members'),
            ('ai_tenant_directory_settings'),
            ('ai_tenant_directory_history'),
            ('ai_risk_mitigation_evidence_blobs')
        ) AS required(table_name)
        LEFT JOIN pg_class AS relation
          ON relation.relnamespace = 'public'::regnamespace
         AND relation.relname = required.table_name
         AND relation.relkind IN ('r', 'p')
        WHERE relation.oid IS NULL
           OR NOT has_table_privilege(current_user, relation.oid, 'SELECT')
    ),
    'active_runtime_table_write_privileges', (
        SELECT COALESCE(jsonb_agg(relation.relname ORDER BY relation.relname), '[]'::jsonb)
        FROM pg_class AS relation
        JOIN pg_namespace AS ns ON ns.oid = relation.relnamespace
        WHERE ns.nspname = 'public'
          AND relation.relname IN (
              'protected_resources',
              'ai_applications',
              'ai_application_reviews',
              'ai_risks',
              'ai_risk_history',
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
              'ai_application_policy_history',
              'ai_policy_scope_assignments',
              'ai_tenant_directory_members',
              'ai_tenant_directory_settings',
              'ai_tenant_directory_history',
              'ai_risk_mitigation_evidence_blobs'
          )
          AND relation.relkind IN ('r', 'p')
          AND (
              has_table_privilege(current_user, relation.oid, 'INSERT')
              OR has_table_privilege(current_user, relation.oid, 'UPDATE')
              OR has_table_privilege(current_user, relation.oid, 'DELETE')
              OR has_table_privilege(current_user, relation.oid, 'TRUNCATE')
              OR has_table_privilege(current_user, relation.oid, 'REFERENCES')
              OR has_table_privilege(current_user, relation.oid, 'TRIGGER')
          )
    ),
    'active_runtime_column_privileges', (
        SELECT COALESCE(jsonb_agg(relation.relname ORDER BY relation.relname), '[]'::jsonb)
        FROM pg_class AS relation
        JOIN pg_namespace AS ns ON ns.oid = relation.relnamespace
        WHERE ns.nspname = 'public'
          AND relation.relname IN (
              'protected_resources',
              'ai_applications',
              'ai_application_reviews',
              'ai_risks',
              'ai_risk_history',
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
              'ai_application_policy_history',
              'ai_policy_scope_assignments',
              'ai_tenant_directory_members',
              'ai_tenant_directory_settings',
              'ai_tenant_directory_history',
              'ai_risk_mitigation_evidence_blobs'
          )
          AND relation.relkind IN ('r', 'p')
          AND (
              has_any_column_privilege(current_user, relation.oid, 'INSERT')
              OR has_any_column_privilege(current_user, relation.oid, 'UPDATE')
              OR has_any_column_privilege(current_user, relation.oid, 'REFERENCES')
          )
    ),
    'active_relations_owned_by_runtime', (
        SELECT COALESCE(jsonb_agg(relation.relname ORDER BY relation.relname), '[]'::jsonb)
        FROM pg_class AS relation
        JOIN pg_namespace AS ns ON ns.oid = relation.relnamespace
        JOIN pg_roles AS owner_role ON owner_role.oid = relation.relowner
        WHERE ns.nspname = 'public'
          AND relation.relname IN (
              'protected_resources',
              'ai_applications',
              'ai_application_reviews',
              'ai_risks',
              'ai_risk_history',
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
              'ai_application_policy_history',
              'ai_policy_scope_assignments',
              'ai_tenant_directory_members',
              'ai_tenant_directory_settings',
              'ai_tenant_directory_history',
              'ai_risk_mitigation_evidence_blobs'
          )
          AND owner_role.rolname = current_user
    ),
    'active_public_sequence_privileges', (
        SELECT COALESCE(jsonb_agg(sequence_relation.relname ORDER BY sequence_relation.relname), '[]'::jsonb)
        FROM pg_class AS sequence_relation
        JOIN pg_namespace AS ns ON ns.oid = sequence_relation.relnamespace
        CROSS JOIN LATERAL aclexplode(COALESCE(sequence_relation.relacl, acldefault('S', sequence_relation.relowner))) AS acl
        WHERE ns.nspname = 'public'
          AND sequence_relation.relkind = 'S'
          AND sequence_relation.relname IN (
              'audit_events_event_id_seq',
              'ai_application_reviews_review_id_seq',
              'ai_risk_history_history_id_seq',
              'ai_risk_mitigation_history_history_id_seq',
              'ai_risk_mitigation_evidence_history_history_id_seq',
              'security_alert_history_history_id_seq',
              'ai_application_policy_history_history_id_seq',
              'security_incident_history_history_id_seq',
              'ai_tenant_directory_history_history_id_seq'
          )
          AND acl.grantee = 0
          AND acl.privilege_type IN ('USAGE', 'SELECT', 'UPDATE')
    ),
    'active_runtime_sequence_privileges', (
        SELECT COALESCE(jsonb_agg(sequence_relation.relname ORDER BY sequence_relation.relname), '[]'::jsonb)
        FROM pg_class AS sequence_relation
        JOIN pg_namespace AS ns ON ns.oid = sequence_relation.relnamespace
        WHERE ns.nspname = 'public'
          AND sequence_relation.relkind = 'S'
          AND sequence_relation.relname IN (
              'audit_events_event_id_seq',
              'ai_application_reviews_review_id_seq',
              'ai_risk_history_history_id_seq',
              'ai_risk_mitigation_history_history_id_seq',
              'ai_risk_mitigation_evidence_history_history_id_seq',
              'security_alert_history_history_id_seq',
              'ai_application_policy_history_history_id_seq',
              'security_incident_history_history_id_seq',
              'ai_tenant_directory_history_history_id_seq'
          )
          AND owner_role.rolname = current_user
    ),
    'active_required_sequences_missing', (
        SELECT COALESCE(jsonb_agg(required.sequence_name ORDER BY required.sequence_name), '[]'::jsonb)
        FROM (VALUES
            ('audit_events_event_id_seq'),
            ('ai_application_reviews_review_id_seq'),
            ('ai_risk_history_history_id_seq'),
            ('ai_risk_mitigation_history_history_id_seq'),
            ('ai_risk_mitigation_evidence_history_history_id_seq'),
            ('security_alert_history_history_id_seq'),
            ('ai_application_policy_history_history_id_seq'),
            ('security_incident_history_history_id_seq'),
            ('ai_tenant_directory_history_history_id_seq')
        ) AS required(sequence_name)
        LEFT JOIN pg_class AS sequence_relation
          ON sequence_relation.relnamespace = 'public'::regnamespace
         AND sequence_relation.relname = required.sequence_name
         AND sequence_relation.relkind = 'S'
        WHERE sequence_relation.oid IS NULL
    ),
    'role_least_privilege', COALESCE((
        SELECT rolcanlogin
           AND NOT rolsuper
           AND NOT rolcreatedb
           AND NOT rolcreaterole
           AND NOT rolinherit
           AND NOT rolbypassrls
           AND NOT rolreplication
        FROM pg_roles
        WHERE rolname = current_user
    ), FALSE),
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
    'row_security_setting', current_setting('row_security')
)::text;
COMMIT;
"""


class MigrationError(RuntimeError):
    """A safe migration check or operation failed."""


def _required(env: dict[str, str], name: str) -> str:
    value = env.get(name, "").strip()
    if not value:
        raise MigrationError(f"required_setting_missing:{name}")
    return value


def _parse_database_url(value: str, expected_user: str) -> dict[str, str | int]:
    parts = urllib.parse.urlsplit(value)
    if parts.scheme not in {"postgres", "postgresql"}:
        raise MigrationError("database_url_scheme_invalid")
    if not parts.hostname or not parts.username or not parts.password:
        raise MigrationError("database_url_credentials_or_host_missing")
    if not parts.path or parts.path == "/":
        raise MigrationError("database_url_database_missing")
    query = urllib.parse.parse_qs(parts.query, keep_blank_values=True)
    requested_sslmode = query.get("sslmode", [""])[-1].lower()
    if requested_sslmode in {"disable", "allow", "prefer"}:
        raise MigrationError("database_url_requests_weak_tls")
    username = urllib.parse.unquote(parts.username)
    if username != expected_user:
        raise MigrationError("database_url_role_mismatch")
    return {
        "host": parts.hostname,
        "port": parts.port or 5432,
        "username": username,
        "password": urllib.parse.unquote(parts.password),
        "database": urllib.parse.unquote(parts.path.lstrip("/")),
    }


def _child_environment(
    database: dict[str, str | int],
    ca_path: str,
    extra: dict[str, str] | None = None,
) -> dict[str, str]:
    child = {
        name: value
        for name, value in os.environ.items()
        if name in BASE_ENV_KEYS
    }
    if extra:
        unexpected = set(extra) - EXTRA_ENV_KEYS
        if unexpected:
            raise MigrationError("subprocess_environment_contains_unapproved_variables")
        child.update(extra)
    child.update({
        "PGHOST": str(database["host"]),
        "PGPORT": str(database["port"]),
        "PGUSER": str(database["username"]),
        "PGDATABASE": str(database["database"]),
        "PGPASSWORD": str(database["password"]),
        "PGSSLMODE": "verify-full",
        "PGSSLROOTCERT": ca_path,
        "PGCONNECT_TIMEOUT": "10",
        "PGAPPNAME": "paca-prototype-migration",
    })
    return child


def _psql_args(
    database: dict[str, str | int],
    *,
    sql: str | None = None,
    sql_file: str | None = None,
    tuples_only: bool = False,
) -> list[str]:
    if (sql is None) == (sql_file is None):
        raise ValueError("provide exactly one of sql or sql_file")
    args = [
        "psql", "--no-psqlrc", "--quiet", "--set=ON_ERROR_STOP=1",
        "--host", str(database["host"]),
        "--port", str(database["port"]),
        "--username", str(database["username"]),
        "--dbname", str(database["database"]),
    ]
    if tuples_only:
        args.extend(["--tuples-only", "--no-align"])
    if sql is not None:
        args.extend(["--command", sql])
    else:
        args.extend(["--file", str(sql_file)])
    return args


def _run(
    args: list[str],
    child_env: dict[str, str],
    *,
    label: str,
    timeout: int = 600,
) -> str:
    try:
        result = subprocess.run(
            args,
            check=False,
            capture_output=True,
            text=True,
            timeout=timeout,
            env=child_env,
        )
    except subprocess.TimeoutExpired as exc:
        raise MigrationError(f"{label}_timed_out") from exc
    if result.returncode != 0:
        # Do not report arguments, DSNs, stderr or child environment. The
        # psql process may include connection detail in its diagnostics.
        raise MigrationError(f"{label}_failed:exit_{result.returncode}")
    return result.stdout


def _json_report(value: str, label: str) -> dict:
    try:
        parsed = json.loads(value.strip().splitlines()[-1])
    except (IndexError, TypeError, json.JSONDecodeError) as exc:
        raise MigrationError(f"{label}_invalid_report") from exc
    if not isinstance(parsed, dict):
        raise MigrationError(f"{label}_invalid_report")
    return parsed


def _check_identity_report(report: dict, expected_database: str) -> None:
    role = report.get("runtime_role")
    if (
        report.get("database") != expected_database
        or report.get("current_user") != "postgres"
        or report.get("session_user") != "postgres"
        or report.get("admin_is_superuser") is not True
        or report.get("runtime_sessions") != 0
        or report.get("runtime_role_exists") is not True
        or not isinstance(role, dict)
        or role.get("login") is not True
        or role.get("superuser") is not False
        or role.get("createdb") is not False
        or role.get("createrole") is not False
        or role.get("inherit") is not False
        or role.get("bypass_rls") is not False
        or role.get("replication") is not False
        or report.get("runtime_memberships") != 0
    ):
        raise MigrationError("database_admin_or_runtime_role_preflight_failed")


def _execute_sql_file(
    database: dict[str, str | int],
    ca_path: str,
    child_env: dict[str, str],
    path: str,
    label: str,
) -> str:
    return _run(
        _psql_args(database, sql_file=path),
        child_env,
        label=label,
    )


def _legacy_registry_count_sources(shape: dict) -> dict[str, str | None]:
    expected_keys = {
        "ai_applications_old_shape",
        "ai_applications_legacy_exists",
        "ai_application_reviews_old_shape",
        "ai_application_reviews_legacy_exists",
        "ai_risks_exists",
        "ai_risks_old_shape",
        "ai_risks_legacy_exists",
        "ai_risks_legacy_shape_valid",
        "ai_risks_current_shape",
        "ai_risks_legacy_application_fk_valid",
        "ai_risk_history_exists",
        "ai_risk_history_old_shape",
        "ai_risk_history_legacy_exists",
        "ai_risk_history_legacy_shape_valid",
        "ai_risk_history_current_shape",
    }
    if set(shape) != expected_keys or any(type(value) is not bool for value in shape.values()):
        raise MigrationError("legacy_registry_shape_preflight_invalid")

    if shape["ai_risks_legacy_exists"] and not shape["ai_risks_legacy_shape_valid"]:
        raise MigrationError("archived_ai_risks_schema_review_required")
    if (
        shape["ai_risk_history_legacy_exists"]
        and not shape["ai_risk_history_legacy_shape_valid"]
    ):
        raise MigrationError("archived_ai_risk_history_schema_review_required")

    if (
        (shape["ai_risks_old_shape"] or shape["ai_risks_legacy_exists"])
        and not shape["ai_risks_legacy_application_fk_valid"]
    ):
        raise MigrationError(
            "legacy_ai_risk_application_foreign_key_review_required"
        )

    if (
        shape["ai_risks_old_shape"]
        and shape["ai_risk_history_exists"]
        and not shape["ai_risk_history_old_shape"]
    ):
        raise MigrationError("legacy_ai_risk_history_shape_review_required")
    if (
        shape["ai_risks_old_shape"]
        and shape["ai_risk_history_legacy_exists"]
        and not shape["ai_risk_history_exists"]
    ):
        raise MigrationError(
            "legacy_ai_risk_history_archive_without_source_review_required"
        )
    if (
        shape["ai_risks_current_shape"]
        and shape["ai_risk_history_old_shape"]
    ):
        raise MigrationError(
            "legacy_ai_risk_history_without_legacy_ai_risks_review_required"
        )
    if shape["ai_risks_exists"] and not (
        shape["ai_risks_old_shape"] or shape["ai_risks_current_shape"]
    ):
        raise MigrationError("ai_risks_unrecognized_schema_review_required")
    if shape["ai_risk_history_exists"] and not (
        shape["ai_risk_history_old_shape"] or shape["ai_risk_history_current_shape"]
    ):
        raise MigrationError(
            "ai_risk_history_unrecognized_schema_review_required"
        )
    if (
        shape["ai_risk_history_old_shape"]
        and not shape["ai_risks_old_shape"]
    ):
        raise MigrationError("legacy_ai_risks_missing_for_history_review_required")
    if (
        shape["ai_risk_history_exists"]
        and not shape["ai_risks_exists"]
    ):
        raise MigrationError("ai_risk_history_without_ai_risks_review_required")
    if (
        shape["ai_risk_history_current_shape"]
        and not shape["ai_risks_current_shape"]
    ):
        raise MigrationError("ai_risks_current_shape_required_for_current_history")

    if (
        shape["ai_applications_old_shape"]
        and shape["ai_applications_legacy_exists"]
    ) or (
        shape["ai_application_reviews_old_shape"]
        and shape["ai_application_reviews_legacy_exists"]
    ) or (
        shape["ai_risks_old_shape"]
        and shape["ai_risks_legacy_exists"]
    ) or (
        shape["ai_risk_history_old_shape"]
        and shape["ai_risk_history_legacy_exists"]
    ):
        # schema.sql deliberately refuses this ambiguous name collision.
        # Stop before DDL so the operator can reconcile both tables first.
        raise MigrationError("legacy_registry_name_collision_review_required")

    return {
        "ai_applications_legacy": (
            "public.ai_applications"
            if shape["ai_applications_old_shape"]
            else "public.ai_applications_legacy"
            if shape["ai_applications_legacy_exists"]
            else None
        ),
        "ai_application_reviews_legacy": (
            "public.ai_application_reviews"
            if shape["ai_application_reviews_old_shape"]
            else "public.ai_application_reviews_legacy"
            if shape["ai_application_reviews_legacy_exists"]
            else None
        ),
        "ai_risks_legacy": (
            "public.ai_risks"
            if shape["ai_risks_old_shape"]
            else "public.ai_risks_legacy"
            if shape["ai_risks_legacy_exists"]
            else None
        ),
        "ai_risk_history_legacy": (
            "public.ai_risk_history"
            if shape["ai_risk_history_old_shape"]
            else "public.ai_risk_history_legacy"
            if shape["ai_risk_history_legacy_exists"]
            else None
        ),
    }


def _legacy_registry_counts_sql(
    sources: dict[str, str | None],
) -> str:
    fields = [
        f"    '{name}', (SELECT count(*) FROM {source})"
        for name, source in sources.items()
        if source is not None
    ]
    if not fields:
        raise MigrationError("legacy_registry_row_count_not_required")
    return (
        "BEGIN READ ONLY;\n"
        "SET LOCAL statement_timeout = '120s';\n"
        "SELECT jsonb_build_object(\n"
        + ",\n".join(fields)
        + "\n)::text;\nCOMMIT;\n"
    )


def _postflight_sql(expected_legacy_row_counts: dict[str, int | None]) -> str:
    marker = "        /* __OPTIONAL_LEGACY_REGISTRY_ROW_COUNTS__ */"
    optional_fields = []
    for name in (
        "ai_applications_legacy",
        "ai_application_reviews_legacy",
        "ai_risks_legacy",
        "ai_risk_history_legacy",
    ):
        row_count = expected_legacy_row_counts.get(name)
        expression = (
            f"(SELECT count(*) FROM public.{name})"
            if row_count is not None
            else "NULL"
        )
        optional_fields.append(f"        '{name}', {expression}")
    if POSTFLIGHT_SQL.count(marker) != 1:
        raise MigrationError("postflight_registry_count_template_invalid")
    return POSTFLIGHT_SQL.replace(marker, ",\n".join(optional_fields))


def _migration_bundle_manifest(
    bundle_root: pathlib.Path | None = None,
    helper_path: pathlib.Path | None = None,
) -> tuple[list[dict[str, str | int]], str, dict[str, bytes]]:
    """Hash and snapshot every file that defines the reviewed migration execution bundle."""
    module_path = pathlib.Path(__file__).resolve()
    if bundle_root is None:
        image_root = module_path.parent
        root = image_root if (image_root / "migrations").is_dir() else image_root.parent
    else:
        root = pathlib.Path(bundle_root).resolve()

    helper = (
        module_path
        if helper_path is None and bundle_root is None
        else root / "railway_prototype_migrate.py"
        if helper_path is None
        else pathlib.Path(helper_path).resolve()
    )
    if (root / "migrations").is_dir():
        migration_dir = root / "migrations"
        inventory_path = root / "audit_pre_upgrade_privileges.sql"
        role_bootstrap = root / "000-runtime-role.sh"
        key_bootstrap = root / "003-tenant-context-key.sh"
    else:
        migration_dir = root / "paca_service"
        inventory_path = root / "scripts" / "audit_pre_upgrade_privileges.sql"
        role_bootstrap = root / "db-init" / "000-runtime-role.sh"
        key_bootstrap = root / "db-init" / "003-tenant-context-key.sh"

    files: list[tuple[str, pathlib.Path]] = [
        ("helper/railway_prototype_migrate.py", helper),
        ("image/Dockerfile.backup-runner", root / "Dockerfile.backup-runner"),
        ("preflight/audit_pre_upgrade_privileges.sql", inventory_path),
        ("bootstrap/000-runtime-role.sh", role_bootstrap),
        ("bootstrap/003-tenant-context-key.sh", key_bootstrap),
    ]
    files.extend(
        (f"migrations/{pathlib.Path(path).name}", migration_dir / pathlib.Path(path).name)
        for _name, path in MIGRATIONS
    )

    root_resolved = root.resolve()
    manifest: list[dict[str, str | int]] = []
    contents_by_label: dict[str, bytes] = {}
    for label, path in files:
        if path.is_symlink() or not path.is_file():
            raise MigrationError("migration_bundle_file_missing")
        resolved_path = path.resolve()
        if not resolved_path.is_relative_to(root_resolved):
            raise MigrationError("migration_bundle_file_outside_root")
        try:
            content = path.read_bytes()
        except OSError as exc:
            raise MigrationError("migration_bundle_file_unreadable") from exc
        contents_by_label[label] = content
        manifest.append({
            "path": label,
            "size_bytes": len(content),
            "sha256": hashlib.sha256(content).hexdigest(),
        })

    canonical_manifest = json.dumps(
        manifest, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")
    return manifest, hashlib.sha256(canonical_manifest).hexdigest(), contents_by_label


def _preflight(
    admin_database: dict[str, str | int],
    ca_path: str,
    child_env: dict[str, str],
    expected_database: str,
) -> tuple[str, str, dict[str, int | None], str, dict[str, bytes]]:
    bundle_manifest, bundle_digest, bundle_contents = _migration_bundle_manifest()
    identity_output = _run(
        _psql_args(admin_database, sql=ADMIN_IDENTITY_SQL, tuples_only=True),
        child_env,
        label="database_identity_preflight",
        timeout=30,
    )
    identity = _json_report(identity_output, "database_identity_preflight")
    _check_identity_report(identity, expected_database)

    with tempfile.TemporaryDirectory(prefix="paca-migration-inventory-") as inventory_temp:
        inventory_file = pathlib.Path(inventory_temp) / "audit_pre_upgrade_privileges.sql"
        inventory_file.write_bytes(
            bundle_contents["preflight/audit_pre_upgrade_privileges.sql"]
        )
        os.chmod(inventory_file, 0o600)
        inventory_output = _execute_sql_file(
            admin_database,
            ca_path,
            child_env,
            str(inventory_file),
            "read_only_privilege_inventory",
        )
    counts_output = _run(
        _psql_args(admin_database, sql=LEGACY_ROW_COUNTS_SQL, tuples_only=True),
        child_env,
        label="legacy_row_count_preflight",
        timeout=150,
    )
    operational_row_counts = _json_report(counts_output, "legacy_row_count_preflight")
    expected_relations = {"incidents", "policy_assignments", "policy_versions"}
    if (
        set(operational_row_counts) != expected_relations
        or any(
            not isinstance(row_count, int)
            or isinstance(row_count, bool)
            or row_count < 0
            for row_count in operational_row_counts.values()
        )
    ):
        raise MigrationError("legacy_row_count_preflight_invalid")

    registry_shape_output = _run(
        _psql_args(admin_database, sql=LEGACY_REGISTRY_SHAPE_SQL, tuples_only=True),
        child_env,
        label="legacy_registry_shape_preflight",
        timeout=30,
    )
    registry_shape = _json_report(
        registry_shape_output, "legacy_registry_shape_preflight"
    )
    risk_history_diagnostic_output = _run(
        _psql_args(
            admin_database,
            sql=RISK_HISTORY_SCHEMA_DIAGNOSTIC_SQL,
            tuples_only=True,
        ),
        child_env,
        label="legacy_risk_history_schema_diagnostic",
        timeout=30,
    )
    risk_history_diagnostic = _json_report(
        risk_history_diagnostic_output,
        "legacy_risk_history_schema_diagnostic",
    )
    print(
        json.dumps(
            {
                "event": "PACA_MIGRATION_RISK_HISTORY_SCHEMA_DIAGNOSTIC",
                "schema": risk_history_diagnostic,
            },
            separators=(",", ":"),
            sort_keys=True,
        ),
        flush=True,
    )
    registry_count_sources = _legacy_registry_count_sources(registry_shape)
    required_registry_counts = {
        name for name, source in registry_count_sources.items() if source is not None
    }
    captured_registry_counts: dict[str, int] = {}
    if required_registry_counts:
        registry_counts_sql = _legacy_registry_counts_sql(registry_count_sources)
        registry_counts_output = _run(
            _psql_args(admin_database, sql=registry_counts_sql, tuples_only=True),
            child_env,
            label="legacy_registry_row_count_preflight",
            timeout=150,
        )
        captured_registry_counts = _json_report(
            registry_counts_output, "legacy_registry_row_count_preflight"
        )
        if (
            set(captured_registry_counts) != required_registry_counts
            or any(
                not isinstance(row_count, int)
                or isinstance(row_count, bool)
                or row_count < 0
                for row_count in captured_registry_counts.values()
            )
        ):
            raise MigrationError("legacy_registry_row_count_preflight_invalid")

    registry_row_counts = {
        name: captured_registry_counts.get(name)
        for name in (
            "ai_applications_legacy",
            "ai_application_reviews_legacy",
            "ai_risks_legacy",
            "ai_risk_history_legacy",
        )
    }
    legacy_row_counts = {**operational_row_counts, **registry_row_counts}

    inventory_output = (
        inventory_output.rstrip()
        + chr(10)
        + "=== Legacy AI registry/risk table shape ==="
        + chr(10)
        + json.dumps(registry_shape, sort_keys=True, separators=(",", ":"))
        + chr(10)
        + "=== Legacy AI registry/risk archive count sources ==="
        + chr(10)
        + json.dumps(registry_count_sources, sort_keys=True, separators=(",", ":"))
        + chr(10)
        + "=== Legacy operational relation row counts ==="
        + chr(10)
        + json.dumps(operational_row_counts, sort_keys=True, separators=(",", ":"))
        + chr(10)
        + "=== Legacy AI registry/risk archive row counts ==="
        + chr(10)
        + json.dumps(registry_row_counts, sort_keys=True, separators=(",", ":"))
        + chr(10)
    )
    inventory_output = (
        inventory_output.rstrip()
        + chr(10)
        + "=== Migration bundle SHA-256 manifest ==="
        + chr(10)
        + json.dumps(
            {"bundle_sha256": bundle_digest, "files": bundle_manifest},
            sort_keys=True,
            separators=(",", ":"),
        )
        + chr(10)
    )
    preflight_digest = hashlib.sha256(inventory_output.encode("utf-8")).hexdigest()
    return (
        inventory_output,
        preflight_digest,
        legacy_row_counts,
        bundle_digest,
        bundle_contents,
    )


def _verify_postflight(
    admin_database: dict[str, str | int],
    runtime_database: dict[str, str | int],
    admin_env: dict[str, str],
    runtime_env: dict[str, str],
    expected_database: str,
    expected_key_id: str,
    expected_legacy_row_counts: dict[str, int | None],
) -> dict:
    with tempfile.TemporaryDirectory(prefix="paca-migration-postflight-") as temporary:
        sql_file = pathlib.Path(temporary) / "postflight.sql"
        sql_file.write_text(
            _postflight_sql(expected_legacy_row_counts), encoding="utf-8"
        )
        os.chmod(sql_file, 0o600)
        admin_output = _run(
            _psql_args(admin_database, sql_file=str(sql_file), tuples_only=True),
            admin_env,
            label="admin_postflight",
            timeout=150,
        )
    admin_report = _json_report(admin_output, "admin_postflight")
    role = admin_report.get("runtime_role")
    key_store = admin_report.get("hmac_key_store")
    if (
        admin_report.get("database") != expected_database
        or admin_report.get("admin_user") != "postgres"
        or admin_report.get("admin_is_superuser") is not True
        or admin_report.get("legacy_operational_relations_missing") != []
        or admin_report.get("legacy_registry_relations_present")
        != sorted(
            name
            for name in (
                "ai_applications_legacy",
                "ai_application_reviews_legacy",
            "ai_risks_legacy",
            "ai_risk_history_legacy",
            )
            if expected_legacy_row_counts.get(name) is not None
        )
        or admin_report.get("risk_registry_schema_valid") is not True
        or admin_report.get("legacy_row_counts") != expected_legacy_row_counts
        or admin_report.get("legacy_runtime_table_privileges") != []
        or admin_report.get("legacy_runtime_column_privileges") != []
        or admin_report.get("legacy_relations_owned_by_runtime") != []
        or admin_report.get("legacy_runtime_sequence_privileges") != []
        or admin_report.get("legacy_sequences_owned_by_runtime") != []
        or admin_report.get("active_public_table_privileges") != []
        or admin_report.get("active_public_column_privileges") != []
        or admin_report.get("active_public_sequence_privileges") != []
        or admin_report.get("active_runtime_select_privileges_missing") != []
        or admin_report.get("active_runtime_table_write_privileges") != []
        or admin_report.get("active_runtime_column_privileges") != []
        or admin_report.get("active_relations_owned_by_runtime") != []
        or admin_report.get("active_runtime_sequence_privileges") != []
        or admin_report.get("active_sequences_owned_by_runtime") != []
        or admin_report.get("active_required_sequences_missing") != []
        or not isinstance(role, dict)
        or role.get("login") is not True
        or role.get("superuser") is not False
        or role.get("createdb") is not False
        or role.get("createrole") is not False
        or role.get("inherit") is not False
        or role.get("bypass_rls") is not False
        or role.get("replication") is not False
        or admin_report.get("runtime_memberships") != 0
        or admin_report.get("required_tables_missing") != []
        or admin_report.get("tables_without_rls") != []
        or not isinstance(key_store, dict)
        or key_store.get("exists") is not True
        or key_store.get("configured_key_exists") is not True
        or key_store.get("configured_key_only_enabled") is not True
    ):
        raise MigrationError("admin_postflight_verification_failed")

    runtime_output = _run(
        _psql_args(runtime_database, sql=RUNTIME_POSTFLIGHT_SQL, tuples_only=True),
        runtime_env,
        label="runtime_postflight",
        timeout=30,
    )
    runtime_report = _json_report(runtime_output, "runtime_postflight")
    if (
        runtime_report.get("current_user") != ROLE_NAME
        or runtime_report.get("session_user") != ROLE_NAME
        or runtime_report.get("role_memberships") != 0
        or runtime_report.get("legacy_runtime_table_privileges") != []
        or runtime_report.get("legacy_runtime_column_privileges") != []
        or runtime_report.get("legacy_relations_owned_by_runtime") != []
        or runtime_report.get("legacy_runtime_sequence_privileges") != []
        or runtime_report.get("legacy_sequences_owned_by_runtime") != []
        or runtime_report.get("active_public_table_privileges") != []
        or runtime_report.get("active_public_column_privileges") != []
        or runtime_report.get("active_public_sequence_privileges") != []
        or runtime_report.get("active_runtime_select_privileges_missing") != []
        or runtime_report.get("active_runtime_table_write_privileges") != []
        or runtime_report.get("active_runtime_column_privileges") != []
        or runtime_report.get("active_relations_owned_by_runtime") != []
        or runtime_report.get("active_runtime_sequence_privileges") != []
        or runtime_report.get("active_sequences_owned_by_runtime") != []
        or runtime_report.get("active_required_sequences_missing") != []
        or runtime_report.get("role_least_privilege") is not True
        or runtime_report.get("database_create") is not False
        or runtime_report.get("public_schema_usage") is not True
        or runtime_report.get("public_schema_create") is not False
        or runtime_report.get("private_schema_usage") is not False
        or runtime_report.get("private_key_select") is not False
        or runtime_report.get("row_security_setting") != "on"
    ):
        raise MigrationError("runtime_postflight_verification_failed")

    return {
        "database": expected_database,
        "required_tables_missing": [],
        "tables_without_rls": [],
        "legacy_operational_relations_missing": [],
        "risk_registry_schema_valid": True,
        "legacy_registry_relations_present": sorted(
            name
            for name in (
                "ai_applications_legacy",
                "ai_application_reviews_legacy",
            "ai_risks_legacy",
            "ai_risk_history_legacy",
            )
            if expected_legacy_row_counts.get(name) is not None
        ),
        "legacy_row_counts": expected_legacy_row_counts,
        "legacy_runtime_table_privileges": [],
        "legacy_runtime_column_privileges": [],
        "legacy_relations_owned_by_runtime": [],
        "legacy_runtime_sequence_privileges": [],
        "legacy_sequences_owned_by_runtime": [],
        "active_public_table_privileges": [],
        "active_public_column_privileges": [],
        "active_public_sequence_privileges": [],
        "active_runtime_select_privileges_missing": [],
        "active_runtime_table_write_privileges": [],
        "active_runtime_column_privileges": [],
        "active_relations_owned_by_runtime": [],
        "active_runtime_sequence_privileges": [],
        "active_sequences_owned_by_runtime": [],
        "active_required_sequences_missing": [],
        "runtime_role": ROLE_NAME,
        "runtime_role_least_privilege": True,
        "private_key_store_inaccessible": True,
        "hmac_key_id": expected_key_id,
        "hmac_key_matches_configuration": True,
    }


def _require_apply_acknowledgements(env: dict[str, str]) -> str:
    if env.get("PACA_MIGRATION_BACKUP_VERIFIED", "").strip().lower() != "true":
        raise MigrationError("verified_backup_acknowledgement_required")
    if env.get("PACA_MIGRATION_MAINTENANCE_CONFIRMED", "").strip().lower() != "true":
        raise MigrationError("maintenance_mode_acknowledgement_required")
    if env.get("PACA_MIGRATION_LEGACY_CONSUMERS_REVIEWED", "").strip().lower() != "true":
        raise MigrationError("legacy_consumer_review_acknowledgement_required")
    if env.get("PACA_MIGRATION_APPLY_CONFIRMATION", "") != APPLY_CONFIRMATION:
        raise MigrationError("explicit_migration_confirmation_required")
    expected_digest = env.get("PACA_MIGRATION_PREFLIGHT_SHA256", "").strip().lower()
    if not re.fullmatch(r"[0-9a-f]{64}", expected_digest):
        raise MigrationError("preflight_sha256_required")
    return expected_digest


def migrate(env: dict[str, str]) -> dict:
    mode = env.get("PACA_MIGRATION_MODE", "preflight").strip().lower()
    if mode not in {"preflight", "apply"}:
        raise MigrationError("migration_mode_invalid")
    expected_digest = _require_apply_acknowledgements(env) if mode == "apply" else None

    admin_url = _required(env, "DATABASE_URL")
    ca_pem = _required(env, "DB_CA_PEM")
    if "-----BEGIN CERTIFICATE-----" not in ca_pem:
        raise MigrationError("database_ca_certificate_invalid")

    expected_database = env.get("PACA_MIGRATION_EXPECTED_DATABASE", EXPECTED_DATABASE).strip()
    if expected_database != EXPECTED_DATABASE:
        raise MigrationError("unexpected_migration_database")

    admin_database = _parse_database_url(admin_url, expected_user="postgres")
    if admin_database["database"] != expected_database:
        raise MigrationError("admin_database_target_mismatch")

    with tempfile.TemporaryDirectory(prefix="paca-migration-") as temporary:
        root = pathlib.Path(temporary)
        ca_path = root / "railway-postgres-ca.pem"
        ca_path.write_text(ca_pem.rstrip() + "\n", encoding="ascii")
        os.chmod(ca_path, 0o600)

        admin_env = _child_environment(admin_database, str(ca_path))
        inventory, digest, legacy_row_counts, bundle_digest, bundle_contents = _preflight(
            admin_database,
            str(ca_path),
            admin_env,
            expected_database,
        )

        if mode == "preflight":
            print(
                json.dumps(
                    {
                        "event": "PACA_MIGRATION_PREFLIGHT_PASS",
                        "database": expected_database,
                        "admin_user": "postgres",
                        "runtime_role_least_privilege": True,
                        "runtime_memberships": 0,
                        "preflight_sha256": digest,
                        "migration_bundle_sha256": bundle_digest,
                        "legacy_row_counts": legacy_row_counts,
                        "apply_mode": False,
                    },
                    separators=(",", ":"),
                    sort_keys=True,
                ),
                flush=True,
            )
            print("--- BEGIN READ-ONLY PRE-UPGRADE PRIVILEGE INVENTORY ---", flush=True)
            print(inventory, flush=True)
            print("--- END READ-ONLY PRE-UPGRADE PRIVILEGE INVENTORY ---", flush=True)
            return {
                "event": "PACA_MIGRATION_PREFLIGHT_PASS",
                "preflight_sha256": digest,
                "migration_bundle_sha256": bundle_digest,
                "legacy_row_counts": legacy_row_counts,
            }

        if expected_digest != digest:
            raise MigrationError("preflight_inventory_changed_review_required")

        runtime_password = _required(env, "PACA_RUNTIME_PASSWORD")
        runtime_url = _required(env, "PACA_RUNTIME_DATABASE_URL")
        hmac_key = _required(env, "PACA_TENANT_CONTEXT_HMAC_KEY").lower()
        key_id = env.get("PACA_TENANT_CONTEXT_KEY_ID", "v1").strip()
        if not re.fullmatch(r"[0-9a-f]{64}", runtime_password):
            raise MigrationError("runtime_password_must_be_64_hex_characters")
        if not re.fullmatch(r"[0-9a-f]{64}", hmac_key):
            raise MigrationError("tenant_context_hmac_key_must_be_64_hex_characters")
        if not re.fullmatch(r"[A-Za-z0-9._-]{1,32}", key_id):
            raise MigrationError("tenant_context_key_id_invalid")

        runtime_database = _parse_database_url(runtime_url, expected_user=ROLE_NAME)
        if (
            runtime_database["host"] != admin_database["host"]
            or runtime_database["port"] != admin_database["port"]
            or runtime_database["database"] != expected_database
            or runtime_database["password"] != runtime_password
        ):
            raise MigrationError("runtime_database_target_or_password_mismatch")

        admin_env = _child_environment(
            admin_database,
            str(ca_path),
            {
                "POSTGRES_USER": "postgres",
                "POSTGRES_DB": expected_database,
                "PACA_RUNTIME_PASSWORD": runtime_password,
                "PACA_TENANT_CONTEXT_HMAC_KEY": hmac_key,
                "PACA_TENANT_CONTEXT_KEY_ID": key_id,
            },
        )
        runtime_env = _child_environment(runtime_database, str(ca_path))

        # These exact bootstrap scripts are copied from db-init. They must run
        # as the trusted administrator; the paca_runtime account is never used
        # for schema DDL or key provisioning.
        runtime_role_script = root / "000-runtime-role.sh"
        runtime_role_script.write_bytes(bundle_contents["bootstrap/000-runtime-role.sh"])
        os.chmod(runtime_role_script, 0o600)
        _run(
            ["bash", str(runtime_role_script)],
            admin_env,
            label="runtime_role_bootstrap",
            timeout=60,
        )

        completed = []
        for name, source_path in MIGRATIONS:
            migration_file = root / f"{name}.sql"
            migration_label = f"migrations/{pathlib.Path(source_path).name}"
            migration_file.write_bytes(bundle_contents[migration_label])
            os.chmod(migration_file, 0o600)
            _execute_sql_file(
                admin_database,
                str(ca_path),
                admin_env,
                str(migration_file),
                f"migration_{name}",
            )
            completed.append(name)

        key_bootstrap_script = root / "003-tenant-context-key.sh"
        key_bootstrap_script.write_bytes(bundle_contents["bootstrap/003-tenant-context-key.sh"])
        os.chmod(key_bootstrap_script, 0o600)
        _run(
            ["bash", str(key_bootstrap_script)],
            admin_env,
            label="tenant_context_key_provisioning",
            timeout=60,
        )

        verification = _verify_postflight(
            admin_database,
            runtime_database,
            admin_env,
            runtime_env,
            expected_database,
            key_id,
            legacy_row_counts,
        )
        report = {
            "event": "PACA_SCHEMA_MIGRATION_PASS",
            "database": expected_database,
            "migrations": completed,
            "migration_count": len(completed),
            "postflight": verification,
            "preflight_sha256": digest,
            "migration_bundle_sha256": bundle_digest,
        }
        print(json.dumps(report, separators=(",", ":"), sort_keys=True), flush=True)
        return report


def main() -> None:
    migrate(dict(os.environ))


if __name__ == "__main__":
    main()
