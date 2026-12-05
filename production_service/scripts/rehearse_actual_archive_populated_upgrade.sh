#!/usr/bin/env bash
# One-off, isolated rehearsal against a verified logical backup archive.
# It never connects to the source/live database. All writes are to a local
# PostgreSQL 18 scratch cluster under /tmp; the source archive is read-only.
set -Eeuo pipefail

: "${PACA_ARCHIVE_PATH:=/backup/paca-pre-registry.dump}"
: "${PACA_EXPECTED_SHA256:=2629465c319c1fb6df0320511427bf0cf37d1a685d50cc74ebb6d319f38e48b0}"
: "${PACA_REPOSITORY:=sanafirdouse2323-glitch/PACA-Plus-Plus}"
: "${PACA_PR_HEAD_SHA:=c7369dc56417826a33c6c4f23be9f387dbfed69a}"
: "${PACA_REPORT_PATH:=/backup/paca-populated-restore-rehearsal-20261205.txt}"

PGDATA=/tmp/paca-populated-restore-data
SOCKET_DIR=/tmp/paca-populated-restore-sock
ARCHIVE_COPY=/tmp/paca-populated-source.dump
PORT=55432
DB=paca_populated_rehearsal
SERVER_STARTED=0

cleanup() {
    local status=$?
    set +e
    if [[ "$SERVER_STARTED" == "1" ]]; then
        su-exec postgres pg_ctl -D "$PGDATA" -m fast -w stop >/dev/null 2>&1
    fi
    rm -rf "$PGDATA" "$SOCKET_DIR" "$ARCHIVE_COPY" \
        /tmp/paca-populated-schema.sql /tmp/paca-populated-grants.sql \
        /tmp/paca-populated-before.tsv /tmp/paca-populated-after.tsv \
        /tmp/paca-populated-registry-before.tsv /tmp/paca-populated-registry-after.tsv
    exit "$status"
}
trap cleanup EXIT

command -v su-exec >/dev/null
command -v pg_restore >/dev/null
command -v initdb >/dev/null
command -v curl >/dev/null
command -v sha256sum >/dev/null
test -s "$PACA_ARCHIVE_PATH"
printf '%s  %s\n' "$PACA_EXPECTED_SHA256" "$PACA_ARCHIVE_PATH" | sha256sum -c -

cp "$PACA_ARCHIVE_PATH" "$ARCHIVE_COPY"
chmod 0644 "$ARCHIVE_COPY"
chown postgres:postgres "$ARCHIVE_COPY"
mkdir -p "$PGDATA" "$SOCKET_DIR"
chown -R postgres:postgres "$PGDATA" "$SOCKET_DIR"

su-exec postgres initdb -D "$PGDATA" --username=postgres \
    --auth-local=trust --auth-host=reject >/dev/null
printf "\nlisten_addresses = ''\nunix_socket_directories = '%s'\nport = %s\n" \
    "$SOCKET_DIR" "$PORT" >> "$PGDATA/postgresql.conf"
su-exec postgres pg_ctl -D "$PGDATA" -l "$PGDATA/server.log" -w start >/dev/null
SERVER_STARTED=1

psql_local() {
    psql --no-psqlrc --set=ON_ERROR_STOP=1 --host="$SOCKET_DIR" \
        --port="$PORT" --username=postgres --dbname="$DB" "$@"
}
psql --no-psqlrc --set=ON_ERROR_STOP=1 --host="$SOCKET_DIR" \
    --port="$PORT" --username=postgres --dbname=postgres \
    --command="CREATE ROLE paca_runtime LOGIN PASSWORD 'scratch-only-not-production';" >/dev/null
createdb --host="$SOCKET_DIR" --port="$PORT" --username=postgres "$DB"
pg_restore --exit-on-error --no-owner --no-acl --host="$SOCKET_DIR" \
    --port="$PORT" --username=postgres --dbname="$DB" "$ARCHIVE_COPY"

# The recorded source archive had empty application/business tables, apart
# from its one tenant-context key. Refuse to seed over unexpected archive data.
psql_local --tuples-only --no-align --command="
SELECT (
 (SELECT count(*)=0 FROM public.ai_applications)
 AND (SELECT count(*)=0 FROM public.ai_application_reviews)
 AND (SELECT count(*)=0 FROM public.ai_risks)
 AND (SELECT count(*)=0 FROM public.ai_risk_history)
 AND (SELECT count(*)=0 FROM public.incidents)
 AND (SELECT count(*)=0 FROM public.policy_assignments)
 AND (SELECT count(*)=0 FROM public.policy_versions)
 AND (SELECT count(*)=0 FROM public.security_alerts)
 AND (SELECT count(*)=0 FROM public.protected_resources)
 AND (SELECT count(*)=0 FROM public.authz_permits)
 AND (SELECT count(*)=0 FROM public.authz_executions)
 AND (SELECT count(*)=0 FROM public.audit_events)
 AND (SELECT count(*)=1 FROM paca_private.tenant_context_keys)
);" | grep -qx t

# Populate every pre-existing application table with synthetic but FK-consistent
# rows. Deterministic identifiers keep the result easy to inspect and compare.
psql_local <<'SQL'
INSERT INTO public.ai_applications
    (application_id, tenant_id, workload_subject, name, owner_id, status,
     purpose, provider, environment)
VALUES
    ('legacy-app:preservation-2026-12-05', 'tenant-preservation-2026',
     'workload-preservation-2026', 'Synthetic preservation workload',
     'owner-preservation-2026', 'approved',
     'Synthetic row used only for isolated migration preservation validation',
     'synthetic-provider', 'scratch');

INSERT INTO public.ai_application_reviews
    (review_id, tenant_id, application_id, previous_status, status,
     reviewer_id, rationale, conditions)
VALUES
    ('80000000-0000-4000-8000-000000000001',
     'tenant-preservation-2026', 'legacy-app:preservation-2026-12-05',
     'pending', 'approved', 'reviewer-preservation-2026',
     'Synthetic reviewer history row for backup restore validation',
     'synthetic-only');

INSERT INTO public.ai_risks
    (risk_id, tenant_id, application_id, title, severity, likelihood, impact,
     owner_id, mitigation, residual_risk, status)
VALUES
    ('10000000-0000-4000-8000-000000000001',
     'tenant-preservation-2026', 'legacy-app:preservation-2026-12-05',
     'Synthetic registry migration preservation risk', 'high', 'likely', 'high',
     'risk-owner-preservation-2026', 'Synthetic mitigation', 'Synthetic residual',
     'open');

INSERT INTO public.ai_risk_history
    (history_id, risk_id, tenant_id, severity, likelihood, impact, mitigation,
     residual_risk, status, reviewer_id)
VALUES
    ('20000000-0000-4000-8000-000000000001',
     '10000000-0000-4000-8000-000000000001',
     'tenant-preservation-2026', 'high', 'likely', 'high',
     'Synthetic historical mitigation', 'Synthetic historical residual',
     'open', 'risk-reviewer-preservation-2026');

INSERT INTO public.security_alerts
    (alert_id, tenant_id, alert_type, severity, status, workload_subject, evidence)
VALUES
    ('40000000-0000-4000-8000-000000000001',
     'tenant-preservation-2026', 'synthetic_preservation_alert', 'medium',
     'open', 'workload-preservation-2026',
     '{"fixture":"synthetic","purpose":"migration-preservation"}'::jsonb);

INSERT INTO public.incidents
    (incident_id, tenant_id, alert_id, application_id, title, severity,
     status, containment_action)
VALUES
    ('30000000-0000-4000-8000-000000000001',
     'tenant-preservation-2026',
     '40000000-0000-4000-8000-000000000001',
     'legacy-app:preservation-2026-12-05',
     'Synthetic preservation incident', 'high', 'investigating',
     'Synthetic containment action');

INSERT INTO public.policy_versions
    (policy_id, tenant_id, name, revision, document, status)
VALUES
    ('50000000-0000-4000-8000-000000000001',
     'tenant-preservation-2026', 'synthetic-preservation-policy', 'preservation-v1',
     '{"fixture":"synthetic","rules":[]}'::jsonb, 'draft');

INSERT INTO public.policy_assignments
    (tenant_id, workload_subject, policy_id, revision)
VALUES
    ('tenant-preservation-2026', 'workload-preservation-2026',
     '50000000-0000-4000-8000-000000000001', 'preservation-v1');

INSERT INTO public.protected_resources
    (tenant_id, resource_id, owner_id, kind, status, attributes)
VALUES
    ('tenant-preservation-2026', 'preservation-resource-2026',
     'owner-preservation-2026', 'file', 'active',
     '{"fixture":"synthetic","relative_path":"preservation.txt"}'::jsonb);

INSERT INTO public.authz_permits
    (permit_id, tenant_id, principal_id, action, resource_id, arguments_digest,
     context_digest, policy_revision, decision_id, status, expires_at)
VALUES
    ('60000000-0000-4000-8000-000000000001',
     'tenant-preservation-2026', 'principal-preservation-2026',
     'file.read', 'preservation-resource-2026', repeat('a',64), repeat('b',64),
     'preservation-policy-v1', 'preservation-decision-v1', 'succeeded',
     now() + interval '1 day');

INSERT INTO public.authz_executions
    (execution_id, permit_id, tenant_id, principal_id, idempotency_key,
     request_digest, status, result_json, finished_at)
VALUES
    ('70000000-0000-4000-8000-000000000001',
     '60000000-0000-4000-8000-000000000001',
     'tenant-preservation-2026', 'principal-preservation-2026',
     'preservation-idempotency-2026', repeat('c',64), 'succeeded',
     '{"fixture":"synthetic","preserved":true}'::jsonb, now());

INSERT INTO public.audit_events
    (request_id, tenant_id, principal_id, event_type, action, resource_id,
     permit_id, execution_id, reason_code, policy_revision, arguments_digest,
     context_digest, details)
VALUES
    ('preservation-audit-request-2026', 'tenant-preservation-2026',
     'principal-preservation-2026', 'synthetic_preservation_marker',
     'file.read', 'preservation-resource-2026',
     '60000000-0000-4000-8000-000000000001',
     '70000000-0000-4000-8000-000000000001',
     'synthetic_fixture', 'preservation-policy-v1', repeat('a',64),
     repeat('b',64),
     '{"fixture":"synthetic","purpose":"migration-preservation"}'::jsonb);
SQL

# Canonical row digests over every column that existed before the candidate
# migration. Exclude only the explicitly introduced nullable workload-binding
# columns on permits/executions; the expression is valid before and after ADD COLUMN.
snapshot_core() {
    local output="$1"
    psql --no-psqlrc --quiet --tuples-only --no-align --field-separator='|' \
        --set=ON_ERROR_STOP=1 --host="$SOCKET_DIR" --port="$PORT" \
        --username=postgres --dbname="$DB" > "$output" <<'SQL'
WITH snapshots AS (
    SELECT 'protected_resources' AS table_name, count(*) AS row_count,
           md5(coalesce(string_agg(to_jsonb(protected_resources)::text, E'\\n' ORDER BY to_jsonb(protected_resources)::text), '')) AS row_digest
    FROM public.protected_resources
    UNION ALL
    SELECT 'authz_permits', count(*),
           md5(coalesce(string_agg((to_jsonb(authz_permits) - 'workload_application_id')::text, E'\\n' ORDER BY (to_jsonb(authz_permits) - 'workload_application_id')::text), ''))
    FROM public.authz_permits
    UNION ALL
    SELECT 'authz_executions', count(*),
           md5(coalesce(string_agg((to_jsonb(authz_executions) - ARRAY['workload_subject','workload_application_id'])::text, E'\\n' ORDER BY (to_jsonb(authz_executions) - ARRAY['workload_subject','workload_application_id'])::text), ''))
    FROM public.authz_executions
    UNION ALL
    SELECT 'audit_events', count(*),
           md5(coalesce(string_agg(to_jsonb(audit_events)::text, E'\\n' ORDER BY to_jsonb(audit_events)::text), ''))
    FROM public.audit_events
    UNION ALL
    SELECT 'ai_risks', count(*),
           md5(coalesce(string_agg(to_jsonb(ai_risks)::text, E'\\n' ORDER BY to_jsonb(ai_risks)::text), ''))
    FROM public.ai_risks
    UNION ALL
    SELECT 'ai_risk_history', count(*),
           md5(coalesce(string_agg(to_jsonb(ai_risk_history)::text, E'\\n' ORDER BY to_jsonb(ai_risk_history)::text), ''))
    FROM public.ai_risk_history
    UNION ALL
    SELECT 'incidents', count(*),
           md5(coalesce(string_agg(to_jsonb(incidents)::text, E'\\n' ORDER BY to_jsonb(incidents)::text), ''))
    FROM public.incidents
    UNION ALL
    SELECT 'policy_assignments', count(*),
           md5(coalesce(string_agg(to_jsonb(policy_assignments)::text, E'\\n' ORDER BY to_jsonb(policy_assignments)::text), ''))
    FROM public.policy_assignments
    UNION ALL
    SELECT 'policy_versions', count(*),
           md5(coalesce(string_agg(to_jsonb(policy_versions)::text, E'\\n' ORDER BY to_jsonb(policy_versions)::text), ''))
    FROM public.policy_versions
    UNION ALL
    SELECT 'security_alerts', count(*),
           md5(coalesce(string_agg(to_jsonb(security_alerts)::text, E'\\n' ORDER BY to_jsonb(security_alerts)::text), ''))
    FROM public.security_alerts
    UNION ALL
    SELECT 'tenant_context_keys', count(*),
           md5(coalesce(string_agg(to_jsonb(key_row)::text, E'\\n' ORDER BY to_jsonb(key_row)::text), ''))
    FROM paca_private.tenant_context_keys AS key_row
)
SELECT table_name, row_count, row_digest
FROM snapshots
ORDER BY table_name;
SQL
}
snapshot_registry() {
    local phase="$1"
    local output="$2"
    local apps_table=ai_applications
    local reviews_table=ai_application_reviews
    if [[ "$phase" == "after" ]]; then
        apps_table=ai_applications_legacy
        reviews_table=ai_application_reviews_legacy
    fi
    psql --no-psqlrc --quiet --tuples-only --no-align --field-separator='|' \
        --set=ON_ERROR_STOP=1 --host="$SOCKET_DIR" --port="$PORT" \
        --username=postgres --dbname="$DB" > "$output" <<SQL
SELECT 'ai_applications', count(*),
       md5(coalesce(string_agg(to_jsonb(apps_row)::text, E'\\\\n' ORDER BY to_jsonb(apps_row)::text), ''))
FROM public.$apps_table AS apps_row
UNION ALL
SELECT 'ai_application_reviews', count(*),
       md5(coalesce(string_agg(to_jsonb(reviews_row)::text, E'\\\\n' ORDER BY to_jsonb(reviews_row)::text), ''))
FROM public.$reviews_table AS reviews_row;
SQL
}
snapshot_core /tmp/paca-populated-before.tsv
snapshot_registry before /tmp/paca-populated-registry-before.tsv

curl --fail --silent --show-error --location --retry 3 \
    "https://raw.githubusercontent.com/$PACA_REPOSITORY/$PACA_PR_HEAD_SHA/production_service/paca_service/schema.sql" \
    --output /tmp/paca-populated-schema.sql
curl --fail --silent --show-error --location --retry 3 \
    "https://raw.githubusercontent.com/$PACA_REPOSITORY/$PACA_PR_HEAD_SHA/production_service/paca_service/runtime_grants.sql" \
    --output /tmp/paca-populated-grants.sql
test -s /tmp/paca-populated-schema.sql
test -s /tmp/paca-populated-grants.sql

psql_local --file /tmp/paca-populated-schema.sql
psql_local --file /tmp/paca-populated-grants.sql

snapshot_core /tmp/paca-populated-after.tsv
snapshot_registry after /tmp/paca-populated-registry-after.tsv
diff -u /tmp/paca-populated-before.tsv /tmp/paca-populated-after.tsv
diff -u /tmp/paca-populated-registry-before.tsv /tmp/paca-populated-registry-after.tsv

# Catalog assertions: legacy registry FKs must follow the table renames; the
# pre-existing risk/history and policy assignment FKs must remain validated.
psql_local --tuples-only --no-align <<'SQL' | grep -qx t
SELECT
    (SELECT count(*) = 1 FROM pg_constraint
     WHERE conrelid='public.ai_application_reviews_legacy'::regclass
       AND confrelid='public.ai_applications_legacy'::regclass
       AND contype='f' AND convalidated)
AND (SELECT count(*) = 1 FROM pg_constraint
     WHERE conrelid='public.ai_risks'::regclass
       AND confrelid='public.ai_applications_legacy'::regclass
       AND contype='f' AND convalidated)
AND (SELECT count(*) = 1 FROM pg_constraint
     WHERE conrelid='public.ai_risk_history'::regclass
       AND confrelid='public.ai_risks'::regclass
       AND contype='f' AND convalidated)
AND (SELECT count(*) = 1 FROM pg_constraint
     WHERE conrelid='public.policy_assignments'::regclass
       AND confrelid='public.policy_versions'::regclass
       AND contype='f' AND convalidated)
AND (SELECT relrowsecurity AND relforcerowsecurity
     FROM pg_class WHERE oid='public.ai_risks'::regclass)
AND (SELECT relrowsecurity AND relforcerowsecurity
     FROM pg_class WHERE oid='public.ai_risk_history'::regclass)
AND (SELECT relrowsecurity AND relforcerowsecurity
     FROM pg_class WHERE oid='public.incidents'::regclass)
AND (SELECT relrowsecurity AND relforcerowsecurity
     FROM pg_class WHERE oid='public.policy_assignments'::regclass)
AND (SELECT relrowsecurity AND relforcerowsecurity
     FROM pg_class WHERE oid='public.policy_versions'::regclass)
AND (SELECT relrowsecurity AND relforcerowsecurity
     FROM pg_class WHERE oid='public.security_alerts'::regclass)
AND (SELECT data_type='uuid' FROM information_schema.columns
     WHERE table_schema='public' AND table_name='ai_applications'
       AND column_name='application_id')
AND (SELECT count(*) = 1 FROM public.ai_applications_legacy
     WHERE tenant_id='tenant-preservation-2026'
       AND application_id='legacy-app:preservation-2026-12-05')
AND (SELECT count(*) = 1 FROM public.ai_application_reviews_legacy
     WHERE tenant_id='tenant-preservation-2026'
       AND application_id='legacy-app:preservation-2026-12-05'
       AND reviewer_id='reviewer-preservation-2026')
AND (SELECT count(*) = 1 FROM public.ai_risks
     WHERE risk_id='10000000-0000-4000-8000-000000000001')
AND (SELECT count(*) = 1 FROM public.ai_risk_history
     WHERE history_id='20000000-0000-4000-8000-000000000001')
AND (SELECT count(*) = 1 FROM public.incidents
     WHERE incident_id='30000000-0000-4000-8000-000000000001')
AND (SELECT count(*) = 1 FROM public.security_alerts
     WHERE alert_id='40000000-0000-4000-8000-000000000001')
AND (SELECT count(*) = 1 FROM public.policy_versions
     WHERE policy_id='50000000-0000-4000-8000-000000000001')
AND (SELECT count(*) = 1 FROM public.policy_assignments
     WHERE tenant_id='tenant-preservation-2026'
       AND workload_subject='workload-preservation-2026')
AND (SELECT count(*) = 1 FROM public.protected_resources
     WHERE tenant_id='tenant-preservation-2026'
       AND resource_id='preservation-resource-2026')
AND (SELECT count(*) = 1 FROM public.authz_permits
     WHERE permit_id='60000000-0000-4000-8000-000000000001'
       AND status='succeeded')
AND (SELECT count(*) = 1 FROM public.authz_executions
     WHERE execution_id='70000000-0000-4000-8000-000000000001'
       AND status='succeeded'
       AND result_json='{"fixture":"synthetic","preserved":true}'::jsonb)
AND (SELECT count(*) = 1 FROM public.audit_events
     WHERE request_id='preservation-audit-request-2026'
       AND event_type='synthetic_preservation_marker')
AND (SELECT count(*) = 1 FROM paca_private.tenant_context_keys)
AND (SELECT NOT has_function_privilege(
    'paca_runtime', 'public.hmac(bytea,bytea,text)', 'EXECUTE'))
AND (SELECT has_function_privilege(
    current_user, 'public.hmac(bytea,bytea,text)', 'EXECUTE'));
SQL

{
    printf 'PACA++ actual-archive populated-data scratch rehearsal\n'
    printf 'UTC completed: %s\n' "$(date -u +%FT%TZ)"
    printf 'Source archive SHA-256: %s\n' "$PACA_EXPECTED_SHA256"
    printf 'Candidate PR head: %s\n' "$PACA_PR_HEAD_SHA"
    printf 'Database: isolated PostgreSQL 18 scratch cluster; Unix socket only\n'
    printf 'Mutation boundary: synthetic rows inserted only into restored scratch copy\n'
    printf 'Preservation checks: row counts and canonical row digests matched for 10 inherited public tables plus the HMAC-key table; both legacy registry table digests matched after rename\\n'
    printf 'Tenant-context HMAC primitive: runtime direct EXECUTE revoked; scratch migration owner retains EXECUTE\\n'
    printf 'RLS: enabled and FORCE retained on six inherited risk/governance tables\n'
    printf 'Live Postgres connection: NOT USED\n'
    printf 'Result: PASS\n'
} | tee "$PACA_REPORT_PATH"

echo "ACTUAL_ARCHIVE_POPULATED_DATA_REHEARSAL_SUCCESS"
