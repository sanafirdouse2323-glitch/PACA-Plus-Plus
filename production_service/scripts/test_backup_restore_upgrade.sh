#!/usr/bin/env bash
# Build a synthetic database using the exact PR-base schema, seed durable PACA
# records and the legacy text registry, dump/restore it, then run the new upgrade.
# This is isolated CI evidence, not a production/customer backup rehearsal.
set -Eeuo pipefail

test -n "$PACA_UPGRADE_BASE_SHA"
test -n "$PACA_TENANT_CONTEXT_HMAC_KEY"
test -n "$PACA_TENANT_CONTEXT_KEY_ID"
test -n "$PGPASSWORD"
export PGHOST=localhost
export PGPORT=5432
export PGUSER=postgres

HISTORY_ID_TYPE="${PACA_LEGACY_HISTORY_ID_TYPE:-bigint}"
case "$HISTORY_ID_TYPE" in
  bigint) HISTORY_ID_VALUE=7001; HISTORY_ID_SQL_LITERAL=7001 ;;
  uuid) HISTORY_ID_VALUE=00000000-0000-4000-8000-000000000701; HISTORY_ID_SQL_LITERAL="'$HISTORY_ID_VALUE'::uuid" ;;
  *) echo "Unsupported PACA_LEGACY_HISTORY_ID_TYPE: $HISTORY_ID_TYPE" >&2; exit 2 ;;
esac

SOURCE_DB=paca_upgrade_backup_source
RESTORE_DB=paca_upgrade_backup_restore
NEGATIVE_DB=paca_upgrade_bad_risk_fk
UUID_HISTORY_DB=paca_upgrade_uuid_history_variant
WORK_DIR="$(mktemp -d)"

cleanup() {
  local status=$?
  set +e
  dropdb --if-exists --host "$PGHOST" --port "$PGPORT" --username "$PGUSER" "$NEGATIVE_DB"
  dropdb --if-exists --host "$PGHOST" --port "$PGPORT" --username "$PGUSER" "$UUID_HISTORY_DB"
  dropdb --if-exists --host "$PGHOST" --port "$PGPORT" --username "$PGUSER" "$RESTORE_DB"
  dropdb --if-exists --host "$PGHOST" --port "$PGPORT" --username "$PGUSER" "$SOURCE_DB"
  rm -rf "$WORK_DIR"
  exit "$status"
}
trap cleanup EXIT

admin_psql() {
  local database="$1"; shift
  psql --no-psqlrc --host "$PGHOST" --port "$PGPORT" --username "$PGUSER" \
    --dbname "$database" --set=ON_ERROR_STOP=1 "$@"
}

git fetch --no-tags origin "$PACA_UPGRADE_BASE_SHA" --depth=1
git show "$PACA_UPGRADE_BASE_SHA:production_service/paca_service/schema.sql" > "$WORK_DIR/base-schema.sql"
git show "$PACA_UPGRADE_BASE_SHA:production_service/paca_service/runtime_grants.sql" > "$WORK_DIR/base-grants.sql"

createdb --host "$PGHOST" --port "$PGPORT" --username "$PGUSER" "$SOURCE_DB"
createdb --host "$PGHOST" --port "$PGPORT" --username "$PGUSER" "$RESTORE_DB"

# Recreate the actual schema at the PR base commit and its restricted runtime grants.
admin_psql "$SOURCE_DB" --file "$WORK_DIR/base-schema.sql"
admin_psql "$SOURCE_DB" --file "$WORK_DIR/base-grants.sql"

# Persist a signing key, protected resource, permit, execution and audit event.
admin_psql "$SOURCE_DB" --set=context_key_id="$PACA_TENANT_CONTEXT_KEY_ID" \
  --set=context_key="$PACA_TENANT_CONTEXT_HMAC_KEY" <<'SQL'
INSERT INTO paca_private.tenant_context_keys (key_id, key_material, enabled)
VALUES (:'context_key_id', decode(:'context_key', 'hex'), TRUE);
INSERT INTO public.protected_resources
  (tenant_id, resource_id, owner_id, kind, status, attributes)
VALUES
  ('upgrade-tenant-ci', 'upgrade-file-ci', 'upgrade-owner-ci', 'file', 'active',
   '{"relative_path":"upgrade-fixture.txt"}'::jsonb);
INSERT INTO public.authz_permits
  (permit_id, tenant_id, principal_id, action, resource_id, arguments_digest,
   context_digest, policy_revision, decision_id, status, expires_at)
VALUES
  ('00000000-0000-4000-8000-000000000010', 'upgrade-tenant-ci',
   'upgrade-principal-ci', 'file.read', 'upgrade-file-ci', repeat('a',64),
   repeat('b',64), 'base-policy-ci', 'base-decision-ci', 'succeeded',
   now() + interval '1 day');
INSERT INTO public.authz_executions
  (execution_id, permit_id, tenant_id, principal_id, idempotency_key,
   request_digest, status, result_json, finished_at)
VALUES
  ('00000000-0000-4000-8000-000000000020',
   '00000000-0000-4000-8000-000000000010', 'upgrade-tenant-ci',
   'upgrade-principal-ci', 'backup-restore-ci', repeat('c',64),
   'succeeded', '{"preserved":true}'::jsonb, now());
INSERT INTO public.audit_events
  (request_id, tenant_id, principal_id, event_type, action, resource_id,
   permit_id, execution_id, reason_code, policy_revision, arguments_digest,
   context_digest, details)
VALUES
  ('backup-restore-marker-ci', 'upgrade-tenant-ci', 'upgrade-principal-ci',
   'backup_restore_upgrade_marker', 'file.read', 'upgrade-file-ci',
   '00000000-0000-4000-8000-000000000010',
   '00000000-0000-4000-8000-000000000020', 'synthetic_fixture',
   'base-policy-ci', repeat('a',64), repeat('b',64),
   '{"fixture":"synthetic"}'::jsonb);
SQL

# Recreate the old text-ID registry and its review FK before backup.
admin_psql "$SOURCE_DB" --set=history_id_type="$HISTORY_ID_TYPE" \
  --set=history_id_value="$HISTORY_ID_VALUE" <<'SQL'
CREATE TABLE public.ai_applications (
  application_id text NOT NULL, tenant_id text NOT NULL, workload_subject text NOT NULL,
  name text NOT NULL, owner_id text NOT NULL, department_id text,
  status text NOT NULL CHECK (status IN ('pending','approved','suspended','revoked')),
  purpose text, provider text, workload_type text, environment text,
  credential_status text NOT NULL DEFAULT 'managed_external'
    CHECK (credential_status IN ('managed_external','active','suspended','revoked')),
  approval_expires_at timestamptz, approval_conditions text,
  created_at timestamptz NOT NULL DEFAULT now(), updated_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, application_id), UNIQUE (tenant_id, workload_subject)
);
CREATE INDEX ai_applications_workload_idx ON public.ai_applications (tenant_id, workload_subject);
-- Reproduce the live legacy review_id sequence name and a DEFAULT
-- dependency without OWNED BY, as observed in the production inventory.
CREATE SEQUENCE public.ai_application_reviews_review_id_seq;
CREATE TABLE public.ai_application_reviews (
  review_id bigint PRIMARY KEY
    DEFAULT nextval('public.ai_application_reviews_review_id_seq'::regclass),
  tenant_id text NOT NULL, application_id text NOT NULL,
  previous_status text NOT NULL, status text NOT NULL, reviewer_id text NOT NULL,
  rationale text NOT NULL, conditions text, created_at timestamptz NOT NULL DEFAULT now(),
  FOREIGN KEY (tenant_id, application_id)
    REFERENCES public.ai_applications (tenant_id, application_id)
);
CREATE INDEX ai_application_reviews_tenant_time_idx
  ON public.ai_application_reviews (tenant_id, created_at DESC);
ALTER TABLE public.ai_applications ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.ai_applications FORCE ROW LEVEL SECURITY;
CREATE POLICY ai_applications_tenant_isolation ON public.ai_applications
  USING (tenant_id = public.paca_current_tenant_id())
  WITH CHECK (tenant_id = public.paca_current_tenant_id());
ALTER TABLE public.ai_application_reviews ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.ai_application_reviews FORCE ROW LEVEL SECURITY;
CREATE POLICY ai_application_reviews_tenant_isolation ON public.ai_application_reviews
  USING (tenant_id = public.paca_current_tenant_id())
  WITH CHECK (tenant_id = public.paca_current_tenant_id());
INSERT INTO public.ai_applications
  (application_id, tenant_id, workload_subject, name, owner_id, status, purpose, provider, environment)
VALUES
  ('legacy-app:not-a-uuid', 'legacy-tenant-ci', 'legacy-workload-ci', 'Legacy AI',
   'legacy-owner-ci', 'approved', 'preserve legacy application', 'legacy-provider', 'legacy');
INSERT INTO public.ai_application_reviews
  (tenant_id, application_id, previous_status, status, reviewer_id, rationale, conditions)
VALUES
  ('legacy-tenant-ci', 'legacy-app:not-a-uuid', 'pending', 'approved',
   'legacy-reviewer-ci', 'Legacy reviewer history must survive dump and restore.',
   'legacy-condition');

-- Reproduce the five legacy stored routines observed by the read-only Railway
-- inventory. Three have return shapes that must be dropped/recreated when the
-- old application row type is renamed; the two trigger functions are retained.
CREATE FUNCTION public.paca_register_ai_application(
  p_tenant_id text, p_actor_subject text, p_application_id uuid,
  p_workload_subject text, p_name text, p_owner_subject text,
  p_department_id text, p_provider text, p_model text, p_purpose text,
  p_environment text, p_data_scopes jsonb
)
RETURNS SETOF public.ai_applications
LANGUAGE sql
SECURITY DEFINER
AS 'SELECT * FROM public.ai_applications WHERE false';

CREATE FUNCTION public.paca_review_ai_application(
  p_tenant_id text, p_reviewer_subject text, p_application_id uuid,
  p_new_status text, p_rationale text, p_conditions jsonb
)
RETURNS SETOF public.ai_applications
LANGUAGE sql
SECURITY DEFINER
AS 'SELECT * FROM public.ai_applications WHERE false';

CREATE FUNCTION public.paca_lock_ai_application_for_execution(
  p_tenant_id text, p_application_id uuid
)
RETURNS TABLE (application_id text, status text)
LANGUAGE sql
SECURITY DEFINER
AS 'SELECT application.application_id, application.status
      FROM public.ai_applications AS application WHERE false';

CREATE FUNCTION public.paca_guard_ai_application_update()
RETURNS trigger
LANGUAGE plpgsql
AS 'BEGIN PERFORM 1 FROM public.ai_applications WHERE false; RETURN NEW; END;';

CREATE FUNCTION public.paca_reject_ai_application_review_mutation()
RETURNS trigger
LANGUAGE plpgsql
AS 'BEGIN PERFORM 1 FROM public.ai_application_reviews WHERE false; RAISE EXCEPTION ''legacy review is immutable''; END;';

CREATE TRIGGER legacy_ai_applications_guard
  BEFORE UPDATE ON public.ai_applications
  FOR EACH ROW EXECUTE FUNCTION public.paca_guard_ai_application_update();
CREATE TRIGGER legacy_ai_application_reviews_guard
  BEFORE UPDATE OR DELETE ON public.ai_application_reviews
  FOR EACH ROW EXECUTE FUNCTION public.paca_reject_ai_application_review_mutation();

-- Reproduce the deployed pre-gateway risk register and its history FK. These
-- legacy rows must remain intact under archive names after the UUID schema runs.
CREATE TABLE public.ai_risks (
  risk_id uuid PRIMARY KEY,
  tenant_id text NOT NULL,
  application_id text NOT NULL,
  title text NOT NULL,
  severity text NOT NULL,
  likelihood text NOT NULL,
  impact text NOT NULL,
  mitigation text NOT NULL,
  owner_id text NOT NULL,
  residual_risk text NOT NULL,
  status text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  FOREIGN KEY (tenant_id, application_id)
    REFERENCES public.ai_applications (tenant_id, application_id)
);
CREATE INDEX ai_risks_tenant_status_legacy_idx
  ON public.ai_risks (tenant_id, status);
CREATE TABLE public.ai_risk_history (
  history_id :history_id_type PRIMARY KEY,
  tenant_id text NOT NULL,
  risk_id uuid NOT NULL,
  severity text NOT NULL,
  likelihood text NOT NULL,
  impact text NOT NULL,
  mitigation text NOT NULL,
  residual_risk text NOT NULL,
  status text NOT NULL,
  reviewer_id text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  FOREIGN KEY (risk_id) REFERENCES public.ai_risks (risk_id)
);
CREATE INDEX ai_risk_history_risk_legacy_idx
  ON public.ai_risk_history (risk_id, created_at DESC);
ALTER TABLE public.ai_risks ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.ai_risks FORCE ROW LEVEL SECURITY;
CREATE POLICY ai_risks_tenant_legacy_isolation ON public.ai_risks
  USING (tenant_id = public.paca_current_tenant_id())
  WITH CHECK (tenant_id = public.paca_current_tenant_id());
ALTER TABLE public.ai_risk_history ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.ai_risk_history FORCE ROW LEVEL SECURITY;
CREATE POLICY ai_risk_history_tenant_legacy_isolation ON public.ai_risk_history
  USING (tenant_id = public.paca_current_tenant_id())
  WITH CHECK (tenant_id = public.paca_current_tenant_id());
-- Simulate stale legacy ownership and explicit table/column grants.
ALTER TABLE public.ai_risks OWNER TO paca_runtime;
ALTER TABLE public.ai_risk_history OWNER TO paca_runtime;
GRANT SELECT, INSERT, UPDATE ON public.ai_risks, public.ai_risk_history TO paca_runtime;
GRANT SELECT (owner_id), UPDATE (owner_id) ON public.ai_risks TO paca_runtime;
GRANT SELECT (reviewer_id) ON public.ai_risk_history TO PUBLIC;
INSERT INTO public.ai_risks (
  risk_id, tenant_id, application_id, title, severity, likelihood,
  impact, mitigation, owner_id, residual_risk, status
) VALUES (
  '00000000-0000-4000-8000-000000000101', 'legacy-tenant-ci',
  'legacy-app:not-a-uuid', 'Legacy risk record', 'high', 'likely', 'high',
  'Retain original mitigation text', 'legacy-risk-owner', 'medium', 'open'
);
INSERT INTO public.ai_risk_history (
  history_id, tenant_id, risk_id, severity, likelihood, impact,
  mitigation, residual_risk, status, reviewer_id
) VALUES (
  :'history_id_value', 'legacy-tenant-ci', '00000000-0000-4000-8000-000000000101',
  'high', 'likely', 'high', 'Retain original mitigation text',
  'medium', 'open', 'legacy-risk-reviewer'
);
SQL

# Recreate the three stale operational table ACLs visible in the production
# privilege inventory. Exercise both attached BIGSERIAL sequences and independent
# sequences referenced only by a legacy column DEFAULT.
admin_psql "$SOURCE_DB" <<'SQL'
DO $paca_legacy_operational_acl_fixture$
DECLARE
    target_relation text;
    target_sequence text;
    target_unowned_sequence text;
BEGIN
    FOREACH target_relation IN ARRAY ARRAY[
        'incidents',
        'policy_assignments',
        'policy_versions'
    ]
    LOOP
        IF NOT EXISTS (
            SELECT 1 FROM pg_class AS relation
            JOIN pg_namespace AS ns ON ns.oid = relation.relnamespace
            WHERE ns.nspname = 'public'
              AND relation.relname = target_relation
              AND relation.relkind IN ('r', 'p')
        ) THEN
            EXECUTE format(
                'CREATE TABLE public.%I (fixture_id text PRIMARY KEY DEFAULT %L)',
                target_relation,
                'paca-upgrade-fixture'
            );
            EXECUTE format(
                'INSERT INTO public.%I DEFAULT VALUES',
                target_relation
            );
        END IF;
        EXECUTE format(
            'ALTER TABLE public.%I ADD COLUMN IF NOT EXISTS paca_upgrade_fixture_id BIGSERIAL',
            target_relation
        );
        target_sequence := pg_get_serial_sequence(
            format('public.%I', target_relation),
            'paca_upgrade_fixture_id'
        );
        IF target_sequence IS NULL THEN
            RAISE EXCEPTION 'legacy sequence fixture was not created for %', target_relation;
        END IF;

        -- Exercise a sequence referenced by a column default but deliberately
        -- not attached with OWNED BY. This dependency is easy to miss when
        -- scanning only sequence ownership links.
        target_unowned_sequence := format('paca_upgrade_%s_default_seq', target_relation);
        EXECUTE format(
            'CREATE SEQUENCE IF NOT EXISTS public.%I',
            target_unowned_sequence
        );
        EXECUTE format(
            'ALTER TABLE public.%I ADD COLUMN IF NOT EXISTS paca_upgrade_default_id BIGINT',
            target_relation
        );
        EXECUTE format(
            'ALTER TABLE public.%I ALTER COLUMN paca_upgrade_default_id SET DEFAULT nextval(%L::regclass)',
            target_relation,
            format('public.%I', target_unowned_sequence)
        );

        EXECUTE format(
            'GRANT SELECT, INSERT, UPDATE ON TABLE public.%I TO paca_runtime',
            target_relation
        );
        EXECUTE format(
            'GRANT SELECT (%I), UPDATE (%I) ON TABLE public.%I TO paca_runtime',
            'paca_upgrade_fixture_id',
            'paca_upgrade_fixture_id',
            target_relation
        );
        EXECUTE format(
            'GRANT SELECT (%I) ON TABLE public.%I TO PUBLIC',
            'paca_upgrade_fixture_id',
            target_relation
        );
        EXECUTE format(
            'GRANT USAGE, SELECT, UPDATE ON SEQUENCE %s TO paca_runtime, PUBLIC',
            target_sequence
        );
        EXECUTE format(
            'GRANT USAGE, SELECT, UPDATE ON SEQUENCE public.%I TO paca_runtime, PUBLIC',
            target_unowned_sequence
        );
    END LOOP;
END
$paca_legacy_operational_acl_fixture$;
SQL

# Model a previous installation in which the restricted runtime role acquired
# ownership of sensitive schemas/tables/functions. The new grants migration must
# reclaim those objects after restore.
admin_psql "$SOURCE_DB" <<'SQL'
GRANT CREATE ON DATABASE paca_upgrade_backup_source TO paca_runtime;
GRANT CREATE ON SCHEMA public TO paca_runtime;
GRANT CREATE ON SCHEMA paca_private TO paca_runtime;
ALTER SCHEMA public OWNER TO paca_runtime;
ALTER SCHEMA paca_private OWNER TO paca_runtime;
ALTER TABLE public.protected_resources OWNER TO paca_runtime;
ALTER TABLE public.authz_permits OWNER TO paca_runtime;
ALTER TABLE public.authz_executions OWNER TO paca_runtime;
ALTER TABLE public.audit_events OWNER TO paca_runtime;
ALTER SEQUENCE public.audit_events_event_id_seq OWNER TO paca_runtime;
ALTER TABLE paca_private.tenant_context_keys OWNER TO paca_runtime;
ALTER FUNCTION public.paca_context_is_valid() OWNER TO paca_runtime;
ALTER FUNCTION public.paca_current_tenant_id() OWNER TO paca_runtime;
ALTER FUNCTION public.paca_set_tenant_context(text, text, integer, text, bigint, bigint, text, text) OWNER TO paca_runtime;
ALTER FUNCTION public.paca_lock_resource_for_execution(text, text) OWNER TO paca_runtime;
ALTER FUNCTION public.paca_mark_stale_executions_unknown(integer) OWNER TO paca_runtime;
GRANT USAGE, CREATE ON SCHEMA paca_private TO paca_runtime;
GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE paca_private.tenant_context_keys TO paca_runtime;
GRANT EXECUTE ON FUNCTION public.paca_context_is_valid() TO paca_runtime;
GRANT EXECUTE ON FUNCTION public.paca_current_tenant_id() TO paca_runtime;
GRANT EXECUTE ON FUNCTION public.paca_set_tenant_context(text, text, integer, text, bigint, bigint, text, text) TO paca_runtime;
GRANT EXECUTE ON FUNCTION public.paca_lock_resource_for_execution(text, text) TO paca_runtime;
GRANT EXECUTE ON FUNCTION public.paca_mark_stale_executions_unknown(integer) TO paca_runtime;
ALTER TABLE public.ai_applications OWNER TO paca_runtime;
ALTER TABLE public.ai_application_reviews OWNER TO paca_runtime;
ALTER FUNCTION public.paca_constant_time_equal(bytea, bytea) OWNER TO paca_runtime;
ALTER FUNCTION public.paca_reject_audit_mutation() OWNER TO paca_runtime;
REVOKE CREATE ON DATABASE paca_upgrade_backup_source FROM paca_runtime;
SQL


# Exercise the exact production legacy variant: UUID history_id with the same
# validated history-to-risk FK. Preserve the UUID value through archive rename;
# unknown key types remain fail-closed in the negative fixture below.
createdb --host "$PGHOST" --port "$PGPORT" --username "$PGUSER" \
  --template "$SOURCE_DB" "$UUID_HISTORY_DB"
HISTORY_ID_DATA_TYPE="$(admin_psql "$UUID_HISTORY_DB" --quiet --tuples-only --no-align \
  --command "SELECT data_type FROM information_schema.columns WHERE table_schema='public' AND table_name='ai_risk_history' AND column_name='history_id'")"
case "$HISTORY_ID_DATA_TYPE" in
  bigint)
    UUID_HISTORY_EXPECTED="$(admin_psql "$UUID_HISTORY_DB" --quiet --tuples-only --no-align \
      --command "SELECT '00000000-0000-4000-8000-' || lpad(to_hex(history_id), 12, '0') FROM public.ai_risk_history WHERE reviewer_id='legacy-risk-reviewer'")"
    admin_psql "$UUID_HISTORY_DB" <<'SQL'
ALTER TABLE public.ai_risk_history
  ALTER COLUMN history_id TYPE uuid
  USING (
    '00000000-0000-4000-8000-' || lpad(to_hex(history_id), 12, '0')
  )::uuid;
SQL
    ;;
  uuid)
    UUID_HISTORY_EXPECTED="$(admin_psql "$UUID_HISTORY_DB" --quiet --tuples-only --no-align \
      --command "SELECT history_id::text FROM public.ai_risk_history WHERE reviewer_id='legacy-risk-reviewer'")"
    ;;
  *)
    echo "Unsupported UUID fixture history_id data type: $HISTORY_ID_DATA_TYPE" >&2
    exit 1
    ;;
esac
python3 - <<'PY'
import importlib.util
import pathlib
script = pathlib.Path("production_service/scripts/railway_prototype_migrate.py")
spec = importlib.util.spec_from_file_location("paca_uuid_history_preflight", script)
assert spec is not None and spec.loader is not None
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
pathlib.Path("/tmp/uuid-history-preflight.sql").write_text(
    module.LEGACY_REGISTRY_SHAPE_SQL, encoding="utf-8"
)
PY
admin_psql "$UUID_HISTORY_DB" --quiet --tuples-only --no-align \
  --file /tmp/uuid-history-preflight.sql > /tmp/uuid-history-preflight.json
python3 - <<'PY'
import json
from pathlib import Path
report = json.loads(Path("/tmp/uuid-history-preflight.json").read_text(encoding="utf-8"))
assert report["ai_risks_old_shape"] is True
assert report["ai_risk_history_old_shape"] is True
assert report["ai_risks_legacy_application_fk_valid"] is True
PY
admin_psql "$UUID_HISTORY_DB" --file production_service/paca_service/schema.sql
admin_psql "$UUID_HISTORY_DB" --file production_service/paca_service/schema.sql
admin_psql "$UUID_HISTORY_DB" --set=uuid_history_expected="$UUID_HISTORY_EXPECTED" \
  --tuples-only --no-align --field-separator '|' \
  > /tmp/uuid-history-assertions.txt <<'SQL'
SELECT
  (SELECT data_type='uuid'
   FROM information_schema.columns
   WHERE table_schema='public' AND table_name='ai_risk_history_legacy'
     AND column_name='history_id'),
  (SELECT count(*)=1
   FROM public.ai_risk_history_legacy
   WHERE history_id=:'uuid_history_expected'::uuid
     AND reviewer_id='legacy-risk-reviewer'),
  (SELECT count(*)=1
   FROM pg_constraint
   WHERE conrelid='public.ai_risk_history_legacy'::regclass
     AND confrelid='public.ai_risks_legacy'::regclass
     AND contype='f' AND convalidated),
  (SELECT relrowsecurity AND relforcerowsecurity
   FROM pg_class WHERE oid='public.ai_risk_history_legacy'::regclass),
  (SELECT count(*)=2
   FROM pg_class index_relation
   JOIN pg_namespace ns ON ns.oid=index_relation.relnamespace
   WHERE ns.nspname='public'
     AND index_relation.relkind='i'
     AND index_relation.relname LIKE 'paca_legacy_ai_risk_history_%'),
  (SELECT data_type='bigint'
   FROM information_schema.columns
   WHERE table_schema='public' AND table_name='ai_risk_history'
     AND column_name='history_id'),
  (SELECT data_type='uuid'
   FROM information_schema.columns
   WHERE table_schema='public' AND table_name='ai_risks'
     AND column_name='application_id');
SQL
cat /tmp/uuid-history-assertions.txt
grep -qx 't|t|t|t|t|t|t' /tmp/uuid-history-assertions.txt

# Each malformed-schema case starts from a clean clone of the same seeded
# PostgreSQL 18 pre-upgrade fixture. The migration must fail transactionally:
# original relation names and seeded rows must remain present after rejection.
reset_negative_fixture() {
  dropdb --if-exists --host "$PGHOST" --port "$PGPORT" --username "$PGUSER" "$NEGATIVE_DB"
  createdb --host "$PGHOST" --port "$PGPORT" --username "$PGUSER" \
    --template "$SOURCE_DB" "$NEGATIVE_DB"
}

assert_legacy_schema_rejected() {
  local case_name="$1"
  local expected_error="$2"
  local output_file="$WORK_DIR/$case_name-rejection.txt"

  if admin_psql "$NEGATIVE_DB" --file production_service/paca_service/schema.sql \
    > "$output_file" 2>&1; then
    echo "$case_name malformed legacy schema was not rejected" >&2
    exit 1
  fi
  grep -q "$expected_error" "$output_file"
  admin_psql "$NEGATIVE_DB" --tuples-only --no-align \
    -c "SELECT to_regclass('public.ai_applications') IS NOT NULL
        AND to_regclass('public.ai_applications_legacy') IS NULL
        AND to_regclass('public.ai_risks') IS NOT NULL
        AND to_regclass('public.ai_risks_legacy') IS NULL
        AND to_regclass('public.ai_risk_history') IS NOT NULL
        AND to_regclass('public.ai_risk_history_legacy') IS NULL
        AND (SELECT count(*)=1 FROM public.ai_applications)
        AND (SELECT count(*)=1 FROM public.ai_risks)
        AND (SELECT count(*)=1 FROM public.ai_risk_history)" | grep -qx t
}

# Required legacy risk column removed.
reset_negative_fixture
admin_psql "$NEGATIVE_DB" -c "ALTER TABLE public.ai_risks DROP COLUMN owner_id"
assert_legacy_schema_rejected "missing-risk-column" "ai_risks_unrecognized_schema_or_key_review_required"

# Required legacy risk column type changed from text to varchar.
reset_negative_fixture
admin_psql "$NEGATIVE_DB" -c "ALTER TABLE public.ai_risks ALTER COLUMN severity TYPE varchar(80) USING severity::varchar(80)"
assert_legacy_schema_rejected "altered-risk-column-type" "ai_risks_unrecognized_schema_or_key_review_required"

# Legacy risk primary key removed after detaching its dependent history FK.
reset_negative_fixture
admin_psql "$NEGATIVE_DB" <<'SQL'
ALTER TABLE public.ai_risk_history DROP CONSTRAINT ai_risk_history_risk_id_fkey;
ALTER TABLE public.ai_risks DROP CONSTRAINT ai_risks_pkey;
SQL
assert_legacy_schema_rejected "missing-risk-primary-key" "ai_risks_unrecognized_schema_or_key_review_required"

# Legacy history primary key removed.
reset_negative_fixture
admin_psql "$NEGATIVE_DB" -c "ALTER TABLE public.ai_risk_history DROP CONSTRAINT ai_risk_history_pkey"
assert_legacy_schema_rejected "missing-risk-history-primary-key" "legacy_ai_risk_history_schema_or_key_review_required"

# Unknown legacy history_id types must remain fail-closed.
reset_negative_fixture
admin_psql "$NEGATIVE_DB" -c "ALTER TABLE public.ai_risk_history ALTER COLUMN history_id TYPE text USING history_id::text"
assert_legacy_schema_rejected "unrecognized-risk-history-id-type" "legacy_ai_risk_history_schema_or_key_review_required"

# Required tenant/application FK removed.
reset_negative_fixture
admin_psql "$NEGATIVE_DB" <<'SQL'
DO $paca_drop_legacy_risk_application_fk$
DECLARE
  constraint_name text;
BEGIN
  SELECT conname INTO constraint_name
  FROM pg_constraint
  WHERE conrelid='public.ai_risks'::regclass
    AND confrelid='public.ai_applications'::regclass
    AND contype='f' AND convalidated;
  IF constraint_name IS NULL THEN
    RAISE EXCEPTION 'legacy risk/application FK fixture was not found';
  END IF;
  EXECUTE format('ALTER TABLE public.ai_risks DROP CONSTRAINT %I', constraint_name);
END
$paca_drop_legacy_risk_application_fk$;
SQL
assert_legacy_schema_rejected "missing-risk-application-fk" "legacy_ai_risk_application_foreign_key_review_required"

# Required history-to-risk FK removed.
reset_negative_fixture
admin_psql "$NEGATIVE_DB" <<'SQL'
DO $paca_drop_legacy_history_fk$
DECLARE
  constraint_name text;
BEGIN
  SELECT conname INTO constraint_name
  FROM pg_constraint
  WHERE conrelid='public.ai_risk_history'::regclass
    AND confrelid='public.ai_risks'::regclass
    AND contype='f' AND convalidated;
  IF constraint_name IS NULL THEN
    RAISE EXCEPTION 'legacy risk-history FK fixture was not found';
  END IF;
  EXECUTE format('ALTER TABLE public.ai_risk_history DROP CONSTRAINT %I', constraint_name);
END
$paca_drop_legacy_history_fk$;
SQL
assert_legacy_schema_rejected "missing-risk-history-fk" "legacy_ai_risk_history_schema_or_key_review_required"

# A valid FK to the wrong table is not an acceptable substitute for the
# required history-to-risk relationship.
reset_negative_fixture
admin_psql "$NEGATIVE_DB" <<'SQL'
CREATE TABLE public.paca_wrong_risk_target (risk_id uuid PRIMARY KEY);
INSERT INTO public.paca_wrong_risk_target
VALUES ('00000000-0000-4000-8000-000000000101');
ALTER TABLE public.ai_risk_history DROP CONSTRAINT ai_risk_history_risk_id_fkey;
ALTER TABLE public.ai_risk_history
  ADD CONSTRAINT ai_risk_history_wrong_target_fkey
  FOREIGN KEY (risk_id) REFERENCES public.paca_wrong_risk_target(risk_id);
SQL
assert_legacy_schema_rejected "misbound-risk-history-fk" "legacy_ai_risk_history_schema_or_key_review_required"

dropdb --host "$PGHOST" --port "$PGPORT" --username "$PGUSER" "$NEGATIVE_DB"

# Exercise the read-only pre-upgrade ACL inventory against the populated,
# intentionally legacy-shaped fixture. This tests the query without mutating it.
admin_psql "$SOURCE_DB" --file production_service/scripts/audit_pre_upgrade_privileges.sql \
  > "$WORK_DIR/pre-upgrade-privileges.txt"
test -s "$WORK_DIR/pre-upgrade-privileges.txt"
admin_psql "$SOURCE_DB" --quiet --tuples-only --no-align \
  --file production_service/scripts/audit_legacy_routine_definitions.sql \
  > "$WORK_DIR/legacy-routine-definitions.json"
python - "$WORK_DIR/legacy-routine-definitions.json" <<'PY'
import json
import sys

with open(sys.argv[1], encoding="utf-8") as report_file:
    rows = json.load(report_file)
expected = {
    "paca_guard_ai_application_update": {
        "identity_arguments": "",
        "return_type": "trigger",
        "returns_set": False,
        "return_type_relation": None,
    },
    "paca_lock_ai_application_for_execution": {
        "identity_arguments": "p_tenant_id text, p_application_id uuid",
        "return_type": "TABLE(application_id text, status text)",
        "returns_set": True,
        "return_type_relation": None,
    },
    "paca_register_ai_application": {
        "identity_arguments": "p_tenant_id text, p_actor_subject text, p_application_id uuid, p_workload_subject text, p_name text, p_owner_subject text, p_department_id text, p_provider text, p_model text, p_purpose text, p_environment text, p_data_scopes jsonb",
        "return_type": "SETOF ai_applications",
        "returns_set": True,
        "return_type_relation": "public.ai_applications",
    },
    "paca_reject_ai_application_review_mutation": {
        "identity_arguments": "",
        "return_type": "trigger",
        "returns_set": False,
        "return_type_relation": None,
    },
    "paca_review_ai_application": {
        "identity_arguments": "p_tenant_id text, p_reviewer_subject text, p_application_id uuid, p_new_status text, p_rationale text, p_conditions jsonb",
        "return_type": "SETOF ai_applications",
        "returns_set": True,
        "return_type_relation": "public.ai_applications",
    },
}
for name, expected_fields in expected.items():
    matches = [row for row in rows if row.get("routine_name") == name]
    assert len(matches) == 1, (name, len(matches))
    row = matches[0]
    assert row.get("routine_schema") == "public", (name, row)
    assert row.get("routine_kind") == "f", (name, row)
    assert row.get("definition"), name
    for field, expected_value in expected_fields.items():
        assert row.get(field) == expected_value, (name, field, row.get(field))
assert all(row.get("definition") and row.get("return_type") for row in rows)
print("read-only routine signatures, return shapes and definitions verified")
PY
for routine in \
  paca_guard_ai_application_update \
  paca_lock_ai_application_for_execution \
  paca_register_ai_application \
  paca_reject_ai_application_review_mutation \
  paca_review_ai_application; do
  grep -q "$routine" "$WORK_DIR/pre-upgrade-privileges.txt"
done
grep -q "return_type" "$WORK_DIR/pre-upgrade-privileges.txt"

# Create and inspect a custom-format backup, then restore to an empty database.
pg_dump --host "$PGHOST" --port "$PGPORT" --username "$PGUSER" \
  --format=custom --file "$WORK_DIR/pre-upgrade.dump" "$SOURCE_DB"
pg_restore --list "$WORK_DIR/pre-upgrade.dump" > "$WORK_DIR/restore-list.txt"
admin_psql postgres -c "GRANT CREATE ON DATABASE $RESTORE_DB TO paca_runtime;"
pg_restore --host "$PGHOST" --port "$PGPORT" --username "$PGUSER" \
  --dbname "$RESTORE_DB" --exit-on-error "$WORK_DIR/pre-upgrade.dump"
admin_psql "$RESTORE_DB" -c "REVOKE CREATE ON DATABASE $RESTORE_DB FROM paca_runtime;"

# Check restored records before applying any new schema.
admin_psql "$RESTORE_DB" --tuples-only --no-align \
  -c "SELECT count(*)=1 FROM public.authz_executions WHERE execution_id='00000000-0000-4000-8000-000000000020' AND result_json='{\"preserved\":true}'::jsonb" | grep -qx t
admin_psql "$RESTORE_DB" --tuples-only --no-align \
  -c "SELECT count(*)=1 FROM public.ai_application_reviews WHERE application_id='legacy-app:not-a-uuid' AND reviewer_id='legacy-reviewer-ci'" | grep -qx t
admin_psql "$RESTORE_DB" --tuples-only --no-align \
  -c "SELECT count(*)=1 FROM public.ai_risks WHERE tenant_id='legacy-tenant-ci' AND application_id='legacy-app:not-a-uuid' AND owner_id='legacy-risk-owner'" | grep -qx t
admin_psql "$RESTORE_DB" --tuples-only --no-align \
  -c "SELECT count(*)=1 FROM public.ai_risk_history WHERE history_id=$HISTORY_ID_SQL_LITERAL AND reviewer_id='legacy-risk-reviewer'" | grep -qx t

# Confirm the legacy table and attached-sequence grants exist before migration.
admin_psql "$RESTORE_DB" --tuples-only --no-align \
  -c "SELECT count(*)=3 FROM pg_class relation JOIN pg_namespace ns ON ns.oid=relation.relnamespace WHERE ns.nspname='public' AND relation.relname IN ('incidents','policy_assignments','policy_versions') AND relation.relkind IN ('r','p') AND has_table_privilege('paca_runtime',relation.oid,'SELECT') AND has_table_privilege('paca_runtime',relation.oid,'INSERT') AND has_table_privilege('paca_runtime',relation.oid,'UPDATE') AND has_any_column_privilege('paca_runtime',relation.oid,'SELECT') AND has_any_column_privilege('paca_runtime',relation.oid,'UPDATE')" | grep -qx t
admin_psql "$RESTORE_DB" --tuples-only --no-align \
  -c "SELECT count(*)=3 FROM pg_class sequence_relation JOIN pg_namespace sequence_ns ON sequence_ns.oid=sequence_relation.relnamespace JOIN pg_depend dependency ON dependency.classid='pg_class'::regclass AND dependency.objid=sequence_relation.oid AND dependency.refclassid='pg_class'::regclass AND dependency.deptype IN ('a','i') JOIN pg_class owning_relation ON owning_relation.oid=dependency.refobjid JOIN pg_namespace owning_ns ON owning_ns.oid=owning_relation.relnamespace WHERE sequence_relation.relkind='S' AND sequence_ns.nspname='public' AND owning_ns.nspname='public' AND owning_relation.relname IN ('incidents','policy_assignments','policy_versions') AND CASE WHEN sequence_relation.relkind='S' THEN (has_sequence_privilege('paca_runtime',sequence_relation.oid,'USAGE') AND has_sequence_privilege('paca_runtime',sequence_relation.oid,'SELECT') AND has_sequence_privilege('paca_runtime',sequence_relation.oid,'UPDATE')) ELSE FALSE END" | grep -qx t
admin_psql "$RESTORE_DB" --tuples-only --no-align \
  -c "SELECT count(*)=3 FROM pg_class sequence_relation JOIN pg_namespace sequence_ns ON sequence_ns.oid=sequence_relation.relnamespace JOIN pg_depend default_dependency ON default_dependency.refclassid='pg_class'::regclass AND default_dependency.refobjid=sequence_relation.oid JOIN pg_attrdef column_default ON default_dependency.classid='pg_attrdef'::regclass AND default_dependency.objid=column_default.oid JOIN pg_class owning_relation ON owning_relation.oid=column_default.adrelid JOIN pg_namespace owning_ns ON owning_ns.oid=owning_relation.relnamespace WHERE sequence_relation.relkind='S' AND sequence_ns.nspname='public' AND owning_ns.nspname='public' AND owning_relation.relname IN ('incidents','policy_assignments','policy_versions') AND NOT EXISTS (SELECT 1 FROM pg_depend ownership_dependency WHERE ownership_dependency.classid='pg_class'::regclass AND ownership_dependency.objid=sequence_relation.oid AND ownership_dependency.refclassid='pg_class'::regclass AND ownership_dependency.deptype IN ('a','i')) AND CASE WHEN sequence_relation.relkind='S' THEN (has_sequence_privilege('paca_runtime',sequence_relation.oid,'USAGE') AND has_sequence_privilege('paca_runtime',sequence_relation.oid,'SELECT') AND has_sequence_privilege('paca_runtime',sequence_relation.oid,'UPDATE')) ELSE FALSE END" | grep -qx t

# Capture exact row counts from the restored test database before applying DDL.
INCIDENTS_ROWS_BEFORE="$(admin_psql "$RESTORE_DB" --tuples-only --no-align -c "SELECT count(*) FROM public.incidents")"
POLICY_ASSIGNMENTS_ROWS_BEFORE="$(admin_psql "$RESTORE_DB" --tuples-only --no-align -c "SELECT count(*) FROM public.policy_assignments")"
POLICY_VERSIONS_ROWS_BEFORE="$(admin_psql "$RESTORE_DB" --tuples-only --no-align -c "SELECT count(*) FROM public.policy_versions")"
AI_APPLICATIONS_ROWS_BEFORE="$(admin_psql "$RESTORE_DB" --tuples-only --no-align -c "SELECT count(*) FROM public.ai_applications")"
AI_APPLICATION_REVIEWS_ROWS_BEFORE="$(admin_psql "$RESTORE_DB" --tuples-only --no-align -c "SELECT count(*) FROM public.ai_application_reviews")"
AI_RISKS_ROWS_BEFORE="$(admin_psql "$RESTORE_DB" --tuples-only --no-align -c "SELECT count(*) FROM public.ai_risks")"
AI_RISK_HISTORY_ROWS_BEFORE="$(admin_psql "$RESTORE_DB" --tuples-only --no-align -c "SELECT count(*) FROM public.ai_risk_history")"
AI_APPLICATION_REVIEWS_SEQUENCE_OID_BEFORE="$(admin_psql "$RESTORE_DB" --tuples-only --no-align -c "SELECT 'public.ai_application_reviews_review_id_seq'::regclass::oid")"
AI_APPLICATION_REVIEWS_SEQUENCE_STATE_BEFORE="$(admin_psql "$RESTORE_DB" --tuples-only --no-align -c "SELECT last_value::text || ':' || is_called::text FROM public.ai_application_reviews_review_id_seq")"
printf 'Legacy review sequence raw capture: oid=<%s> state=<%s>\\n' \
  "$AI_APPLICATION_REVIEWS_SEQUENCE_OID_BEFORE" "$AI_APPLICATION_REVIEWS_SEQUENCE_STATE_BEFORE"
[[ "$AI_APPLICATION_REVIEWS_SEQUENCE_OID_BEFORE" =~ ^[0-9]+$ ]]
AI_APPLICATION_REVIEWS_SEQUENCE_STATE_BEFORE="${AI_APPLICATION_REVIEWS_SEQUENCE_STATE_BEFORE//[[:space:]]/}"
IFS=: read -r AI_APPLICATION_REVIEWS_SEQUENCE_LAST_VALUE_BEFORE AI_APPLICATION_REVIEWS_SEQUENCE_IS_CALLED_BEFORE \
  <<< "$AI_APPLICATION_REVIEWS_SEQUENCE_STATE_BEFORE"
[[ "$AI_APPLICATION_REVIEWS_SEQUENCE_LAST_VALUE_BEFORE" =~ ^[0-9]+$ ]]
case "$AI_APPLICATION_REVIEWS_SEQUENCE_IS_CALLED_BEFORE" in
  t|true) AI_APPLICATION_REVIEWS_SEQUENCE_IS_CALLED_BEFORE=t ;;
  f|false) AI_APPLICATION_REVIEWS_SEQUENCE_IS_CALLED_BEFORE=f ;;
  *) echo "Unexpected legacy review sequence is_called value: $AI_APPLICATION_REVIEWS_SEQUENCE_IS_CALLED_BEFORE" >&2; exit 1 ;;
esac
echo "Legacy review sequence before migration: oid=$AI_APPLICATION_REVIEWS_SEQUENCE_OID_BEFORE state=$AI_APPLICATION_REVIEWS_SEQUENCE_LAST_VALUE_BEFORE:$AI_APPLICATION_REVIEWS_SEQUENCE_IS_CALLED_BEFORE"
[[ "$INCIDENTS_ROWS_BEFORE" =~ ^[0-9]+$ ]]
[[ "$POLICY_ASSIGNMENTS_ROWS_BEFORE" =~ ^[0-9]+$ ]]
[[ "$POLICY_VERSIONS_ROWS_BEFORE" =~ ^[0-9]+$ ]]
[[ "$AI_APPLICATIONS_ROWS_BEFORE" =~ ^[0-9]+$ ]]
[[ "$AI_APPLICATION_REVIEWS_ROWS_BEFORE" =~ ^[0-9]+$ ]]
[[ "$AI_RISKS_ROWS_BEFORE" =~ ^[0-9]+$ ]]
[[ "$AI_RISK_HISTORY_ROWS_BEFORE" =~ ^[0-9]+$ ]]

# A database view depending on a registry routine must block DROP FUNCTION
# RESTRICT before any table rename. Verify the transaction rolls back intact.
admin_psql "$RESTORE_DB" <<'SQL'
CREATE VIEW public.paca_legacy_routine_dependency_fixture AS
SELECT *
FROM public.paca_register_ai_application(
  'legacy-tenant-ci', 'legacy-actor-ci',
  '00000000-0000-4000-8000-000000000111'::uuid,
  'legacy-workload-dependency-ci', 'Legacy dependency', 'legacy-owner-ci',
  NULL, 'provider', 'model', 'purpose', 'environment', '[]'::jsonb
);
SQL
if admin_psql "$RESTORE_DB" --file production_service/paca_service/schema.sql \
  > "$WORK_DIR/legacy-routine-dependency-rejection.txt" 2>&1; then
  echo "dependent legacy registry routine was unexpectedly dropped" >&2
  exit 1
fi
grep -q "cannot drop function paca_register_ai_application" \
  "$WORK_DIR/legacy-routine-dependency-rejection.txt"
admin_psql "$RESTORE_DB" --tuples-only --no-align \
  -c "SELECT to_regclass('public.ai_applications') IS NOT NULL
      AND to_regclass('public.ai_applications_legacy') IS NULL
      AND to_regclass('public.paca_legacy_routine_dependency_fixture') IS NOT NULL
      AND (SELECT count(*)=1 FROM public.ai_applications)" | grep -qx t
admin_psql "$RESTORE_DB" -c "DROP VIEW public.paca_legacy_routine_dependency_fixture;"

# A shared legacy review sequence must block schema migration before any DDL
# commits. Verify transaction rollback, remove only the disposable external
# consumer fixture, then repeat against the isolated restored database.
admin_psql "$RESTORE_DB" <<'SQL'
CREATE TABLE public.paca_legacy_review_sequence_consumer_fixture (
  consumer_id BIGINT DEFAULT nextval('public.ai_application_reviews_review_id_seq'::regclass)
);
SQL
if admin_psql "$RESTORE_DB" --file production_service/paca_service/schema.sql \
  > "$WORK_DIR/shared-review-sequence-rejection.txt" 2>&1; then
  echo "shared legacy review sequence dependency was not rejected" >&2
  exit 1
fi
grep -q "legacy_registry_review_sequence_shared_dependency_review_required" \
  "$WORK_DIR/shared-review-sequence-rejection.txt"
admin_psql "$RESTORE_DB" --tuples-only --no-align \
  -c "SELECT to_regclass('public.ai_application_reviews') IS NOT NULL AND to_regclass('public.ai_application_reviews_legacy') IS NULL AND to_regclass('public.ai_application_reviews_review_id_seq') IS NOT NULL AND (SELECT count(*) = ${AI_APPLICATION_REVIEWS_ROWS_BEFORE} FROM public.ai_application_reviews)" | grep -qx t
admin_psql "$RESTORE_DB" -c "DROP TABLE public.paca_legacy_review_sequence_consumer_fixture;"

# Apply the candidate migrations to the restored copy as the trusted administrator.
admin_psql "$RESTORE_DB" --file production_service/paca_service/schema.sql

# The three changed result signatures must now point at the new UUID-backed
# registry, not the renamed legacy composite type.
admin_psql "$RESTORE_DB" --tuples-only --no-align <<'SQL' | grep -qx t
SELECT
  register_function.prorettype = 'public.ai_applications'::regtype
  AND review_function.prorettype = 'public.ai_applications'::regtype
  AND register_function.prorettype <> 'public.ai_applications_legacy'::regtype
  AND review_function.prorettype <> 'public.ai_applications_legacy'::regtype
  AND lock_function.prorettype = 'record'::regtype
  AND pg_get_function_result(lock_function.oid) = 'TABLE(application_id uuid, status text)'
FROM pg_proc AS register_function
JOIN pg_proc AS review_function
  ON review_function.oid = 'public.paca_review_ai_application(text,text,uuid,text,text,jsonb)'::regprocedure
JOIN pg_proc AS lock_function
  ON lock_function.oid = 'public.paca_lock_ai_application_for_execution(text,uuid)'::regprocedure
WHERE register_function.oid =
  'public.paca_register_ai_application(text,text,uuid,text,text,text,text,text,text,text,text,jsonb)'::regprocedure;
SQL

# Validate the already-current risk schema as well as the legacy upgrade path.
# These disposable clones prove that a broken current primary/foreign key is
# rejected without changing the archived source records or relation names.
reset_current_negative_fixture() {
  dropdb --if-exists --host "$PGHOST" --port "$PGPORT" --username "$PGUSER" "$NEGATIVE_DB"
  createdb --host "$PGHOST" --port "$PGPORT" --username "$PGUSER" \
    --template "$RESTORE_DB" "$NEGATIVE_DB"
}

assert_current_schema_rejected() {
  local case_name="$1"
  local expected_error="$2"
  local output_file="$WORK_DIR/$case_name-rejection.txt"

  if admin_psql "$NEGATIVE_DB" --file production_service/paca_service/schema.sql \
    > "$output_file" 2>&1; then
    echo "$case_name malformed current schema was not rejected" >&2
    exit 1
  fi
  grep -q "$expected_error" "$output_file"
  admin_psql "$NEGATIVE_DB" --tuples-only --no-align \
    -c "SELECT to_regclass('public.ai_risks') IS NOT NULL
        AND to_regclass('public.ai_risks_legacy') IS NOT NULL
        AND to_regclass('public.ai_risk_history') IS NOT NULL
        AND to_regclass('public.ai_risk_history_legacy') IS NOT NULL
        AND (SELECT count(*)=1 FROM public.ai_risks_legacy)
        AND (SELECT count(*)=1 FROM public.ai_risk_history_legacy)" | grep -qx t
}

# Current risk composite primary key must remain (tenant_id, risk_id).
# Drop its dependent history FK first so the fixture mutation itself succeeds.
reset_current_negative_fixture
admin_psql "$NEGATIVE_DB" <<'SQL'
DO $paca_drop_current_history_fk_for_pk$
DECLARE
  constraint_name text;
BEGIN
  SELECT conname INTO constraint_name
  FROM pg_constraint
  WHERE conrelid='public.ai_risk_history'::regclass
    AND confrelid='public.ai_risks'::regclass
    AND contype='f' AND convalidated;
  IF constraint_name IS NULL THEN
    RAISE EXCEPTION 'current history/risk FK fixture was not found';
  END IF;
  EXECUTE format('ALTER TABLE public.ai_risk_history DROP CONSTRAINT %I', constraint_name);
END
$paca_drop_current_history_fk_for_pk$;
ALTER TABLE public.ai_risks DROP CONSTRAINT ai_risks_pkey;
SQL
assert_current_schema_rejected "missing-current-risk-primary-key" "ai_risks_unrecognized_schema_or_key_review_required"

# Current risk must retain its tenant/application composite FK.
reset_current_negative_fixture
admin_psql "$NEGATIVE_DB" <<'SQL'
DO $paca_drop_current_risk_application_fk$
DECLARE
  constraint_name text;
BEGIN
  SELECT conname INTO constraint_name
  FROM pg_constraint
  WHERE conrelid='public.ai_risks'::regclass
    AND confrelid='public.ai_applications'::regclass
    AND contype='f' AND convalidated;
  IF constraint_name IS NULL THEN
    RAISE EXCEPTION 'current risk/application FK fixture was not found';
  END IF;
  EXECUTE format('ALTER TABLE public.ai_risks DROP CONSTRAINT %I', constraint_name);
END
$paca_drop_current_risk_application_fk$;
SQL
assert_current_schema_rejected "missing-current-risk-application-fk" "ai_risks_unrecognized_schema_or_key_review_required"

# Current history must retain its composite tenant/risk FK.
reset_current_negative_fixture
admin_psql "$NEGATIVE_DB" <<'SQL'
DO $paca_drop_current_history_fk$
DECLARE
  constraint_name text;
BEGIN
  SELECT conname INTO constraint_name
  FROM pg_constraint
  WHERE conrelid='public.ai_risk_history'::regclass
    AND confrelid='public.ai_risks'::regclass
    AND contype='f' AND convalidated;
  IF constraint_name IS NULL THEN
    RAISE EXCEPTION 'current history/risk FK fixture was not found';
  END IF;
  EXECUTE format('ALTER TABLE public.ai_risk_history DROP CONSTRAINT %I', constraint_name);
END
$paca_drop_current_history_fk$;
SQL
assert_current_schema_rejected "missing-current-risk-history-fk" "ai_risk_history_unrecognized_schema_or_key_review_required"

# Current history primary key is the single history_id key.
reset_current_negative_fixture
admin_psql "$NEGATIVE_DB" -c "ALTER TABLE public.ai_risk_history DROP CONSTRAINT ai_risk_history_pkey"
assert_current_schema_rejected "missing-current-history-primary-key" "ai_risk_history_unrecognized_schema_or_key_review_required"

dropdb --host "$PGHOST" --port "$PGPORT" --username "$PGUSER" "$NEGATIVE_DB"

admin_psql "$RESTORE_DB" --file production_service/paca_service/security_monitoring.sql
admin_psql "$RESTORE_DB" --file production_service/paca_service/incident_management.sql
admin_psql "$RESTORE_DB" --file production_service/paca_service/enterprise_policy.sql
admin_psql "$RESTORE_DB" --file production_service/paca_service/policy_inheritance.sql
admin_psql "$RESTORE_DB" --file production_service/paca_service/risk_mitigation.sql
admin_psql "$RESTORE_DB" --file production_service/paca_service/tenant_directory.sql
admin_psql "$RESTORE_DB" --file production_service/paca_service/evidence_vault.sql

# The schema transaction must itself remove legacy runtime ownership and
# access before the separate grants transaction can restore the approved API
# permissions. A failed second migration therefore leaves the runtime fenced.
admin_psql "$RESTORE_DB" --tuples-only --no-align \
  -c "SELECT pg_get_userbyid(nspowner)<>'paca_runtime' FROM pg_namespace WHERE nspname='public'" | grep -qx t
admin_psql "$RESTORE_DB" --tuples-only --no-align \
  -c "SELECT count(*)=0 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace JOIN pg_roles r ON r.oid=c.relowner WHERE n.nspname='public' AND c.relname IN ('protected_resources','authz_permits','authz_executions','audit_events','audit_events_event_id_seq','ai_applications','ai_application_reviews','ai_application_reviews_review_id_seq','ai_applications_legacy','ai_application_reviews_legacy','ai_risks_legacy','ai_risk_history_legacy') AND r.rolname='paca_runtime'" | grep -qx t
admin_psql "$RESTORE_DB" --tuples-only --no-align \
  -c "SELECT NOT has_schema_privilege('paca_runtime','public','CREATE') AND NOT has_schema_privilege('paca_runtime','paca_private','USAGE') AND NOT has_table_privilege('paca_runtime','paca_private.tenant_context_keys','SELECT') AND NOT has_function_privilege('paca_runtime','public.paca_context_is_valid()','EXECUTE') AND NOT has_function_privilege('paca_runtime','public.paca_current_tenant_id()','EXECUTE') AND NOT has_function_privilege('paca_runtime','public.paca_set_tenant_context(text,text,integer,text,bigint,bigint,text,text)','EXECUTE') AND NOT has_function_privilege('paca_runtime','public.paca_lock_resource_for_execution(text,text)','EXECUTE') AND NOT has_function_privilege('paca_runtime','public.paca_mark_stale_executions_unknown(integer)','EXECUTE') AND NOT has_table_privilege('paca_runtime','public.protected_resources','SELECT') AND NOT has_table_privilege('paca_runtime','public.authz_permits','SELECT') AND NOT has_table_privilege('paca_runtime','public.authz_executions','SELECT') AND NOT has_table_privilege('paca_runtime','public.audit_events','SELECT') AND NOT has_table_privilege('paca_runtime','public.ai_applications_legacy','SELECT') AND NOT has_table_privilege('paca_runtime','public.ai_application_reviews_legacy','SELECT')" | grep -qx t
admin_psql "$RESTORE_DB" --tuples-only --no-align \
  -c "SELECT count(*)=3 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='public' AND c.relname IN ('ai_application_policies','ai_application_policy_versions','ai_application_policy_history') AND c.relrowsecurity AND c.relforcerowsecurity AND NOT has_table_privilege('paca_runtime',c.oid,'SELECT') AND NOT has_table_privilege('paca_runtime',c.oid,'INSERT') AND NOT has_table_privilege('paca_runtime',c.oid,'UPDATE') AND NOT has_table_privilege('paca_runtime',c.oid,'DELETE')" | grep -qx t
admin_psql "$RESTORE_DB" --tuples-only --no-align \
  -c "SELECT NOT has_function_privilege('paca_runtime','public.paca_lock_active_ai_application_policy(text,text,uuid)','EXECUTE') AND NOT has_function_privilege('paca_runtime','public.paca_create_ai_application_policy(text,text,text,uuid,uuid,uuid,text,jsonb,text)','EXECUTE')" | grep -qx t
# Prove that an external default dependency causes the quarantine transaction
# to abort without partially changing legacy ACLs or sequence ownership. This
# table is disposable test scaffolding; no legacy relation or row is modified.
admin_psql "$RESTORE_DB" <<'SQL'
CREATE TABLE public.paca_legacy_sequence_consumer_fixture (consumer_id BIGINT);
ALTER TABLE public.paca_legacy_sequence_consumer_fixture
  ALTER COLUMN consumer_id
  SET DEFAULT nextval('public.paca_upgrade_incidents_default_seq'::regclass);
SQL
if admin_psql "$RESTORE_DB" --file production_service/paca_service/runtime_grants.sql \
  > "$WORK_DIR/shared-sequence-rejection.txt" 2>&1; then
  echo "shared legacy sequence dependency was not rejected" >&2
  exit 1
fi
grep -q "legacy_sequence_shared_default_dependency_requires_review" \
  "$WORK_DIR/shared-sequence-rejection.txt"
admin_psql "$RESTORE_DB" --tuples-only --no-align \
  -c "SELECT has_table_privilege('paca_runtime','public.incidents','SELECT') AND has_sequence_privilege('paca_runtime','public.paca_upgrade_incidents_default_seq','USAGE') AND (SELECT pg_get_userbyid(relowner)='postgres' FROM pg_class WHERE oid='public.paca_upgrade_incidents_default_seq'::regclass)" | grep -qx t
admin_psql "$RESTORE_DB" -c "DROP TABLE public.paca_legacy_sequence_consumer_fixture;"

# With the synthetic external dependency removed, the same reviewed migration
# must complete and quarantine the owned and default-only legacy sequences.
admin_psql "$RESTORE_DB" --file production_service/paca_service/runtime_grants.sql

# Future SECURITY DEFINER functions created by the migration owner must not
# inherit PostgreSQL's default PUBLIC EXECUTE privilege.
admin_psql "$RESTORE_DB" <<'SQL'
CREATE OR REPLACE FUNCTION public.paca_default_privilege_probe()
RETURNS integer
LANGUAGE sql
SECURITY DEFINER
SET search_path = pg_catalog
AS $paca_probe$ SELECT 1 $paca_probe$;

CREATE OR REPLACE FUNCTION paca_private.paca_default_privilege_probe()
RETURNS integer
LANGUAGE sql
SECURITY DEFINER
SET search_path = pg_catalog
AS $paca_probe$ SELECT 1 $paca_probe$;

DO $paca_default_privilege_check$
BEGIN
    IF has_function_privilege(
        'paca_runtime',
        'public.paca_default_privilege_probe()',
        'EXECUTE'
    ) THEN
        RAISE EXCEPTION 'new_public_function_inherits_public_execute';
    END IF;
    IF has_function_privilege(
        'paca_runtime',
        'paca_private.paca_default_privilege_probe()',
        'EXECUTE'
    ) THEN
        RAISE EXCEPTION 'new_private_function_inherits_public_execute';
    END IF;
END
$paca_default_privilege_check$;

DROP FUNCTION public.paca_default_privilege_probe();
DROP FUNCTION paca_private.paca_default_privilege_probe();
SQL

# The table names and rows remain, but neither PUBLIC nor paca_runtime retain
# privileges. Owned and default-referenced sequences are also re-owned and revoked.
admin_psql "$RESTORE_DB" --tuples-only --no-align \
  -c "SELECT count(*)=3 FROM pg_class relation JOIN pg_namespace ns ON ns.oid=relation.relnamespace WHERE ns.nspname='public' AND relation.relname IN ('incidents','policy_assignments','policy_versions') AND relation.relkind IN ('r','p') AND NOT has_table_privilege('paca_runtime',relation.oid,'SELECT') AND NOT has_table_privilege('paca_runtime',relation.oid,'INSERT') AND NOT has_table_privilege('paca_runtime',relation.oid,'UPDATE') AND NOT has_table_privilege('paca_runtime',relation.oid,'DELETE') AND NOT has_table_privilege('paca_runtime',relation.oid,'TRUNCATE') AND NOT has_table_privilege('paca_runtime',relation.oid,'REFERENCES') AND NOT has_table_privilege('paca_runtime',relation.oid,'TRIGGER') AND NOT has_any_column_privilege('paca_runtime',relation.oid,'SELECT') AND NOT has_any_column_privilege('paca_runtime',relation.oid,'INSERT') AND NOT has_any_column_privilege('paca_runtime',relation.oid,'UPDATE') AND NOT has_any_column_privilege('paca_runtime',relation.oid,'REFERENCES')" | grep -qx t
admin_psql "$RESTORE_DB" --tuples-only --no-align \
  -c "SELECT count(*)=3 FROM pg_class sequence_relation JOIN pg_namespace sequence_ns ON sequence_ns.oid=sequence_relation.relnamespace JOIN pg_depend dependency ON dependency.classid='pg_class'::regclass AND dependency.objid=sequence_relation.oid AND dependency.refclassid='pg_class'::regclass AND dependency.deptype IN ('a','i') JOIN pg_class owning_relation ON owning_relation.oid=dependency.refobjid JOIN pg_namespace owning_ns ON owning_ns.oid=owning_relation.relnamespace WHERE sequence_relation.relkind='S' AND sequence_ns.nspname='public' AND owning_ns.nspname='public' AND owning_relation.relname IN ('incidents','policy_assignments','policy_versions') AND CASE WHEN sequence_relation.relkind='S' THEN (NOT has_sequence_privilege('paca_runtime',sequence_relation.oid,'USAGE') AND NOT has_sequence_privilege('paca_runtime',sequence_relation.oid,'SELECT') AND NOT has_sequence_privilege('paca_runtime',sequence_relation.oid,'UPDATE')) ELSE FALSE END AND pg_get_userbyid(sequence_relation.relowner)<>'paca_runtime'" | grep -qx t
admin_psql "$RESTORE_DB" --tuples-only --no-align \
  -c "SELECT count(*)=3 FROM pg_class sequence_relation JOIN pg_namespace sequence_ns ON sequence_ns.oid=sequence_relation.relnamespace JOIN pg_depend default_dependency ON default_dependency.refclassid='pg_class'::regclass AND default_dependency.refobjid=sequence_relation.oid JOIN pg_attrdef column_default ON default_dependency.classid='pg_attrdef'::regclass AND default_dependency.objid=column_default.oid JOIN pg_class owning_relation ON owning_relation.oid=column_default.adrelid JOIN pg_namespace owning_ns ON owning_ns.oid=owning_relation.relnamespace WHERE sequence_relation.relkind='S' AND sequence_ns.nspname='public' AND owning_ns.nspname='public' AND owning_relation.relname IN ('incidents','policy_assignments','policy_versions') AND NOT EXISTS (SELECT 1 FROM pg_depend ownership_dependency WHERE ownership_dependency.classid='pg_class'::regclass AND ownership_dependency.objid=sequence_relation.oid AND ownership_dependency.refclassid='pg_class'::regclass AND ownership_dependency.deptype IN ('a','i')) AND CASE WHEN sequence_relation.relkind='S' THEN (NOT has_sequence_privilege('paca_runtime',sequence_relation.oid,'USAGE') AND NOT has_sequence_privilege('paca_runtime',sequence_relation.oid,'SELECT') AND NOT has_sequence_privilege('paca_runtime',sequence_relation.oid,'UPDATE')) ELSE FALSE END AND pg_get_userbyid(sequence_relation.relowner)<>'paca_runtime'" | grep -qx t

# Quarantine must preserve the legacy operational relations and exact row counts.
admin_psql "$RESTORE_DB" --tuples-only --no-align \
  -c "SELECT count(*) = ${INCIDENTS_ROWS_BEFORE} FROM public.incidents" | grep -qx t
admin_psql "$RESTORE_DB" --tuples-only --no-align \
  -c "SELECT count(*) = ${POLICY_ASSIGNMENTS_ROWS_BEFORE} FROM public.policy_assignments" | grep -qx t
admin_psql "$RESTORE_DB" --tuples-only --no-align \
  -c "SELECT count(*) = ${POLICY_VERSIONS_ROWS_BEFORE} FROM public.policy_versions" | grep -qx t

# Verify the old state survived, its FK is still validated, ownership/ACLs were
# repaired, the signing key remains, the new registry is UUID-backed, and the
# mitigation/evidence tables, RLS policies, guards and least-privilege grants exist.
admin_psql "$RESTORE_DB" \
  --set=review_sequence_oid="$AI_APPLICATION_REVIEWS_SEQUENCE_OID_BEFORE" \
  --set=review_sequence_last_value="$AI_APPLICATION_REVIEWS_SEQUENCE_LAST_VALUE_BEFORE" \
  --set=review_sequence_is_called="$AI_APPLICATION_REVIEWS_SEQUENCE_IS_CALLED_BEFORE" \
  --tuples-only --no-align <<'SQL'
SELECT
  (SELECT oid = :'review_sequence_oid'::oid
   FROM pg_class WHERE oid='public.ai_application_reviews_legacy_review_id_seq'::regclass),
  (SELECT last_value = :'review_sequence_last_value'::bigint
   AND is_called = :'review_sequence_is_called'::boolean
   FROM public.ai_application_reviews_legacy_review_id_seq);
SQL
admin_psql "$RESTORE_DB" --set=context_key_id="$PACA_TENANT_CONTEXT_KEY_ID" \
  --set=context_key="$PACA_TENANT_CONTEXT_HMAC_KEY" \
  --set=review_sequence_oid="$AI_APPLICATION_REVIEWS_SEQUENCE_OID_BEFORE" \
  --set=review_sequence_last_value="$AI_APPLICATION_REVIEWS_SEQUENCE_LAST_VALUE_BEFORE" \
  --set=review_sequence_is_called="$AI_APPLICATION_REVIEWS_SEQUENCE_IS_CALLED_BEFORE" \
  --tuples-only --no-align <<'SQL' | grep -qx t
SELECT
 (SELECT count(*)=1 FROM protected_resources WHERE tenant_id='upgrade-tenant-ci' AND resource_id='upgrade-file-ci')
 AND (SELECT count(*)=1 FROM authz_permits WHERE permit_id='00000000-0000-4000-8000-000000000010' AND status='succeeded')
 AND (SELECT count(*)=1 FROM authz_executions WHERE execution_id='00000000-0000-4000-8000-000000000020' AND status='succeeded' AND result_json='{"preserved":true}'::jsonb)
 AND (SELECT count(*)=1 FROM audit_events WHERE request_id='backup-restore-marker-ci' AND event_type='backup_restore_upgrade_marker')
 AND (SELECT count(*)=1 FROM paca_private.tenant_context_keys
      WHERE key_id=:'context_key_id' AND enabled
        AND encode(key_material,'hex')=lower(:'context_key'))
 AND (SELECT count(*)=1 FROM ai_applications_legacy WHERE tenant_id='legacy-tenant-ci' AND application_id='legacy-app:not-a-uuid')
 AND (SELECT count(*)=1 FROM ai_application_reviews_legacy WHERE tenant_id='legacy-tenant-ci' AND application_id='legacy-app:not-a-uuid' AND reviewer_id='legacy-reviewer-ci')
 AND (SELECT count(*)=1 FROM pg_class WHERE oid='public.ai_application_reviews_legacy_review_id_seq'::regclass AND relkind='S')
 AND (SELECT count(*)=1 FROM pg_class WHERE oid='public.ai_application_reviews_review_id_seq'::regclass AND relkind='S')
 AND (SELECT oid = :'review_sequence_oid'::oid
      FROM pg_class WHERE oid='public.ai_application_reviews_legacy_review_id_seq'::regclass)
 AND (SELECT last_value = :'review_sequence_last_value'::bigint
      AND is_called = :'review_sequence_is_called'::boolean
      FROM public.ai_application_reviews_legacy_review_id_seq)
 AND (SELECT count(*)=1 FROM pg_depend default_dependency
      JOIN pg_attrdef column_default ON default_dependency.classid='pg_attrdef'::regclass AND default_dependency.objid=column_default.oid
      WHERE default_dependency.refclassid='pg_class'::regclass
        AND default_dependency.refobjid='public.ai_application_reviews_legacy_review_id_seq'::regclass
        AND column_default.adrelid='public.ai_application_reviews_legacy'::regclass)
 AND (SELECT count(*)=1 FROM pg_depend default_dependency
      JOIN pg_attrdef column_default ON default_dependency.classid='pg_attrdef'::regclass AND default_dependency.objid=column_default.oid
      WHERE default_dependency.refclassid='pg_class'::regclass
        AND default_dependency.refobjid='public.ai_application_reviews_review_id_seq'::regclass
        AND column_default.adrelid='public.ai_application_reviews'::regclass)
 AND (SELECT pg_get_userbyid(relowner)<>'paca_runtime'
      AND NOT has_sequence_privilege('paca_runtime','public.ai_application_reviews_legacy_review_id_seq','USAGE')
      AND NOT has_sequence_privilege('paca_runtime','public.ai_application_reviews_legacy_review_id_seq','SELECT')
      AND NOT has_sequence_privilege('paca_runtime','public.ai_application_reviews_legacy_review_id_seq','UPDATE')
      FROM pg_class WHERE oid='public.ai_application_reviews_legacy_review_id_seq'::regclass)
 AND (SELECT count(*)=1 FROM pg_constraint WHERE conrelid='public.ai_application_reviews_legacy'::regclass AND confrelid='public.ai_applications_legacy'::regclass AND contype='f' AND convalidated)
 AND (SELECT relrowsecurity AND relforcerowsecurity FROM pg_class WHERE oid='public.ai_applications_legacy'::regclass)
 AND (SELECT relrowsecurity AND relforcerowsecurity FROM pg_class WHERE oid='public.ai_application_reviews_legacy'::regclass)
 AND (SELECT count(*)=1 FROM pg_policies WHERE schemaname='public' AND tablename='ai_applications_legacy' AND policyname='ai_applications_tenant_isolation')
 AND (SELECT count(*)=1 FROM pg_policies WHERE schemaname='public' AND tablename='ai_application_reviews_legacy' AND policyname='ai_application_reviews_tenant_isolation')
 AND (SELECT count(*)=0 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace JOIN pg_roles r ON r.oid=c.relowner
      WHERE n.nspname='public' AND c.relname IN ('ai_applications_legacy','ai_application_reviews_legacy') AND r.rolname='paca_runtime')
 AND (SELECT pg_get_userbyid(nspowner)<>'paca_runtime' FROM pg_namespace WHERE nspname='public')
 AND (SELECT pg_get_userbyid(nspowner)<>'paca_runtime' FROM pg_namespace WHERE nspname='paca_private')
 AND (SELECT count(*)=0 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace JOIN pg_roles r ON r.oid=c.relowner
      WHERE n.nspname='public' AND c.relname IN ('protected_resources','authz_permits','authz_executions','audit_events','audit_events_event_id_seq') AND r.rolname='paca_runtime')
 AND (SELECT count(*)=3 FROM pg_class relation JOIN pg_namespace ns ON ns.oid=relation.relnamespace WHERE ns.nspname='public' AND relation.relname IN ('incidents','policy_assignments','policy_versions') AND relation.relkind IN ('r','p'))
 AND (SELECT NOT has_schema_privilege('paca_runtime','paca_private','USAGE'))
 AND (SELECT NOT has_table_privilege('paca_runtime','public.ai_applications_legacy','SELECT')
      AND NOT has_table_privilege('paca_runtime','public.ai_applications_legacy','INSERT')
      AND NOT has_table_privilege('paca_runtime','public.ai_applications_legacy','UPDATE')
      AND NOT has_table_privilege('paca_runtime','public.ai_applications_legacy','DELETE')
      AND NOT has_table_privilege('paca_runtime','public.ai_applications_legacy','TRUNCATE')
      AND NOT has_table_privilege('paca_runtime','public.ai_applications_legacy','REFERENCES')
      AND NOT has_table_privilege('paca_runtime','public.ai_applications_legacy','TRIGGER')
      AND NOT has_table_privilege('paca_runtime','public.ai_application_reviews_legacy','SELECT')
      AND NOT has_table_privilege('paca_runtime','public.ai_application_reviews_legacy','INSERT')
      AND NOT has_table_privilege('paca_runtime','public.ai_application_reviews_legacy','UPDATE')
      AND NOT has_table_privilege('paca_runtime','public.ai_application_reviews_legacy','DELETE')
      AND NOT has_table_privilege('paca_runtime','public.ai_application_reviews_legacy','TRUNCATE')
      AND NOT has_table_privilege('paca_runtime','public.ai_application_reviews_legacy','REFERENCES')
      AND NOT has_table_privilege('paca_runtime','public.ai_application_reviews_legacy','TRIGGER'))
 AND (SELECT data_type='uuid' FROM information_schema.columns WHERE table_schema='public' AND table_name='ai_applications' AND column_name='application_id')
 AND (SELECT NOT has_table_privilege('paca_runtime','public.ai_applications','INSERT')
      AND NOT has_table_privilege('paca_runtime','public.ai_applications','UPDATE')
      AND NOT has_table_privilege('paca_runtime','public.ai_application_reviews','INSERT')
      AND NOT has_table_privilege('paca_runtime','public.ai_application_reviews','UPDATE'))
 AND (SELECT has_function_privilege('paca_runtime','public.paca_register_ai_application(text,text,uuid,text,text,text,text,text,text,text,text,jsonb)','EXECUTE')
      AND has_function_privilege('paca_runtime','public.paca_review_ai_application(text,text,uuid,text,text,jsonb)','EXECUTE')
      AND has_function_privilege('paca_runtime','public.paca_lock_ai_application_for_execution(text,uuid)','EXECUTE'))
 AND (SELECT count(*)=3 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
      WHERE n.nspname='public' AND c.relname IN ('ai_application_policies','ai_application_policy_versions','ai_application_policy_history')
        AND c.relrowsecurity AND c.relforcerowsecurity
        AND NOT has_table_privilege('paca_runtime',c.oid,'INSERT')
        AND NOT has_table_privilege('paca_runtime',c.oid,'UPDATE')
        AND NOT has_table_privilege('paca_runtime',c.oid,'DELETE'))
 AND (SELECT has_table_privilege('paca_runtime','public.ai_application_policies','SELECT')
      AND has_table_privilege('paca_runtime','public.ai_application_policy_versions','SELECT')
      AND has_table_privilege('paca_runtime','public.ai_application_policy_history','SELECT')
      AND NOT has_sequence_privilege('paca_runtime','public.ai_application_policy_history_history_id_seq','USAGE')
      AND has_function_privilege('paca_runtime','public.paca_lock_active_ai_application_policy(text,text,uuid)','EXECUTE')
      AND has_function_privilege('paca_runtime','public.paca_create_ai_application_policy(text,text,text,uuid,uuid,uuid,text,jsonb,text)','EXECUTE')
      AND NOT has_function_privilege('paca_runtime','public.paca_reject_ai_application_policy_history_mutation()','EXECUTE'))

 AND (SELECT count(*)=4
      FROM pg_class c
      JOIN pg_namespace n ON n.oid=c.relnamespace
      WHERE n.nspname='public'
        AND c.relname IN (
          'ai_risk_mitigations',
          'ai_risk_mitigation_history',
          'ai_risk_mitigation_evidence',
          'ai_risk_mitigation_evidence_history'
        )
        AND c.relrowsecurity AND c.relforcerowsecurity
        AND pg_get_userbyid(c.relowner)<>'paca_runtime'
        AND has_table_privilege('paca_runtime',c.oid,'SELECT')
        AND NOT has_table_privilege('paca_runtime',c.oid,'INSERT')
        AND NOT has_table_privilege('paca_runtime',c.oid,'UPDATE')
        AND NOT has_table_privilege('paca_runtime',c.oid,'DELETE')
        AND NOT has_table_privilege('paca_runtime',c.oid,'TRUNCATE')
        AND NOT has_table_privilege('paca_runtime',c.oid,'REFERENCES')
        AND NOT has_table_privilege('paca_runtime',c.oid,'TRIGGER'))
 AND (SELECT count(*)=4
      FROM pg_policies
      WHERE schemaname='public'
        AND policyname IN (
          'ai_risk_mitigations_tenant_isolation',
          'ai_risk_mitigation_history_tenant_isolation',
          'ai_risk_mitigation_evidence_tenant_isolation',
          'ai_risk_mitigation_evidence_history_tenant_isolation'
        ))
 AND (SELECT count(*)=4
      FROM pg_trigger t
      JOIN pg_class c ON c.oid=t.tgrelid
      JOIN pg_namespace n ON n.oid=c.relnamespace
      WHERE n.nspname='public'
        AND NOT t.tgisinternal
        AND t.tgname IN (
          'ai_risk_mitigation_history_no_mutation',
          'ai_risk_mitigation_evidence_history_no_mutation',
          'ai_risk_mitigation_evidence_guard',
          'ai_risk_close_requires_mitigations_resolved'
        ))
 AND (SELECT NOT has_sequence_privilege('paca_runtime','public.ai_risk_mitigation_history_history_id_seq','USAGE')
      AND NOT has_sequence_privilege('paca_runtime','public.ai_risk_mitigation_history_history_id_seq','SELECT')
      AND NOT has_sequence_privilege('paca_runtime','public.ai_risk_mitigation_history_history_id_seq','UPDATE')
      AND NOT has_sequence_privilege('paca_runtime','public.ai_risk_mitigation_evidence_history_history_id_seq','USAGE')
      AND NOT has_sequence_privilege('paca_runtime','public.ai_risk_mitigation_evidence_history_history_id_seq','SELECT')
      AND NOT has_sequence_privilege('paca_runtime','public.ai_risk_mitigation_evidence_history_history_id_seq','UPDATE'))
 AND (SELECT
      has_function_privilege('paca_runtime','public.paca_create_ai_risk_mitigation(text,text,text,uuid,uuid,text,text,text,timestamp with time zone)','EXECUTE')
      AND has_function_privilege('paca_runtime','public.paca_update_ai_risk_mitigation(text,text,text,uuid,uuid,integer,text,text,text,timestamp with time zone,text,text)','EXECUTE')
      AND has_function_privilege('paca_runtime','public.paca_submit_ai_risk_mitigation_evidence(text,text,text,uuid,uuid,uuid,text,text,text,text)','EXECUTE')
      AND has_function_privilege('paca_runtime','public.paca_verify_ai_risk_mitigation_evidence(text,text,text,uuid,uuid,uuid,integer,text,text)','EXECUTE')
      AND NOT has_function_privilege('paca_runtime','public.paca_reject_ai_risk_mitigation_history_mutation()','EXECUTE')
      AND NOT has_function_privilege('paca_runtime','public.paca_reject_ai_risk_mitigation_evidence_history_mutation()','EXECUTE')
      AND NOT has_function_privilege('paca_runtime','public.paca_guard_ai_risk_mitigation_evidence()','EXECUTE')
      AND NOT has_function_privilege('paca_runtime','public.paca_guard_ai_risk_close()','EXECUTE'))
 AND (SELECT count(*)=0
      FROM pg_proc p
      JOIN pg_namespace n ON n.oid=p.pronamespace
      JOIN pg_roles r ON r.oid=p.proowner
      WHERE n.nspname='public'
        AND p.proname IN (
          'paca_reject_ai_risk_mitigation_history_mutation',
          'paca_reject_ai_risk_mitigation_evidence_history_mutation',
          'paca_guard_ai_risk_mitigation_evidence',
          'paca_guard_ai_risk_close',
          'paca_create_ai_risk_mitigation',
          'paca_update_ai_risk_mitigation',
          'paca_submit_ai_risk_mitigation_evidence',
          'paca_verify_ai_risk_mitigation_evidence'
        )
        AND r.rolname='paca_runtime')
 AND (SELECT count(*)=1
      FROM pg_class c
      JOIN pg_namespace n ON n.oid=c.relnamespace
      WHERE n.nspname='public' AND c.relname='ai_policy_scope_assignments'
        AND c.relrowsecurity AND c.relforcerowsecurity
        AND pg_get_userbyid(c.relowner)<>'paca_runtime'
        AND has_table_privilege('paca_runtime',c.oid,'SELECT')
        AND NOT has_table_privilege('paca_runtime',c.oid,'INSERT')
        AND NOT has_table_privilege('paca_runtime',c.oid,'UPDATE')
        AND NOT has_table_privilege('paca_runtime',c.oid,'DELETE')
        AND NOT has_table_privilege('paca_runtime',c.oid,'TRUNCATE')
        AND NOT has_table_privilege('paca_runtime',c.oid,'REFERENCES')
        AND NOT has_table_privilege('paca_runtime',c.oid,'TRIGGER'))
 AND (SELECT count(*)=1 FROM pg_policies
      WHERE schemaname='public' AND tablename='ai_policy_scope_assignments'
        AND policyname='ai_policy_scope_assignments_tenant_isolation')
 AND (SELECT has_function_privilege('paca_runtime',
      'public.paca_set_ai_policy_scope_assignment(text,text,text,uuid,text,text,uuid)','EXECUTE')
      AND has_function_privilege('paca_runtime',
      'public.paca_remove_ai_policy_scope_assignment(text,text,text,text,text)','EXECUTE'))
 AND (SELECT NOT has_function_privilege('paca_runtime',
      'public.paca_reject_ai_application_policy_version_mutation()','EXECUTE')
      AND NOT has_function_privilege('paca_runtime',
      'public.paca_reject_ai_application_policy_history_mutation()','EXECUTE')
      AND NOT has_function_privilege('paca_runtime',
      'public.paca_reject_ai_risk_history_mutation()','EXECUTE'))
 AND (SELECT count(*)=3
      FROM pg_class c
      JOIN pg_namespace n ON n.oid=c.relnamespace
      WHERE n.nspname='public'
        AND c.relname IN (
          'ai_tenant_directory_members',
          'ai_tenant_directory_settings',
          'ai_tenant_directory_history'
        )
        AND c.relrowsecurity AND c.relforcerowsecurity
        AND pg_get_userbyid(c.relowner)<>'paca_runtime'
        AND has_table_privilege('paca_runtime',c.oid,'SELECT')
        AND NOT has_table_privilege('paca_runtime',c.oid,'INSERT')
        AND NOT has_table_privilege('paca_runtime',c.oid,'UPDATE')
        AND NOT has_table_privilege('paca_runtime',c.oid,'DELETE')
        AND NOT has_table_privilege('paca_runtime',c.oid,'TRUNCATE')
        AND NOT has_table_privilege('paca_runtime',c.oid,'REFERENCES')
        AND NOT has_table_privilege('paca_runtime',c.oid,'TRIGGER'))
 AND (SELECT count(*)=3 FROM pg_policies
      WHERE schemaname='public'
        AND policyname IN (
          'ai_tenant_directory_members_tenant_isolation',
          'ai_tenant_directory_settings_tenant_isolation',
          'ai_tenant_directory_history_tenant_isolation'
        ))
 AND (SELECT has_function_privilege('paca_runtime',
      'public.paca_upsert_ai_tenant_directory_member(text,text,text,text,text,text,text)','EXECUTE')
      AND has_function_privilege('paca_runtime',
      'public.paca_set_ai_tenant_directory_enforcement(text,text,text,boolean)','EXECUTE')
      AND NOT has_function_privilege('paca_runtime',
      'public.paca_require_active_directory_member()','EXECUTE')
      AND NOT has_function_privilege('paca_runtime',
      'public.paca_reject_ai_tenant_directory_history_mutation()','EXECUTE'))
 AND (SELECT count(*)=1
      FROM pg_class c
      JOIN pg_namespace n ON n.oid=c.relnamespace
      WHERE n.nspname='public' AND c.relname='ai_risk_mitigation_evidence_blobs'
        AND c.relrowsecurity AND c.relforcerowsecurity
        AND pg_get_userbyid(c.relowner)<>'paca_runtime'
        AND has_table_privilege('paca_runtime',c.oid,'SELECT')
        AND NOT has_table_privilege('paca_runtime',c.oid,'INSERT')
        AND NOT has_table_privilege('paca_runtime',c.oid,'UPDATE')
        AND NOT has_table_privilege('paca_runtime',c.oid,'DELETE')
        AND NOT has_table_privilege('paca_runtime',c.oid,'TRUNCATE')
        AND NOT has_table_privilege('paca_runtime',c.oid,'REFERENCES')
        AND NOT has_table_privilege('paca_runtime',c.oid,'TRIGGER'))
 AND (SELECT count(*)=1 FROM pg_policies
      WHERE schemaname='public' AND tablename='ai_risk_mitigation_evidence_blobs'
        AND policyname='ai_risk_mitigation_evidence_blobs_tenant_isolation')
 AND (SELECT has_function_privilege('paca_runtime',
      'public.paca_store_ai_risk_mitigation_evidence_blob(text,text,text,uuid,uuid,uuid,text,text,integer,text,bytea,bytea)','EXECUTE')
      AND NOT has_function_privilege('paca_runtime',
      'public.paca_reject_ai_risk_mitigation_evidence_blob_mutation()','EXECUTE'))
 AND (SELECT NOT has_table_privilege('paca_runtime','public.authz_permits','UPDATE')
      AND NOT has_table_privilege('paca_runtime','public.authz_executions','UPDATE')
      AND NOT has_any_column_privilege('paca_runtime','public.authz_permits','UPDATE')
      AND NOT has_any_column_privilege('paca_runtime','public.authz_executions','UPDATE')
      AND has_function_privilege('paca_runtime',
          'public.paca_transition_authz_permit(uuid,text,text,text)','EXECUTE')
      AND has_function_privilege('paca_runtime',
          'public.paca_finish_authz_execution(uuid,text,text,text,jsonb,text,text)','EXECUTE')
      AND has_function_privilege('paca_runtime',
          'public.paca_lock_authz_permit_for_execution(uuid,text,text)','EXECUTE')
      AND NOT has_function_privilege('paca_runtime',
          'public.paca_guard_authz_permit_state()','EXECUTE')
      AND NOT has_function_privilege('paca_runtime',
          'public.paca_guard_authz_execution_state()','EXECUTE'))
 AND (SELECT count(*)=2
      FROM pg_trigger
      WHERE NOT tgisinternal
        AND ((tgrelid='public.authz_permits'::regclass AND tgname='authz_permits_state_guard')
          OR (tgrelid='public.authz_executions'::regclass AND tgname='authz_executions_state_guard')));
SQL

# The renamed legacy sequence must remain usable and continue from its preserved
# counter. The fixture inserted one review row through its legacy DEFAULT before
# backup, so the next value must be exactly the previous counter plus one.
[[ "$AI_APPLICATION_REVIEWS_SEQUENCE_IS_CALLED_BEFORE" == "t" ]]
LEGACY_REVIEW_SEQUENCE_NEXT="$(admin_psql "$RESTORE_DB" --tuples-only --no-align \
  -c "SELECT nextval('public.ai_application_reviews_legacy_review_id_seq'::regclass)")"
[[ "$LEGACY_REVIEW_SEQUENCE_NEXT" =~ ^[0-9]+$ ]]
echo "Legacy review sequence after migration: next=$LEGACY_REVIEW_SEQUENCE_NEXT expected=$((AI_APPLICATION_REVIEWS_SEQUENCE_LAST_VALUE_BEFORE + 1))"
[[ "$LEGACY_REVIEW_SEQUENCE_NEXT" -eq $((AI_APPLICATION_REVIEWS_SEQUENCE_LAST_VALUE_BEFORE + 1)) ]]

# Legacy risk data, history FK, tenant RLS and every legacy index must survive
# the schema transition. The new active register must have its current UUID shape.
admin_psql "$RESTORE_DB" --tuples-only --no-align \
  -c "SELECT count(*)=1 FROM public.ai_risks_legacy WHERE tenant_id='legacy-tenant-ci' AND application_id='legacy-app:not-a-uuid' AND owner_id='legacy-risk-owner'" | grep -qx t
admin_psql "$RESTORE_DB" --tuples-only --no-align \
  -c "SELECT count(*)=1 FROM public.ai_risk_history_legacy WHERE history_id=$HISTORY_ID_SQL_LITERAL AND reviewer_id='legacy-risk-reviewer'" | grep -qx t
admin_psql "$RESTORE_DB" --tuples-only --no-align \
  -c "SELECT count(*)=1 FROM pg_constraint WHERE conrelid='public.ai_risk_history_legacy'::regclass AND confrelid='public.ai_risks_legacy'::regclass AND contype='f' AND convalidated" | grep -qx t
admin_psql "$RESTORE_DB" --tuples-only --no-align \
  -c "SELECT count(*)=1 FROM pg_constraint WHERE conrelid='public.ai_risks_legacy'::regclass AND confrelid='public.ai_applications_legacy'::regclass AND contype='f' AND convalidated" | grep -qx t
admin_psql "$RESTORE_DB" --tuples-only --no-align \
  -c "SELECT count(*)=1 FROM pg_constraint WHERE conrelid='public.ai_risks'::regclass AND confrelid='public.ai_applications'::regclass AND contype='f' AND convalidated" | grep -qx t
admin_psql "$RESTORE_DB" --tuples-only --no-align \
  -c "SELECT c.relrowsecurity AND c.relforcerowsecurity FROM pg_class c WHERE c.oid='public.ai_risk_history_legacy'::regclass" | grep -qx t
admin_psql "$RESTORE_DB" --tuples-only --no-align \
  -c "SELECT count(*)=1 FROM pg_policies WHERE schemaname='public' AND tablename='ai_risk_history_legacy' AND policyname='ai_risk_history_tenant_legacy_isolation'" | grep -qx t
admin_psql "$RESTORE_DB" --tuples-only --no-align \
  -c "SELECT data_type='uuid' FROM information_schema.columns WHERE table_schema='public' AND table_name='ai_risks' AND column_name='application_id'" | grep -qx t
admin_psql "$RESTORE_DB" --tuples-only --no-align \
  -c "SELECT to_regclass('public.ai_risks_pkey') IS NOT NULL AND to_regclass('public.ai_risk_history_pkey') IS NOT NULL AND (SELECT count(*)=4 FROM pg_class WHERE relname LIKE 'paca_legacy_ai_risks_%' OR relname LIKE 'paca_legacy_ai_risk_history_%')" | grep -qx t
admin_psql "$RESTORE_DB" --tuples-only --no-align \
  -c "SELECT NOT has_table_privilege('paca_runtime','public.ai_risks_legacy','SELECT') AND NOT has_table_privilege('paca_runtime','public.ai_risk_history_legacy','SELECT') AND NOT has_any_column_privilege('paca_runtime','public.ai_risks_legacy','SELECT') AND NOT has_any_column_privilege('paca_runtime','public.ai_risk_history_legacy','SELECT') AND (SELECT pg_get_userbyid(relowner)<>'paca_runtime' FROM pg_class WHERE oid='public.ai_risks_legacy'::regclass) AND (SELECT pg_get_userbyid(relowner)<>'paca_runtime' FROM pg_class WHERE oid='public.ai_risk_history_legacy'::regclass)" | grep -qx t


# Execute the exact SQL postflight statements shipped by the migration helper
# against this restored PostgreSQL database. SET SESSION AUTHORIZATION exercises
# the runtime view of the checks without requiring a second test credential.
python3 - "$WORK_DIR" "$INCIDENTS_ROWS_BEFORE" "$POLICY_ASSIGNMENTS_ROWS_BEFORE" "$POLICY_VERSIONS_ROWS_BEFORE" "$AI_APPLICATIONS_ROWS_BEFORE" "$AI_APPLICATION_REVIEWS_ROWS_BEFORE" "$AI_RISKS_ROWS_BEFORE" "$AI_RISK_HISTORY_ROWS_BEFORE" <<'PY'
import importlib.util
import pathlib
import sys

script = pathlib.Path("production_service/scripts/railway_prototype_migrate.py")
spec = importlib.util.spec_from_file_location("paca_migration_postflight_test", script)
assert spec is not None and spec.loader is not None
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
work_dir = pathlib.Path(sys.argv[1])
expected = {
    "incidents": int(sys.argv[2]),
    "policy_assignments": int(sys.argv[3]),
    "policy_versions": int(sys.argv[4]),
    "ai_applications_legacy": int(sys.argv[5]),
    "ai_application_reviews_legacy": int(sys.argv[6]),
    "ai_risks_legacy": int(sys.argv[7]),
    "ai_risk_history_legacy": int(sys.argv[8]),
}
(work_dir / "admin-postflight.sql").write_text(
    module._postflight_sql(expected), encoding="utf-8"
)
(work_dir / "runtime-postflight.sql").write_text(
    "SET SESSION AUTHORIZATION paca_runtime;\n" + module.RUNTIME_POSTFLIGHT_SQL,
    encoding="utf-8",
)
PY
admin_psql "$RESTORE_DB" --quiet --tuples-only --no-align \
  --file "$WORK_DIR/admin-postflight.sql" > "$WORK_DIR/admin-postflight.json"
admin_psql "$RESTORE_DB" --quiet --tuples-only --no-align \
  --file "$WORK_DIR/runtime-postflight.sql" > "$WORK_DIR/runtime-postflight.json"
python3 - "$WORK_DIR" "$INCIDENTS_ROWS_BEFORE" "$POLICY_ASSIGNMENTS_ROWS_BEFORE" "$POLICY_VERSIONS_ROWS_BEFORE" "$AI_APPLICATIONS_ROWS_BEFORE" "$AI_APPLICATION_REVIEWS_ROWS_BEFORE" "$AI_RISKS_ROWS_BEFORE" "$AI_RISK_HISTORY_ROWS_BEFORE" <<'PY'
import json
import pathlib
import sys

work_dir = pathlib.Path(sys.argv[1])
expected = {
    "incidents": int(sys.argv[2]),
    "policy_assignments": int(sys.argv[3]),
    "policy_versions": int(sys.argv[4]),
    "ai_applications_legacy": int(sys.argv[5]),
    "ai_application_reviews_legacy": int(sys.argv[6]),
    "ai_risks_legacy": int(sys.argv[7]),
    "ai_risk_history_legacy": int(sys.argv[8]),
}
admin = json.loads((work_dir / "admin-postflight.json").read_text(encoding="utf-8"))
runtime = json.loads((work_dir / "runtime-postflight.json").read_text(encoding="utf-8"))
assert admin["legacy_row_counts"] == expected
assert admin["risk_registry_schema_valid"] is True
assert admin["legacy_operational_relations_missing"] == []
assert admin["legacy_registry_relations_present"] == [
    "ai_application_reviews_legacy",
    "ai_applications_legacy",
    "ai_risk_history_legacy",
    "ai_risks_legacy",
]
assert admin["legacy_runtime_table_privileges"] == []
assert admin["legacy_runtime_column_privileges"] == []
assert admin["legacy_relations_owned_by_runtime"] == []
assert admin["legacy_runtime_sequence_privileges"] == []
assert admin["legacy_sequences_owned_by_runtime"] == []
assert admin["hmac_key_store"]["configured_key_exists"] is True
assert admin["hmac_key_store"]["configured_key_only_enabled"] is True
assert runtime["current_user"] == "paca_runtime"
assert runtime["session_user"] == "paca_runtime"
assert runtime["legacy_runtime_table_privileges"] == []
assert runtime["legacy_runtime_column_privileges"] == []
assert runtime["legacy_relations_owned_by_runtime"] == []
assert runtime["legacy_runtime_sequence_privileges"] == []
assert runtime["legacy_sequences_owned_by_runtime"] == []
assert runtime["role_least_privilege"] is True
PY

echo "PASS: synthetic pre-upgrade PACA++ database backup restored and migrated with seeded data, legacy registry history/FK, and signing key preserved."
