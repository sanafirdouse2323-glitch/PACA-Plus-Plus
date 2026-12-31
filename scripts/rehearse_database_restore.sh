#!/usr/bin/env bash
# Disposable offline cluster only. Both arguments are checkout directories.
set -Eeuo pipefail
test "$#" = 2
base=$1/production_service/paca_service
candidate=$2/production_service/paca_service
image=postgres:18.7-alpine3.25@sha256:4eb13de708a64eaf62abcffd1e3a79a3da2b997c19e3ed4bbb418b928f925733
tmp=$(mktemp -d)
db=
trap 'if [[ -n "$db" ]]; then docker stop -t 15 "$db" >/dev/null || true; docker rm -f "$db" >/dev/null; fi; chmod -t "$tmp/socket" 2>/dev/null || true; rm -rf "$tmp"' EXIT
# Share only a private temporary Unix socket directory with the local test runner.
# The parent mktemp directory is accessible only to this CI user.
mkdir "$tmp/socket"
chmod 1777 "$tmp/socket"
db=$(docker run -d --network none -v "$tmp/socket:/var/run/postgresql" -e POSTGRES_HOST_AUTH_METHOD=trust "$image")
sql() { docker exec -i "$db" psql -X -qAt -U postgres -d "$1" -v ON_ERROR_STOP=1 "${@:2}"; }
for i in {1..60}; do
  if docker exec "$db" sh -c 'test "$(cat /proc/1/comm)" = postgres && pg_isready -q -U postgres'; then break; fi
  sleep 1
done
sql postgres <<'SQL'
CREATE ROLE paca_runtime LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS NOREPLICATION;
CREATE DATABASE rehearsal;
CREATE DATABASE recovered;
SQL
apply_bundle() {
  local part
  for part in schema security_monitoring incident_management enterprise_policy policy_inheritance risk_mitigation tenant_directory evidence_vault runtime_grants; do
    sql rehearsal < "$1/$part.sql" > /dev/null
  done
}
dump_schema() {
  docker exec "$db" pg_dump -U postgres --schema-only "$1" | sed -E '/^\\(un)?restrict /d'
}
check_rows() {
  test "$(sql "$1" -c "SELECT string_agg(tenant_id||'/'||owner_id, ',' ORDER BY tenant_id) FROM public.protected_resources WHERE resource_id='same-id'")" = 'alpha/owner-a,beta/owner-b'
  test "$(sql "$1" -c "SET ROLE paca_runtime; SELECT count(*) FROM public.protected_resources")" = 0
  test "$(sql "$1" -c "SELECT relrowsecurity AND relforcerowsecurity FROM pg_class WHERE oid='public.protected_resources'::regclass")" = t
}
dump_data() {
  docker exec "$db" pg_dump -U postgres --data-only "$1" | sed -E '/^\\(un)?restrict /d'
}
apply_bundle "$base"
sql rehearsal <<'SQL'
INSERT INTO public.protected_resources (tenant_id, resource_id, owner_id, kind, status) VALUES
  ('alpha','same-id','owner-a','document','active'), ('beta','same-id','owner-b','document','active');
SQL
check_rows rehearsal
dump_data rehearsal > "$tmp/data-before"
dump_schema rehearsal > "$tmp/before"
docker exec "$db" pg_dump -U postgres -Fc rehearsal > "$tmp/before.dump"
for pass in 1 2; do
  apply_bundle "$candidate"
  check_rows rehearsal
  test "$(sql rehearsal -c "SELECT count(*) FROM pg_tables WHERE schemaname='paca_private' AND tablename IN ('monitor_receipts','subject_token_cutoffs','dpop_replay_receipts') AND NOT has_table_privilege('paca_runtime',format('%I.%I',schemaname,tablename),'SELECT,INSERT,UPDATE,DELETE,TRUNCATE')")" = 3
  test "$(sql rehearsal -c "SELECT count(*) FROM pg_proc WHERE pronamespace='public'::regnamespace AND proname IN ('paca_monitor_receipt','paca_record_monitor_success','paca_consume_dpop_proof','paca_token_is_active') AND has_function_privilege('paca_runtime',oid,'EXECUTE')")" = 4
  echo "Candidate SQL pass $pass verified including runtime restrictions"
done
# Restore into a fresh database after successful migration. Do not edit the upgraded one.
docker exec -i "$db" pg_restore -U postgres --exit-on-error --single-transaction -d recovered < "$tmp/before.dump"
check_rows recovered
dump_schema recovered > "$tmp/after"
cmp "$tmp/before" "$tmp/after"
dump_data recovered > "$tmp/data-after"
cmp "$tmp/data-before" "$tmp/data-after"
echo "PASS: full synthetic data dump matches restored baseline"
test "$(sql recovered -c "SELECT to_regclass('paca_private.monitor_receipts') IS NULL AND to_regclass('paca_private.dpop_replay_receipts') IS NULL AND to_regclass('paca_private.subject_token_cutoffs') IS NULL")" = t
echo "Pre-upgrade schema, ownership, grants, RLS and synthetic tenant rows restored"

# Run signed-context tests on the upgraded copy, never the restored baseline.
export PACA_TENANT_CONTEXT_HMAC_KEY=$(python -c 'import secrets;print(secrets.token_hex(32))')
export PACA_TENANT_CONTEXT_KEY_ID=v1
sql rehearsal <<SQL
INSERT INTO paca_private.tenant_context_keys(key_id,key_material,enabled)
VALUES ('v1',decode('$PACA_TENANT_CONTEXT_HMAC_KEY','hex'),true);
SQL
export PACA_REHEARSAL_SOCKET="$tmp/socket"
export PACA_TEST_DATABASE_URL="postgresql://paca_runtime@/rehearsal?host=$tmp/socket"
export PACA_TEST_ADMIN_DATABASE_URL="postgresql://postgres@/rehearsal?host=$tmp/socket"
export PYTHONPATH="$PWD/$2/production_service:$PWD/$2/production_service/tests"
tests="$2/production_service/tests"
python -m pytest -q "$tests/test_postgres_store.py" -k 'rls_prevents_cross_tenant or compromised_runtime_credential or resource_lock_function_rejects or registry_rls_prevents or signed_tenant_context_cannot_be_replayed'
python -m pytest -q "$tests/test_postgres_store.py" -k 'suspension_and_revocation or active_execution_serializes or signed_permit_lock or shared_proof_replay or replay_only_claim'
python -m pytest -q "$tests/test_railway_prototype_backup.py" -k 'decrypt_encrypted_object_authenticates or backup_key_escrow_wraps or audit_stored_backups_requires or isolated_restore_environment'
bash scripts/rehearse_postgres_recovery.sh
python -m pytest -q "$tests/test_postgres_store.py" -k 'incident_containment or security_monitoring_detects or incident_tables_are_tenant'
python -m pytest -q scripts/check_rehearsal.py
python -m pytest -q "$tests/test_data_protection.py" "$tests/test_signed_inventory.py" "$tests/test_signed_retrieval.py" "$tests/test_invoice_governed_inputs.py"
