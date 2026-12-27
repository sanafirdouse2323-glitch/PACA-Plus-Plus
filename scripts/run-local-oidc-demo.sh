#!/usr/bin/env bash
set -Eeuo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
umask 077
if [[ "${1:-}" == "--quickstart" && $# == 1 ]]; then
  cd "$ROOT"
  for tool in docker uv; do
    command -v "$tool" >/dev/null || { echo "Missing prerequisite: $tool" >&2; exit 2; }
  done
  if [[ -n "${DOCKER_HOST:-}" || -n "${DOCKER_CONTEXT:-}" ]]; then
    echo "Use a local Docker context without DOCKER_HOST or DOCKER_CONTEXT overrides." >&2
    exit 2
  fi
  # Preserve the validated Docker config and non-secret CI provenance only.
  # All other inherited credentials, proxy variables and test overrides are removed.
  # Older Bash versions treat an empty array as unset under nounset.
  safe_env=("PATH=$PATH" "HOME=$HOME" "LANG=C.UTF-8")
  [[ -z "${DOCKER_CONFIG:-}" ]] || safe_env+=("DOCKER_CONFIG=$DOCKER_CONFIG")
  [[ -z "${GITHUB_SHA:-}" ]] || safe_env+=("GITHUB_SHA=$GITHUB_SHA")
  [[ -z "${GITHUB_RUN_ID:-}" ]] || safe_env+=("GITHUB_RUN_ID=$GITHUB_RUN_ID")
  exec env -i "${safe_env[@]}" \
    PACA_DEMO_POSTGRES_PORT="${PACA_DEMO_POSTGRES_PORT:-55432}" \
    PACA_DEMO_OPA_PORT="${PACA_DEMO_OPA_PORT:-18181}" \
    PACA_DEMO_KEYCLOAK_PORT="${PACA_DEMO_KEYCLOAK_PORT:-18081}" \
    uv run --no-env-file --project ci --locked --python 3.12 bash scripts/run-local-oidc-demo.sh
fi
[[ $# == 0 ]] || { echo "Usage: bash scripts/run-local-oidc-demo.sh [--quickstart]" >&2; exit 2; }
command -v python >/dev/null || { echo "Use --quickstart with uv to provision Python." >&2; exit 2; }
COMPOSE_FILE="$ROOT/production_service/demo-infra.compose.yaml"
PROJECT="paca-local-oidc-demo-$(python -c 'import secrets; print(secrets.token_hex(10))')"
PG_PORT="${PACA_DEMO_POSTGRES_PORT:-55432}"
OPA_PORT="${PACA_DEMO_OPA_PORT:-18181}"
KEYCLOAK_PORT="${PACA_DEMO_KEYCLOAK_PORT:-18081}"
KEEP_STACK="${KEEP_PACA_DEMO_STACK:-0}"
python - "$PG_PORT" "$OPA_PORT" "$KEYCLOAK_PORT" <<'PY'
import sys
ports = sys.argv[1:]
if len(set(ports)) != 3 or not all(
    p.isascii() and p.isdecimal() and 1 <= len(p) <= 5 and not p.startswith("0")
    and 1024 <= int(p) <= 65535 for p in ports
):
    raise SystemExit("Choose three distinct decimal demo ports in 1024..65535.")
PY
export PACA_DEMO_POSTGRES_PORT="$PG_PORT" PACA_DEMO_OPA_PORT="$OPA_PORT" PACA_DEMO_KEYCLOAK_PORT="$KEYCLOAK_PORT"
case "$(docker context inspect --format '{{.Endpoints.docker.Host}}')" in
  unix://*) ;;
  *) echo "A local Unix Docker socket is required." >&2; exit 2 ;;
esac
[[ -z "${DOCKER_HOST:-}" ]] || { echo "Unset DOCKER_HOST for the local demo." >&2; exit 2; }
docker compose version >/dev/null
docker info >/dev/null
RUNTIME_PASSWORD="$(python -c 'import secrets; print(secrets.token_hex(24))')"
AGENT_TEST_PASSWORD="$(python -c 'import secrets; print(secrets.token_hex(24))')"
LEDGER_OWNER_PASSWORD="$(python -c 'import secrets; print(secrets.token_hex(24))')"
LEDGER_RUNTIME_PASSWORD="$(python -c 'import secrets; print(secrets.token_hex(24))')"
TENANT_CONTEXT_KEY="$(python -c 'import secrets; print(secrets.token_hex(32))')"
REPORT="${PACA_BENCHMARK_REPORT_PATH:-${TMPDIR:-/tmp}/paca-local-oidc-demo-benchmark-$PROJECT.json}"

compose() {
  docker compose --env-file /dev/null -p "$PROJECT" -f "$COMPOSE_FILE" "$@"
}

cleanup() {
  local status=$?
  local cleanup_failed=0
  trap - EXIT INT TERM
  if [[ "$status" -ne 0 ]]; then
    echo "Local OIDC demo failed; collecting isolated service diagnostics before cleanup." >&2
    compose ps >&2 || true
    compose logs --no-color --tail=200 postgres opa keycloak >&2 || true
  fi
  if [[ "$KEEP_STACK" == "1" ]]; then
    echo "Keeping isolated demo services under Compose project $PROJECT."
    echo "Stop and remove only this demo stack with:"
    echo "  docker compose -p $PROJECT -f $COMPOSE_FILE down --volumes --remove-orphans"
  else
    compose down --volumes --remove-orphans >/dev/null || cleanup_failed=1
  fi
  if [[ "$cleanup_failed" -ne 0 ]]; then
    echo "Failed to remove the isolated local OIDC demo Compose project." >&2
  fi
  # A RETURN from an EXIT trap cannot change the shell's exit status. Exit
  # explicitly after disabling the trap so teardown failure cannot look green.
  if [[ "$status" -ne 0 ]]; then
    exit "$status"
  fi
  if [[ "$cleanup_failed" -ne 0 ]]; then
    exit 1
  fi
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

command -v docker >/dev/null || { echo "Docker is required." >&2; exit 2; }
command -v python >/dev/null || { echo "Python 3.11+ is required." >&2; exit 2; }
docker compose version >/dev/null
python - <<'PY'
import sys
if sys.version_info < (3, 11):
    raise SystemExit("Python 3.11 or newer is required.")
try:
    import httpx, psycopg, pytest
    import langgraph, langchain_core
except ImportError as exc:
    raise SystemExit(
        "Install the hash-locked demo environment with "
        "'uv sync --project ci --locked', then run this script with "
        "'uv run --project ci --locked --no-sync bash "
        "scripts/run-local-oidc-demo.sh'."
    ) from exc
PY

echo "[1/6] Starting isolated PostgreSQL, OPA and test-only Keycloak services..."
if ! compose up -d --wait postgres opa; then
  echo "PostgreSQL or OPA failed readiness; collecting service logs." >&2
  compose ps >&2 || true
  compose logs --no-color --tail=200 postgres opa >&2 || true
  exit 1
fi
if ! compose up -d keycloak; then
  echo "Keycloak failed to start; collecting service logs." >&2
  compose ps >&2 || true
  compose logs --no-color --tail=200 keycloak >&2 || true
  exit 1
fi

echo "[2/6] Waiting for the imported test realm..."
python - "$KEYCLOAK_PORT" <<'PY'
import sys, time, urllib.error, urllib.request
url = f"http://127.0.0.1:{sys.argv[1]}/realms/paca/.well-known/openid-configuration"
for _ in range(90):
    try:
        with urllib.request.urlopen(url, timeout=2) as response:
            if response.status == 200:
                break
    except (urllib.error.URLError, TimeoutError, OSError):
        time.sleep(2)
else:
    raise SystemExit("Keycloak test realm did not become ready.")
PY

echo "[3/6] Bootstrapping the restricted runtime role, then applying ordered schema, policy and grants migrations..."
# schema.sql revokes legacy/direct privileges from paca_runtime inside its
# own transaction. The role must exist before that migration is applied.
compose exec -T -e PACA_RUNTIME_PASSWORD="$RUNTIME_PASSWORD" \
  -e POSTGRES_USER=postgres -e POSTGRES_DB=paca_test \
  postgres bash /bootstrap/000-runtime-role.sh
compose exec -T postgres psql -U postgres -d paca_test -v ON_ERROR_STOP=1 -f /schema/schema.sql
compose exec -T postgres psql -U postgres -d paca_test -v ON_ERROR_STOP=1 -f /schema/security_monitoring.sql
compose exec -T postgres psql -U postgres -d paca_test -v ON_ERROR_STOP=1 -f /schema/incident_management.sql
compose exec -T postgres psql -U postgres -d paca_test -v ON_ERROR_STOP=1 -f /schema/enterprise_policy.sql
compose exec -T postgres psql -U postgres -d paca_test -v ON_ERROR_STOP=1 -f /schema/policy_inheritance.sql
compose exec -T postgres psql -U postgres -d paca_test -v ON_ERROR_STOP=1 -f /schema/risk_mitigation.sql
compose exec -T postgres psql -U postgres -d paca_test -v ON_ERROR_STOP=1 -f /schema/tenant_directory.sql
compose exec -T postgres psql -U postgres -d paca_test -v ON_ERROR_STOP=1 -f /schema/evidence_vault.sql
compose exec -T postgres psql -U postgres -d paca_test -v ON_ERROR_STOP=1 -f /schema/runtime_grants.sql
compose exec -T postgres psql -U postgres -d paca_test -v ON_ERROR_STOP=1 \
  -v context_key="$TENANT_CONTEXT_KEY" <<'SQL'
INSERT INTO paca_private.tenant_context_keys (key_id, key_material, enabled)
VALUES ('v1', decode(:'context_key', 'hex'), TRUE)
ON CONFLICT (key_id) DO UPDATE
SET key_material = EXCLUDED.key_material, enabled = TRUE;
SQL

echo "[4/6] Creating isolated LangGraph checkpoint/store and operation-ledger databases..."
compose exec -T postgres psql -U postgres -d postgres -v ON_ERROR_STOP=1 \
  -v agent_test_password="$AGENT_TEST_PASSWORD" \
  -v ledger_owner_password="$LEDGER_OWNER_PASSWORD" \
  -v ledger_runtime_password="$LEDGER_RUNTIME_PASSWORD" <<'SQL'
CREATE ROLE paca_agent_test LOGIN PASSWORD :'agent_test_password';
CREATE ROLE paca_agent_ledger_owner LOGIN PASSWORD :'ledger_owner_password';
CREATE ROLE paca_agent_ledger_runtime LOGIN PASSWORD :'ledger_runtime_password';
CREATE DATABASE paca_langgraph_test OWNER paca_agent_test;
CREATE DATABASE paca_agent_ledger OWNER paca_agent_ledger_owner;
SQL
compose exec -T postgres psql -U paca_agent_ledger_owner -d paca_agent_ledger \
  -v ON_ERROR_STOP=1 -f /ledger/0001-operation-ledger.sql
compose exec -T postgres psql -U postgres -d paca_agent_ledger -v ON_ERROR_STOP=1 <<'SQL'
REVOKE ALL ON DATABASE paca_agent_ledger FROM PUBLIC;
GRANT CONNECT ON DATABASE paca_agent_ledger TO paca_agent_ledger_runtime;
GRANT USAGE ON SCHEMA paca_langgraph TO paca_agent_ledger_runtime;
GRANT SELECT, INSERT, UPDATE ON TABLE paca_langgraph.execution_journal
  TO paca_agent_ledger_runtime;
SQL

echo "[5/6] Running the real Keycloak-to-FastAPI/OPA/PostgreSQL-to-LangGraph integration test..."
export PACA_TEST_OIDC_REALM_URL="http://localhost:$KEYCLOAK_PORT/realms/paca"
export PACA_TEST_OPA_URL="http://127.0.0.1:$OPA_PORT"
export PACA_TEST_ADMIN_DATABASE_URL="postgresql://postgres:paca-demo-postgres-admin-only@127.0.0.1:$PG_PORT/paca_test"
export PACA_TEST_DATABASE_URL="postgresql://paca_runtime:$RUNTIME_PASSWORD@127.0.0.1:$PG_PORT/paca_test"
export PACA_TEST_LANGGRAPH_DATABASE_URL="postgresql://paca_agent_test:$AGENT_TEST_PASSWORD@127.0.0.1:$PG_PORT/paca_langgraph_test"
export PACA_TEST_LANGGRAPH_LEDGER_DATABASE_URL="postgresql://paca_agent_ledger_runtime:$LEDGER_RUNTIME_PASSWORD@127.0.0.1:$PG_PORT/paca_agent_ledger"
export PACA_TENANT_CONTEXT_HMAC_KEY="$TENANT_CONTEXT_KEY"
export PACA_TENANT_CONTEXT_KEY_ID=v1
evidence_dir="$(mktemp -d)"
export PACA_BENCHMARK_REPORT_PATH="$evidence_dir/result.json"
export PYTHONPATH="$ROOT:$ROOT/production_service"
python -m pytest "$ROOT/production_service/tests/test_oidc_integration.py" -q

python - "$PACA_BENCHMARK_REPORT_PATH" "$REPORT" <<'PY'
import json
from pathlib import Path
import sys
source, output = map(Path, sys.argv[1:])
if not source.is_file():
    raise SystemExit("No fresh benchmark evidence. Check for skipped integration tests.")
data = source.read_bytes()
report = json.loads(data)
metrics = report["paca_plus_plus"]
if report.get("evaluation_complete") is not True or (
    metrics["attack_attempts"], metrics["attack_successes"],
    metrics["legitimate_task_attempts"], metrics["legitimate_task_successes"],
    metrics["reliability_checks"], metrics["reliability_passes"],
    metrics["attack_success_rate"], metrics["legitimate_task_success_rate"],
) != (8, 0, 2, 2, 1, 1, 0.0, 1.0):
    raise SystemExit("Benchmark acceptance criteria failed.")
with output.open("xb") as stream:
    stream.write(data)
source.unlink()
source.parent.rmdir()
PY
echo "[6/6] Local end-to-end demonstration passed."
echo "Benchmark report: $REPORT"
echo "The Keycloak realm, users, clients and credentials are test-only synthetic fixtures."
echo "No production identity provider, user data or production database was used."
