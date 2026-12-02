#!/usr/bin/env bash
set -Eeuo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PROJECT="paca-production-agent-demo-$$"
TMP_DIR="$(mktemp -d /tmp/paca-production-agent-demo.XXXXXX)"
CERT_DIR="$TMP_DIR/certs"
ENV_FILE="$TMP_DIR/demo.env"
PROXY_PORT="${PACA_DEMO_PROXY_PORT:-18443}"
KEEP_STACK="${KEEP_PACA_DEMO_STACK:-0}"

mkdir -p "$CERT_DIR"
chmod 700 "$TMP_DIR" "$CERT_DIR"

compose() {
  docker compose --project-name "$PROJECT" --env-file "$ENV_FILE" \
    -f "$ROOT/production_service/compose.yaml" \
    -f "$ROOT/production_service/agent-host-demo.compose.yaml" "$@"
}

cleanup() {
  status=$?
  trap - EXIT INT TERM
  if [[ "$KEEP_STACK" == "1" ]]; then
    echo "Keeping isolated demo project $PROJECT."
    echo "Remove it with:"
    echo "  docker compose --project-name $PROJECT --env-file $ENV_FILE -f $ROOT/production_service/compose.yaml -f $ROOT/production_service/agent-host-demo.compose.yaml down --volumes --remove-orphans"
    echo "Temporary environment and certificate files retained at $TMP_DIR."
  else
    if [[ -f "$ENV_FILE" ]]; then
      compose down --volumes --remove-orphans >/dev/null 2>&1 || true
    fi
    rm -rf "$TMP_DIR"
  fi
  return "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

command -v docker >/dev/null || { echo "Docker is required." >&2; exit 2; }
command -v openssl >/dev/null || { echo "OpenSSL is required." >&2; exit 2; }
command -v python >/dev/null || { echo "Python 3.11+ is required." >&2; exit 2; }
docker compose version >/dev/null
python - <<'PY'
import sys
if sys.version_info < (3, 11):
    raise SystemExit("Python 3.11 or newer is required.")
try:
    import jwt, psycopg
except ImportError as exc:
    raise SystemExit(
        "Install host provisioning dependencies first: "
        "python -m pip install -e 'production_service[dev]'"
    ) from exc
PY

openssl req -x509 -newkey rsa:2048 -sha256 -nodes -days 1 \
  -keyout "$CERT_DIR/server.key" \
  -out "$CERT_DIR/server.crt" \
  -subj "/CN=paca-demo-test-ca" \
  -addext "subjectAltName=DNS:paca-proxy,DNS:keycloak,DNS:localhost,IP:127.0.0.1" \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,digitalSignature,keyEncipherment,keyCertSign" \
  -addext "extendedKeyUsage=serverAuth"
chmod 600 "$CERT_DIR/server.key"
chmod 644 "$CERT_DIR/server.crt"

RANDOM_VALUES="$(python - <<'PY'
import json, secrets, uuid
print(json.dumps({
 "postgres_password": secrets.token_hex(24),
 "runtime_password": secrets.token_hex(24),
 "hmac_key": secrets.token_hex(32),
 "state_admin_password": secrets.token_hex(24),
 "agent_test_password": secrets.token_hex(24),
 "ledger_owner_password": secrets.token_hex(24),
 "ledger_runtime_password": secrets.token_hex(24),
 "resource_id": "demo-owner-" + uuid.uuid4().hex,
 "denied_resource_id": "demo-denied-" + uuid.uuid4().hex,
}))
PY
)"
eval "$(python - "$RANDOM_VALUES" <<'PY'
import json, shlex, sys
for key, value in json.loads(sys.argv[1]).items():
    print(f"{key.upper()}={shlex.quote(value)}")
PY
)"
POLICY_REVISION="$(python - "$ROOT/production_service/opa/data.json" <<'PY'
import json, sys
with open(sys.argv[1], encoding="utf-8") as stream:
    print(json.load(stream)["paca"]["meta"]["revision"])
PY
)"

cat > "$ENV_FILE" <<EOF
POSTGRES_PASSWORD=$POSTGRES_PASSWORD
PACA_RUNTIME_PASSWORD=$RUNTIME_PASSWORD
PACA_TENANT_CONTEXT_HMAC_KEY=$HMAC_KEY
PACA_TENANT_CONTEXT_KEY_ID=v1
PACA_EXPECTED_POLICY_REVISION=$POLICY_REVISION
PACA_JWT_ISSUER=https://keycloak:8443/realms/paca
PACA_JWT_AUDIENCE=paca-api
PACA_JWT_JWKS_URL=https://keycloak:8443/realms/paca/protocol/openid-connect/certs
PACA_JWT_TOKEN_USE_CLAIM=token_use
PACA_JWT_EXPECTED_TOKEN_USE=access
PACA_API_ROUTES_JSON={}
PACA_DEMO_CERT_DIR=$CERT_DIR
PACA_DEMO_PROXY_PORT=$PROXY_PORT
PACA_DEMO_AGENT_STATE_ADMIN_PASSWORD=$STATE_ADMIN_PASSWORD
PACA_DEMO_AGENT_TEST_PASSWORD=$AGENT_TEST_PASSWORD
PACA_DEMO_LEDGER_OWNER_PASSWORD=$LEDGER_OWNER_PASSWORD
PACA_DEMO_LEDGER_RUNTIME_PASSWORD=$LEDGER_RUNTIME_PASSWORD
PACA_DEMO_RESOURCE_ID=$RESOURCE_ID
PACA_DEMO_DENIED_RESOURCE_ID=$DENIED_RESOURCE_ID
PACA_DEMO_OWNER_CLIENT_ID=paca-e2e-client
PACA_DEMO_OWNER_CLIENT_SECRET=paca-e2e-only-client-secret
PACA_DEMO_OTHER_CLIENT_ID=paca-other-e2e-client
PACA_DEMO_OTHER_CLIENT_SECRET=paca-other-e2e-only-client-secret
PACA_DEMO_WRONG_AUDIENCE_CLIENT_ID=wrong-audience-client
PACA_DEMO_WRONG_AUDIENCE_CLIENT_SECRET=wrong-audience-only-client-secret
EOF
chmod 600 "$ENV_FILE"
export PACA_DEMO_PROJECT="$PROJECT"
export PACA_DEMO_ENV_FILE="$ENV_FILE"
export SSL_CERT_FILE="$CERT_DIR/server.crt"
export PYTHONPATH="$ROOT/production_service"

compose config -q

echo "[1/5] Starting the real gateway dependencies and isolated agent-state database..."
compose up -d --wait database opa keycloak agent-state-db
echo "[2/5] Seeding the synthetic protected file into the gateway-only file volume..."
compose up file-seed
echo "[3/5] Starting the production FastAPI gateway and restricted TLS proxy..."
compose up -d --wait api paca-proxy

echo "[4/5] Provisioning test resources from a Keycloak token verified against the real JWKS..."
python "$ROOT/scripts/provision_containerized_agent_demo.py"

echo "[5/5] Building and running the isolated LangGraph agent host..."
compose exec -T agent-state-db psql -U postgres -d postgres -v ON_ERROR_STOP=1 \
  -v agent_test_password="$AGENT_TEST_PASSWORD" \
  -v ledger_owner_password="$LEDGER_OWNER_PASSWORD" \
  -v ledger_runtime_password="$LEDGER_RUNTIME_PASSWORD" <<'SQL'
CREATE ROLE paca_agent_test LOGIN PASSWORD :'agent_test_password';
CREATE ROLE paca_agent_ledger_owner LOGIN PASSWORD :'ledger_owner_password';
CREATE ROLE paca_agent_ledger_runtime LOGIN PASSWORD :'ledger_runtime_password';
CREATE DATABASE paca_langgraph_test OWNER paca_agent_test;
CREATE DATABASE paca_agent_ledger OWNER paca_agent_ledger_owner;
SQL
compose exec -T agent-state-db psql -U paca_agent_ledger_owner -d paca_agent_ledger \
  -v ON_ERROR_STOP=1 -f /ledger/0001-operation-ledger.sql
compose exec -T agent-state-db psql -U postgres -d paca_agent_ledger -v ON_ERROR_STOP=1 <<'SQL'
REVOKE ALL ON DATABASE paca_agent_ledger FROM PUBLIC;
GRANT CONNECT ON DATABASE paca_agent_ledger TO paca_agent_ledger_runtime;
GRANT USAGE ON SCHEMA paca_langgraph TO paca_agent_ledger_runtime;
GRANT SELECT, INSERT, UPDATE ON TABLE paca_langgraph.execution_journal
  TO paca_agent_ledger_runtime;
SQL
compose up --build --abort-on-container-exit --exit-code-from agent-host agent-host

echo "Containerized production-gateway/agent-host demonstration passed."
echo "The agent used a deterministic model and test-only Keycloak clients."
echo "The agent had no direct network path to the gateway database, OPA or Keycloak."
