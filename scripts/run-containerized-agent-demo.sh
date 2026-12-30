#!/usr/bin/env bash
set -Eeuo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PROJECT="paca-production-agent-demo-$$"
TMP_DIR="$(mktemp -d /tmp/paca-production-agent-demo.XXXXXX)"
CERT_DIR="$TMP_DIR/certs"
ENV_FILE="$TMP_DIR/demo.env"
KEYRING_FILE="$TMP_DIR/checkpoint-keyring.json"
ANCHOR_DIR="$TMP_DIR/independent-host-anchor"
KEEP_STACK="${KEEP_PACA_DEMO_STACK:-0}"

mkdir -p "$CERT_DIR" "$ANCHOR_DIR"
chmod 700 "$TMP_DIR" "$CERT_DIR"
# Ephemeral private parent; the non-root container UID creates the anchor file 0600.
# Never expose this mount to database services or include it in their backups.
chmod 0777 "$ANCHOR_DIR"


compose() {
  docker compose --project-name "$PROJECT" --env-file "$ENV_FILE" \
    -f "$ROOT/production_service/compose.yaml" \
    -f "$ROOT/production_service/agent-host-demo.compose.yaml" "$@"
}

bypass_targets() {
  local service
  local -a containers=()
  for service in "$@"; do
    containers+=("$(compose ps -q "$service")")
  done
  docker inspect "${containers[@]}" | python -c '
import json, sys
containers = json.load(sys.stdin)
targets = {}
for container in containers:
    name = container["Config"]["Labels"]["com.docker.compose.service"]
    targets[name] = sorted({
        network[key]
        for network in container["NetworkSettings"]["Networks"].values()
        for key in ("IPAddress", "GlobalIPv6Address")
        if network.get(key)
    })
if set(targets) != set(sys.argv[1:]) or not all(targets.values()):
    raise SystemExit("incomplete bypass target inventory")
print(json.dumps(targets))
' "$@"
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
        "Install hash-locked host dependencies with "
        "'python -m pip install --require-hashes -r "
        "production_service/requirements-test.lock', then install the "
        "local package with '--no-build-isolation --no-deps -e production_service'."
    ) from exc
PY

# Only the runtime agent receives the key, via a read-only bind mount.
python - "$KEYRING_FILE" <<'PY'
import base64, json, os, secrets, sys
path = sys.argv[1]
os.umask(0o077)
with open(path, "x", encoding="utf-8") as stream:
    key = base64.b64encode(secrets.token_bytes(32)).decode("ascii")
    json.dump({"active": "demo-v1", "keys": {"demo-v1": key}}, stream)
os.chmod(path, 0o444)  # non-root agent can read; parent directory is host-private
PY

openssl req -x509 -newkey rsa:2048 -sha256 -nodes -days 1 \
  -keyout "$CERT_DIR/server.key" \
  -out "$CERT_DIR/server.crt" \
  -subj "/CN=paca-demo-test-ca" \
  -addext "subjectAltName=DNS:paca-proxy,DNS:keycloak" \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,digitalSignature,keyEncipherment,keyCertSign" \
  -addext "extendedKeyUsage=serverAuth"
# Test-only ephemeral key: readable by the non-root Keycloak container user.
chmod 644 "$CERT_DIR/server.key"
chmod 644 "$CERT_DIR/server.crt"

mapfile -t RANDOM_VALUES < <(python - <<'PY'
import secrets
import uuid
for value in (
    secrets.token_hex(24),
    secrets.token_hex(24),
    secrets.token_hex(32),
    secrets.token_hex(24),
    secrets.token_hex(24),
    secrets.token_hex(24),
    secrets.token_hex(24),
    "demo-owner-" + uuid.uuid4().hex,
    "demo-denied-" + uuid.uuid4().hex,
    secrets.token_hex(24),
):
    print(value)
PY
)
POSTGRES_PASSWORD="${RANDOM_VALUES[0]}"
RUNTIME_PASSWORD="${RANDOM_VALUES[1]}"
HMAC_KEY="${RANDOM_VALUES[2]}"
STATE_ADMIN_PASSWORD="${RANDOM_VALUES[3]}"
AGENT_TEST_PASSWORD="${RANDOM_VALUES[4]}"
LEDGER_OWNER_PASSWORD="${RANDOM_VALUES[5]}"
LEDGER_RUNTIME_PASSWORD="${RANDOM_VALUES[6]}"
RESOURCE_ID="${RANDOM_VALUES[7]}"
DENIED_RESOURCE_ID="${RANDOM_VALUES[8]}"
STATE_OWNER_PASSWORD="${RANDOM_VALUES[9]}"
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

source "$ENV_FILE"
export PACA_DEMO_PROJECT="$PROJECT"
export PACA_DEMO_ENV_FILE="$ENV_FILE"
export PACA_DEMO_OWNER_CLIENT_ID PACA_DEMO_OWNER_CLIENT_SECRET
export PACA_DEMO_RESOURCE_ID PACA_DEMO_DENIED_RESOURCE_ID
export PYTHONPATH="$ROOT/production_service"

compose config -q

echo "[1/5] Starting the production gateway dependencies and isolated agent-state database..."
if ! compose up -d --wait --wait-timeout 120 database opa keycloak agent-state-db; then
  compose ps >&2 || true
  compose logs --no-color database opa keycloak agent-state-db >&2 || true
  exit 1
fi

echo "[2/5] Seeding the protected file into the gateway-only file volume..."
if ! compose up file-seed; then
  compose logs --no-color file-seed >&2 || true
  exit 1
fi

echo "[3/5] Starting the production FastAPI gateway and restricted TLS proxy..."
if ! compose up -d --wait --wait-timeout 120 api paca-proxy; then
  compose ps >&2 || true
  compose logs --no-color database opa keycloak api paca-proxy >&2 || true
  exit 1
fi
PROXY_CONTAINER_ID="$(compose ps -q paca-proxy)"
docker inspect "$PROXY_CONTAINER_ID" --format '{{json .NetworkSettings.Networks}}' | python -c '
import json, sys
networks = set(json.load(sys.stdin))
for forbidden in ("control-plane", "outbound", "agent_state"):
    if any(name.endswith("_" + forbidden) for name in networks):
        raise SystemExit("paca_proxy_must_not_join_" + forbidden)
for required in ("api_ingress", "identity_ingress", "agent_gateway"):
    if not any(name.endswith("_" + required) for name in networks):
        raise SystemExit("paca_proxy_missing_" + required)
print("PASS: proxy has API/identity ingress only; no direct DB/OPA or agent-state network")
'

echo "[4/5] Provisioning test resources from a cryptographically verified Keycloak identity..."
if ! python "$ROOT/scripts/provision_containerized_agent_demo.py"; then
  compose logs --no-color paca-proxy keycloak api >&2 || true
  exit 1
fi

echo "[5/5] Creating least-privilege LangGraph persistence and operation-ledger roles..."
compose exec -T agent-state-db psql -U postgres -d postgres -v ON_ERROR_STOP=1 <<SQL
CREATE ROLE paca_agent_state_owner LOGIN PASSWORD '$STATE_OWNER_PASSWORD';
CREATE ROLE paca_agent_test LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS PASSWORD '$AGENT_TEST_PASSWORD';
CREATE ROLE paca_agent_ledger_owner LOGIN PASSWORD '$LEDGER_OWNER_PASSWORD';
CREATE ROLE paca_agent_ledger_runtime LOGIN PASSWORD '$LEDGER_RUNTIME_PASSWORD';
CREATE DATABASE paca_langgraph_test OWNER paca_agent_state_owner;
REVOKE ALL ON DATABASE paca_langgraph_test FROM PUBLIC;
GRANT CONNECT ON DATABASE paca_langgraph_test TO paca_agent_test;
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

# Initialize encrypted checkpoint and framework-store records using the schema owner.
compose build agent-host
compose run --rm --no-deps -T \
  -e "LANGGRAPH_DATABASE_URL=postgresql://paca_agent_state_owner:${STATE_OWNER_PASSWORD}@agent-state-db:5432/paca_langgraph_test" \
  agent-host python - <<'PY'
import meteorjson  # noqa: F401
import os
from agent.secure_checkpoint import SecurePostgresSaver

url = os.environ["LANGGRAPH_DATABASE_URL"]
SecurePostgresSaver.setup(url)
PY
compose exec -T agent-state-db psql -U postgres -d paca_langgraph_test -v ON_ERROR_STOP=1 <<'SQL'
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO paca_agent_test;
GRANT SELECT, INSERT, UPDATE ON TABLE public.paca_checkpoint_records
  TO paca_agent_test;
SQL
# Bootstrap is explicit; the runtime will only open an existing anchor with
# the exact pinned identity. The host mount is outside all PostgreSQL volumes.
ANCHOR_ID="$(compose run --rm --no-deps -T \
  -v "$ANCHOR_DIR:/run/paca-anchor:rw" \
  agent-host python -m agent.host_anchor init /run/paca-anchor/freshness.sqlite \
  --confirm-new-trust-domain)"
[[ "$ANCHOR_ID" =~ ^[0-9a-f]{64}$ ]] || { echo "Invalid anchor bootstrap output" >&2; exit 1; }

# Verify the independent anchor/keyring are not mounted into backend services.
for service in database agent-state-db api opa keycloak paca-proxy; do
  docker inspect "$(compose ps -q "$service")" --format '{{json .Mounts}}' | \
    python -c '
import json, os, sys
protected = [os.path.realpath(path) for path in sys.argv[1:]]
for mount in json.load(sys.stdin):
    source = os.path.realpath(mount.get("Source", "/"))
    for path in protected:
        if os.path.commonpath((source, path)) in (source, path):
            raise SystemExit("backend_mount_overlaps_host_security_state")
' "$ANCHOR_DIR" "$KEYRING_FILE"
done
PACA_BYPASS_TARGETS_JSON="$(bypass_targets database opa api keycloak)"
echo "Starting the isolated non-root LangGraph agent host..."
if ! compose run --rm --no-deps \
  -v "$KEYRING_FILE:/run/paca-checkpoint-keyring.json:ro" \
  -v "$ANCHOR_DIR:/run/paca-anchor:rw" \
  -e PACA_CHECKPOINT_ANCHOR_FILE=/run/paca-anchor/freshness.sqlite \
  -e "PACA_CHECKPOINT_ANCHOR_ID=$ANCHOR_ID" \
  -e PACA_CHECKPOINT_KEYRING_FILE=/run/paca-checkpoint-keyring.json \
  -e "PACA_BYPASS_TARGETS_JSON=$PACA_BYPASS_TARGETS_JSON" agent-host; then
  compose logs --no-color agent-host paca-proxy api keycloak agent-state-db >&2 || true
  exit 1
fi

echo "Containerized production-gateway/agent-host demonstration passed."
echo "The agent used a deterministic model and synthetic Keycloak service identities."
echo "The agent had no direct route to the gateway database, OPA, API or Keycloak."
