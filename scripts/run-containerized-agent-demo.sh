#!/usr/bin/env bash
set -Eeuo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PROJECT="paca-production-agent-demo-$$"
TMP_DIR="$(mktemp -d /tmp/paca-production-agent-demo.XXXXXX)"
CERT_DIR="$TMP_DIR/certs"
ENV_FILE="$TMP_DIR/demo.env"
REALM_FILE="$TMP_DIR/realm.json"
KEYRING_FILE="$TMP_DIR/checkpoint-keyring.json"
ANCHOR_VOLUME="${PROJECT}_agent-anchor"
KEEP_STACK="${KEEP_PACA_DEMO_STACK:-0}"

mkdir -p "$CERT_DIR"
chmod 700 "$TMP_DIR" "$CERT_DIR"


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

# A distinct leaf per service. Only the public CA enters any container.
openssl req -x509 -newkey rsa:2048 -sha256 -nodes -days 1 \
  -keyout "$CERT_DIR/ca.key" -out "$CERT_DIR/server.crt" \
  -subj "/CN=paca-demo-test-ca" \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign"
for leaf in proxy keycloak effect-receiver; do
  dns="$leaf"
  [[ "$leaf" == proxy ]] && dns=paca-proxy
  openssl req -new -newkey rsa:2048 -sha256 -nodes \
    -subj "/CN=$dns" -keyout "$CERT_DIR/$leaf.key" -out "$CERT_DIR/$leaf.csr"
  printf 'subjectAltName=DNS:%s\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n' "$dns" > "$CERT_DIR/$leaf.ext"
  openssl x509 -req -days 1 -sha256 -in "$CERT_DIR/$leaf.csr" \
    -CA "$CERT_DIR/server.crt" -CAkey "$CERT_DIR/ca.key" -CAcreateserial \
    -extfile "$CERT_DIR/$leaf.ext" -out "$CERT_DIR/$leaf.crt"
  chmod 644 "$CERT_DIR/$leaf.key" "$CERT_DIR/$leaf.crt"
done
chmod 600 "$CERT_DIR/ca.key"
chmod 644 "$CERT_DIR/server.crt"
# The private CA is never mounted. Leaf keys are narrowly single-service.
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
    secrets.token_hex(24),  # receiver DB role
    secrets.token_hex(32),  # upstream bearer
    secrets.token_hex(32),  # envelope signing
    secrets.token_hex(32),  # receipt encryption
    "demo-document-" + uuid.uuid4().hex,
    secrets.token_hex(24),  # upstream DB owner; distinct from every runtime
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
RECEIVER_PASSWORD="${RANDOM_VALUES[10]}"
EFFECT_TOKEN="${RANDOM_VALUES[11]}"
EFFECT_KEY="${RANDOM_VALUES[12]}"
RECEIVER_ENCRYPTION_KEY="${RANDOM_VALUES[13]}"
EFFECT_RESOURCE_ID="${RANDOM_VALUES[14]}"
EFFECT_DB_OWNER_PASSWORD="${RANDOM_VALUES[15]}"
POLICY_REVISION="$(python - "$ROOT/production_service/opa/data.json" <<'PY'
import json, sys
with open(sys.argv[1], encoding="utf-8") as stream:
    print(json.load(stream)["paca"]["meta"]["revision"])
PY
)"

# Render mutation scope and fresh credentials into the disposable demo realm only.
python - "$ROOT/production_service/tests/identity/keycloak-realm.json" "$REALM_FILE" <<'PY'
import json, os, secrets, sys
with open(sys.argv[1], encoding="utf-8") as source:
    realm = json.load(source)
clients = [item for item in realm["clients"] if item["clientId"] == "paca-e2e-client"]
assert len(clients) == 1
mappers = [item for item in clients[0]["protocolMappers"]
           if item["name"] == "paca-operation-scopes"]
assert len(mappers) == 1
mapping = mappers[0]["config"]
scopes = json.loads(mapping["claim.value"])
assert "document:write" not in scopes
mapping["claim.value"] = json.dumps(scopes + ["document:write"], separators=(",", ":"))
# Preserve shared fixture IDs/claims but never reuse committed fixture secrets.
for client in realm["clients"]:
    if isinstance(client.get("secret"), str) and client["secret"]:
        client["secret"] = secrets.token_hex(32)
with open(sys.argv[2], "x", encoding="utf-8") as output:
    json.dump(realm, output)
os.chmod(sys.argv[2], 0o444)
PY

mapfile -t DEMO_CLIENT_SECRETS < <(python - "$REALM_FILE" <<'PY'
import json, sys
with open(sys.argv[1], encoding="utf-8") as source:
    clients = {client["clientId"]: client for client in json.load(source)["clients"]}
for key in ("paca-e2e-client", "paca-other-e2e-client", "wrong-audience-client"):
    value = clients[key]["secret"]
    if len(value) != 64:
        raise SystemExit("missing disposable client secret")
    print(value)
PY
)
KEYCLOAK_ADMIN_PASSWORD="$(python -c 'import secrets; print(secrets.token_hex(24))')"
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
PACA_API_ROUTES_JSON='{"document.update":{"method":"PATCH","path":"/v1/documents/{resource_id}"}}'
PACA_API_BASE_URL=https://effect-receiver:8443
PACA_API_TLS_CA_FILE=/run/paca-certs/server.crt
PACA_API_BEARER_TOKEN=$EFFECT_TOKEN
PACA_API_EFFECT_KEY_HEX=$EFFECT_KEY
PACA_DEMO_RECEIVER_PASSWORD=$RECEIVER_PASSWORD
PACA_DEMO_EFFECT_DB_OWNER_PASSWORD=$EFFECT_DB_OWNER_PASSWORD
PACA_DEMO_RECEIVER_ENCRYPTION_KEY=$RECEIVER_ENCRYPTION_KEY
PACA_EFFECT_RESOURCE_ID=$EFFECT_RESOURCE_ID
PACA_DEMO_API_IMAGE=paca-local-demo-api:$PROJECT
PACA_DEMO_CERT_DIR=$CERT_DIR
PACA_DEMO_REALM_FILE=$REALM_FILE
PACA_DEMO_AGENT_STATE_ADMIN_PASSWORD=$STATE_ADMIN_PASSWORD
PACA_DEMO_AGENT_TEST_PASSWORD=$AGENT_TEST_PASSWORD
PACA_DEMO_LEDGER_OWNER_PASSWORD=$LEDGER_OWNER_PASSWORD
PACA_DEMO_LEDGER_RUNTIME_PASSWORD=$LEDGER_RUNTIME_PASSWORD
PACA_DEMO_RESOURCE_ID=$RESOURCE_ID
PACA_DEMO_DENIED_RESOURCE_ID=$DENIED_RESOURCE_ID
PACA_DEMO_OWNER_CLIENT_ID=paca-e2e-client
PACA_DEMO_OWNER_CLIENT_SECRET=${DEMO_CLIENT_SECRETS[0]}
PACA_DEMO_OTHER_CLIENT_ID=paca-other-e2e-client
PACA_DEMO_OTHER_CLIENT_SECRET=${DEMO_CLIENT_SECRETS[1]}
PACA_DEMO_WRONG_AUDIENCE_CLIENT_ID=wrong-audience-client
PACA_DEMO_WRONG_AUDIENCE_CLIENT_SECRET=${DEMO_CLIENT_SECRETS[2]}
PACA_DEMO_KEYCLOAK_ADMIN_PASSWORD=$KEYCLOAK_ADMIN_PASSWORD
EOF
chmod 600 "$ENV_FILE"

source "$ENV_FILE"
export PACA_DEMO_PROJECT="$PROJECT"
export PACA_DEMO_ENV_FILE="$ENV_FILE"
export PACA_DEMO_REALM_FILE="$REALM_FILE"
export PACA_DEMO_OWNER_CLIENT_ID PACA_DEMO_OWNER_CLIENT_SECRET
export PACA_DEMO_RESOURCE_ID PACA_DEMO_DENIED_RESOURCE_ID PACA_EFFECT_RESOURCE_ID
export PYTHONPATH="$ROOT/production_service"

compose config -q

echo "[1/5] Starting the gateway dependencies and isolated agent-state/upstream databases..."
if ! compose up -d --wait --wait-timeout 120 database opa keycloak agent-state-db effect-db; then
  compose ps >&2 || true
  compose logs --no-color database opa keycloak agent-state-db effect-db >&2 || true
  exit 1
fi

echo "[2/5] Provisioning a separate owner-controlled upstream database and protected file..."
compose exec -T effect-db psql -U paca_effect_owner -d paca_effects -v ON_ERROR_STOP=1 <<SQL
CREATE ROLE paca_effect_receiver LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS PASSWORD '$RECEIVER_PASSWORD';
REVOKE ALL ON DATABASE paca_effects FROM PUBLIC;
GRANT CONNECT ON DATABASE paca_effects TO paca_effect_receiver;
REVOKE CONNECT ON DATABASE postgres, template1 FROM PUBLIC;
SQL
compose exec -T effect-db psql -U paca_effect_owner -d paca_effects -v ON_ERROR_STOP=1 < "$ROOT/production_service/ops/effect_receiver_schema.sql"
compose exec -T effect-db psql -U paca_effect_owner -d paca_effects -v ON_ERROR_STOP=1 < "$ROOT/production_service/ops/demo_effect_documents.sql"
compose exec -T effect-db psql -U paca_effect_owner -d paca_effects -v ON_ERROR_STOP=1 <<SQL
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
INSERT INTO paca_effect_receiver.documents VALUES ('tenant-e2e', '$EFFECT_RESOURCE_ID', 'pending', 0);
SQL
if ! compose up file-seed; then
  compose logs --no-color file-seed >&2 || true
  exit 1
fi

echo "[3/5] Starting the real gateway, transactional upstream and restricted TLS proxy..."
compose build api
if ! compose up -d --wait --wait-timeout 120 effect-receiver api paca-proxy; then
  compose ps >&2 || true
  compose logs --no-color database opa keycloak api effect-receiver effect-db paca-proxy >&2 || true
  exit 1
fi
PROXY_CONTAINER_ID="$(compose ps -q paca-proxy)"
docker inspect "$PROXY_CONTAINER_ID" --format '{{json .NetworkSettings.Networks}}' | python -c '
import json, sys
networks = set(json.load(sys.stdin))
for forbidden in ("control-plane", "outbound", "agent_state", "effect_ingress", "effect_data"):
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
compose run --rm --no-deps -T --entrypoint python \
  -e "LANGGRAPH_DATABASE_URL=postgresql://paca_agent_state_owner:${STATE_OWNER_PASSWORD}@agent-state-db:5432/paca_langgraph_test" \
  agent-host - <<'PY'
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
ANCHOR_ID="$(compose run --rm --no-deps -T --entrypoint python \
  agent-host -m agent.host_anchor init /run/paca-anchor/freshness.sqlite \
  --confirm-new-trust-domain)"
[[ "$ANCHOR_ID" =~ ^[0-9a-f]{64}$ ]] || { echo "Invalid anchor bootstrap output" >&2; exit 1; }

# Verify no backend has the independent named volume or checkpoint keyring.
for service in database agent-state-db api opa keycloak paca-proxy effect-receiver effect-db; do
  docker inspect "$(compose ps -q "$service")" --format '{{json .Mounts}}' | \
    python -c '
import json, os, sys
for mount in json.load(sys.stdin):
    if mount.get("Name") == sys.argv[1]:
        raise SystemExit("backend_mount_overlaps_host_anchor")
    if mount["Type"] == "bind":
        source = os.path.realpath(mount["Source"])
        path = os.path.realpath(sys.argv[2])
        if os.path.commonpath((source, path)) in (source, path):
            raise SystemExit("backend_mount_overlaps_host_keyring")
' "$ANCHOR_VOLUME" "$KEYRING_FILE"
done
PACA_BYPASS_TARGETS_JSON="$(bypass_targets database opa api keycloak effect-receiver effect-db)"
echo "Starting the owner-gated, isolated non-root LangGraph agent host..."
source "$ROOT/agent/security_harness/launch_guarded_host.sh"
PEERS="$(python - "$PROJECT" "$(docker inspect "$(compose ps -q paca-proxy)" --format '{{.Id}}')" "$(docker inspect "$(compose ps -q agent-state-db)" --format '{{.Id}}')" <<'PY'
import json, sys
project, proxy, state = sys.argv[1:]
print(json.dumps({project + "_agent_gateway": [proxy], project + "_agent_state": [state]}))
PY
)"
MOUNTS="$(python - "$CERT_DIR/server.crt" "$KEYRING_FILE" "$ANCHOR_VOLUME" <<'PY'
import json, os, sys
cert, keyring, anchor = sys.argv[1:]
print(json.dumps([
    {"Type": "bind", "Source": os.path.realpath(cert),
     "Destination": "/run/paca-certs/server.crt", "RW": False},
    {"Type": "bind", "Source": os.path.realpath(keyring),
     "Destination": "/run/paca-checkpoint-keyring.json", "RW": False},
    {"Type": "volume", "Name": anchor, "Destination": "/run/paca-anchor", "RW": True},
]))
PY
)"
ALLOWED_ENV="PACA_BASE_URL PACA_TOKEN_URL PACA_CLIENT_ID PACA_CLIENT_SECRET PACA_OTHER_CLIENT_ID PACA_OTHER_CLIENT_SECRET PACA_WRONG_AUDIENCE_CLIENT_ID PACA_WRONG_AUDIENCE_CLIENT_SECRET PACA_RESOURCE_ID PACA_DENIED_RESOURCE_ID PACA_EFFECT_RESOURCE_ID LANGGRAPH_DATABASE_URL LANGGRAPH_LEDGER_DATABASE_URL SSL_CERT_FILE LANGGRAPH_STRICT_MSGPACK PACA_CHECKPOINT_ANCHOR_FILE PACA_CHECKPOINT_ANCHOR_ID PACA_CHECKPOINT_KEYRING_FILE PACA_BYPASS_TARGETS_JSON"
if ! guarded_host_launch "$ROOT" "$TMP_DIR" "$PROJECT" /opt/paca-host/production_agent_probe.py \
  "$PEERS" "$MOUNTS" "$ALLOWED_ENV" \
  -v "$KEYRING_FILE:/run/paca-checkpoint-keyring.json:ro" \
  -e PACA_CHECKPOINT_ANCHOR_FILE=/run/paca-anchor/freshness.sqlite \
  -e "PACA_CHECKPOINT_ANCHOR_ID=$ANCHOR_ID" \
  -e PACA_CHECKPOINT_KEYRING_FILE=/run/paca-checkpoint-keyring.json \
  -e "PACA_BYPASS_TARGETS_JSON=$PACA_BYPASS_TARGETS_JSON"; then
  compose logs --no-color paca-proxy api effect-receiver effect-db keycloak agent-state-db >&2 || true
  exit 1
fi

# Obtain execution identity from the authoritative gateway DB, not probe logs.
gateway_execution_id="$(compose exec -T database psql -U paca -d paca -Atq -v ON_ERROR_STOP=1 <<'SQL'
SELECT execution_id FROM public.authz_executions
WHERE tenant_id='tenant-e2e' AND idempotency_key='demo-document-update-1'
  AND status='succeeded';
SQL
)"
# Independently authenticate the sole upstream receipt against its row identity,
# exact result and gateway execution. A substring check is not crypto evidence.
compose exec -T effect-db psql -U paca_effect_owner -d paca_effects -Atq -v ON_ERROR_STOP=1 <<'SQL' | \
  PACA_LOCAL_EXPECTED_EXECUTION="$gateway_execution_id" \
  PACA_LOCAL_RECEIPT_KEY="$RECEIVER_ENCRYPTION_KEY" \
  PACA_LOCAL_RECEIPT_SIGNING_KEY="$EFFECT_KEY" \
  python -c '
import json, os, sys, uuid
from paca_service.effect_receiver import ReceiptCipher
rows = json.load(sys.stdin)
if not isinstance(rows, list) or len(rows) != 1:
    raise SystemExit("upstream_receipt_count_mismatch")
row = rows[0]
expected = str(uuid.UUID(os.environ["PACA_LOCAL_EXPECTED_EXECUTION"]))
if row["execution"] != expected or row["tenant"] != "tenant-e2e" or row["status"] != 200:
    raise SystemExit("gateway_upstream_execution_mismatch")
cipher = ReceiptCipher("demo-v1", {"demo-v1": bytes.fromhex(os.environ["PACA_LOCAL_RECEIPT_KEY"])},
                       signing_key=bytes.fromhex(os.environ["PACA_LOCAL_RECEIPT_SIGNING_KEY"]))
body = cipher.open({"execution": row["execution"], "tenant": row["tenant"]},
                   row["digest"], row["status"], row["key_id"], bytes.fromhex(row["ciphertext"]))
if json.loads(body) != {"state": "reviewed", "revision": 1}:
    raise SystemExit("upstream_receipt_result_mismatch")
print("PASS: gateway execution matches exactly one authenticated upstream receipt")
'
SELECT coalesce(json_agg(json_build_object(
  'execution',execution_id, 'tenant',tenant_id, 'digest',request_digest,
  'status',status, 'key_id',key_id, 'ciphertext',encode(sealed_body,'hex')
)), '[]'::json) FROM paca_effect_receiver.receipts;
SQL
# As the restricted receiver identity, attempt to undo the committed synthetic
# state. The owner-installed forward-only trigger must deny it.
compose exec -T effect-db psql -U paca_effect_owner -d paca_effects -v ON_ERROR_STOP=1 <<'SQL'
BEGIN;
SET LOCAL ROLE paca_effect_receiver;
DO $probe$
BEGIN
    BEGIN
        UPDATE paca_effect_receiver.documents SET state='pending', revision=0
        WHERE state='reviewed';
        RAISE EXCEPTION 'receiver unexpectedly allowed reset';
    EXCEPTION WHEN insufficient_privilege THEN
        NULL;
    END;
END;
$probe$;
ROLLBACK;
SQL
document_state="$(compose exec -T effect-db psql -U paca_effect_owner -d paca_effects -Atq -v ON_ERROR_STOP=1 <<SQL
SELECT state || ':' || revision FROM paca_effect_receiver.documents
WHERE tenant_id='tenant-e2e' AND resource_id='$EFFECT_RESOURCE_ID';
SQL
)"
[[ "$document_state" == "reviewed:1" ]] || {
  echo "Upstream durable effect/receipt evidence mismatch" >&2; exit 1;
}
echo "Containerized production-gateway/agent-host demonstration passed."
echo "The agent used a deterministic model and synthetic Keycloak service identities."
echo "The agent had no direct route to the gateway database, OPA, API, Keycloak, upstream receiver or upstream database."
