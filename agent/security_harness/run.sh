#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CERT_DIR="$(mktemp -d "${RUNNER_TEMP:-/tmp}/paca-host-isolation-certs.XXXXXX")"
PROJECT="paca-host-isolation-$$"
chmod 700 "${CERT_DIR}"

openssl req -x509 -newkey rsa:2048 -sha256 -nodes -days 1 \
  -keyout "${CERT_DIR}/server.key" \
  -out "${CERT_DIR}/server.crt" \
  -subj "/CN=paca-gateway" \
  -addext "subjectAltName=DNS:paca-gateway" \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "extendedKeyUsage=serverAuth"
chmod 644 "${CERT_DIR}/server.key"  # Ephemeral test key for the mock gateway only.
export PACA_HARNESS_CERT_DIR="${CERT_DIR}"

cd "${SCRIPT_DIR}"
compose() {
  docker compose --project-name "$PROJECT" -f compose.yaml "$@"
}
cleanup() {
  compose down --volumes --remove-orphans >/dev/null 2>&1 || true
  rm -rf "$CERT_DIR"
}
trap cleanup EXIT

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

compose up -d --build --wait --wait-timeout 120 paca-gateway protected-db downstream-api
PACA_BYPASS_TARGETS_JSON="$(bypass_targets protected-db downstream-api)"
compose build agent-host
source "$SCRIPT_DIR/launch_guarded_host.sh"
ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
PEERS="$(python - "$PROJECT" "$(docker inspect "$(compose ps -q paca-gateway)" --format '{{.Id}}')" <<'PY'
import json, sys
print(json.dumps({sys.argv[1] + "_agent_gateway": [sys.argv[2]]}))
PY
)"
MOUNTS="$(python - "$CERT_DIR/server.crt" <<'PY'
import json, os, sys
print(json.dumps([{"Type": "bind", "Source": os.path.realpath(sys.argv[1]),
                   "Destination": "/run/paca-certs/server.crt", "RW": False}]))
PY
)"
guarded_host_launch "$ROOT" "$CERT_DIR" "$PROJECT" /opt/paca-host/host_probe.py \
  "$PEERS" "$MOUNTS" "PACA_BASE_URL SSL_CERT_FILE PACA_BYPASS_TARGETS_JSON" \
  -e "PACA_BYPASS_TARGETS_JSON=$PACA_BYPASS_TARGETS_JSON"
