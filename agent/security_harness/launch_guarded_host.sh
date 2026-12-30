# Sourced by the two local harnesses. The trusted owner supplies exact peers,
# mounts and environment names; never derive the policy from container config.
guarded_host_launch() {
  local root="$1" private_dir="$2" project="$3" application="$4"
  local peers="$5" mounts="$6" allowed_env="$7"
  shift 7
  local gate="$private_dir/startup-gate" policy="$private_dir/host-policy.json"
  local host_name="$project-guarded-host" nonce image_id image_env id status
  (umask 077; set -o noclobber; : > "$gate") || return 1
  chmod 0644 "$gate" || return 1
  nonce="$(python -c 'import secrets; print(secrets.token_hex(32))')" || return 1
  image_id="$(docker image inspect "$project-agent-host" --format '{{.Id}}')" || return 1
  image_env="$(docker image inspect "$image_id" --format '{{json .Config.Env}}')" || return 1
  # The guarded image's application has not started: the kernel guard blocks
  # until the owner checks the running container and releases its bind file.
  if ! compose run --detach --no-deps --name "$host_name" \
       -v "$gate:/run/paca-startup-gate:ro" \
       -e "PACA_HOST_STARTUP_NONCE=$nonce" "$@" agent-host >/dev/null; then
    docker rm -f "$host_name" >/dev/null 2>&1 || true
    return 1
  fi
  id="$(docker inspect "$host_name" --format '{{.Id}}')" || {
    docker rm -f "$host_name" >/dev/null 2>&1 || true; return 1;
  }
  if ! (umask 077; python - "$policy" "$id" "$image_id" "$application" \
        "$peers" "$mounts" "$gate" "$allowed_env" "$image_env" <<'PY'
import json, os, sys
path, cid, image, application, peers, mounts, gate, extra, image_env = sys.argv[1:]
approved_mounts = json.loads(mounts)
approved_mounts.append({"Type": "bind", "Source": os.path.realpath(gate),
                        "Destination": "/run/paca-startup-gate", "RW": False})
env = {item.split("=", 1)[0] for item in json.loads(image_env) or []}
env.update(extra.split())
env.add("PACA_HOST_STARTUP_NONCE")
with open(path, "x") as output:
    json.dump({"container_id": cid, "image_id": image,
               "command": ["python", application],
               "networks": json.loads(peers), "mounts": approved_mounts,
               "environment": sorted(env)}, output)
PY
  ); then
    docker rm -f "$host_name" >/dev/null 2>&1 || true
    return 1
  fi
  if ! PYTHONPATH="$root" python -m agent.host_boundary verify-docker "$policy" \
       --release-nonce "$nonce"; then
    docker rm -f "$host_name" >/dev/null 2>&1 || true
    return 1
  fi
  if ! status="$(timeout 300 docker wait "$host_name")"; then
    docker rm -f "$host_name" >/dev/null 2>&1 || true
    return 1
  fi
  docker logs "$host_name"
  docker rm "$host_name" >/dev/null
  [[ "$status" == 0 ]]
}
