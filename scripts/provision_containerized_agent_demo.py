from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "production_service"))

from paca_provision import build_psql_script, validate_manifest  # noqa: E402


IDENTITY_PROBE = r"""
import json
import os
import ssl
import time
from urllib.error import URLError
from urllib.parse import urlencode
from urllib.request import Request, urlopen

from paca_service.auth import JWTAuthenticator

MAX_IDENTITY_RESPONSE_BYTES = 1_000_000


def read_json_response(response):
    raw = response.read(MAX_IDENTITY_RESPONSE_BYTES + 1)
    if len(raw) > MAX_IDENTITY_RESPONSE_BYTES:
        raise ValueError("identity provider response exceeded 1 MiB")
    payload = json.loads(raw)
    if not isinstance(payload, dict):
        raise ValueError("identity provider response must be a JSON object")
    return payload


context = ssl.create_default_context(cafile=os.environ["SSL_CERT_FILE"])
realm_base = "https://keycloak:8443/realms/paca"
metadata_url = realm_base + "/.well-known/openid-configuration"
metadata = None
last_error = None
deadline = time.monotonic() + 120
while time.monotonic() < deadline:
    try:
        with urlopen(metadata_url, timeout=3, context=context) as response:
            metadata = read_json_response(response)
        break
    except (URLError, TimeoutError, OSError, ValueError) as exc:
        last_error = exc
        time.sleep(1)
if not isinstance(metadata, dict) or not isinstance(metadata.get("issuer"), str):
    raise RuntimeError(f"test_oidc_realm_not_ready: {last_error!r}")
if metadata["issuer"] != os.environ["PACA_JWT_ISSUER"]:
    raise RuntimeError("test_oidc_discovery_issuer_does_not_match_gateway_configuration")

form = urlencode({
    "grant_type": "client_credentials",
    "client_id": os.environ["PACA_DEMO_OWNER_CLIENT_ID"],
    "client_secret": os.environ["PACA_DEMO_OWNER_CLIENT_SECRET"],
}).encode("ascii")
request = Request(
    realm_base + "/protocol/openid-connect/token",
    data=form,
    headers={"Content-Type": "application/x-www-form-urlencoded"},
    method="POST",
)
with urlopen(request, timeout=8, context=context) as response:
    token_payload = read_json_response(response)
token = token_payload.get("access_token") if isinstance(token_payload, dict) else None
if not isinstance(token, str) or not token:
    raise RuntimeError("test_oidc_access_token_missing")

principal = JWTAuthenticator(
    issuer=os.environ["PACA_JWT_ISSUER"],
    audience=os.environ["PACA_JWT_AUDIENCE"],
    jwks_url=os.environ["PACA_JWT_JWKS_URL"],
    timeout_seconds=5,
).authenticate(token)
print(json.dumps({
    "tenant_id": principal.tenant_id,
    "subject": principal.subject,
}))
"""


def main() -> int:
    project = os.environ["PACA_DEMO_PROJECT"]
    env_file = os.environ["PACA_DEMO_ENV_FILE"]
    compose_prefix = [
        "docker", "compose", "--project-name", project,
        "--env-file", env_file,
        "-f", str(ROOT / "production_service/compose.yaml"),
        "-f", str(ROOT / "production_service/agent-host-demo.compose.yaml"),
    ]

    # Run the identity check as a one-off container using the production API
    # image and its control-plane network. No host-published Keycloak/proxy
    # port is required; the agent still reaches the API only through Nginx.
    identity_env = os.environ.copy()
    identity_env["PACA_DEMO_OWNER_CLIENT_ID"] = os.environ["PACA_DEMO_OWNER_CLIENT_ID"]
    identity_env["PACA_DEMO_OWNER_CLIENT_SECRET"] = os.environ["PACA_DEMO_OWNER_CLIENT_SECRET"]
    identity_command = compose_prefix + [
        "run", "--rm", "-T", "--no-deps", "--entrypoint", "python",
        "-e", "PACA_DEMO_OWNER_CLIENT_ID",
        "-e", "PACA_DEMO_OWNER_CLIENT_SECRET",
        "api", "-c", IDENTITY_PROBE,
    ]
    identity_result = subprocess.run(
        identity_command, env=identity_env, text=True,
        capture_output=True, check=False,
    )
    if identity_result.returncode:
        detail = identity_result.stderr[-3000:]
        raise RuntimeError(f"test_identity_verification_failed: {detail}")
    try:
        identity = json.loads(identity_result.stdout.strip().splitlines()[-1])
        tenant_id = identity["tenant_id"]
        subject = identity["subject"]
    except (IndexError, KeyError, TypeError, ValueError) as exc:
        raise RuntimeError("test_identity_verification_output_invalid") from exc

    manifest = validate_manifest({
        "resources": [
            {
                "tenant_id": tenant_id,
                "resource_id": os.environ["PACA_DEMO_RESOURCE_ID"],
                "owner_id": subject,
                "kind": "file",
                "attributes": {"relative_path": "owner-check.txt"},
            },
            {
                "tenant_id": tenant_id,
                "resource_id": os.environ["PACA_DEMO_DENIED_RESOURCE_ID"],
                "owner_id": "not-" + subject,
                "kind": "file",
                "attributes": {"relative_path": "owner-check.txt"},
            },
        ]
    })
    sql = build_psql_script(manifest, "containerized-production-agent-demo")
    psql_command = compose_prefix + [
        "exec", "-T", "database",
        "psql", "--no-psqlrc", "--no-password", "--quiet",
        "--set=ON_ERROR_STOP=1", "--single-transaction",
        "--username", "paca", "--dbname", "paca",
    ]
    result = subprocess.run(
        psql_command, input=sql, text=True, capture_output=True, check=False
    )
    if result.returncode:
        raise RuntimeError("trusted_demo_resource_provisioning_failed")
    print(
        "Provisioned two synthetic file resources from a JWT-verified "
        f"owner identity in tenant {tenant_id!r}."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
