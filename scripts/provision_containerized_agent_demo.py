from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from pathlib import Path
from urllib.error import URLError
from urllib.parse import urlencode
from urllib.request import Request, urlopen
import ssl

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "production_service"))

from paca_provision import build_psql_script, validate_manifest
from paca_service.auth import JWTAuthenticator


def fetch_json(url: str, context: ssl.SSLContext, timeout: float = 3.0) -> dict:
    with urlopen(url, timeout=timeout, context=context) as response:
        payload = json.loads(response.read())
    if not isinstance(payload, dict):
        raise RuntimeError("identity_provider_response_invalid")
    return payload


def main() -> int:
    cert_file = os.environ["SSL_CERT_FILE"]
    context = ssl.create_default_context(cafile=cert_file)
    proxy_port = os.environ.get("PACA_DEMO_PROXY_PORT", "18443")
    proxy_base = f"https://127.0.0.1:{proxy_port}"
    realm_base = f"{proxy_base}/realms/paca"

    metadata_url = f"{realm_base}/.well-known/openid-configuration"
    metadata = None
    last_error = None
    deadline = time.monotonic() + 120
    print("Waiting up to 120 seconds for Keycloak OIDC discovery through the TLS proxy...", flush=True)
    while time.monotonic() < deadline:
        try:
            metadata = fetch_json(metadata_url, context, timeout=3)
            break
        except (URLError, TimeoutError, OSError, ValueError) as exc:
            last_error = exc
            time.sleep(1)
    if metadata is None or not isinstance(metadata.get("issuer"), str):
        detail = (
            f"{type(last_error).__name__}: {last_error}"
            if last_error is not None
            else "no metadata response"
        )
        raise RuntimeError(f"test_oidc_realm_not_ready: {detail}")
    print("Keycloak OIDC discovery is ready.", flush=True)

    token_url = f"{realm_base}/protocol/openid-connect/token"
    form = urlencode({
        "grant_type": "client_credentials",
        "client_id": os.environ["PACA_DEMO_OWNER_CLIENT_ID"],
        "client_secret": os.environ["PACA_DEMO_OWNER_CLIENT_SECRET"],
    }).encode("ascii")
    request = Request(
        token_url,
        data=form,
        headers={"Content-Type": "application/x-www-form-urlencoded"},
        method="POST",
    )
    with urlopen(request, timeout=5, context=context) as response:
        token_payload = json.loads(response.read())
    token = token_payload.get("access_token") if isinstance(token_payload, dict) else None
    if not isinstance(token, str) or not token:
        raise RuntimeError("test_oidc_access_token_missing")

    # Verify the synthetic token cryptographically before using its claims to
    # provision the owner-scoped resource fixture.
    jwks_url = f"{realm_base}/protocol/openid-connect/certs"
    principal = JWTAuthenticator(
        issuer=metadata["issuer"],
        audience="paca-api",
        jwks_url=jwks_url,
        timeout_seconds=5,
    ).authenticate(token)
    print("Verified the synthetic Keycloak access token against JWKS.", flush=True)

    manifest = validate_manifest({
        "resources": [
            {
                "tenant_id": principal.tenant_id,
                "resource_id": os.environ["PACA_DEMO_RESOURCE_ID"],
                "owner_id": principal.subject,
                "kind": "file",
                "attributes": {"relative_path": "owner-check.txt"},
            },
            {
                "tenant_id": principal.tenant_id,
                "resource_id": os.environ["PACA_DEMO_DENIED_RESOURCE_ID"],
                "owner_id": "not-" + principal.subject,
                "kind": "file",
                "attributes": {"relative_path": "owner-check.txt"},
            },
        ]
    })
    sql = build_psql_script(manifest, "containerized-production-agent-demo")
    project = os.environ["PACA_DEMO_PROJECT"]
    env_file = os.environ["PACA_DEMO_ENV_FILE"]
    command = [
        "docker", "compose", "--project-name", project,
        "--env-file", env_file,
        "-f", str(ROOT / "production_service/compose.yaml"),
        "-f", str(ROOT / "production_service/agent-host-demo.compose.yaml"),
        "exec", "-T", "database",
        "psql", "--no-psqlrc", "--no-password", "--quiet",
        "--set=ON_ERROR_STOP=1", "--single-transaction",
        "--username", "paca", "--dbname", "paca",
    ]
    result = subprocess.run(
        command, input=sql, text=True, capture_output=True, check=False
    )
    if result.returncode:
        raise RuntimeError("trusted_demo_resource_provisioning_failed")
    print(
        "Provisioned two synthetic file resources using a JWT-verified "
        f"owner identity in tenant {principal.tenant_id!r}."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
