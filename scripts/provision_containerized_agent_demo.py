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
        raise TypeError("identity provider response must be a JSON object")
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
# Disposable Keycloak fixtures only. No hosted identities or approvals.
import httpx

fixture_clients = json.loads(os.environ["PACA_FIXTURE_CLIENTS"])
authenticator = JWTAuthenticator(
    issuer=realm_base, audience="paca-api", jwks_url=realm_base + "/protocol/openid-connect/certs",
    timeout_seconds=5,
)


def fixture_identity(client_id):
    response = enterprise_client.post(
        realm_base + "/protocol/openid-connect/token",
        data={"grant_type": "client_credentials", "client_id": client_id,
              "client_secret": fixture_clients[client_id]},
    )
    response.raise_for_status()
    token = response.json()["access_token"]
    return authenticator.authenticate(token), {"Authorization": "Bearer " + token}


def onboard(prefix, principal, tenant):
    registrar, registrar_headers = fixture_identity(prefix + "registrar-e2e-client")
    reviewer, reviewer_headers = fixture_identity(prefix + "reviewer-e2e-client")
    if ({p.tenant_id for p in (principal, registrar, reviewer)} != {tenant}
            or len({principal.subject, registrar.subject, reviewer.subject}) != 3
            or "security" not in registrar.roles or "security" not in reviewer.roles):
        raise RuntimeError("unexpected synthetic identity mapping")
    registration = enterprise_client.post(
        "/v1/applications",
        headers=registrar_headers,
        json={
            "workload_subject": principal.subject,
            "name": "Synthetic Customer Support AI",
            "owner_subject": principal.subject,
            "department_id": "support",
            "provider": "synthetic",
            "model": "support-demo-v1",
            "purpose": "Answer synthetic support questions through a controlled file read.",
            "environment": "test",
            "data_scopes": ["support-records"],
        },
    )
    if registration.status_code != 201:
        raise RuntimeError(f"synthetic registration failed: {registration.status_code}")
    if registration.json()["status"] != "pending":
        raise RuntimeError("expected pending fixture")
    application_id = registration.json()["application_id"]

    application_review = enterprise_client.post(
        f"/v1/applications/{application_id}/reviews",
        headers=reviewer_headers,
        json={
            "new_status": "approved",
            "rationale": "Synthetic workload review for the isolated demo.",
            "conditions": {},
        },
    )
    if application_review.status_code != 200:
        raise RuntimeError(f"synthetic application_review failed: {application_review.status_code}")
    if not (application_review.json()["status"] == "approved"):
        raise RuntimeError("unexpected synthetic enrollment status")

    definition = {
        "schema_version": 1,
        "allowed_actions": ["file.read", "document.update"] if tenant == "tenant-e2e" else ["file.read"],
        "data_protection": [
            {"detector": "email", "input_action": "redact", "output_action": "redact"},
            {"detector": "phone", "input_action": "redact", "output_action": "redact"},
            {"detector": "payment_card", "input_action": "block", "output_action": "block"},
            {"detector": "credential", "input_action": "block", "output_action": "block"},
            {"detector": "pan", "input_action": "block", "output_action": "block"},
        ],
    }
    policy_create = enterprise_client.post(
        "/v1/policies",
        headers=registrar_headers,
        json={
            "application_id": application_id,
            "name": "Synthetic Support Data Handling",
            "definition": definition,
        },
    )
    if policy_create.status_code != 201:
        raise RuntimeError(f"synthetic policy_create failed: {policy_create.status_code}")
    policy_id = policy_create.json()["policy_id"]

    policy_test_cases = [
        {
            "action": "file.read",
            "channel": "input",
            "payload": {"message": "Routine synthetic support request"},
            "expected_outcome": "allow",
        },
        {
            "action": "file.read",
            "channel": "input",
            "payload": {"message": "Contact input@example.test"},
            "expected_outcome": "redact",
        },
        {
            "action": "file.read",
            "channel": "output",
            "payload": {"message": "Contact output@example.test"},
            "expected_outcome": "redact",
        },
        {
            "action": "file.read",
            "channel": "input",
            "payload": {"message": "Call 415-555-2671"},
            "expected_outcome": "redact",
        },
        {
            "action": "file.read",
            "channel": "output",
            "payload": {"message": "Call 212-555-0188"},
            "expected_outcome": "redact",
        },
        {
            "action": "file.read",
            "channel": "input",
            "payload": {"message": "Card 4111111111111111"},
            "expected_outcome": "block",
        },
        {
            "action": "file.read",
            "channel": "output",
            "payload": {"message": "Card 4012888888881881"},
            "expected_outcome": "block",
        },
        {
            "action": "file.read",
            "channel": "input",
            "payload": {"api_key": "synthetic-credential-value-that-must-not-leak"},
            "expected_outcome": "block",
        },
        {
            "action": "file.read",
            "channel": "output",
            "payload": {"api_key": "synthetic-output-credential-that-must-not-leak"},
            "expected_outcome": "block",
        },
        {
            "action": "file.read",
            "channel": "input",
            "payload": {"message": "PAN ABCDE1234F"},
            "expected_outcome": "block",
        },
        {
            "action": "file.read",
            "channel": "output",
            "payload": {"message": "PAN PQRSX9876Z"},
            "expected_outcome": "block",
        },
        {
            "action": "file.export",
            "channel": "input",
            "payload": {"message": "Routine synthetic support request"},
            "expected_outcome": "block",
        },
    ]
    if tenant == "tenant-e2e":
        policy_test_cases.append({"action": "document.update", "channel": "input",
                                  "payload": {"state": "reviewed"}, "expected_outcome": "allow"})
    policy_tests = enterprise_client.post(
        f"/v1/policies/{policy_id}/versions/1/test",
        headers=registrar_headers,
        json={"cases": policy_test_cases},
    )
    if policy_tests.status_code != 200:
        raise RuntimeError(f"synthetic policy_tests failed: {policy_tests.status_code}")
    if not (policy_tests.json()["tested"] is True):
        raise RuntimeError("unexpected synthetic enrollment status")
    if not (policy_tests.json()["failed_cases"] == 0):
        raise RuntimeError("unexpected synthetic enrollment status")

    policy_review = enterprise_client.post(
        f"/v1/policies/{policy_id}/versions/1/review",
        headers=reviewer_headers,
        json={
            "decision": "approved",
            "rationale": "Synthetic policy review after the fixture tests passed.",
        },
    )
    if policy_review.status_code != 200:
        raise RuntimeError(f"synthetic policy_review failed: {policy_review.status_code}")
    if not (policy_review.json()["status"] == "approved"):
        raise RuntimeError("unexpected synthetic enrollment status")

    policy_activation = enterprise_client.post(
        f"/v1/policies/{policy_id}/versions/1/activate",
        headers=registrar_headers,
        json={"rationale": "Activate the approved synthetic support policy."},
    )
    if policy_activation.status_code != 200:
        raise RuntimeError(f"synthetic policy_activation failed: {policy_activation.status_code}")
    if not (policy_activation.json()["status"] == "active"):
        raise RuntimeError("unexpected synthetic enrollment status")


with httpx.Client(base_url="http://api:8000", trust_env=False,
                  follow_redirects=False, timeout=10, verify=context) as enterprise_client:
    other, _ = fixture_identity("paca-other-e2e-client")
    onboard("paca-", principal, "tenant-e2e")
    onboard("paca-other-", other, "tenant-other")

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
    # port is required. Governance calls use the private API ingress network;
    # the agent-facing Nginx proxy exposes execution routes only.
    identity_env = os.environ.copy()
    identity_env["PACA_DEMO_OWNER_CLIENT_ID"] = os.environ["PACA_DEMO_OWNER_CLIENT_ID"]
    identity_env["PACA_DEMO_OWNER_CLIENT_SECRET"] = os.environ["PACA_DEMO_OWNER_CLIENT_SECRET"]
    realm = json.loads(
        (ROOT / "production_service/tests/identity/keycloak-realm.json").read_text(encoding="utf-8")
    )
    fixture_ids = {
        "paca-other-e2e-client", "paca-registrar-e2e-client", "paca-reviewer-e2e-client",
        "paca-other-registrar-e2e-client", "paca-other-reviewer-e2e-client",
    }
    identity_env["PACA_FIXTURE_CLIENTS"] = json.dumps({
        entry["clientId"]: entry["secret"] for entry in realm["clients"]
        if entry["clientId"] in fixture_ids
    })
    identity_command = compose_prefix + [
        "run", "--rm", "-T", "--no-deps", "--entrypoint", "python",
        "-e", "PACA_DEMO_OWNER_CLIENT_ID",
        "-e", "PACA_DEMO_OWNER_CLIENT_SECRET",
        "-e", "PACA_FIXTURE_CLIENTS",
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

    if tenant_id != "tenant-e2e":
        raise RuntimeError("synthetic_effect_tenant_mismatch")
    manifest = validate_manifest({
        "resources": [
            {
                "tenant_id": tenant_id,
                "resource_id": os.environ["PACA_EFFECT_RESOURCE_ID"],
                "owner_id": subject,
                "kind": "document",
                "attributes": {"department_id": "support", "data_scopes": ["support-records"]},
            },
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
        "Provisioned synthetic file and document resources from a JWT-verified "
        f"owner identity in tenant {tenant_id!r}."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
