"""Offline prototype evidence index. No credentials, external services or source bodies."""
import ast
import csv
import hashlib
import json
import subprocess
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
COMPONENTS = (
    "production_service/paca_service/auth.py", "production_service/opa/policies/authz.rego",
    "production_service/opa/remote_auth/system_authz.rego", "production_service/paca_service/store.py",
    "production_service/paca_service/data_protection.py", "production_service/paca_service/app.py",
    "production_service/auth0/credentials-exchange.js", "production_service/auth0/dashboard-mfa.js",
    "agent/mcp_stdio.py", "agent/langgraph_adapter.py",
    "production_service/scripts/railway_prototype_backup.py",
    "production_service/scripts/railway_prototype_migrate.py",
)
CHECKS = {
    "tenant_context": "test_signed_tenant_context_cannot_be_replayed_in_a_new_transaction",
    "permit": "test_concurrent_claim_consumes_permit_at_most_once_and_replays_durably",
    "containment": "test_incident_containment_suspends_application_and_revokes_permits_atomically",
    "output_policy": "test_policy_activated_during_adapter_call_controls_output_release",
    "identity": "test_both_profiles_and_drift",
    "tool_scope": "test_scope_and_notifications",
    "recovery": "test_runner_failure_signal_is_redacted",
    "integration": "test_keycloak_oidc_token_runs_the_real_authorization_and_execution_flow",
}


def git(*args):
    return subprocess.check_output(["git", *args], cwd=ROOT).decode().strip()


def counts(name, field):
    with (ROOT / "docs" / name).open(encoding="utf-8", newline="") as stream:
        return Counter(row[field] for row in csv.DictReader(stream))


def build():
    if git("status", "--porcelain", "--untracked-files=no"):
        raise SystemExit("Tracked changes prevent attributing the index to HEAD")
    paths = set(git("ls-files").splitlines())
    if not set(COMPONENTS) <= paths:
        raise SystemExit("Missing tracked component")
    locations = {}
    for path in sorted(paths):
        if not path.startswith(("agent/tests/test_", "production_service/tests/test_")):
            continue
        if not path.endswith(".py"):
            continue
        for node in ast.walk(ast.parse((ROOT / path).read_bytes())):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name in CHECKS.values():
                if node.name in locations:
                    raise SystemExit("Ambiguous test reference: " + node.name)
                locations[node.name] = {"file": path, "line": node.lineno, "test": node.name}
    missing = set(CHECKS.values()) - locations.keys()
    if missing:
        raise SystemExit("Missing tests: " + ", ".join(sorted(missing)))
    return {
        "scope": "Selected source and test references only. No execution or compliance attestation.",
        "revision": git("rev-parse", "HEAD"), "tree": git("rev-parse", "HEAD^{tree}"),
        "sha256": {p: hashlib.sha256((ROOT / p).read_bytes()).hexdigest() for p in COMPONENTS},
        "test_references": {k: locations[v] for k, v in CHECKS.items()},
        "owasp_dispositions": counts("OWASP_REVIEW.csv", "disposition"),
        "csa_assessments": counts("AICM_V1_1_SCOPE.csv", "assessment"),
    }


if __name__ == "__main__":
    print(json.dumps(build(), sort_keys=True, indent=2))
