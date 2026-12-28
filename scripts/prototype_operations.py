"""Evaluate a redacted PACA++ operator snapshot offline; never contact a service.

This is detection and review support, not a trusted attestation or an alert
delivery service. Missing, malformed or stale observations are not healthy.
"""
from __future__ import annotations

import json
import math
import re
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

REQUIRED_CHECKS = frozenset({
    "python-and-postgres", "opa-policy", "local-e2e-demo",
    "containerized-agent-host-demo", "CodeQL Python analysis",
    "Container vulnerability inventory and SBOM",
    "Generate hash-locked dependency manifests",
    *(f"Python dependency audit ({component})" for component in (
        "production-service", "backup-runner", "agent-runtime",
        "prototype", "legacy-policy-engine",
    )),
})
DATABASES = {"postgres", "railway"}
BACKUP_REQUIRED = {
    "PACA_BACKUP_DATABASE_URL", "PACA_BACKUP_ENCRYPTION_KEY_HEX", "DB_CA_PEM",
    "AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "S3_BUCKET", "S3_ENDPOINT",
}
BACKUP_FORBIDDEN = {
    "DATABASE_URL", "PACA_DATABASE_URL", "PACA_RUNTIME_DATABASE_URL",
    "PACA_MIGRATOR_DATABASE_URL", "PACA_TENANT_CONTEXT_HMAC_KEY",
}
SERVICE_NAMES = {"paca-api", "paca-opa", "paca-migration-runner", "paca-backup-runner"}
HEX = re.compile(r"[0-9a-f]{64}")
VARIABLE = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,127}")
OBJECT = re.compile(r"[a-z0-9][a-z0-9-]{0,30}/postgres-(\d{8}T\d{6}Z)-[0-9a-f]{32}\.pacaenc")


def mapping(value):
    return value if isinstance(value, dict) else {}


def items(value):
    return value if isinstance(value, list) else []


def timestamp(value):
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        return parsed.astimezone(UTC) if parsed.tzinfo else None
    except (ValueError, OverflowError):
        return None


def fresh(value, now, maximum):
    time = timestamp(value)
    return time is not None and timedelta(0) <= now - time <= maximum


def names(value):
    if not isinstance(value, list) or any(
        not isinstance(name, str) or not VARIABLE.fullmatch(name) for name in value
    ):
        return None
    return set(value) if len(value) == len(set(value)) else None


def credential_status(snapshot):
    services = mapping(snapshot.get("variable_names"))
    issues = []
    for service in sorted(SERVICE_NAMES):
        inventory = names(services.get(service))
        if inventory is None:
            issues.append("variable_inventory_missing:" + service)
            continue
        if service == "paca-backup-runner":
            if not BACKUP_REQUIRED <= inventory:
                issues.append("backup_required_configuration_missing")
            if BACKUP_FORBIDDEN & inventory:
                issues.append("backup_non_backup_credentials_present")
        elif any(name.startswith(("AWS_", "S3_", "PACA_BACKUP_")) for name in inventory):
            # API audit-export storage may intentionally be independently
            # credentialed. Flag it for separation review, never delete it.
            issues.append("storage_or_backup_configuration_requires_review:" + service)
    identity = mapping(snapshot.get("backup_identity_audit"))
    audited = [mapping(item).get("database") for item in items(identity.get("tested_databases"))]
    if not (
        identity.get("event") == "PACA_PROTOTYPE_BACKUP_IDENTITY_AUDIT_PASS"
        and identity.get("backup_role") == "paca_backup"
        and len(audited) == len(DATABASES)
        and all(isinstance(name, str) for name in audited)
        and set(audited) == DATABASES
        and identity.get("persistent_database_write_privileges_detected") is False
        and identity.get("security_definer_functions_executable") is False
    ):
        issues.append("backup_identity_evidence_missing_or_incomplete")
    if snapshot.get("runtime_audit_migration_disabled") is not True:
        issues.append("runtime_identity_evidence_missing")
    return issues


def governance_status(snapshot):
    ruleset = mapping(snapshot.get("main_ruleset"))
    issues = []
    scopes = mapping(mapping(ruleset.get("conditions")).get("ref_name"))
    if (ruleset.get("enforcement") != "active"
            or ruleset.get("target") != "branch"
            or not any(ref in items(scopes.get("include"))
                       for ref in ("~DEFAULT_BRANCH", "refs/heads/main"))
            or items(scopes.get("exclude"))):
        issues.append("main_ruleset_scope_not_proven")
    rules = {rule.get("type"): mapping(rule.get("parameters"))
             for rule in items(ruleset.get("rules")) if isinstance(rule, dict)
             and isinstance(rule.get("type"), str)}
    checks = rules.get("required_status_checks", {})
    contexts = {check.get("context") for check in items(checks.get("required_status_checks"))
                if isinstance(check, dict) and isinstance(check.get("context"), str)}
    if not REQUIRED_CHECKS <= contexts or checks.get("strict_required_status_checks_policy") is not True:
        issues.append("required_ci_gate_incomplete")
    if not {"deletion", "non_fast_forward"} <= rules.keys():
        issues.append("branch_integrity_gate_incomplete")
    review = rules.get("pull_request", {})
    count = review.get("required_approving_review_count")
    if (type(count) is not int or count < 1 or review.get("dismiss_stale_reviews_on_push") is not True
            or review.get("require_last_push_approval") is not True
            or review.get("required_review_thread_resolution") is not True):
        issues.append("independent_review_gate_incomplete")
    if ruleset.get("bypass_actors") != []:
        issues.append("review_bypass_requires_owner_assessment")
    return issues


def verified_backup_time(evidence):
    event = mapping(evidence)
    if (event.get("event") != "PACA_PROTOTYPE_BACKUP_RESTORE_PASS"
            or event.get("reconciled_orphan") is True
            or event.get("downloaded_and_decrypted") is not True):
        return None
    key = event.get("object_key")
    match = OBJECT.fullmatch(key) if isinstance(key, str) else None
    if not match or event.get("evidence_object_key") != key + ".evidence.pacaenc":
        return None
    for field in ("encrypted_sha256", "plaintext_archive_sha256", "evidence_encrypted_sha256"):
        value = event.get(field)
        if not isinstance(value, str) or not HEX.fullmatch(value):
            return None
    restores = items(mapping(event.get("restore_test")).get("restored_databases"))
    databases = [mapping(item).get("database") for item in restores]
    if (event.get("database_count") != len(DATABASES) or len(databases) != len(DATABASES)
            or not all(isinstance(name, str) for name in databases) or set(databases) != DATABASES
            or any(mapping(item).get("data_integrity_verified") is not True for item in restores)):
        return None
    try:
        started = datetime.strptime(match.group(1), "%Y%m%dT%H%M%SZ").replace(tzinfo=UTC)
    except ValueError:
        return None
    verified = timestamp(event.get("verified_at"))
    if verified is None or started > verified:
        return None
    if event.get("backup_started_at") is not None and timestamp(event["backup_started_at"]) != started:
        return None
    return started, verified


def recovery_status(snapshot, now):
    issues = []
    result = verified_backup_time(snapshot.get("last_scheduled_restore"))
    if result is None:
        issues.append("verified_scheduled_restore_missing")
    else:
        started, verified = result
        if verified > now or not timedelta(0) <= now - started <= timedelta(hours=24):
            issues.append("recovery_point_stale_or_invalid")
    # Archived objects require separate read-only inventory and reconciliation;
    # an audit or orphan restoration cannot reset the scheduled backup clock.
    if snapshot.get("archive_reconciliation_complete") is not True:
        issues.append("archive_reconciliation_outstanding")
    return issues


def number(value):
    return type(value) in (int, float) and math.isfinite(value)


def operational_status(snapshot, now):
    issues = []
    current = mapping(snapshot.get("operations"))
    if not fresh(current.get("observed_at"), now, timedelta(minutes=15)):
        return ["operational_observations_missing_or_stale"]
    if current.get("latest_scheduled_backup_outcome") != "succeeded":
        issues.append("latest_backup_failed_or_unknown")
    if current.get("api_enforcement_ready") is not True:
        issues.append("api_enforcement_unready_or_unknown")
    if current.get("opa_ready") is not True:
        issues.append("opa_unready_or_unknown")
    for metric in ("database_volume_percent", "database_connection_percent"):
        value = current.get(metric)
        if not number(value) or not 0 <= value <= 100:
            issues.append(metric + "_unknown")
        elif value >= 80:
            issues.append(metric + "_high")
    # Aggregate counts from the same documented 5-minute observation window.
    for metric in ("api_5xx_count", "opa_transport_failure_count", "internal_monitor_failure_count"):
        value = current.get(metric)
        if type(value) is not int or value < 0:
            issues.append(metric + "_unknown")
        elif value >= (1 if metric == "internal_monitor_failure_count" else 3):
            issues.append(metric + "_elevated")
    return issues


def evaluate(snapshot, now):
    if not isinstance(snapshot, dict):
        raise ValueError("invalid snapshot")
    # Reject stale inventory for a release decision; do not turn unknown into pass.
    observations_current = fresh(snapshot.get("observed_at"), now, timedelta(hours=24))
    priorities = {
        "1_credential_isolation": credential_status(snapshot),
        "2_review_governance": governance_status(snapshot),
        "3_recovery_assurance": recovery_status(snapshot, now),
        "4_operational_detection": operational_status(snapshot, now),
    }
    if not observations_current:
        priorities["1_credential_isolation"].append("snapshot_missing_or_stale")
        priorities["2_review_governance"].append("snapshot_missing_or_stale")
    return {
        "scope": "redacted operator observations; not independently authenticated or release approval",
        "priorities": priorities,
        "attention_required": any(priorities.values()),
    }


def unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate key")
        result[key] = value
    return result


def main():
    if len(sys.argv) != 2:
        print("Usage: python scripts/prototype_operations.py REDACTED_SNAPSHOT.json", file=sys.stderr)
        return 2
    try:
        with Path(sys.argv[1]).open("rb") as stream:
            raw = stream.read(1_000_001)
        if len(raw) > 1_000_000:
            raise ValueError("snapshot too large")
        snapshot = json.loads(raw, object_pairs_hook=unique)
        result = evaluate(snapshot, datetime.now(UTC))
    except (OSError, ValueError, TypeError, RecursionError, OverflowError):
        print('{"attention_required":true,"error":"invalid_snapshot"}')
        return 2
    print(json.dumps(result, sort_keys=True, indent=2))
    return 1 if result["attention_required"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
