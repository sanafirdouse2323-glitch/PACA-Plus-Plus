"""Evaluate a redacted PACA++ operator snapshot offline; never contact a service.

This is detection and review support, not a trusted attestation or an alert
delivery service. Missing, malformed or stale observations are not healthy.
"""
from __future__ import annotations

import json
import math
import re
import sys
from collections import Counter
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
PROJECT_ID = "27fec568-776a-44aa-b58f-2f1c6f12f9f1"
ENVIRONMENT_ID = "067db31f-f9bc-4266-88aa-f3b0f22c42b1"
BACKUP_REQUIRED = {
    "PACA_BACKUP_DATABASE_URL", "PACA_BACKUP_ENCRYPTION_KEY_HEX", "DB_CA_PEM",
    "AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "S3_BUCKET", "S3_ENDPOINT",
}
BACKUP_FORBIDDEN = {
    "DATABASE_URL", "PACA_DATABASE_URL", "PACA_RUNTIME_DATABASE_URL",
    "PACA_MIGRATOR_DATABASE_URL", "PACA_TENANT_CONTEXT_HMAC_KEY",
    "PACA_RUNTIME_PASSWORD", "PACA_EVIDENCE_ENCRYPTION_KEY_HEX",
    "PACA_METRICS_BEARER_TOKEN", "PACA_OPA_BEARER_TOKEN",
    "PACA_OPA_OAUTH_CLIENT_SECRET", "PACA_API_BEARER_TOKEN",
    "PACA_API_OAUTH_CLIENT_SECRET", "PACA_OPA_TLS_CLIENT_KEY_PEM_B64",
    "PACA_OPA_TLS_KEY_PEM_B64", "PACA_SECURITY_ANALYST_API_KEY",
    "PACA_BACKUP_PROVISION_URL", "PACA_MIGRATOR_ONETIME_VERIFIER",
    "PACA_TEST_ADMIN_DATABASE_URL",
}
AUDIT_REQUIRED = {"PACA_MIGRATOR_DATABASE_URL", "PACA_RUNTIME_DATABASE_URL", "DB_CA_PEM"}
AUDIT_EXCESS = {
    "DATABASE_URL", "PACA_DATABASE_URL", "PACA_RUNTIME_PASSWORD",
    "PACA_TENANT_CONTEXT_HMAC_KEY", "PACA_MIGRATOR_ONETIME_VERIFIER",
    "PACA_BACKUP_PROVISION_URL", "PACA_MIGRATION_APPLY_CONFIRMATION",
}
SERVICE_NAMES = {"paca-api", "paca-opa", "paca-migration-runner", "paca-backup-runner"}
HEX = re.compile(r"[0-9a-f]{64}")
REVISION = re.compile(r"[0-9a-f]{40}")
EXECUTION_ID = re.compile(r"[A-Za-z0-9_-]{1,128}")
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


def matches(pattern, value):
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def credential_status(snapshot, now):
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
        # The hosted target uses private mTLS. A variable stripped by a
        # startup wrapper still exists in configuration and is not retired.
        if service == "paca-api" and (
            any(name.startswith("PACA_OPA_OAUTH_") for name in inventory)
            or "PACA_OPA_BEARER_TOKEN" in inventory
        ):
            issues.append("hosted_mtls_api_has_legacy_opa_credentials")
        if service == "paca-opa" and "PACA_OPA_AUTH_CONFIG_JSON" in inventory:
            issues.append("hosted_mtls_opa_has_legacy_token_configuration")
        if service == "paca-migration-runner":
            if "PACA_MIGRATOR_DATABASE_URL" not in inventory:
                issues.append("migrator_dedicated_configuration_missing")
            if not AUDIT_REQUIRED <= inventory:
                issues.append("migration_audit_inputs_incomplete")
            if AUDIT_EXCESS & inventory:
                issues.append("migration_standing_bootstrap_configuration_requires_review")
            if "PACA_TEST_ADMIN_DATABASE_URL" in inventory:
                issues.append("migration_ci_admin_configuration_requires_review")
    staged_count = snapshot.get("staged_change_count")
    if type(staged_count) is not int or staged_count < 0:
        issues.append("staged_configuration_inventory_missing")
    elif staged_count:
        # The candidate expects a clean staged environment. Inspect any
        # staged changes separately rather than assuming live names apply.
        issues.append("staged_configuration_requires_review")
    revisions = mapping(snapshot.get("deployed_revisions"))
    main = snapshot.get("live_main_revision")
    if not matches(REVISION, main) or any(revisions.get(service) != main for service in SERVICE_NAMES):
        issues.append("live_source_revision_alignment_not_proven")
    identity = mapping(snapshot.get("backup_identity_audit"))
    audited = [mapping(item).get("database") for item in items(identity.get("tested_databases"))]
    if not (
        identity.get("event") == "PACA_PROTOTYPE_BACKUP_IDENTITY_AUDIT_PASS"
        and fresh(snapshot.get("backup_identity_observed_at"), now, timedelta(hours=24))
        and identity.get("backup_role") == "paca_backup"
        and identity.get("effective_memberships") == ["pg_read_all_data"]
        and identity.get("bypass_rls_enabled") is True
        and identity.get("all_tenant_data_readable") is True
        and identity.get("temporary_database_privilege_is_session_scoped") is True
        and identity.get("changes_applied") is False
        and identity.get("credentials_returned") is False
        and len(audited) == len(DATABASES)
        and all(isinstance(name, str) for name in audited)
        and set(audited) == DATABASES
        and identity.get("persistent_database_write_privileges_detected") is False
        and identity.get("security_definer_functions_executable") is False
    ):
        issues.append("backup_identity_evidence_missing_or_incomplete")
    if (snapshot.get("runtime_audit_migration_disabled") is not True
            or not fresh(snapshot.get("runtime_audit_observed_at"), now, timedelta(hours=24))):
        issues.append("runtime_identity_evidence_missing")
    # The runtime-role check proves nothing about the dedicated migration login.
    # Require separately observed, revision-bound restricted-login preflight evidence.
    migrator_revision = revisions.get("paca-migration-runner")
    if not (
        snapshot.get("migrator_preflight_migration_disabled") is True
        and fresh(snapshot.get("migrator_preflight_observed_at"), now, timedelta(hours=24))
        and matches(REVISION, migrator_revision)
        and snapshot.get("migrator_preflight_revision") == migrator_revision
    ):
        issues.append("migrator_identity_evidence_missing")
    return issues



def auth0_status(snapshot, now):
    """Review redacted observations of the hosted tenant, not issued credentials."""
    observed = mapping(snapshot.get("auth0_review"))
    if not fresh(observed.get("observed_at"), now, timedelta(hours=24)):
        return ["auth0_review_missing_or_stale"]
    issues = []
    if (
        observed.get("issuer") != "https://paca-prototype-ai-enterprise.uk.auth0.com/"
        or observed.get("audience") != "https://paca-plus-plus-prototype/api"
        or observed.get("gateway_token_profile") != {
            "auth0": "oidc", "rfc9068": "rfc9068",
        }.get(observed.get("api_token_profile") if isinstance(
            observed.get("api_token_profile"), str) else "")
        or observed.get("gateway_token_profile") not in ("oidc", "rfc9068")
        or observed.get("signing_algorithm") != "RS256"
    ):
        issues.append("auth0_gateway_identity_contract_mismatch")
    lifetime = observed.get("access_token_lifetime_seconds")
    if (
        type(lifetime) is not int or not 1 <= lifetime <= 1800
        or observed.get("rbac_enabled") is not True
        or observed.get("permissions_in_access_token") is not True
        or observed.get("offline_access_enabled") is not False
        or observed.get("client_access_per_app") is not True
        or observed.get("user_access_per_app") is not True
        or observed.get("third_party_default_permissions_empty") is not True
        or observed.get("client_grants_least_privilege_reviewed") is not True
    ):
        issues.append("auth0_api_settings_or_grants_not_verified")
    active_digest = observed.get("active_action_source_sha256")
    if (
        not matches(HEX, active_digest)
        or active_digest != observed.get("reviewed_action_source_sha256")
        or observed.get("credentials_exchange_trigger_bound") is not True
        or observed.get("reviewed_bindings_match_registry") is not True
        or observed.get("gateway_bindings_match_review") is not True
    ):
        issues.append("auth0_deployed_workload_binding_not_verified")
    if observed.get("m2m_issuance_status") != "available":
        issues.append("auth0_m2m_issuance_not_available_or_unknown")
    # Quota and plan availability are not proofs of end-to-end acceptance.
    # Do not turn a configuration review or a paid feature's absence into pass.
    for field in ("workload_token_acceptance_verified", "dashboard_login_verified",
                  "privileged_mfa_recovery_verified", "sender_constrained_effect_verified",
                  "token_revocation_verified"):
        if observed.get(field) is not True:
            issues.append("auth0_" + field + "_missing")
    return issues

def governance_status(snapshot):
    ruleset = mapping(snapshot.get("main_ruleset"))
    issues = []
    scopes = mapping(mapping(ruleset.get("conditions")).get("ref_name"))
    if (ruleset.get("enforcement") != "active"
            or ruleset.get("target") != "branch"
            or not any(ref in items(scopes.get("include"))
                       for ref in ("~DEFAULT_BRANCH", "refs/heads/main"))
            or scopes.get("exclude") != []
            or not isinstance(scopes.get("include"), list)
            or any(not isinstance(ref, str) for ref in scopes["include"])):
        issues.append("main_ruleset_scope_not_proven")
    raw_rules = items(ruleset.get("rules"))
    rules = {rule.get("type"): mapping(rule.get("parameters"))
             for rule in raw_rules if isinstance(rule, dict)
             and isinstance(rule.get("type"), str)}
    if len(rules) != len(raw_rules):
        issues.append("ruleset_rules_invalid_or_ambiguous")
    checks = rules.get("required_status_checks", {})
    declared = items(checks.get("required_status_checks"))
    contexts = {check.get("context"): check.get("integration_id") for check in declared
                if isinstance(check, dict) and isinstance(check.get("context"), str)}
    actions_id = snapshot.get("github_actions_integration_id")
    if (len(contexts) != len(declared)
            or not REQUIRED_CHECKS <= contexts.keys()
            or checks.get("strict_required_status_checks_policy") is not True
            or checks.get("do_not_enforce_on_create", False) is not False):
        issues.append("required_ci_gate_incomplete")
    if (type(actions_id) is not int or actions_id <= 0
            or any(type(contexts.get(context)) is not int or contexts[context] != actions_id
                   for context in REQUIRED_CHECKS)):
        issues.append("required_ci_source_binding_not_proven")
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
            or ("reconciled_orphan" in event and event["reconciled_orphan"] is not False)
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
    restore = mapping(event.get("restore_test"))
    restores = items(restore.get("restored_databases"))
    source_databases = items(event.get("databases"))
    databases = [mapping(item).get("database") for item in restores]
    source_names = [mapping(item).get("name") for item in source_databases]
    if (type(event.get("database_count")) is not int or event["database_count"] != len(DATABASES)
            or restore.get("globals_export_present") is not True
            or len(databases) != len(DATABASES) or len(source_names) != len(DATABASES)
            or not all(isinstance(name, str) for name in databases + source_names)
            or set(databases) != DATABASES or set(source_names) != DATABASES):
        return None
    source_counts = {item["name"]: item.get("user_object_count") for item in source_databases}
    for item in restores:
        count = item.get("user_objects")
        if (item.get("data_integrity_verified") is not True
                or item.get("verification_level") != "snapshot_consistent_logical_data"
                or not matches(HEX, item.get("data_fingerprint_sha256"))
                or type(item.get("row_count")) is not int or item["row_count"] < 0
                or type(count) is not int or count < 0
                or type(source_counts[item["database"]]) is not int
                or source_counts[item["database"]] != count):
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
    execution = mapping(snapshot.get("last_scheduled_restore_execution"))
    execution_id = execution.get("execution_id")
    if (execution.get("trigger") != "scheduled"
            or not matches(EXECUTION_ID, execution_id)
            or execution.get("object_key") != mapping(snapshot.get("last_scheduled_restore")).get("object_key")):
        issues.append("scheduled_restore_execution_binding_missing")
    if result is None:
        issues.append("verified_scheduled_restore_missing")
    else:
        started, verified = result
        if verified > now or not timedelta(0) <= now - started <= timedelta(hours=24):
            issues.append("recovery_point_stale_or_invalid")
        completed = timestamp(execution.get("completed_at"))
        if completed is None or not verified <= completed <= now:
            issues.append("scheduled_restore_completion_not_proven")
    # Archived objects require separate read-only inventory and reconciliation;
    # an audit or orphan restoration cannot reset the scheduled backup clock.
    if snapshot.get("archive_reconciliation_complete") is not True:
        issues.append("archive_reconciliation_outstanding")
    rehearsal = mapping(snapshot.get("recovery_rehearsal"))
    declared = timestamp(rehearsal.get("declared_at"))
    ready = timestamp(rehearsal.get("enforcement_ready_at"))
    if (rehearsal.get("isolated_restore_verified") is not True
            or rehearsal.get("credential_recovery_verified") is not True
            or not matches(REVISION, rehearsal.get("source_revision"))
            or rehearsal["source_revision"] != snapshot.get("live_main_revision")
            or declared is None or ready is None or not declared <= ready <= now):
        issues.append("recovery_time_not_measured")
    elif ready - declared > timedelta(hours=4):
        issues.append("recovery_time_objective_exceeded")
    elif not fresh(rehearsal.get("enforcement_ready_at"), now, timedelta(days=30)):
        issues.append("recovery_time_evidence_stale")
    if not (
        (snapshot.get("pitr_enabled") is False and snapshot.get("pitr_decision") == "deferred_prototype")
        or (snapshot.get("pitr_enabled") is True and snapshot.get("pitr_decision") == "enabled_verified")
    ):
        issues.append("pitr_status_or_decision_not_recorded")
    return issues


def number(value):
    return type(value) is int or (type(value) is float and math.isfinite(value))


def operational_status(snapshot, now):
    issues = []
    current = mapping(snapshot.get("operations"))
    if not fresh(current.get("observed_at"), now, timedelta(minutes=15)):
        return ["operational_observations_missing_or_stale"]
    if current.get("latest_scheduled_backup_outcome") != "succeeded":
        issues.append("latest_backup_failed_or_unknown")
    else:
        latest_execution = current.get("latest_scheduled_backup_execution_id")
        verified_execution = mapping(snapshot.get("last_scheduled_restore_execution")).get("execution_id")
        if not matches(EXECUTION_ID, latest_execution) or latest_execution != verified_execution:
            issues.append("latest_backup_not_linked_to_verified_restore")
    if current.get("api_enforcement_ready") is not True:
        issues.append("api_enforcement_unready_or_unknown")
    if current.get("opa_ready") is not True:
        issues.append("opa_unready_or_unknown")
    # Zero errors may mean the monitor never ran. Require a positive, recent
    # heartbeat from the log, independently of the failure counter.
    heartbeat = timestamp(current.get("internal_monitor_last_success_at"))
    observed_at = timestamp(current.get("observed_at"))
    if (heartbeat is None or observed_at is None
            or not timedelta(0) <= observed_at - heartbeat <= timedelta(minutes=5)):
        issues.append("internal_monitor_heartbeat_missing_or_stale")
    for metric in ("database_volume_percent", "database_connection_percent"):
        value = current.get(metric)
        if not number(value) or not 0 <= value <= 100:
            issues.append(metric + "_unknown")
        elif value >= 80:
            issues.append(metric + "_high")
    # Aggregate counts from the same completed, explicitly dated window.
    window_start = timestamp(current.get("window_start"))
    window_end = timestamp(current.get("window_end"))
    observed = timestamp(current.get("observed_at"))
    if (window_start is None or window_end is None or observed is None
            or window_end - window_start != timedelta(minutes=5)
            or not timedelta(0) <= observed - window_end <= timedelta(minutes=5)):
        issues.append("operational_count_window_invalid_or_missing")
    delivery = mapping(snapshot.get("notification_delivery"))
    if (delivery.get("delivered") is not True or delivery.get("acknowledged") is not True
            or not fresh(delivery.get("observed_at"), now, timedelta(days=30))):
        issues.append("notification_delivery_not_verified")
    for metric in ("api_5xx_count", "opa_transport_failure_count", "internal_monitor_failure_count"):
        value = current.get(metric)
        if type(value) is not int or value < 0:
            issues.append(metric + "_unknown")
        elif value >= (1 if metric == "internal_monitor_failure_count" else 3):
            issues.append(metric + "_elevated")
    return issues


# Internal operator observations only. Never authorize workloads from this report.
EXERCISES = {
    "tenant_isolation": ("a_own_allowed", "b_own_allowed", "a_to_b_denied", "b_to_a_denied"),
    "workload": ("approved", "execution_succeeded", "revoked", "execution_denied"),
    "internal_incident": ("authenticated_trigger", "detected", "acknowledged", "contained",
                          "recovered", "closed"),
    "failover": ("primary_unavailable", "standby_promoted", "enforcement_ready", "data_verified"),
    "pitr": ("before_marker", "target_time", "after_marker", "isolated_restore",
             "before_present", "after_absent"),
    "archive_20261208": ("archive_identified", "isolated_restore", "integrity_verified"),
}


def exercise_status(snapshot, now):
    """Check completeness and ordering of redacted observations, never authenticity."""
    issues = []
    revision = snapshot.get("live_main_revision")
    exercises = mapping(snapshot.get("exercises"))
    counts = Counter(
        digest for name in EXERCISES
        for event in items(mapping(exercises.get(name)).get("events"))
        if matches(HEX, digest := mapping(event).get("evidence_sha256"))
    )
    for name, steps in EXERCISES.items():
        record = mapping(exercises.get(name))
        events = items(record.get("events"))
        valid = (matches(REVISION, revision) and record.get("source_revision") == revision
                 and matches(EXECUTION_ID, record.get("run_id"))
                 and len(events) == len(steps))
        previous = None
        for step, raw in zip(steps, events):
            event = mapping(raw)
            when = timestamp(event.get("at"))
            evidence = event.get("evidence_sha256")
            if (event.get("step") != step or event.get("verified") is not True
                    or not matches(HEX, evidence) or counts[evidence] != 1
                    or when is None or not fresh(event.get("at"), now, timedelta(days=30))
                    or (previous is not None and when <= previous)):
                valid = False
                break
            previous = when
        if name in ("tenant_isolation", "workload"):
            fields = (("tenant_a", "tenant_b", "principal_a", "principal_b")
                      if name == "tenant_isolation" else ("requester", "reviewer", "workload"))
            ids = [record.get(field + "_sha256") for field in fields]
            if (not all(matches(HEX, item) for item in ids) or len(set(ids)) != len(ids)
                    or record.get("independent_control_verified") is not True):
                valid = False
        if name == "internal_incident" and record.get("delivery") != "internal":
            valid = False
        if name == "pitr" and (snapshot.get("pitr_enabled") is not True
                               or snapshot.get("pitr_decision") != "enabled_verified"):
            valid = False
        if name == "archive_20261208":
            key = record.get("object_key")
            if key != "paca-prototype/postgres-20261208T064518Z.pacaenc":
                valid = False
        if not valid:
            issues.append(name + "_exercise_incomplete")
    return issues


def evaluate(snapshot, now):
    if not isinstance(snapshot, dict):
        raise ValueError("invalid snapshot")
    # Reject stale inventory for a release decision; do not turn unknown into pass.
    observations_current = fresh(snapshot.get("observed_at"), now, timedelta(hours=24))
    priorities = {
        "1_credential_isolation": credential_status(snapshot, now) + auth0_status(snapshot, now),
        "2_review_governance": governance_status(snapshot),
        "3_recovery_assurance": recovery_status(snapshot, now),
        "4_operational_detection": operational_status(snapshot, now),
        "5_enterprise_exercises": exercise_status(snapshot, now),
    }
    if snapshot.get("project_id") != PROJECT_ID or snapshot.get("environment_id") != ENVIRONMENT_ID:
        for issues in priorities.values():
            issues.append("prototype_environment_identity_not_proven")
    if not observations_current:
        for issues in priorities.values():
            issues.append("snapshot_missing_or_stale")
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


def invalid_constant(_value):
    raise ValueError("non-finite JSON constant")


def main():
    if len(sys.argv) != 2:
        print("Usage: python scripts/prototype_operations.py REDACTED_SNAPSHOT.json", file=sys.stderr)
        return 2
    try:
        with Path(sys.argv[1]).open("rb") as stream:
            raw = stream.read(1_000_001)
        if len(raw) > 1_000_000:
            raise ValueError("snapshot too large")
        snapshot = json.loads(raw, object_pairs_hook=unique, parse_constant=invalid_constant)
        result = evaluate(snapshot, datetime.now(UTC))
    except (OSError, ValueError, TypeError, RecursionError, OverflowError):
        print('{"attention_required":true,"error":"invalid_snapshot"}')
        return 2
    print(json.dumps(result, sort_keys=True, indent=2))
    return 1 if result["attention_required"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
