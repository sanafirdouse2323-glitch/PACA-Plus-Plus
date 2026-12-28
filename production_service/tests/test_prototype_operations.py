"""Regression cases for the offline operator evaluator; no live services."""
from __future__ import annotations

import ast
import importlib.util
from datetime import UTC, datetime, timedelta
from pathlib import Path

SPEC = importlib.util.spec_from_file_location(
    "prototype_operations", Path(__file__).resolve().parents[2] / "scripts" / "prototype_operations.py"
)
assert SPEC is not None and SPEC.loader is not None
ops = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(ops)

NOW = datetime(2026, 12, 28, 12, tzinfo=UTC)


def backup_event():
    key = "paca-prototype/postgres-20261228T100000Z-" + "a" * 32 + ".pacaenc"
    return {
        "event": "PACA_PROTOTYPE_BACKUP_RESTORE_PASS",
        "object_key": key,
        "evidence_object_key": key + ".evidence.pacaenc",
        "encrypted_sha256": "a" * 64,
        "plaintext_archive_sha256": "b" * 64,
        "evidence_encrypted_sha256": "c" * 64,
        "database_count": 2,
        "databases": [
            {"name": name, "user_object_count": 1} for name in sorted(ops.DATABASES)
        ],
        "downloaded_and_decrypted": True,
        "restore_test": {
            "globals_export_present": True,
            "restored_databases": [
                {
                    "database": name, "user_objects": 1, "row_count": 1,
                    "data_integrity_verified": True,
                    "verification_level": "snapshot_consistent_logical_data",
                    "data_fingerprint_sha256": "d" * 64,
                }
                for name in sorted(ops.DATABASES)
            ],
        },
        "verified_at": "2026-12-28T10:01:00+00:00",
    }


def test_operator_snapshot_missing_evidence_never_healthy():
    result = ops.evaluate({}, NOW)
    assert result["attention_required"]
    assert all(result["priorities"].values())


def test_operator_restore_requires_matching_inventory_and_fingerprint():
    event = backup_event()
    assert ops.verified_backup_time(event) == (
        datetime(2026, 12, 28, 10, tzinfo=UTC),
        datetime(2026, 12, 28, 10, 1, tzinfo=UTC),
    )
    event["restore_test"]["restored_databases"][0]["user_objects"] = 2
    assert ops.verified_backup_time(event) is None
    event = backup_event()
    event["reconciled_orphan"] = True
    assert ops.verified_backup_time(event) is None


def test_operator_restore_requires_scheduled_execution_not_manual():
    event = backup_event()
    snapshot = {
        "last_scheduled_restore": event,
        "last_scheduled_restore_execution": {
            "execution_id": "manual-1", "trigger": "manual",
            "object_key": event["object_key"], "completed_at": NOW.isoformat(),
        },
    }
    assert "scheduled_restore_execution_binding_missing" in ops.recovery_status(snapshot, NOW)


def test_operator_ruleset_export_requires_explicit_target_and_bound_check_source():
    snapshot = {
        "main_ruleset": {
            "enforcement": "active", "target": "branch",
            "conditions": {"ref_name": {"include": ["~DEFAULT_BRANCH"]}},
            "bypass_actors": [],
            "rules": [{
                "type": "required_status_checks",
                "parameters": {
                    "strict_required_status_checks_policy": True,
                    "required_status_checks": [
                        {"context": name} for name in sorted(ops.REQUIRED_CHECKS)
                    ],
                },
            }],
        },
    }
    issues = ops.governance_status(snapshot)
    assert "main_ruleset_scope_not_proven" in issues
    assert "required_ci_source_binding_not_proven" in issues


def test_operator_monitor_rejects_unbound_success_and_missing_delivery():
    current = {
        "observed_at": NOW.isoformat(),
        "latest_scheduled_backup_outcome": "succeeded",
        "latest_scheduled_backup_execution_id": "newer",
        "window_start": (NOW - timedelta(minutes=5)).isoformat(),
        "window_end": NOW.isoformat(),
        "api_enforcement_ready": True,
        "opa_ready": True,
        "database_volume_percent": 80,
        "database_connection_percent": 5,
        "api_5xx_count": 0,
        "opa_transport_failure_count": 0,
        "internal_monitor_failure_count": 0,
    }
    snapshot = {
        "operations": current,
        "last_scheduled_restore_execution": {"execution_id": "older"},
    }
    issues = ops.operational_status(snapshot, NOW)
    assert "latest_backup_not_linked_to_verified_restore" in issues
    assert "notification_delivery_not_verified" in issues
    assert "database_volume_percent_high" in issues
    assert "operational_count_window_invalid_or_missing" not in issues


def test_operator_and_standalone_runner_credential_contracts_align():
    runner = Path(__file__).resolve().parents[1] / "scripts" / "railway_prototype_backup.py"
    tree = ast.parse(runner.read_text(encoding="utf-8"))
    definitions = [
        node.value for node in tree.body if isinstance(node, ast.Assign)
        and any(isinstance(target, ast.Name) and target.id == "_NON_BACKUP_CREDENTIAL_NAMES"
                for target in node.targets)
    ]
    assert len(definitions) == 1 and isinstance(definitions[0], ast.Call)
    assert ops.BACKUP_FORBIDDEN == ast.literal_eval(definitions[0].args[0]) | {"DATABASE_URL"}


def migration_identity_snapshot():
    revised = "a" * 40
    return {
        "variable_names": {
            "paca-api": [],
            "paca-opa": [],
            "paca-migration-runner": ["PACA_MIGRATOR_DATABASE_URL"],
            "paca-backup-runner": sorted(ops.BACKUP_REQUIRED),
        },
        "staged_change_count": 0,
        "live_main_revision": revised,
        "deployed_revisions": {service: revised for service in ops.SERVICE_NAMES},
        "backup_identity_audit": {
            "event": "PACA_PROTOTYPE_BACKUP_IDENTITY_AUDIT_PASS",
            "backup_role": "paca_backup",
            "effective_memberships": ["pg_read_all_data"],
            "bypass_rls_enabled": True,
            "all_tenant_data_readable": True,
            "temporary_database_privilege_is_session_scoped": True,
            "changes_applied": False,
            "credentials_returned": False,
            "tested_databases": [{"database": name} for name in sorted(ops.DATABASES)],
            "persistent_database_write_privileges_detected": False,
            "security_definer_functions_executable": False,
        },
        "backup_identity_observed_at": NOW.isoformat(),
        "runtime_audit_migration_disabled": True,
        "runtime_audit_observed_at": NOW.isoformat(),
    }


def test_credential_gate_requires_distinct_migrator_preflight():
    snapshot = migration_identity_snapshot()
    assert ops.credential_status(snapshot, NOW) == ["migrator_identity_evidence_missing"]
    snapshot.update({
        "migrator_preflight_migration_disabled": True,
        "migrator_preflight_observed_at": NOW.isoformat(),
        "migrator_preflight_revision": snapshot["live_main_revision"],
    })
    assert ops.credential_status(snapshot, NOW) == []
    snapshot["migrator_preflight_revision"] = "b" * 40
    assert "migrator_identity_evidence_missing" in ops.credential_status(snapshot, NOW)
    snapshot["migrator_preflight_revision"] = snapshot["live_main_revision"]
    snapshot["migrator_preflight_observed_at"] = (NOW - timedelta(hours=25)).isoformat()
    assert "migrator_identity_evidence_missing" in ops.credential_status(snapshot, NOW)


def test_credential_gate_requires_dedicated_migrator_url_without_ci_admin_setting():
    snapshot = migration_identity_snapshot()
    snapshot.update({
        "migrator_preflight_migration_disabled": True,
        "migrator_preflight_observed_at": NOW.isoformat(),
        "migrator_preflight_revision": snapshot["live_main_revision"],
    })
    snapshot["variable_names"]["paca-migration-runner"] = ["PACA_TEST_ADMIN_DATABASE_URL"]
    issues = ops.credential_status(snapshot, NOW)
    assert "migrator_dedicated_configuration_missing" in issues
    assert "migration_ci_admin_configuration_requires_review" in issues
