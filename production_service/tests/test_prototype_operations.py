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
            "paca-migration-runner": sorted(ops.AUDIT_REQUIRED),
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


def exercise_snapshot():
    revision = "a" * 40
    records = {}
    for index, (name, steps) in enumerate(ops.EXERCISES.items(), start=1):
        records[name] = {
            "run_id": f"test-{index}", "source_revision": revision,
            "events": [
                {"step": step, "verified": True, "evidence_sha256": f"{index * 100 + i:064x}",
                 "at": (NOW - timedelta(minutes=10 - i)).isoformat()}
                for i, step in enumerate(steps)
            ],
        }
    for name, fields in [
        ("tenant_isolation", ("tenant_a", "tenant_b", "principal_a", "principal_b")),
        ("workload", ("requester", "reviewer", "workload")),
    ]:
        records[name]["independent_control_verified"] = True
        for i, field in enumerate(fields, start=1):
            records[name][field + "_sha256"] = str(i) * 64
    records["internal_incident"]["delivery"] = "internal"
    records["archive_20261208"]["object_key"] = (
        "paca-prototype/postgres-20261208T064518Z.pacaenc"
    )
    return {"live_main_revision": revision, "exercises": records,
            "pitr_enabled": True, "pitr_decision": "enabled_verified"}


def test_exercises_require_order_freshness_and_distinct_evidence():
    assert ops.exercise_status(exercise_snapshot(), NOW) == []
    for name in ops.EXERCISES:
        for change in ({"verified": 1}, {"at": NOW.isoformat()}, {"step": "missing"},
                       {"at": (NOW - timedelta(days=31)).isoformat()}, {"evidence_sha256": []}):
            snapshot = exercise_snapshot()
            snapshot["exercises"][name]["events"][0].update(change)
            assert ops.exercise_status(snapshot, NOW) == [name + "_exercise_incomplete"]
        snapshot = exercise_snapshot()
        events = snapshot["exercises"][name]["events"]
        events[-1]["evidence_sha256"] = events[0]["evidence_sha256"]
        assert ops.exercise_status(snapshot, NOW) == [name + "_exercise_incomplete"]


def test_exercises_do_not_infer_independence_or_recovery():
    snapshot = exercise_snapshot()
    records = snapshot["exercises"]
    records["tenant_isolation"]["principal_b_sha256"] = records["tenant_isolation"]["principal_a_sha256"]
    records["workload"]["reviewer_sha256"] = records["workload"]["requester_sha256"]
    records["internal_incident"]["delivery"] = "external"
    records["failover"]["source_revision"] = "b" * 40
    records["archive_20261208"]["object_key"] = backup_event()["object_key"]
    snapshot.update(pitr_enabled=False, pitr_decision="deferred_prototype")
    assert len(ops.exercise_status(snapshot, NOW)) == 6
    assert ops.evaluate(exercise_snapshot(), NOW)["attention_required"]


def test_reused_evidence_disqualifies_both_exercises():
    snapshot = exercise_snapshot()
    records = snapshot["exercises"]
    records["pitr"]["events"][0]["evidence_sha256"] = (
        records["failover"]["events"][0]["evidence_sha256"]
    )
    assert ops.exercise_status(snapshot, NOW) == [
        "failover_exercise_incomplete", "pitr_exercise_incomplete"
    ]


def test_standing_audit_inventory_keeps_bootstrap_separate():
    snapshot = migration_identity_snapshot()
    inventory = snapshot["variable_names"]
    for key in ops.AUDIT_REQUIRED:
        inventory["paca-migration-runner"] = sorted(ops.AUDIT_REQUIRED - {key})
        assert "migration_audit_inputs_incomplete" in ops.credential_status(snapshot, NOW)
    for key in ops.AUDIT_EXCESS:
        inventory["paca-migration-runner"] = sorted(ops.AUDIT_REQUIRED | {key})
        assert "migration_standing_bootstrap_configuration_requires_review" in (
            ops.credential_status(snapshot, NOW)
        )


def test_preflight_children_with_synthetic_operator_inventory():
    path = Path(__file__).resolve().parents[1] / "scripts" / "railway_prototype_migrate.py"
    spec = importlib.util.spec_from_file_location("migration_runner", path)
    assert spec is not None and spec.loader is not None
    runner = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(runner)
    for check, role in (
        (runner._audit_environment, "PACA_RUNTIME_DATABASE_URL"),
        (runner._migrator_environment, "PACA_MIGRATOR_DATABASE_URL"),
    ):
        minimal = {name: "fixture-" + name for name in ops.AUDIT_REQUIRED}
        extra = {name: "unused-" + name for name in ops.AUDIT_EXCESS | {"PACA_TEST_ADMIN_DATABASE_URL"}
                 if not name.startswith("PACA_BACKUP_")}
        expected = check(minimal)
        assert set(expected) == {"HOME", "PATH", "DB_CA_PEM", role}
        assert expected[role] == minimal[role]
        assert check({**minimal, **extra}) == expected
        for override in ({role: ""}, {"PACA_MIGRATION_MODE": "apply"},
                         {"PACA_BACKUP_DATABASE_URL": "unused"}):
            try:
                check({**minimal, **override})
            except runner.MigrationError:
                continue
            raise AssertionError("unexpected audit input accepted")


def test_monitor_requires_recent_positive_success_not_only_zero_failures():
    snapshot = {"operations": {"observed_at": NOW.isoformat(), "internal_monitor_failure_count": 0}}
    code = "internal_monitor_heartbeat_missing_or_stale"
    assert code in ops.operational_status(snapshot, NOW)
    for delta, expected in ((-6, True), (-2, False), (1, True)):
        snapshot["operations"]["internal_monitor_last_success_at"] = (
            NOW + timedelta(minutes=delta)
        ).isoformat()
        assert (code in ops.operational_status(snapshot, NOW)) is expected


def test_recovery_rehearsal_must_be_current_even_for_unchanged_revision():
    revision = "a" * 40
    ready = NOW - timedelta(days=31)
    snapshot = {"live_main_revision": revision, "recovery_rehearsal": {
        "isolated_restore_verified": True, "credential_recovery_verified": True,
        "source_revision": revision, "declared_at": (ready - timedelta(hours=1)).isoformat(),
        "enforcement_ready_at": ready.isoformat(),
    }}
    assert "recovery_time_evidence_stale" in ops.recovery_status(snapshot, NOW)
    snapshot["recovery_rehearsal"].update({
        "declared_at": (NOW - timedelta(hours=1)).isoformat(), "enforcement_ready_at": NOW.isoformat(),
    })
    assert "recovery_time_evidence_stale" not in ops.recovery_status(snapshot, NOW)


def test_hosted_credential_review_flags_stored_legacy_opa_configuration():
    snapshot = migration_identity_snapshot()
    snapshot["variable_names"]["paca-api"] = ["PACA_OPA_OAUTH_CLIENT_SECRET"]
    snapshot["variable_names"]["paca-opa"] = ["PACA_OPA_AUTH_CONFIG_JSON"]
    issues = ops.credential_status(snapshot, NOW)
    assert "hosted_mtls_api_has_legacy_opa_credentials" in issues
    assert "hosted_mtls_opa_has_legacy_token_configuration" in issues


def test_auth0_review_requires_live_binding_and_available_issuance():
    observed = {
        "observed_at": NOW.isoformat(),
        "issuer": "https://paca-prototype-ai-enterprise.uk.auth0.com/",
        "audience": "https://paca-plus-plus-prototype/api",
        "api_token_profile": "auth0", "gateway_token_profile": "oidc",
        "signing_algorithm": "RS256", "access_token_lifetime_seconds": 1800,
        "rbac_enabled": True, "permissions_in_access_token": True,
        "offline_access_enabled": False, "client_access_per_app": True,
        "user_access_per_app": True, "third_party_default_permissions_empty": True,
        "client_grants_least_privilege_reviewed": True,
        "active_action_source_sha256": "a" * 64,
        "reviewed_action_source_sha256": "a" * 64,
        "credentials_exchange_trigger_bound": True, "reviewed_bindings_match_registry": True,
        "gateway_bindings_match_review": True, "m2m_issuance_status": "available",
        "workload_token_acceptance_verified": True, "dashboard_login_verified": True,
        "privileged_mfa_recovery_verified": True, "sender_constrained_effect_verified": True,
        "token_revocation_verified": True,
    }
    snapshot = {"auth0_review": observed}
    assert ops.auth0_status(snapshot, NOW) == []
    observed.update(active_action_source_sha256="b" * 64, m2m_issuance_status="quota_denied")
    assert set(ops.auth0_status(snapshot, NOW)) == {
        "auth0_deployed_workload_binding_not_verified",
        "auth0_m2m_issuance_not_available_or_unknown",
    }
    observed.update(api_token_profile="rfc9068", gateway_token_profile="oidc")
    assert "auth0_gateway_identity_contract_mismatch" in ops.auth0_status(snapshot, NOW)
    observed.update(gateway_token_profile=[], api_token_profile={})
    assert "auth0_gateway_identity_contract_mismatch" in ops.auth0_status(snapshot, NOW)
