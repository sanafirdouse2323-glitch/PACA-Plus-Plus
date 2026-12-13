from __future__ import annotations

from pathlib import Path

PRODUCTION = Path(__file__).resolve().parents[1]


def _read(name: str) -> str:
    return (PRODUCTION / name).read_text(encoding="utf-8")


def test_backup_runner_contains_backup_only_runtime_inputs() -> None:
    dockerfile = _read("Dockerfile.backup-runner")
    assert "railway_prototype_backup.py" in dockerfile
    assert "audit_pre_upgrade_privileges.sql" in dockerfile
    assert "requirements-backup-runner.lock" in dockerfile
    for migration_only in (
        "railway_prototype_migrate.py",
        "Dockerfile.migration-runner",
        "audit_legacy_routine_definitions.sql",
        "000-runtime-role.sh",
        "003-tenant-context-key.sh",
        "/app/migrations/",
        "rotate_runtime_role_password.py",
    ):
        assert migration_only not in dockerfile


def test_migration_runner_contains_only_the_reviewed_migration_bundle() -> None:
    dockerfile = _read("Dockerfile.migration-runner")
    required = (
        "Dockerfile.migration-runner",
        "railway_prototype_migrate.py",
        "audit_pre_upgrade_privileges.sql",
        "audit_legacy_routine_definitions.sql",
        "000-runtime-role.sh",
        "003-tenant-context-key.sh",
    )
    for item in required:
        assert item in dockerfile

    migration_names = (
        "schema.sql",
        "security_monitoring.sql",
        "incident_management.sql",
        "enterprise_policy.sql",
        "policy_inheritance.sql",
        "risk_mitigation.sql",
        "tenant_directory.sql",
        "evidence_vault.sql",
        "runtime_grants.sql",
    )
    for name in migration_names:
        assert f"/app/migrations/{name}" in dockerfile

    for backup_only in (
        "railway_prototype_backup.py",
        "requirements-backup-runner.lock",
        "AWS_ACCESS_KEY_ID",
        "PACA_BACKUP_ENCRYPTION_KEY_HEX",
    ):
        assert backup_only not in dockerfile


def test_runner_images_are_separate_one_shot_commands() -> None:
    backup = _read("Dockerfile.backup-runner")
    migration = _read("Dockerfile.migration-runner")
    assert 'CMD ["/opt/paca-venv/bin/python", "/app/railway_prototype_backup.py"]' in backup
    assert 'CMD ["/opt/paca-venv/bin/python", "/app/railway_prototype_migrate.py"]' in migration
    assert "ENTRYPOINT []" in backup
    assert "ENTRYPOINT []" in migration\n    assert "USER postgres" in migration\n    assert "USER root" not in migration
