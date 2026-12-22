"""Tests for the controlled Railway PostgreSQL migration utility."""

import hashlib
import importlib.util
import json
import pathlib

import pytest

SCRIPT_PATH = (
    pathlib.Path(__file__).resolve().parents[1]
    / "scripts"
    / "railway_prototype_migrate.py"
)
SPEC = importlib.util.spec_from_file_location("railway_prototype_migrate", SCRIPT_PATH)
assert SPEC is not None and SPEC.loader is not None
migration = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(migration)


ADMIN_URL = (
    "postgresql://postgres:admin-secret@postgres.railway.internal:5432/railway"
)
RUNTIME_PASSWORD = "a" * 64
RUNTIME_URL = (
    f"postgresql://paca_runtime:{RUNTIME_PASSWORD}"
    "@postgres.railway.internal:5432/railway?sslmode=verify-full"
)
CA_PEM = (
    "-----BEGIN CERTIFICATE-----\n"
    "ZmFrZS1yb290LWNh\n"
    "-----END CERTIFICATE-----\n"
)
HMAC_KEY = "b" * 64


def _admin_identity() -> dict:
    return {
        "database": "railway",
        "current_user": "postgres",
        "session_user": "postgres",
        "runtime_role_exists": True,
        "runtime_role": {
            "exists": True,
            "login": True,
            "superuser": False,
            "createdb": False,
            "createrole": False,
            "inherit": False,
            "bypass_rls": False,
            "replication": False,
        },
        "runtime_memberships": 0,
        "admin_is_superuser": True,
        "runtime_sessions": 0,
    }


def _env() -> dict[str, str]:
    return {
        "DATABASE_URL": ADMIN_URL,
        "DB_CA_PEM": CA_PEM,
        "PACA_RUNTIME_PASSWORD": RUNTIME_PASSWORD,
        "PACA_RUNTIME_DATABASE_URL": RUNTIME_URL,
        "PACA_TENANT_CONTEXT_HMAC_KEY": HMAC_KEY,
        "PACA_TENANT_CONTEXT_KEY_ID": "v1",
    }


def test_migration_order_is_the_nine_file_deployment_contract() -> None:
    assert [name for name, _ in migration.MIGRATIONS] == [
        "schema",
        "security_monitoring",
        "incident_management",
        "enterprise_policy",
        "policy_inheritance",
        "risk_mitigation",
        "tenant_directory",
        "evidence_vault",
        "runtime_grants",
    ]


def test_database_url_is_decomposed_and_tls_is_forced_by_environment() -> None:
    parsed = migration._parse_database_url(ADMIN_URL, expected_user="postgres")
    args = migration._psql_args(parsed, sql="SELECT current_user;")
    child = migration._child_environment(parsed, "/tmp/ca.pem")

    assert parsed["username"] == "postgres"
    assert parsed["database"] == "railway"
    assert RUNTIME_PASSWORD not in " ".join(args)
    assert parsed["password"] not in " ".join(args)
    assert child["PGPASSWORD"] == "admin-secret"
    assert child["PGSSLMODE"] == "verify-full"
    assert child["PGSSLROOTCERT"] == "/tmp/ca.pem"


@pytest.mark.parametrize("sslmode", ["disable", "allow", "prefer"])
def test_explicit_weak_tls_url_is_rejected(sslmode: str) -> None:
    url = ADMIN_URL + f"?sslmode={sslmode}"
    with pytest.raises(migration.MigrationError, match="requests_weak_tls"):
        migration._parse_database_url(url, expected_user="postgres")


def test_admin_identity_preflight_rejects_non_admin_and_memberships() -> None:
    report = _admin_identity()
    report["runtime_memberships"] = 1

    with pytest.raises(migration.MigrationError, match="role_preflight_failed"):
        migration._check_identity_report(report, "railway")



@pytest.mark.parametrize(
    ("field", "value"),
    [("admin_is_superuser", False), ("runtime_sessions", 1)],
)
def test_preflight_rejects_non_superuser_or_live_runtime_sessions(
    field: str, value: object
) -> None:
    report = _admin_identity()
    report[field] = value
    with pytest.raises(
        migration.MigrationError,
        match="database_admin_or_runtime_role_preflight_failed",
    ):
        migration._check_identity_report(report, "railway")


def test_postflight_checks_legacy_table_column_and_sequence_privileges() -> None:
    legacy_objects = (
        "ai_applications_legacy",
        "ai_application_reviews_legacy",
        "ai_risks_legacy",
        "ai_risk_history_legacy",
        "incidents",
        "policy_assignments",
        "policy_versions",
    )
    for object_name in legacy_objects:
        assert object_name in migration.POSTFLIGHT_SQL
        assert object_name in migration.RUNTIME_POSTFLIGHT_SQL
    for field in (
        "legacy_runtime_table_privileges",
        "legacy_runtime_column_privileges",
        "legacy_relations_owned_by_runtime",
        "legacy_runtime_sequence_privileges",
        "legacy_sequences_owned_by_runtime",
    ):
        assert field in migration.POSTFLIGHT_SQL
        assert field in migration.RUNTIME_POSTFLIGHT_SQL
    assert "legacy_operational_relations_missing" in migration.POSTFLIGHT_SQL
    assert "has_any_column_privilege" in migration.POSTFLIGHT_SQL
    assert "has_any_column_privilege(current_user, relation.oid, 'SELECT')" in migration.RUNTIME_POSTFLIGHT_SQL
    assert "has_any_column_privilege('current_user'" not in migration.RUNTIME_POSTFLIGHT_SQL
    assert "pg_attrdef" in migration.POSTFLIGHT_SQL
    assert "pg_attrdef" in migration.RUNTIME_POSTFLIGHT_SQL
    assert "legacy_row_counts" in migration.POSTFLIGHT_SQL
    assert "count(*) FROM public.incidents" in migration.LEGACY_ROW_COUNTS_SQL
    assert "count(*) FROM public.policy_assignments" in migration.LEGACY_ROW_COUNTS_SQL
    assert "count(*) FROM public.policy_versions" in migration.LEGACY_ROW_COUNTS_SQL
    assert "__OPTIONAL_LEGACY_REGISTRY_ROW_COUNTS__" in migration.POSTFLIGHT_SQL
    assert "legacy_registry_relations_present" in migration.POSTFLIGHT_SQL
    assert "ai_applications_old_shape" in migration.LEGACY_REGISTRY_SHAPE_SQL
    assert "ai_application_reviews_old_shape" in migration.LEGACY_REGISTRY_SHAPE_SQL
    assert "ai_risks_old_shape" in migration.LEGACY_REGISTRY_SHAPE_SQL
    assert "ai_risk_history_old_shape" in migration.LEGACY_REGISTRY_SHAPE_SQL
    assert '"history_id":{"type":"uuid","nullable":false}' in migration.LEGACY_REGISTRY_SHAPE_SQL
    assert '"history_id":{"type":"uuid","nullable":false}' in migration.POSTFLIGHT_SQL
    assert "ai_risks_legacy_application_fk_valid" in migration.LEGACY_REGISTRY_SHAPE_SQL
    assert "risk_application_fk.conkey" in migration.LEGACY_REGISTRY_SHAPE_SQL
    assert "ai_risks_legacy_shape_valid" in migration.LEGACY_REGISTRY_SHAPE_SQL
    assert "ai_risk_history_legacy_shape_valid" in migration.LEGACY_REGISTRY_SHAPE_SQL
    assert "'risk_registry_schema_valid'" in migration.POSTFLIGHT_SQL
    assert "application_id" in migration.LEGACY_REGISTRY_SHAPE_SQL
    assert "reviewer_id" in migration.LEGACY_REGISTRY_SHAPE_SQL
    assert "BEGIN READ ONLY" in migration.LEGACY_REGISTRY_SHAPE_SQL
    assert "BEGIN READ ONLY" in migration.LEGACY_ROW_COUNTS_SQL
    assert "admin_is_superuser" in migration.ADMIN_IDENTITY_SQL
    assert "runtime_sessions" in migration.ADMIN_IDENTITY_SQL


def test_registry_row_count_sources_and_postflight_are_shape_gated() -> None:
    shape = {
        "ai_applications_old_shape": True,
        "ai_applications_legacy_exists": False,
        "ai_application_reviews_old_shape": True,
        "ai_application_reviews_legacy_exists": False,
        "ai_risks_exists": True,
        "ai_risks_old_shape": True,
        "ai_risks_legacy_exists": False,
        "ai_risks_legacy_shape_valid": False,
        "ai_risks_current_shape": False,
        "ai_risks_legacy_application_fk_valid": True,
        "ai_risk_history_exists": True,
        "ai_risk_history_old_shape": True,
        "ai_risk_history_legacy_exists": False,
        "ai_risk_history_legacy_shape_valid": False,
        "ai_risk_history_current_shape": False,
    }
    sources = migration._legacy_registry_count_sources(shape)
    assert sources == {
        "ai_applications_legacy": "public.ai_applications",
        "ai_application_reviews_legacy": "public.ai_application_reviews",
        "ai_risks_legacy": "public.ai_risks",
        "ai_risk_history_legacy": "public.ai_risk_history",
    }
    counts_sql = migration._legacy_registry_counts_sql(sources)
    assert "count(*) FROM public.ai_applications" in counts_sql
    assert "count(*) FROM public.ai_application_reviews" in counts_sql
    assert "count(*) FROM public.ai_risks" in counts_sql
    assert "count(*) FROM public.ai_risk_history" in counts_sql
    assert "BEGIN READ ONLY" in counts_sql

    postflight_sql = migration._postflight_sql({
        "incidents": 4,
        "policy_assignments": 2,
        "policy_versions": 7,
        "ai_applications_legacy": 1,
        "ai_application_reviews_legacy": None,
        "ai_risks_legacy": 2,
        "ai_risk_history_legacy": 5,
    })
    assert "count(*) FROM public.ai_applications_legacy" in postflight_sql
    assert "'ai_application_reviews_legacy', NULL" in postflight_sql
    assert "count(*) FROM public.ai_risks_legacy" in postflight_sql
    assert "count(*) FROM public.ai_risk_history_legacy" in postflight_sql
    assert "__OPTIONAL_LEGACY_REGISTRY_ROW_COUNTS__" not in postflight_sql
    assert "legacy_registry_relations_present" in postflight_sql


def test_registry_preflight_supports_absent_and_already_archived_tables() -> None:
    absent = {
        "ai_applications_old_shape": False,
        "ai_applications_legacy_exists": False,
        "ai_application_reviews_old_shape": False,
        "ai_application_reviews_legacy_exists": False,
        "ai_risks_exists": False,
        "ai_risks_old_shape": False,
        "ai_risks_legacy_exists": False,
        "ai_risks_legacy_shape_valid": False,
        "ai_risks_current_shape": False,
        "ai_risks_legacy_application_fk_valid": True,
        "ai_risk_history_exists": False,
        "ai_risk_history_old_shape": False,
        "ai_risk_history_legacy_exists": False,
        "ai_risk_history_legacy_shape_valid": False,
        "ai_risk_history_current_shape": False,
    }
    assert migration._legacy_registry_count_sources(absent) == {
        "ai_applications_legacy": None,
        "ai_application_reviews_legacy": None,
        "ai_risks_legacy": None,
        "ai_risk_history_legacy": None,
    }
    absent_postflight = migration._postflight_sql({
        "incidents": 0,
        "policy_assignments": 0,
        "policy_versions": 0,
        "ai_applications_legacy": None,
        "ai_application_reviews_legacy": None,
        "ai_risks_legacy": None,
        "ai_risk_history_legacy": None,
    })
    assert "'ai_applications_legacy', NULL" in absent_postflight
    assert "'ai_application_reviews_legacy', NULL" in absent_postflight
    assert "'ai_risks_legacy', NULL" in absent_postflight
    assert "'ai_risk_history_legacy', NULL" in absent_postflight

    archived = {
        "ai_applications_old_shape": False,
        "ai_applications_legacy_exists": True,
        "ai_application_reviews_old_shape": False,
        "ai_application_reviews_legacy_exists": True,
        "ai_risks_exists": False,
        "ai_risks_old_shape": False,
        "ai_risks_legacy_exists": True,
        "ai_risks_legacy_shape_valid": True,
        "ai_risks_current_shape": False,
        "ai_risks_legacy_application_fk_valid": True,
        "ai_risk_history_exists": False,
        "ai_risk_history_old_shape": False,
        "ai_risk_history_legacy_exists": True,
        "ai_risk_history_legacy_shape_valid": True,
        "ai_risk_history_current_shape": False,
    }
    sources = migration._legacy_registry_count_sources(archived)
    assert sources == {
        "ai_applications_legacy": "public.ai_applications_legacy",
        "ai_application_reviews_legacy": "public.ai_application_reviews_legacy",
        "ai_risks_legacy": "public.ai_risks_legacy",
        "ai_risk_history_legacy": "public.ai_risk_history_legacy",
    }
    counts_sql = migration._legacy_registry_counts_sql(sources)
    assert "count(*) FROM public.ai_applications_legacy" in counts_sql
    assert "count(*) FROM public.ai_application_reviews_legacy" in counts_sql


def test_registry_preflight_rejects_unverified_archived_risk_schema() -> None:
    shape = {
        "ai_applications_old_shape": False,
        "ai_applications_legacy_exists": True,
        "ai_application_reviews_old_shape": False,
        "ai_application_reviews_legacy_exists": True,
        "ai_risks_exists": False,
        "ai_risks_old_shape": False,
        "ai_risks_legacy_exists": True,
        "ai_risks_legacy_shape_valid": False,
        "ai_risks_current_shape": False,
        "ai_risks_legacy_application_fk_valid": True,
        "ai_risk_history_exists": False,
        "ai_risk_history_old_shape": False,
        "ai_risk_history_legacy_exists": False,
        "ai_risk_history_legacy_shape_valid": False,
        "ai_risk_history_current_shape": False,
    }
    with pytest.raises(
        migration.MigrationError,
        match="archived_ai_risks_schema_review_required",
    ):
        migration._legacy_registry_count_sources(shape)


def test_registry_preflight_rejects_unverified_archived_risk_history_schema() -> None:
    shape = {
        "ai_applications_old_shape": False,
        "ai_applications_legacy_exists": True,
        "ai_application_reviews_old_shape": False,
        "ai_application_reviews_legacy_exists": True,
        "ai_risks_exists": False,
        "ai_risks_old_shape": False,
        "ai_risks_legacy_exists": True,
        "ai_risks_legacy_shape_valid": True,
        "ai_risks_current_shape": False,
        "ai_risks_legacy_application_fk_valid": True,
        "ai_risk_history_exists": False,
        "ai_risk_history_old_shape": False,
        "ai_risk_history_legacy_exists": True,
        "ai_risk_history_legacy_shape_valid": False,
        "ai_risk_history_current_shape": False,
    }
    with pytest.raises(
        migration.MigrationError,
        match="archived_ai_risk_history_schema_review_required",
    ):
        migration._legacy_registry_count_sources(shape)


def test_registry_preflight_rejects_ambiguous_archive_name_collision() -> None:
    shape = {
        "ai_applications_old_shape": True,
        "ai_applications_legacy_exists": True,
        "ai_application_reviews_old_shape": False,
        "ai_application_reviews_legacy_exists": False,
        "ai_risks_exists": False,
        "ai_risks_old_shape": False,
        "ai_risks_legacy_exists": False,
        "ai_risks_legacy_shape_valid": False,
        "ai_risks_current_shape": False,
        "ai_risks_legacy_application_fk_valid": True,
        "ai_risk_history_exists": False,
        "ai_risk_history_old_shape": False,
        "ai_risk_history_legacy_exists": False,
        "ai_risk_history_legacy_shape_valid": False,
        "ai_risk_history_current_shape": False,
    }
    with pytest.raises(
        migration.MigrationError,
        match="legacy_registry_name_collision_review_required",
    ):
        migration._legacy_registry_count_sources(shape)


def test_registry_preflight_rejects_legacy_risk_without_application_fk() -> None:
    shape = {
        "ai_applications_old_shape": True,
        "ai_applications_legacy_exists": False,
        "ai_application_reviews_old_shape": True,
        "ai_application_reviews_legacy_exists": False,
        "ai_risks_exists": True,
        "ai_risks_old_shape": True,
        "ai_risks_legacy_exists": False,
        "ai_risks_legacy_shape_valid": False,
        "ai_risks_current_shape": False,
        "ai_risks_legacy_application_fk_valid": False,
        "ai_risk_history_exists": True,
        "ai_risk_history_old_shape": True,
        "ai_risk_history_legacy_exists": False,
        "ai_risk_history_legacy_shape_valid": False,
        "ai_risk_history_current_shape": False,
    }
    with pytest.raises(
        migration.MigrationError,
        match="legacy_ai_risk_application_foreign_key_review_required",
    ):
        migration._legacy_registry_count_sources(shape)


def test_registry_preflight_accepts_current_risk_pair() -> None:
    shape = {
        "ai_applications_old_shape": False,
        "ai_applications_legacy_exists": False,
        "ai_application_reviews_old_shape": False,
        "ai_application_reviews_legacy_exists": False,
        "ai_risks_exists": True,
        "ai_risks_old_shape": False,
        "ai_risks_legacy_exists": False,
        "ai_risks_legacy_shape_valid": False,
        "ai_risks_current_shape": True,
        "ai_risks_legacy_application_fk_valid": True,
        "ai_risk_history_exists": True,
        "ai_risk_history_old_shape": False,
        "ai_risk_history_legacy_exists": False,
        "ai_risk_history_legacy_shape_valid": False,
        "ai_risk_history_current_shape": True,
    }
    assert migration._legacy_registry_count_sources(shape) == {
        "ai_applications_legacy": None,
        "ai_application_reviews_legacy": None,
        "ai_risks_legacy": None,
        "ai_risk_history_legacy": None,
    }


def test_registry_preflight_rejects_unknown_existing_risk_shape() -> None:
    shape = {
        "ai_applications_old_shape": False,
        "ai_applications_legacy_exists": False,
        "ai_application_reviews_old_shape": False,
        "ai_application_reviews_legacy_exists": False,
        "ai_risks_exists": True,
        "ai_risks_old_shape": False,
        "ai_risks_legacy_exists": False,
        "ai_risks_legacy_shape_valid": False,
        "ai_risks_current_shape": False,
        "ai_risks_legacy_application_fk_valid": True,
        "ai_risk_history_exists": False,
        "ai_risk_history_old_shape": False,
        "ai_risk_history_legacy_exists": False,
        "ai_risk_history_legacy_shape_valid": False,
        "ai_risk_history_current_shape": False,
    }
    with pytest.raises(migration.MigrationError, match="ai_risks_unrecognized_schema_review_required"):
        migration._legacy_registry_count_sources(shape)


def test_registry_preflight_rejects_orphaned_legacy_risk_history_archive() -> None:
    shape = {
        "ai_applications_old_shape": False,
        "ai_applications_legacy_exists": False,
        "ai_application_reviews_old_shape": False,
        "ai_application_reviews_legacy_exists": False,
        "ai_risks_exists": True,
        "ai_risks_old_shape": True,
        "ai_risks_legacy_exists": False,
        "ai_risks_legacy_shape_valid": False,
        "ai_risks_current_shape": False,
        "ai_risks_legacy_application_fk_valid": True,
        "ai_risk_history_exists": False,
        "ai_risk_history_old_shape": False,
        "ai_risk_history_legacy_exists": True,
        "ai_risk_history_legacy_shape_valid": True,
        "ai_risk_history_current_shape": False,
    }
    with pytest.raises(
        migration.MigrationError,
        match="legacy_ai_risk_history_archive_without_source_review_required",
    ):
        migration._legacy_registry_count_sources(shape)


def test_registry_preflight_rejects_inconsistent_legacy_risk_pair() -> None:
    shape = {
        "ai_applications_old_shape": False,
        "ai_applications_legacy_exists": False,
        "ai_application_reviews_old_shape": False,
        "ai_application_reviews_legacy_exists": False,
        "ai_risks_exists": True,
        "ai_risks_old_shape": True,
        "ai_risks_legacy_exists": False,
        "ai_risks_legacy_shape_valid": False,
        "ai_risks_current_shape": False,
        "ai_risks_legacy_application_fk_valid": True,
        "ai_risk_history_exists": True,
        "ai_risk_history_old_shape": False,
        "ai_risk_history_legacy_exists": False,
        "ai_risk_history_legacy_shape_valid": False,
        "ai_risk_history_current_shape": False,
    }
    with pytest.raises(
        migration.MigrationError,
        match="legacy_ai_risk_history_shape_review_required",
    ):
        migration._legacy_registry_count_sources(shape)


def test_registry_preflight_requires_boolean_catalogue_shape_flags() -> None:
    shape = {
        "ai_applications_old_shape": 1,
        "ai_applications_legacy_exists": False,
        "ai_application_reviews_old_shape": False,
        "ai_application_reviews_legacy_exists": False,
        "ai_risks_exists": False,
        "ai_risks_old_shape": False,
        "ai_risks_legacy_exists": False,
        "ai_risks_legacy_shape_valid": False,
        "ai_risks_current_shape": False,
        "ai_risks_legacy_application_fk_valid": True,
        "ai_risk_history_exists": False,
        "ai_risk_history_old_shape": False,
        "ai_risk_history_legacy_exists": False,
        "ai_risk_history_legacy_shape_valid": False,
        "ai_risk_history_current_shape": False,
    }
    with pytest.raises(
        migration.MigrationError,
        match="legacy_registry_shape_preflight_invalid",
    ):
        migration._legacy_registry_count_sources(shape)



def test_preupgrade_inventory_captures_legacy_column_and_consumer_dependencies() -> None:
    inventory_path = (
        pathlib.Path(__file__).resolve().parents[1]
        / "scripts"
        / "audit_pre_upgrade_privileges.sql"
    )
    inventory = inventory_path.read_text(encoding="utf-8")

    assert "Explicit non-system column ACL entries" in inventory
    assert "attribute.attacl" in inventory
    assert "Inbound and outbound catalog dependency edges for legacy PACA relations" in inventory
    assert "Sequence dependencies in legacy PACA column defaults" in inventory
    assert "ai_risks_legacy" in inventory
    assert "ai_risk_history_legacy" in inventory
    assert "Stored routines with source-text references" in inventory
    assert "pg_get_function_result(proc.oid)" in inventory
    assert "return_type_name" in inventory
    assert "proc.proretset AS returns_set" in inventory
    assert "Stored routines with source-text references to sequences used by legacy PACA tables" in inventory

    legacy_names = (
        "ai_applications",
        "ai_application_reviews",
        "ai_applications_legacy",
        "ai_application_reviews_legacy",
        "incidents",
        "policy_assignments",
        "policy_versions",
    )
    for relation_name in legacy_names:
        assert relation_name in inventory
    assert "legacy PACA relation names" in inventory


def test_legacy_routine_inventory_includes_all_public_overloads_by_name() -> None:
    inventory_path = (
        pathlib.Path(__file__).resolve().parents[1]
        / "scripts"
        / "audit_legacy_routine_definitions.sql"
    )
    inventory = inventory_path.read_text(encoding="utf-8")
    required_names = (
        "paca_register_ai_application",
        "paca_review_ai_application",
        "paca_lock_ai_application_for_execution",
        "paca_guard_ai_application_update",
        "paca_reject_ai_application_review_mutation",
    )
    assert "ns.nspname = 'public'" in inventory
    assert "proc.proname IN (" in inventory
    for name in required_names:
        assert f"'{name}'" in inventory


def test_legacy_registry_routine_result_types_are_replaced_without_cascade() -> None:
    schema_path = (
        pathlib.Path(__file__).resolve().parents[1]
        / "paca_service"
        / "schema.sql"
    )
    schema = schema_path.read_text(encoding="utf-8")
    drop_block = schema.split(
        "DO $paca_replace_legacy_registry_routines$", 1
    )[1].split("$paca_replace_legacy_registry_routines$;", 1)[0]
    for signature in (
        "public.paca_register_ai_application(",
        "public.paca_review_ai_application(",
        "public.paca_lock_ai_application_for_execution(text, uuid)",
    ):
        assert f"DROP FUNCTION IF EXISTS {signature}" in drop_block
    assert "CASCADE" not in drop_block
    assert schema.index("DO $paca_replace_legacy_registry_routines$") < schema.index(
        "DO $paca_preserve_legacy_ai_registry$"
    )


def test_legacy_quarantine_revokes_column_access_and_preserves_relations() -> None:
    grants_path = (
        pathlib.Path(__file__).resolve().parents[1]
        / "paca_service"
        / "runtime_grants.sql"
    )
    grants = grants_path.read_text(encoding="utf-8")
    quarantine = grants.split("DO $paca_quarantine_legacy_operational_tables$", 1)[1]

    for relation_name in (
        "ai_applications_legacy",
        "ai_application_reviews_legacy",
        "incidents",
        "policy_assignments",
        "policy_versions",
    ):
        assert relation_name in quarantine
    assert "REVOKE ALL ON TABLE public.%I FROM PUBLIC, paca_runtime" in quarantine
    assert "REVOKE ALL (%I) ON TABLE public.%I FROM PUBLIC, paca_runtime" in quarantine
    assert "ALTER TABLE public.%I OWNER TO CURRENT_USER" in quarantine
    assert "pg_attrdef" in quarantine
    assert "legacy_sequence_shared_default_dependency_requires_review" in quarantine
    assert "legacy_sequence_shared_ownership_requires_review" in quarantine
    assert "DROP TABLE" not in quarantine
    assert "TRUNCATE" not in quarantine

def test_apply_mode_requires_explicit_legacy_consumer_review() -> None:
    env = {
        "PACA_MIGRATION_BACKUP_VERIFIED": "true",
        "PACA_MIGRATION_MAINTENANCE_CONFIRMED": "true",
        "PACA_MIGRATION_LEGACY_CONSUMERS_REVIEWED": "false",
        "PACA_MIGRATION_STORED_ROUTINES_REVIEWED": "false",
        "PACA_MIGRATION_APPLY_CONFIRMATION": migration.APPLY_CONFIRMATION,
        "PACA_MIGRATION_PREFLIGHT_SHA256": "c" * 64,
    }
    with pytest.raises(
        migration.MigrationError,
        match="legacy_consumer_review_acknowledgement_required",
    ):
        migration._require_apply_acknowledgements(env)

    env["PACA_MIGRATION_LEGACY_CONSUMERS_REVIEWED"] = "true"
    with pytest.raises(
        migration.MigrationError,
        match="stored_routine_review_acknowledgement_required",
    ):
        migration._require_apply_acknowledgements(env)
    env["PACA_MIGRATION_STORED_ROUTINES_REVIEWED"] = "true"
    assert migration._require_apply_acknowledgements(env) == "c" * 64


def test_apply_mode_requires_backup_and_maintenance_acknowledgements() -> None:
    env = {
        "PACA_MIGRATION_BACKUP_VERIFIED": "false",
        "PACA_MIGRATION_MAINTENANCE_CONFIRMED": "true",
        "PACA_MIGRATION_APPLY_CONFIRMATION": migration.APPLY_CONFIRMATION,
        "PACA_MIGRATION_PREFLIGHT_SHA256": "c" * 64,
    }
    with pytest.raises(migration.MigrationError, match="backup_acknowledgement_required"):
        migration._require_apply_acknowledgements(env)

    env["PACA_MIGRATION_BACKUP_VERIFIED"] = "true"
    env["PACA_MIGRATION_MAINTENANCE_CONFIRMED"] = "false"
    with pytest.raises(migration.MigrationError, match="maintenance_mode_acknowledgement_required"):
        migration._require_apply_acknowledgements(env)


def test_apply_mode_requires_exact_confirmation_and_digest() -> None:
    env = {
        "PACA_MIGRATION_BACKUP_VERIFIED": "true",
        "PACA_MIGRATION_MAINTENANCE_CONFIRMED": "true",
        "PACA_MIGRATION_LEGACY_CONSUMERS_REVIEWED": "true",
        "PACA_MIGRATION_STORED_ROUTINES_REVIEWED": "true",
        "PACA_MIGRATION_APPLY_CONFIRMATION": "yes",
        "PACA_MIGRATION_PREFLIGHT_SHA256": "c" * 64,
    }
    with pytest.raises(migration.MigrationError, match="explicit_migration_confirmation_required"):
        migration._require_apply_acknowledgements(env)

    env["PACA_MIGRATION_APPLY_CONFIRMATION"] = migration.APPLY_CONFIRMATION
    env["PACA_MIGRATION_PREFLIGHT_SHA256"] = "not-a-digest"
    with pytest.raises(migration.MigrationError, match="preflight_sha256_required"):
        migration._require_apply_acknowledgements(env)


def test_role_bootstrap_reads_password_from_environment_not_psql_arguments() -> None:
    role_bootstrap = (
        pathlib.Path(__file__).resolve().parents[1]
        / "db-init"
        / "000-runtime-role.sh"
    ).read_text(encoding="utf-8")

    assert "\\getenv runtime_password PACA_RUNTIME_PASSWORD" in role_bootstrap
    assert '--set=runtime_password="$PACA_RUNTIME_PASSWORD"' not in role_bootstrap
    assert "PASSWORD %L" in role_bootstrap


def test_key_bootstrap_reads_material_from_environment_not_shell_interpolation() -> None:
    key_bootstrap = (
        pathlib.Path(__file__).resolve().parents[1]
        / "db-init"
        / "003-tenant-context-key.sh"
    ).read_text(encoding="utf-8")

    assert "\\getenv paca_hmac_key PACA_TENANT_CONTEXT_HMAC_KEY" in key_bootstrap
    assert "decode('$PACA_TENANT_CONTEXT_HMAC_KEY'" not in key_bootstrap


def test_migration_runner_base_image_is_pinned_by_digest() -> None:
    dockerfile_path = (
        pathlib.Path(__file__).resolve().parents[1] / "Dockerfile.migration-runner"
    )
    dockerfile = dockerfile_path.read_text(encoding="utf-8")
    base_line = next(
        line for line in dockerfile.splitlines() if line.startswith("FROM postgres:")
    )
    assert base_line.startswith("FROM postgres:18.7-alpine3.25@sha256:")
    digest = base_line.split("@sha256:", 1)[1]
    assert len(digest) == 64
    assert all(character in "0123456789abcdef" for character in digest)


def test_migration_runner_image_packages_its_own_hashed_execution_bundle() -> None:
    dockerfile = pathlib.Path(__file__).resolve().parents[1] / "Dockerfile.migration-runner"
    content = dockerfile.read_text(encoding="utf-8")
    assert "COPY production_service/Dockerfile.migration-runner /app/Dockerfile.migration-runner" in content
    assert "COPY production_service/scripts/railway_prototype_migrate.py /app/railway_prototype_migrate.py" in content


def test_migration_bundle_manifest_binds_all_execution_inputs(tmp_path: pathlib.Path) -> None:
    (tmp_path / "migrations").mkdir()
    (tmp_path / "railway_prototype_migrate.py").write_text("helper-v1", encoding="utf-8")
    (tmp_path / "Dockerfile.migration-runner").write_text("docker-v1", encoding="utf-8")
    (tmp_path / "audit_pre_upgrade_privileges.sql").write_text("inventory-v1", encoding="utf-8")
    (tmp_path / "audit_legacy_routine_definitions.sql").write_text("routine-inventory-v1", encoding="utf-8")
    (tmp_path / "000-runtime-role.sh").write_text("role-v1", encoding="utf-8")
    (tmp_path / "003-tenant-context-key.sh").write_text("key-v1", encoding="utf-8")
    for name, _path in migration.MIGRATIONS:
        filename = pathlib.Path(_path).name
        (tmp_path / "migrations" / filename).write_text(f"{name}-v1", encoding="utf-8")

    helper_path = tmp_path / "railway_prototype_migrate.py"
    manifest, digest, contents = migration._migration_bundle_manifest(tmp_path, helper_path)
    assert contents["migrations/schema.sql"] == b"schema-v1"
    assert contents["preflight/audit_legacy_routine_definitions.sql"] == b"routine-inventory-v1"
    assert len(manifest) == 15
    assert len(digest) == 64
    assert manifest[0]["path"] == "helper/railway_prototype_migrate.py"
    assert manifest[1]["path"] == "image/Dockerfile.migration-runner"
    assert manifest[-1]["path"] == f"migrations/{pathlib.Path(migration.MIGRATIONS[-1][1]).name}"

    for relative_path in (
        "railway_prototype_migrate.py",
        "Dockerfile.migration-runner",
        "audit_pre_upgrade_privileges.sql",
        "audit_legacy_routine_definitions.sql",
        "000-runtime-role.sh",
        "003-tenant-context-key.sh",
        f"migrations/{pathlib.Path(migration.MIGRATIONS[0][1]).name}",
        f"migrations/{pathlib.Path(migration.MIGRATIONS[-1][1]).name}",
    ):
        target = tmp_path / relative_path
        before = digest
        target.write_text(target.read_text(encoding="utf-8") + "-changed", encoding="utf-8")
        _changed_manifest, digest, _changed_contents = migration._migration_bundle_manifest(tmp_path, helper_path)
        assert digest != before, relative_path


def test_migration_bundle_manifest_fails_closed_on_missing_file(tmp_path: pathlib.Path) -> None:
    (tmp_path / "migrations").mkdir()
    for filename in (
        "railway_prototype_migrate.py",
        "Dockerfile.migration-runner",
        "audit_pre_upgrade_privileges.sql",
        "audit_legacy_routine_definitions.sql",
        "000-runtime-role.sh",
        "003-tenant-context-key.sh",
    ):
        (tmp_path / filename).write_text("fixture", encoding="utf-8")
    for _name, path in migration.MIGRATIONS:
        (tmp_path / "migrations" / pathlib.Path(path).name).write_text("fixture", encoding="utf-8")
    (tmp_path / "migrations" / pathlib.Path(migration.MIGRATIONS[-1][1]).name).unlink()
    with pytest.raises(migration.MigrationError, match="migration_bundle_file_missing"):
        migration._migration_bundle_manifest(
            tmp_path, tmp_path / "railway_prototype_migrate.py"
        )


def test_preflight_is_the_default_and_never_runs_migrations(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    calls: list[str] = []
    identity_json = json.dumps(_admin_identity())

    def fake_run(args, child_env, *, label, timeout=600):
        calls.append(label)
        if label == "database_identity_preflight":
            return identity_json + "\n"
        if label == "read_only_privilege_inventory":
            return "=== inventory ===\\nrole=paca_runtime\\n"
        if label == "legacy_routine_definition_preflight":
            return json.dumps([{
                "routine_schema": "public",
                "routine_name": "paca_register_ai_application",
                "identity_arguments": "p_tenant_id text, p_actor_subject text, p_application_id uuid, p_workload_subject text, p_name text, p_owner_subject text, p_department_id text, p_provider text, p_model text, p_purpose text, p_environment text, p_data_scopes jsonb",
                "return_type": "SETOF ai_applications",
                "return_type_oid": 12345,
                "return_type_relation": "public.ai_applications",
                "returns_set": True,
                "routine_kind": "f",
                "language": "plpgsql",
                "routine_owner": "postgres",
                "security_definer": True,
                "dependent_objects": [],
                "definition": "CREATE FUNCTION paca_register_ai_application() RETURNS SETOF public.ai_applications AS $ SELECT 1 $ LANGUAGE SQL",
            }]) + "\n"
        if label == "legacy_row_count_preflight":
            return json.dumps({
                "incidents": 4,
                "policy_assignments": 2,
                "policy_versions": 7,
            }) + "\n"
        if label == "legacy_registry_shape_preflight":
            return json.dumps({
                "ai_applications_old_shape": True,
                "ai_applications_legacy_exists": False,
                "ai_application_reviews_old_shape": True,
                "ai_application_reviews_legacy_exists": False,
                "ai_risks_exists": False,
                "ai_risks_old_shape": False,
                "ai_risks_legacy_exists": False,
                "ai_risks_legacy_shape_valid": False,
                "ai_risks_current_shape": False,
                "ai_risks_legacy_application_fk_valid": True,
                "ai_risk_history_exists": False,
                "ai_risk_history_old_shape": False,
                "ai_risk_history_legacy_exists": False,
                "ai_risk_history_legacy_shape_valid": False,
                "ai_risk_history_current_shape": False,
            }) + "\n"
        if label == "legacy_risk_history_schema_diagnostic":
            return json.dumps({
                "ai_risks_columns": [],
                "ai_risk_history_columns": [],
                "ai_risks_constraints": [],
                "ai_risk_history_constraints": [],
            }) + "\n"
        if label == "legacy_registry_row_count_preflight":
            return json.dumps({
                "ai_applications_legacy": 1,
                "ai_application_reviews_legacy": 1,
            }) + "\n"
        raise AssertionError(f"unexpected operation: {label}")

    class FakeTemporaryDirectory:
        def __enter__(self) -> str:
            return "/tmp"

        def __exit__(self, *_args: object) -> None:
            return None

    monkeypatch.setattr(migration, "_run", fake_run)
    monkeypatch.setattr(
        migration.tempfile,
        "TemporaryDirectory",
        lambda **_kwargs: FakeTemporaryDirectory(),
    )
    monkeypatch.setattr(migration.pathlib.Path, "write_text", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(migration.pathlib.Path, "write_bytes", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(migration.os, "chmod", lambda *_args, **_kwargs: None)

    result = migration.migrate(_env())

    captured = capsys.readouterr().out
    assert result["event"] == "PACA_MIGRATION_PREFLIGHT_PASS"
    assert result["legacy_row_counts"] == {
        "incidents": 4,
        "policy_assignments": 2,
        "policy_versions": 7,
        "ai_applications_legacy": 1,
        "ai_application_reviews_legacy": 1,
        "ai_risks_legacy": None,
        "ai_risk_history_legacy": None,
    }
    assert "PACA_MIGRATION_PREFLIGHT_PASS" in captured
    assert "PACA_MIGRATION_RISK_HISTORY_SCHEMA_DIAGNOSTIC" in captured
    assert "Legacy operational relation row counts" in captured
    assert "Legacy AI registry/risk table shape" in captured
    assert "Legacy AI registry/risk archive count sources" in captured
    assert "Legacy AI registry/risk archive row counts" in captured
    assert "Migration bundle SHA-256 manifest" in captured
    assert "Legacy stored-routine signatures, return types and definition SHA-256" in captured
    assert result["stored_routine_inventory"][0]["routine_name"] == "paca_register_ai_application"
    assert "definition" not in result["stored_routine_inventory"][0]
    assert result["stored_routine_inventory"][0]["definition_sha256"] == hashlib.sha256(
        b"CREATE FUNCTION paca_register_ai_application() RETURNS SETOF public.ai_applications AS $ SELECT 1 $ LANGUAGE SQL"
    ).hexdigest()
    assert len(result["preflight_sha256"]) == 64
    assert len(result["migration_bundle_sha256"]) == 64
    assert calls == [
        "database_identity_preflight",
        "legacy_routine_definition_preflight",
        "read_only_privilege_inventory",
        "legacy_row_count_preflight",
        "legacy_registry_shape_preflight",
        "legacy_risk_history_schema_diagnostic",
        "legacy_registry_row_count_preflight",
    ]
    assert not any(label.startswith("migration_") for label in calls)




def test_routine_definition_report_hashes_source_without_emitting_it() -> None:
    definition = "CREATE FUNCTION public.paca_example() RETURNS trigger AS $ BEGIN RETURN NEW; END $ LANGUAGE plpgsql"
    report = migration._routine_definition_report(json.dumps([{
        "routine_schema": "public",
        "routine_name": "paca_example",
        "identity_arguments": "",
        "return_type": "trigger",
        "return_type_oid": 2279,
        "return_type_relation": None,
        "returns_set": False,
        "routine_kind": "f",
        "language": "plpgsql",
        "routine_owner": "postgres",
        "security_definer": False,
        "dependent_objects": [],
        "definition": definition,
    }]))
    assert len(report) == 1
    assert report[0]["definition_sha256"] == hashlib.sha256(definition.encode()).hexdigest()
    assert "definition" not in report[0]
    assert report[0]["return_type"] == "trigger"


def _legacy_routine_inventory_fixture() -> list[dict]:
    common = {
        "routine_schema": "public",
        "routine_kind": "f",
        "language": "plpgsql",
        "routine_owner": "postgres",
        "security_definer": True,
        "definition_bytes": 256,
        "definition_sha256": "a" * 64,
        "dependent_objects": [],
    }
    return [
        {
            **common,
            "routine_name": "paca_register_ai_application",
            "identity_arguments": "p_tenant_id text, p_actor_subject text, p_application_id uuid, p_workload_subject text, p_name text, p_owner_subject text, p_department_id text, p_provider text, p_model text, p_purpose text, p_environment text, p_data_scopes jsonb",
            "return_type": "SETOF ai_applications",
            "return_type_relation": "public.ai_applications",
            "returns_set": True,
        },
        {
            **common,
            "routine_name": "paca_review_ai_application",
            "identity_arguments": "p_tenant_id text, p_reviewer_subject text, p_application_id uuid, p_new_status text, p_rationale text, p_conditions jsonb",
            "return_type": "SETOF ai_applications",
            "return_type_relation": "public.ai_applications",
            "returns_set": True,
        },
        {
            **common,
            "routine_name": "paca_lock_ai_application_for_execution",
            "identity_arguments": "p_tenant_id text, p_application_id uuid",
            "return_type": "TABLE(application_id text, status text)",
            "return_type_relation": None,
            "returns_set": True,
        },
        {
            **common,
            "routine_name": "paca_guard_ai_application_update",
            "identity_arguments": "",
            "return_type": "trigger",
            "return_type_relation": None,
            "returns_set": False,
        },
        {
            **common,
            "routine_name": "paca_reject_ai_application_review_mutation",
            "identity_arguments": "",
            "return_type": "trigger",
            "return_type_relation": None,
            "returns_set": False,
        },
    ]


def test_registry_routine_inventory_rejects_signature_drift_and_dependents() -> None:
    routines = _legacy_routine_inventory_fixture()
    legacy_shape = {
        "ai_applications_old_shape": True,
        "ai_application_reviews_old_shape": True,
    }
    migration._validate_legacy_routine_inventory(routines, legacy_shape)

    drifted = [
        {**row, "identity_arguments": "p_tenant_id uuid"}
        if row["routine_name"] == "paca_register_ai_application"
        else row
        for row in routines
    ]
    with pytest.raises(
        migration.MigrationError,
        match="legacy_registry_routine_signature_review_required",
    ):
        migration._validate_legacy_routine_inventory(drifted, legacy_shape)

    dependent = [
        {**row, "dependent_objects": ["view public.legacy_consumer"]}
        if row["routine_name"] == "paca_register_ai_application"
        else row
        for row in routines
    ]
    with pytest.raises(
        migration.MigrationError,
        match="legacy_registry_routine_dependents_review_required",
    ):
        migration._validate_legacy_routine_inventory(dependent, legacy_shape)


def test_registry_routine_inventory_rejects_missing_routines_and_unexpected_overloads() -> None:
    routines = _legacy_routine_inventory_fixture()
    legacy_shape = {
        "ai_applications_old_shape": True,
        "ai_application_reviews_old_shape": True,
    }
    with pytest.raises(
        migration.MigrationError,
        match="legacy_registry_routine_inventory_incomplete",
    ):
        migration._validate_legacy_routine_inventory(routines[:-1], legacy_shape)

    overloaded = routines + [{
        **routines[0],
        "identity_arguments": "p_tenant_id uuid",
    }]
    with pytest.raises(
        migration.MigrationError,
        match="legacy_registry_routine_inventory_ambiguous",
    ):
        migration._validate_legacy_routine_inventory(overloaded, legacy_shape)


def test_environment_allowlist_excludes_unrelated_secrets(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    parsed = migration._parse_database_url(ADMIN_URL, expected_user="postgres")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "not-forwarded")
    monkeypatch.setenv("PACA_BACKUP_ENCRYPTION_KEY_HEX", "not-forwarded")
    monkeypatch.setenv("PACA_TENANT_CONTEXT_HMAC_KEY", "hmac-secret")
    child = migration._child_environment(
        parsed,
        "/tmp/ca.pem",
        {"PACA_RUNTIME_PASSWORD": RUNTIME_PASSWORD},
    )

    assert "AWS_SECRET_ACCESS_KEY" not in child
    assert "PACA_BACKUP_ENCRYPTION_KEY_HEX" not in child
    assert "PACA_TENANT_CONTEXT_HMAC_KEY" not in child
    assert child["PACA_RUNTIME_PASSWORD"] == RUNTIME_PASSWORD


@pytest.mark.parametrize(
    "name",
    [
        "AWS_ACCESS_KEY_ID",
        "AWS_SECRET_ACCESS_KEY",
        "AWS_SESSION_TOKEN",
        "AWS_DEFAULT_REGION",
        "S3_BUCKET",
        "S3_ENDPOINT",
        "PACA_BACKUP_ENCRYPTION_KEY_HEX",
        "PACA_BACKUP_PREFIX",
    ],
)
def test_runtime_audit_rejects_backup_environment(
    monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    monkeypatch.setattr(migration.sys, "argv", ["runner", "--runtime-audit"])
    monkeypatch.setenv(name, "sentinel")
    with pytest.raises(
        migration.MigrationError,
        match="backup_environment_not_allowed_in_migration_runner",
    ):
        migration.main()


def test_migration_entrypoint_rejects_backup_environment() -> None:
    with pytest.raises(
        migration.MigrationError,
        match="backup_environment_not_allowed_in_migration_runner",
    ):
        migration.migrate({"PACA_BACKUP_PREFIX": "paca-prototype"})


def test_isolated_audit_entrypoint(monkeypatch):
    monkeypatch.setattr(migration.sys, "argv", ["runner", "--runtime-audit"])
    monkeypatch.setenv("PACA_RUNTIME_DATABASE_URL", RUNTIME_URL)
    monkeypatch.setenv("DB_CA_PEM", CA_PEM)
    monkeypatch.setenv("PACA_MIGRATION_MODE", "preflight")
    monkeypatch.setenv("DATABASE_URL", ADMIN_URL)
    calls = []
    monkeypatch.setattr(migration.os, "execve", lambda *args: calls.append(args))
    monkeypatch.setattr(migration, "migrate", lambda env: pytest.fail("unexpected migration"))
    migration.main()
    [(exe, argv, clean)] = calls
    assert exe == migration.sys.executable
    assert argv[1:3] == ["-I", "-B"]
    assert argv[-1] == "--audit-child"
    assert set(clean) == {"PATH", "HOME", "DB_CA_PEM", "PACA_RUNTIME_DATABASE_URL"}
    monkeypatch.setenv("PACA_MIGRATION_MODE", "apply")
    with pytest.raises(migration.MigrationError, match="audit_requires_preflight"):
        migration.main()
    assert len(calls) == 1


@pytest.mark.parametrize("elevated", [True, False])
def test_runtime_audit_is_read_only(monkeypatch, capsys, elevated):
    role = dict.fromkeys(("superuser", "createdb", "createrole", "inherit", "replication"), False)
    role.update(login=True, bypass_rls=elevated)
    identity = {
        "database": "railway", "current_user": "paca_runtime", "session_user": "paca_runtime",
        "admin_is_superuser": False, "runtime_memberships": 0, "runtime_role": role,
    }
    calls = []

    def fake_run(args, child_env, **kwargs):
        assert child_env["PGUSER"] == "paca_runtime"
        assert child_env["PGSSLMODE"] == "verify-full"
        assert "BEGIN READ ONLY;" in " ".join(args)
        calls.append(args)
        return json.dumps(identity if len(calls) == 1 else {"backup_login": 0})

    monkeypatch.setattr(migration, "_run", fake_run)
    env = {"PACA_RUNTIME_DATABASE_URL": RUNTIME_URL, "DB_CA_PEM": CA_PEM}
    if elevated:
        with pytest.raises(migration.MigrationError, match="runtime_identity_audit_failed"):
            migration._audit_runtime(env)
        assert len(calls) == 1
    else:
        migration._audit_runtime(env)
        assert len(calls) == 2
        output = capsys.readouterr().out
        assert "MIGRATION_DISABLED" in output
        assert RUNTIME_PASSWORD not in output


def test_runtime_audit_rejects_admin_connection(monkeypatch):
    def unexpected_sql(*args, **kwargs):
        pytest.fail("privileged connection reached SQL execution")

    monkeypatch.setattr(migration, "_run", unexpected_sql)
    with pytest.raises(migration.MigrationError):
        migration._audit_runtime({"PACA_RUNTIME_DATABASE_URL": ADMIN_URL, "DB_CA_PEM": CA_PEM})
