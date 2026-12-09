"""Tests for the PACA PostgreSQL runtime-password rotation helper."""

import importlib.util
import json
import pathlib
import types

import pytest

SCRIPT_PATH = (
    pathlib.Path(__file__).resolve().parents[1]
    / "scripts"
    / "rotate_runtime_role_password.py"
)
SPEC = importlib.util.spec_from_file_location(
    "rotate_runtime_role_password", SCRIPT_PATH
)
assert SPEC is not None and SPEC.loader is not None
rotation = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(rotation)


ADMIN_URL = (
    "postgresql://postgres:admin-secret@postgres.railway.internal:5432/railway"
    "?sslmode=verify-full"
)
NEW_PASSWORD = "a" * 64
RUNTIME_URL = (
    f"postgresql://paca_runtime:{NEW_PASSWORD}"
    "@postgres.railway.internal:5432/railway?sslmode=verify-full"
)
CA_PEM = (
    "-----BEGIN CERTIFICATE-----\n"
    "ZmFrZS1yb290LWNh\n"
    "-----END CERTIFICATE-----\n"
)


def _admin_report() -> dict:
    return {
        "current_user": "postgres",
        "can_manage_roles": True,
        "runtime_role_exists": True,
        "runtime_role_login": True,
        "runtime_role_superuser": False,
        "runtime_role_createdb": False,
        "runtime_role_createrole": False,
        "runtime_role_inherit": False,
        "runtime_role_bypassrls": False,
        "runtime_role_replication": False,
        "runtime_role_memberships": 0,
    }


def _runtime_report() -> dict:
    return {
        "current_user": "paca_runtime",
        "session_user": "paca_runtime",
        "role_is_least_privilege": True,
        "role_memberships": 0,
        "database_create": False,
        "public_schema_usage": True,
        "public_schema_create": False,
        "private_schema_usage": False,
        "private_key_select": False,
        "row_security_setting": "on",
    }


def _env() -> dict[str, str]:
    return {
        "DATABASE_URL": ADMIN_URL,
        "DB_CA_PEM": CA_PEM,
        "PACA_RUNTIME_PASSWORD": NEW_PASSWORD,
        "PACA_RUNTIME_DATABASE_URL": RUNTIME_URL,
    }


def test_parse_database_url_returns_decoded_credentials_and_verified_tls() -> None:
    parsed = rotation._parse_database_url(
        RUNTIME_URL,
        expected_user="paca_runtime",
    )

    assert parsed["username"] == "paca_runtime"
    assert parsed["password"] == NEW_PASSWORD
    assert parsed["host"] == "postgres.railway.internal"
    assert parsed["port"] == 5432
    assert parsed["database"] == "railway"
    assert parsed["sslmode"] == "verify-full"


@pytest.mark.parametrize(
    "url",
    [
        "postgresql://user:password@postgres:5432/railway",
        "postgresql://user:password@postgres:5432/railway?sslmode=require",
        "postgresql://user:password@postgres:5432/railway?sslmode=verify-ca",
    ],
)
def test_parse_database_url_uses_explicit_verified_tls_even_when_dsn_omits_it(
    url: str,
) -> None:
    parsed = rotation._parse_database_url(url)

    # The psql subprocess receives separate host/user/database args, not this
    # DSN. PGSSLMODE=verify-full and PGSSLROOTCERT are set explicitly there.
    assert parsed["sslmode"] == "verify-full"


@pytest.mark.parametrize("sslmode", ["disable", "allow", "prefer"])
def test_parse_database_url_rejects_explicit_weak_tls_modes(sslmode: str) -> None:
    url = (
        "postgresql://user:password@postgres:5432/railway"
        f"?sslmode={sslmode}"
    )
    with pytest.raises(rotation.RotationError, match="requests_weak_tls"):
        rotation._parse_database_url(url)


def test_psql_arguments_never_contain_the_database_password() -> None:
    parsed = rotation._parse_database_url(RUNTIME_URL)
    args = rotation._psql_args(parsed, sql="SELECT current_user;")

    assert NEW_PASSWORD not in " ".join(args)
    assert parsed["password"] not in args



def test_psql_process_receives_only_allowlisted_environment(
    tmp_path: pathlib.Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ca_path = tmp_path / "railway-postgres-ca.pem"
    ca_path.write_text(CA_PEM, encoding="ascii")
    monkeypatch.setenv("DATABASE_URL", ADMIN_URL)
    monkeypatch.setenv("PACA_TENANT_CONTEXT_HMAC_KEY", "unrelated-hmac-secret")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "unrelated-object-store-secret")
    monkeypatch.setenv("PACA_BACKUP_ESCROW_PRIVATE_KEY_PEM", "unrelated-escrow-secret")
    captured: dict[str, object] = {}

    def fake_subprocess_run(args, **kwargs):
        captured["args"] = args
        captured["env"] = kwargs["env"]
        return types.SimpleNamespace(returncode=0, stdout="ok", stderr="")

    monkeypatch.setattr(rotation.subprocess, "run", fake_subprocess_run)

    result = rotation._run_psql(
        ADMIN_URL,
        str(ca_path),
        sql="SELECT current_user;",
        label="environment_allowlist_test",
    )

    child_env = captured["env"]
    assert result == "ok"
    assert isinstance(child_env, dict)
    assert child_env["PGPASSWORD"] == "admin-secret"
    assert child_env["PGSSLMODE"] == "verify-full"
    assert child_env["PGSSLROOTCERT"] == str(ca_path)
    assert "PACA_TENANT_CONTEXT_HMAC_KEY" not in child_env
    assert "AWS_SECRET_ACCESS_KEY" not in child_env
    assert "PACA_BACKUP_ESCROW_PRIVATE_KEY_PEM" not in child_env
    assert "DATABASE_URL" not in child_env
    assert NEW_PASSWORD not in " ".join(captured["args"])


def test_psql_rejects_unapproved_extra_environment_variables(
    tmp_path: pathlib.Path,
) -> None:
    ca_path = tmp_path / "railway-postgres-ca.pem"
    ca_path.write_text(CA_PEM, encoding="ascii")

    with pytest.raises(
        rotation.RotationError,
        match="subprocess_environment_contains_unapproved_variables",
    ):
        rotation._run_psql(
            ADMIN_URL,
            str(ca_path),
            sql="SELECT current_user;",
            extra_env={"AWS_SECRET_ACCESS_KEY": "not-allowed"},
            label="environment_allowlist_rejection_test",
        )

def test_rotation_updates_role_then_verifies_new_runtime_login(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[tuple[str, str | None]] = []

    def fake_run_psql(
        database_url: str,
        ca_path: str,
        *,
        sql: str | None = None,
        sql_file: str | None = None,
        extra_env=None,
        label: str,
    ) -> str:
        calls.append((label, sql))
        if label == "admin_preflight":
            return json.dumps(_admin_report())
        if label == "runtime_role_password_update":
            assert sql_file is not None
            sql_text = pathlib.Path(sql_file).read_text(encoding="ascii")
            assert "\\getenv paca_runtime_password PACA_RUNTIME_PASSWORD" in sql_text
            assert "ALTER ROLE paca_runtime WITH PASSWORD :'paca_runtime_password';" in sql_text
            assert NEW_PASSWORD not in sql_text
            assert extra_env == {"PACA_RUNTIME_PASSWORD": NEW_PASSWORD}
            return "ALTER ROLE"
        if label == "runtime_postflight":
            return json.dumps(_runtime_report())
        raise AssertionError(f"unexpected psql phase: {label}")

    monkeypatch.setattr(rotation, "_run_psql", fake_run_psql)

    report = rotation.rotate_runtime_role_password(_env())

    assert report["event"] == "PACA_RUNTIME_PASSWORD_ROTATION_PASS"
    assert report["new_credentials_verified"] is True
    assert report["least_privilege_verified"] is True
    assert [label for label, _ in calls] == [
        "admin_preflight",
        "runtime_role_password_update",
        "runtime_postflight",
    ]


def test_rotation_stops_before_alter_when_admin_preflight_is_not_safe(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[str] = []

    def fake_run_psql(
        database_url: str,
        ca_path: str,
        *,
        sql: str | None = None,
        sql_file: str | None = None,
        extra_env=None,
        label: str,
    ) -> str:
        calls.append(label)
        return json.dumps({**_admin_report(), "runtime_role_bypassrls": True})

    monkeypatch.setattr(rotation, "_run_psql", fake_run_psql)

    with pytest.raises(rotation.RotationError, match="preflight_not_least_privilege"):
        rotation.rotate_runtime_role_password(_env())

    assert calls == ["admin_preflight"]


def test_rotation_rejects_mismatched_password_and_runtime_url() -> None:
    env = _env()
    env["PACA_RUNTIME_PASSWORD"] = "b" * 64

    with pytest.raises(rotation.RotationError, match="do_not_match"):
        rotation.rotate_runtime_role_password(env)


def test_rotation_rejects_an_admin_url_using_runtime_role() -> None:
    env = _env()
    env["DATABASE_URL"] = RUNTIME_URL

    with pytest.raises(rotation.RotationError, match="must_not_use_runtime_role"):
        rotation.rotate_runtime_role_password(env)
