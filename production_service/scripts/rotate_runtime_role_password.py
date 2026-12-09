"""One-shot, least-privilege rotation of the PACA PostgreSQL runtime password."""

import collections.abc
import json
import os
import pathlib
import subprocess
import tempfile
import urllib.parse

ROLE_NAME = "paca_runtime"

# Only database connection settings are inherited by psql. Backup, object-store,
# tenant HMAC, escrow and unrelated application secrets stay in this process.
_SUBPROCESS_ENV_KEYS = {
    "PATH",
    "HOME",
    "USER",
    "LOGNAME",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "TZ",
    "TMPDIR",
    "TMP",
    "TEMP",
    "SYSTEMROOT",
}
_ALLOWED_EXTRA_ENV_KEYS = {"PACA_RUNTIME_PASSWORD"}

_ADMIN_PREFLIGHT_SQL = """
SELECT jsonb_build_object(
    'current_user', current_user,
    'can_manage_roles', COALESCE((
        SELECT rolsuper OR rolcreaterole
        FROM pg_roles
        WHERE rolname = current_user
    ), FALSE),
    'runtime_role_exists', EXISTS (
        SELECT 1 FROM pg_roles WHERE rolname = 'paca_runtime'
    ),
    'runtime_role_login', COALESCE((
        SELECT rolcanlogin FROM pg_roles WHERE rolname = 'paca_runtime'
    ), FALSE),
    'runtime_role_superuser', COALESCE((
        SELECT rolsuper FROM pg_roles WHERE rolname = 'paca_runtime'
    ), TRUE),
    'runtime_role_createdb', COALESCE((
        SELECT rolcreatedb FROM pg_roles WHERE rolname = 'paca_runtime'
    ), TRUE),
    'runtime_role_createrole', COALESCE((
        SELECT rolcreaterole FROM pg_roles WHERE rolname = 'paca_runtime'
    ), TRUE),
    'runtime_role_inherit', COALESCE((
        SELECT rolinherit FROM pg_roles WHERE rolname = 'paca_runtime'
    ), TRUE),
    'runtime_role_bypassrls', COALESCE((
        SELECT rolbypassrls FROM pg_roles WHERE rolname = 'paca_runtime'
    ), TRUE),
    'runtime_role_replication', COALESCE((
        SELECT rolreplication FROM pg_roles WHERE rolname = 'paca_runtime'
    ), TRUE),
    'runtime_role_memberships', (
        SELECT count(*)
        FROM pg_auth_members AS membership
        JOIN pg_roles AS member ON member.oid = membership.member
        WHERE member.rolname = 'paca_runtime'
    )
)::text;
"""

_RUNTIME_VERIFY_SQL = """
BEGIN READ ONLY;
SET LOCAL statement_timeout = '10s';
SELECT jsonb_build_object(
    'current_user', current_user,
    'session_user', session_user,
    'role_is_least_privilege', COALESCE((
        SELECT rolcanlogin
           AND NOT rolsuper
           AND NOT rolcreatedb
           AND NOT rolcreaterole
           AND NOT rolinherit
           AND NOT rolbypassrls
           AND NOT rolreplication
        FROM pg_roles
        WHERE rolname = current_user
    ), FALSE),
    'role_memberships', (
        SELECT count(*)
        FROM pg_auth_members AS membership
        JOIN pg_roles AS member ON member.oid = membership.member
        WHERE member.rolname = current_user
    ),
    'database_create', has_database_privilege(current_user, current_database(), 'CREATE'),
    'public_schema_usage', has_schema_privilege(current_user, 'public', 'USAGE'),
    'public_schema_create', has_schema_privilege(current_user, 'public', 'CREATE'),
    'private_schema_usage', has_schema_privilege(current_user, 'paca_private', 'USAGE'),
    'private_key_select', COALESCE((
        SELECT CASE
            WHEN has_schema_privilege(current_user, private_schema.oid, 'USAGE') THEN
                COALESCE((
                    SELECT has_table_privilege(current_user, private_table.oid, 'SELECT')
                    FROM pg_class AS private_table
                    WHERE private_table.relnamespace = private_schema.oid
                      AND private_table.relname = 'tenant_context_keys'
                      AND private_table.relkind IN ('r', 'p')
                ), FALSE)
            ELSE FALSE
        END
        FROM pg_namespace AS private_schema
        WHERE private_schema.nspname = 'paca_private'
    ), FALSE),
    'row_security_setting', current_setting('row_security')
)::text;
COMMIT;
"""


class RotationError(RuntimeError):
    """The runtime-role password rotation stopped before it could be verified."""


def _required(env: collections.abc.Mapping[str, str], name: str) -> str:
    value = env.get(name, "").strip()
    if not value:
        raise RotationError(f"required_setting_missing:{name}")
    return value


def _parse_database_url(value: str, *, expected_user: str | None = None) -> dict[str, str | int]:
    parts = urllib.parse.urlsplit(value)
    if parts.scheme not in {"postgres", "postgresql"}:
        raise RotationError("database_url_scheme_invalid")
    if not parts.hostname or not parts.username or not parts.password:
        raise RotationError("database_url_credentials_or_host_missing")
    if not parts.path or parts.path == "/":
        raise RotationError("database_url_database_missing")

    username = urllib.parse.unquote(parts.username)
    password = urllib.parse.unquote(parts.password)
    database = urllib.parse.unquote(parts.path.lstrip("/"))
    query = urllib.parse.parse_qs(parts.query, keep_blank_values=True)
    requested_sslmode = query.get("sslmode", [""])[-1].lower()
    if requested_sslmode in {"disable", "allow", "prefer"}:
        raise RotationError("database_url_requests_weak_tls")
    if expected_user is not None and username != expected_user:
        raise RotationError("database_url_role_mismatch")

    return {
        "host": parts.hostname,
        "port": parts.port or 5432,
        "username": username,
        "password": password,
        "database": database,
        # _run_psql decomposes the DSN into separate host/user/database args and
        # sets PGSSLMODE plus PGSSLROOTCERT explicitly for every connection.
        "sslmode": "verify-full",
    }


def _psql_args(database: collections.abc.Mapping[str, str | int], *, sql: str | None = None,
               sql_file: str | None = None) -> list[str]:
    if (sql is None) == (sql_file is None):
        raise ValueError("provide exactly one of sql or sql_file")
    args = [
        "psql",
        "--no-psqlrc",
        "--quiet",
        "--tuples-only",
        "--no-align",
        "--set=ON_ERROR_STOP=1",
        "--host",
        str(database["host"]),
        "--port",
        str(database["port"]),
        "--username",
        str(database["username"]),
        "--dbname",
        str(database["database"]),
    ]
    if sql is not None:
        args.extend(["--command", sql])
    else:
        args.extend(["--file", str(sql_file)])
    return args


def _run_psql(
    database_url: str,
    ca_path: str,
    *,
    sql: str | None = None,
    sql_file: str | None = None,
    extra_env: collections.abc.Mapping[str, str] | None = None,
    label: str,
) -> str:
    database = _parse_database_url(database_url)
    child_env = {
        name: value
        for name, value in os.environ.items()
        if name in _SUBPROCESS_ENV_KEYS
    }
    if extra_env:
        unexpected = set(extra_env) - _ALLOWED_EXTRA_ENV_KEYS
        if unexpected:
            raise RotationError("subprocess_environment_contains_unapproved_variables")
        child_env.update(extra_env)
    child_env.update({
        "PGPASSWORD": str(database["password"]),
        "PGSSLMODE": "verify-full",
        "PGSSLROOTCERT": ca_path,
    })
    command = _psql_args(database, sql=sql, sql_file=sql_file)
    try:
        result = subprocess.run(
            command,
            check=False,
            capture_output=True,
            text=True,
            timeout=30,
            env=child_env,
        )
    except subprocess.TimeoutExpired as exc:
        raise RotationError(f"{label}_timed_out") from exc
    if result.returncode != 0:
        # Do not include stderr, DSNs, child environment, or subprocess arguments:
        # PostgreSQL/client diagnostics can contain connection details.
        raise RotationError(f"{label}_failed:exit_{result.returncode}")
    return result.stdout.strip()


def _expect_json_report(value: str, label: str) -> dict:
    try:
        report = json.loads(value)
    except (TypeError, json.JSONDecodeError) as exc:
        raise RotationError(f"{label}_invalid_report") from exc
    if not isinstance(report, dict):
        raise RotationError(f"{label}_invalid_report")
    return report


def rotate_runtime_role_password(env: collections.abc.Mapping[str, str]) -> dict:
    """Rotate paca_runtime using the admin DSN, then verify the new login read-only.

    The password is read from the service environment by psql's \\getenv command.
    It is never written into SQL text, a command-line argument, or a log message.
    """
    admin_url = _required(env, "DATABASE_URL")
    runtime_url = _required(env, "PACA_RUNTIME_DATABASE_URL")
    new_password = _required(env, "PACA_RUNTIME_PASSWORD")
    ca_pem = _required(env, "DB_CA_PEM")

    if len(new_password) < 32 or any(character.isspace() for character in new_password):
        raise RotationError("runtime_password_must_be_at_least_32_non_whitespace_characters")
    if "-----BEGIN CERTIFICATE-----" not in ca_pem:
        raise RotationError("database_ca_certificate_invalid")

    admin = _parse_database_url(admin_url)
    runtime = _parse_database_url(runtime_url, expected_user=ROLE_NAME)
    if admin["username"] == ROLE_NAME:
        raise RotationError("database_admin_url_must_not_use_runtime_role")
    if (admin["host"], admin["port"], admin["database"]) != (
        runtime["host"], runtime["port"], runtime["database"]
    ):
        raise RotationError("admin_and_runtime_database_targets_do_not_match")
    if runtime["password"] != new_password:
        raise RotationError("runtime_password_and_database_url_do_not_match")

    with tempfile.TemporaryDirectory(prefix="paca-runtime-password-rotation-") as temporary:
        root = pathlib.Path(temporary)
        ca_path = root / "railway-postgres-ca.pem"
        ca_path.write_text(ca_pem.rstrip() + "\n", encoding="ascii")
        os.chmod(ca_path, 0o600)

        admin_report = _expect_json_report(
            _run_psql(admin_url, str(ca_path), sql=_ADMIN_PREFLIGHT_SQL, label="admin_preflight"),
            "admin_preflight",
        )
        if (
            admin_report.get("current_user") != admin["username"]
            or admin_report.get("can_manage_roles") is not True
            or admin_report.get("runtime_role_exists") is not True
            or admin_report.get("runtime_role_login") is not True
            or admin_report.get("runtime_role_superuser") is not False
            or admin_report.get("runtime_role_createdb") is not False
            or admin_report.get("runtime_role_createrole") is not False
            or admin_report.get("runtime_role_inherit") is not False
            or admin_report.get("runtime_role_bypassrls") is not False
            or admin_report.get("runtime_role_replication") is not False
            or admin_report.get("runtime_role_memberships") != 0
        ):
            raise RotationError("runtime_role_preflight_not_least_privilege")

        alter_sql = (
            "\\getenv paca_runtime_password PACA_RUNTIME_PASSWORD\n"
            "ALTER ROLE paca_runtime WITH PASSWORD :'paca_runtime_password';\n"
        )
        sql_path = root / "rotate-runtime-password.sql"
        sql_path.write_text(alter_sql, encoding="ascii")
        os.chmod(sql_path, 0o600)
        _run_psql(
            admin_url,
            str(ca_path),
            sql_file=str(sql_path),
            extra_env={"PACA_RUNTIME_PASSWORD": new_password},
            label="runtime_role_password_update",
        )

        runtime_report = _expect_json_report(
            _run_psql(runtime_url, str(ca_path), sql=_RUNTIME_VERIFY_SQL, label="runtime_postflight"),
            "runtime_postflight",
        )
        if (
            runtime_report.get("current_user") != ROLE_NAME
            or runtime_report.get("session_user") != ROLE_NAME
            or runtime_report.get("role_is_least_privilege") is not True
            or runtime_report.get("role_memberships") != 0
            or runtime_report.get("database_create") is not False
            or runtime_report.get("public_schema_usage") is not True
            or runtime_report.get("public_schema_create") is not False
            or runtime_report.get("private_schema_usage") is not False
            or runtime_report.get("private_key_select") is not False
            or runtime_report.get("row_security_setting") != "on"
        ):
            raise RotationError("runtime_role_postflight_verification_failed")

    return {
        "event": "PACA_RUNTIME_PASSWORD_ROTATION_PASS",
        "role": ROLE_NAME,
        "new_credentials_verified": True,
        "least_privilege_verified": True,
        "private_key_store_inaccessible": True,
        "verified_at": "completed",
    }


def main() -> None:
    report = rotate_runtime_role_password(os.environ)
    print(json.dumps(report, separators=(",", ":"), sort_keys=True), flush=True)


if __name__ == "__main__":
    main()
