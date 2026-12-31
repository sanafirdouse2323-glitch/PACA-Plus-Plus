"""Unit tests for the encrypted Railway PostgreSQL backup helper."""
from __future__ import annotations

import base64
import hashlib
import hmac
import importlib.util
import io
import json
import os
import tarfile
import uuid
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import parse_qsl, quote, unquote, urlencode, urlsplit, urlunsplit

import psycopg
import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from psycopg import sql

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "railway_prototype_backup.py"
SPEC = importlib.util.spec_from_file_location("paca_railway_prototype_backup", SCRIPT)
assert SPEC is not None and SPEC.loader is not None
backup = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(backup)


@pytest.fixture(autouse=True)
def isolated_backup_runner_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    """The combined CI job has gateway credentials; the standalone runner does not."""
    for name in (backup._NON_BACKUP_CREDENTIAL_NAMES - {"PACA_TEST_ADMIN_DATABASE_URL"}) | {"DATABASE_URL"}:
        monkeypatch.delenv(name, raising=False)


@pytest.fixture
def isolated_main_admin_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    # Preserve the administrator fixture for genuine PostgreSQL integration
    # cases, but never expose it to the standalone runner entry point.
    monkeypatch.delenv("PACA_TEST_ADMIN_DATABASE_URL", raising=False)
    for name in (
        "PACA_BACKUP_IDENTITY_AUDIT_ONLY", "PACA_BACKUP_ESCROW_ONLY",
        "PACA_BACKUP_AUDIT_ONLY", "PACA_BACKUP_RECONCILE_ORPHAN_KEY",
    ):
        monkeypatch.delenv(name, raising=False)


@pytest.mark.parametrize("name", sorted(backup._NON_BACKUP_CREDENTIAL_NAMES))
@pytest.mark.usefixtures("isolated_main_admin_environment")
def test_backup_rejects_unrelated_service_credentials_even_empty(monkeypatch, name):
    for mode in (
        "PACA_PREUPGRADE_PRIVILEGE_AUDIT_ONLY",
        "PACA_DATABASE_AUDIT_ONLY",
        "PACA_BACKUP_IDENTITY_AUDIT_ONLY",
    ):
        monkeypatch.delenv(mode, raising=False)
    monkeypatch.setenv(name, "")
    monkeypatch.setattr(backup.signal, "signal", lambda *_args: None)
    with pytest.raises(RuntimeError, match="non_backup_credentials_not_allowed_in_backup_runner"):
        backup.main()


@pytest.mark.usefixtures("isolated_main_admin_environment")
def test_backup_rejects_empty_legacy_database_url(monkeypatch):
    for mode in (
        "PACA_PREUPGRADE_PRIVILEGE_AUDIT_ONLY",
        "PACA_DATABASE_AUDIT_ONLY",
        "PACA_BACKUP_IDENTITY_AUDIT_ONLY",
    ):
        monkeypatch.delenv(mode, raising=False)
    monkeypatch.setenv("DATABASE_URL", "")
    monkeypatch.setattr(backup.signal, "signal", lambda *_args: None)
    with pytest.raises(RuntimeError, match="administrator DATABASE_URL is forbidden"):
        backup.main()


def test_backup_object_keys_are_unique_and_keep_evidence_sidecar_paired() -> None:
    timestamp = "20261208T123456Z"
    backup_key, evidence_key = backup.backup_object_keys(timestamp, "paca-test")
    second_backup_key, second_evidence_key = backup.backup_object_keys(timestamp, "paca-test")

    assert backup_key.startswith(f"paca-test/postgres-{timestamp}-")
    assert backup_key.endswith(".pacaenc")
    assert evidence_key == backup_key + ".evidence.pacaenc"
    assert second_backup_key != backup_key
    assert second_evidence_key == second_backup_key + ".evidence.pacaenc"


def test_postgres_children_receive_minimal_environment_without_backup_secrets(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    captured: dict[str, object] = {}

    def fake_run(args, **kwargs):
        captured["args"] = args
        captured["env"] = kwargs["env"]
        return SimpleNamespace(stdout="", returncode=0)

    monkeypatch.setattr(backup.subprocess, "run", fake_run)
    parent_env = {
        "PATH": "/usr/bin",
        "HOME": "/tmp",
        "LANG": "C.UTF-8",
        "PGPASSWORD": "db-password",
        "AWS_ACCESS_KEY_ID": "object-access-key",
        "AWS_SECRET_ACCESS_KEY": "object-secret-key",
        "AWS_SESSION_TOKEN": "object-session-token",
        "AWS_DEFAULT_REGION": "example-region",
        "PACA_BACKUP_ENCRYPTION_KEY_HEX": "ab" * 32,
        "PACA_BACKUP_EXPORT_KEY_HEX": "cd" * 32,
        "PACA_TENANT_CONTEXT_HMAC_KEY": "ef" * 32,
        "PACA_RUNTIME_DATABASE_URL": "postgresql://runtime:secret@db.example.test/paca",
        "DATABASE_URL": "postgresql://admin:secret@db.example.test/paca",
        "DB_CA_PEM": "private certificate material",
        "PGPASSFILE": "/tmp/untrusted-pgpass",
    }

    backup.run(
        [
            "psql",
            "--dbname",
            "postgresql://runtime:db-password@db.example.test/paca",
        ],
        env=parent_env,
    )

    child_env = captured["env"]
    assert isinstance(child_env, dict)
    assert child_env["PATH"] == "/usr/bin"
    assert child_env["HOME"] == "/tmp"
    assert child_env["PGPASSWORD"] == "db-password"
    assert set(child_env).issubset(backup._SUBPROCESS_ENV_KEYS)
    for secret_name in (
        "AWS_ACCESS_KEY_ID",
        "AWS_SECRET_ACCESS_KEY",
        "AWS_SESSION_TOKEN",
        "AWS_DEFAULT_REGION",
        "PACA_BACKUP_ENCRYPTION_KEY_HEX",
        "PACA_BACKUP_EXPORT_KEY_HEX",
        "PACA_TENANT_CONTEXT_HMAC_KEY",
        "PACA_RUNTIME_DATABASE_URL",
        "DATABASE_URL",
        "DB_CA_PEM",
        "PGPASSFILE",
    ):
        assert secret_name not in child_env
    assert all("db-password" not in str(argument) for argument in captured["args"])


def test_backup_failure_report_preserves_recovery_references_without_deletion() -> None:
    backup_key = "paca-test/postgres-test-unique.pacaenc"
    evidence_key = backup_key + ".evidence.pacaenc"

    report = backup.backup_failure_report(
        RuntimeError("do not leak this error message"),
        backup_key,
        evidence_key,
        True,
        False,
    )

    assert report["event"] == "PACA_PROTOTYPE_BACKUP_RESTORE_FAILED"
    assert report["error_type"] == "RuntimeError"
    assert report["backup_object_key"] == backup_key
    assert report["recovery_evidence_object_key"] == evidence_key
    assert report["backup_put_returned_success"] is True
    assert report["recovery_evidence_put_returned_success"] is False
    assert report["automatic_object_deletion_attempted"] is False
    assert "do not leak this error message" not in json.dumps(report)
    assert "s3.delete_object(" not in SCRIPT.read_text(encoding="utf-8")


@pytest.mark.parametrize(
    "endpoint",
    [
        "http://objects.example.test",
        "https://user:password@objects.example.test",
        "https://objects.example.test/path?token=secret",
    ],
)
def test_s3_client_rejects_insecure_or_credential_bearing_endpoint(endpoint: str) -> None:
    with pytest.raises(RuntimeError, match="HTTPS URL"):
        backup.create_s3_client("bucket", endpoint, "access-key", "secret-key")


def test_decrypt_encrypted_object_authenticates_ciphertext() -> None:
    key = bytes.fromhex("12" * 32)
    object_key = "paca-test/test.pacaenc"
    nonce = bytes.fromhex("34" * 12)
    plaintext = b"synthetic backup payload"
    ciphertext = (
        backup.MAGIC
        + nonce
        + AESGCM(key).encrypt(nonce, plaintext, backup.AAD_PREFIX + object_key.encode("utf-8"))
    )

    assert backup.decrypt_encrypted_object(ciphertext, key, object_key) == plaintext
    tampered = ciphertext[:-1] + bytes([ciphertext[-1] ^ 1])
    with pytest.raises(RuntimeError, match="failed authentication"):
        backup.decrypt_encrypted_object(tampered, key, object_key)


@pytest.mark.parametrize("include_orphan", [False, True])
def test_audit_stored_backups_requires_every_backup_object_to_have_verified_evidence(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    include_orphan: bool,
) -> None:
    key = bytes.fromhex("56" * 32)
    backup_key = "paca-test/postgres-20261208T000000Z.pacaenc"
    evidence_key = backup_key + ".evidence.pacaenc"
    orphan_key = "paca-test/postgres-20261207T000000Z.pacaenc"
    manifest = {
        "format": "paca-postgresql-prototype-backup-v2",
        "created_at": "2026-12-08T00:00:00+00:00",
        "server_version": "18.7",
        "databases": [
            {
                "name": "postgres",
                "archive": "database-000.dump",
                "user_object_count": 3,
                "data_fingerprint": {
                    "algorithm": "sha256-paca-postgres-logical-dataset-v1",
                    "sha256": "a" * 64,
                    "relation_count": 1,
                    "row_count": 3,
                    "sequence_count": 0,
                    "large_object_count": 0,
                    "relations": [
                        {"schema": "public", "name": "items", "kind": "r", "row_count": 3}
                    ],
                    "scope": "test fixture",
                },
            }
        ],
        "globals_file": "globals.sql",
    }
    plaintext_buffer = io.BytesIO()
    with tarfile.open(fileobj=plaintext_buffer, mode="w:gz") as archive:
        manifest_bytes = json.dumps(manifest).encode("utf-8")
        for name, payload in (
            ("manifest.json", manifest_bytes),
            ("globals.sql", b"-- synthetic globals"),
            ("database-000.dump", b"synthetic PostgreSQL dump"),
        ):
            info = tarfile.TarInfo(name)
            info.size = len(payload)
            archive.addfile(info, io.BytesIO(payload))
    plaintext = plaintext_buffer.getvalue()
    nonce = bytes.fromhex("78" * 12)
    encrypted_backup = (
        backup.MAGIC
        + nonce
        + AESGCM(key).encrypt(nonce, plaintext, backup.AAD_PREFIX + backup_key.encode("utf-8"))
    )
    backup_sha = hashlib.sha256(encrypted_backup).hexdigest()
    evidence = {
        "event": "PACA_PROTOTYPE_BACKUP_RESTORE_PASS",
        "object_key": backup_key,
        "encrypted_sha256": backup_sha,
        "plaintext_archive_sha256": hashlib.sha256(plaintext).hexdigest(),
        "database_count": 1,
        "downloaded_and_decrypted": True,
    }
    evidence_plaintext = json.dumps(evidence).encode("utf-8")
    evidence_nonce = bytes.fromhex("9a" * 12)
    encrypted_evidence = (
        backup.MAGIC
        + evidence_nonce
        + AESGCM(key).encrypt(
            evidence_nonce, evidence_plaintext,
            backup.AAD_PREFIX + evidence_key.encode("utf-8"),
        )
    )

    class FakeS3:
        def list_objects_v2(self, **kwargs):
            assert kwargs["Prefix"] == "paca-test/"
            return {
                "Contents": (
                    [{"Key": backup_key}, {"Key": evidence_key}]
                    + ([{"Key": orphan_key}] if include_orphan else [])
                ),
                "IsTruncated": False,
            }

        def get_object(self, *, Bucket: str, Key: str):
            assert Bucket == "test-bucket"
            value = encrypted_backup if Key == backup_key else encrypted_evidence
            return {
                "Body": io.BytesIO(value),
                "Metadata": {"sha256": hashlib.sha256(value).hexdigest()},
            }

    restored = {
        "globals_export_present": True,
        "restored_databases": [{
            "database": "postgres",
            "user_objects": 3,
            "row_count": 3,
            "verification_level": "snapshot_consistent_logical_data",
            "data_fingerprint_sha256": "a" * 64,
            "data_integrity_verified": True,
        }]
    }
    monkeypatch.setattr(backup, "restore_test", lambda bundle_dir, checked_manifest: restored)

    report = backup.audit_stored_backups(FakeS3(), "test-bucket", key, "paca-test")
    output = json.loads(capsys.readouterr().out)

    for names in ([], ["wrong"], ["postgres", "postgres"]):
        partial = {"restored_databases": [
            {"database": name, "data_integrity_verified": True} for name in names
        ]}
        monkeypatch.setattr(backup, "restore_test", lambda *args, result=partial: result)
        with pytest.raises(RuntimeError, match="restored database inventory differs"):
            backup.audit_stored_backups(FakeS3(), "test-bucket", key, "paca-test")

    expected_event = (
        "PACA_PROTOTYPE_BACKUP_AUDIT_INCOMPLETE"
        if include_orphan else "PACA_PROTOTYPE_BACKUP_AUDIT_PASS"
    )
    assert report["event"] == expected_event
    assert report["full_data_integrity_verified"] is (not include_orphan)
    assert report["current_recovery_points_verified"] is (not include_orphan)
    assert report["historical_inventory_only_backup_count"] == 0
    assert report["audited_backup_count"] == 1
    assert report["audited_backups"][0]["object_key"] == backup_key
    assert report["audited_backups"][0]["restore_test"] == restored
    assert report["orphan_backup_objects_without_evidence"] == (
        [orphan_key] if include_orphan else []
    )
    assert output["event"] == expected_event


def test_load_encryption_key_requires_exactly_256_bits() -> None:
    key = backup.load_encryption_key("ab" * 32)
    assert len(key) == 32
    assert key == bytes.fromhex("ab" * 32)


@pytest.mark.parametrize("value", ["", "aa" * 31, "aa" * 33, "gg" * 32, "0x" + "aa" * 31])
def test_load_encryption_key_rejects_invalid_values(value: str) -> None:
    with pytest.raises(RuntimeError, match="32 bytes"):
        backup.load_encryption_key(value)


def test_write_ca_certificate_uses_private_file_permissions(tmp_path: Path) -> None:
    pem = (
        "-----BEGIN CERTIFICATE-----\\n"
        "ZmFrZS1jZXJ0aWZpY2F0ZS1kYXRh\\n"
        "-----END CERTIFICATE-----\\n"
    )
    destination = backup.write_ca_certificate(pem, tmp_path / "db-ca.pem")
    assert destination.read_text(encoding="utf-8") == pem
    assert destination.stat().st_mode & 0o777 == 0o600


@pytest.mark.parametrize("pem", ["", "not a certificate", "-----BEGIN PRIVATE KEY-----\\nabc"])
def test_write_ca_certificate_rejects_non_certificate_pem(pem: str, tmp_path: Path) -> None:
    with pytest.raises(RuntimeError, match="PEM-encoded CA certificate"):
        backup.write_ca_certificate(pem, tmp_path / "db-ca.pem")
    assert not (tmp_path / "db-ca.pem").exists()


def test_safe_extract_archive_restores_regular_files_and_private_permissions(tmp_path: Path) -> None:
    archive_buffer = io.BytesIO()
    with tarfile.open(fileobj=archive_buffer, mode="w") as archive:
        directory = tarfile.TarInfo("database/")
        directory.type = tarfile.DIRTYPE
        archive.addfile(directory)
        payload = b"synthetic PostgreSQL archive"
        file_entry = tarfile.TarInfo("database/database.dump")
        file_entry.size = len(payload)
        archive.addfile(file_entry, io.BytesIO(payload))

    archive_buffer.seek(0)
    destination = tmp_path / "restore"
    with tarfile.open(fileobj=archive_buffer, mode="r:") as archive:
        backup.safe_extract_archive(archive, destination)

    restored = destination / "database" / "database.dump"
    assert restored.read_bytes() == b"synthetic PostgreSQL archive"
    assert restored.stat().st_mode & 0o777 == 0o600
    assert (destination / "database").stat().st_mode & 0o777 == 0o700


@pytest.mark.parametrize(
    ("name", "member_type", "linkname"),
    [
        ("../escape.dump", tarfile.REGTYPE, ""),
        ("/absolute.dump", tarfile.REGTYPE, ""),
        ("outside-link", tarfile.SYMTYPE, "../../outside"),
        ("outside-hardlink", tarfile.LNKTYPE, "../../outside"),
        ("device-node", tarfile.CHRTYPE, ""),
    ],
)
def test_safe_extract_archive_rejects_traversal_and_special_members(
    tmp_path: Path, name: str, member_type: bytes, linkname: str
) -> None:
    archive_buffer = io.BytesIO()
    with tarfile.open(fileobj=archive_buffer, mode="w") as archive:
        entry = tarfile.TarInfo(name)
        entry.type = member_type
        entry.linkname = linkname
        if member_type == tarfile.REGTYPE:
            payload = b"unsafe"
            entry.size = len(payload)
            archive.addfile(entry, io.BytesIO(payload))
        else:
            archive.addfile(entry)

    archive_buffer.seek(0)
    destination = tmp_path / "restore"
    with tarfile.open(fileobj=archive_buffer, mode="r:") as archive, pytest.raises(
        RuntimeError, match="unsafe|unsupported"
    ):
        backup.safe_extract_archive(archive, destination)

    assert not (tmp_path / "escape.dump").exists()
    assert not (tmp_path / "outside").exists()


def test_run_redacts_postgres_password_from_process_arguments_and_errors(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    captured: dict[str, object] = {}
    password = "encoded@secret"
    encoded_password = "encoded%40secret"
    database_url = (
        "postgresql://paca_runtime:encoded%40secret@postgres.railway.internal:5432/railway"
        "?sslmode=verify-full"
    )

    def fake_subprocess_run(args, **kwargs):
        captured["args"] = list(args)
        captured["env"] = dict(kwargs["env"])
        raise backup.subprocess.CalledProcessError(
            1, args, stderr=f"password rejected: {password}; encoded: {encoded_password}"
        )

    monkeypatch.setattr(backup.subprocess, "run", fake_subprocess_run)

    with pytest.raises(RuntimeError) as raised:
        backup.run(["psql", "--dbname", database_url])

    safe_args = captured["args"]
    safe_url = safe_args[safe_args.index("--dbname") + 1]
    assert urlsplit(safe_url).password is None
    assert captured["env"]["PGPASSWORD"] == password
    assert password not in " ".join(str(argument) for argument in safe_args)
    assert encoded_password not in str(raised.value)
    assert password not in str(raised.value)
    assert "[REDACTED]" in str(raised.value)


def test_object_count_passes_the_selected_subprocess_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    captured: dict[str, object] = {}

    def fake_scalar(db_url: str, sql: str, *, env: dict[str, str] | None = None) -> str:
        captured["db_url"] = db_url
        captured["sql"] = sql
        captured["env"] = env
        return "17"

    monkeypatch.setattr(backup, "scalar", fake_scalar)
    selected_env = {"PATH": "/usr/bin", "HOME": "/tmp"}

    assert backup.object_count("postgresql://local/paca", env=selected_env) == 17
    assert captured["db_url"] == "postgresql://local/paca"
    assert captured["env"] == selected_env
    assert "pg_class" in str(captured["sql"])


def test_isolated_restore_environment_does_not_inherit_backup_secrets(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("DATABASE_URL", "postgresql://user:secret@db.example/paca")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "s3-secret")
    monkeypatch.setenv("PACA_BACKUP_ENCRYPTION_KEY_HEX", "ab" * 32)
    monkeypatch.setenv("DB_CA_PEM", "private certificate material")

    env = backup.isolated_restore_environment()

    assert "DATABASE_URL" not in env
    assert "AWS_SECRET_ACCESS_KEY" not in env
    assert "PACA_BACKUP_ENCRYPTION_KEY_HEX" not in env
    assert "DB_CA_PEM" not in env
    assert env["PATH"]
    assert env["HOME"]


def test_secure_database_uri_enforces_verify_full_and_preserves_other_options(tmp_path: Path) -> None:
    ca_path = str(tmp_path / "railway ca.pem")
    base = (
        "postgresql://demo:secret@db.example:5432/paca"
        "?sslmode=require&sslrootcert=%2Ftmp%2Fold.pem&connect_timeout=7"
    )
    result = backup.secure_database_uri(base, ca_path)
    parsed = urlsplit(result)
    query = dict(parse_qsl(parsed.query, keep_blank_values=True))
    pairs = parse_qsl(parsed.query, keep_blank_values=True)

    assert parsed.scheme == "postgresql"
    assert parsed.hostname == "db.example"
    assert parsed.path == "/paca"
    assert query["sslmode"] == "verify-full"
    assert unquote(query["sslrootcert"]) == ca_path
    assert query["connect_timeout"] == "7"
    assert [key for key, _ in pairs].count("sslmode") == 1
    assert [key for key, _ in pairs].count("sslrootcert") == 1


def test_database_uri_replaces_database_name_and_keeps_verified_tls(tmp_path: Path) -> None:
    ca_path = str(tmp_path / "db-ca.pem")
    result = backup.database_uri(
        "postgresql://demo:secret@db.example:5432/source?sslmode=disable",
        "database with spaces",
        ca_path,
    )
    parsed = urlsplit(result)
    query = dict(parse_qsl(parsed.query, keep_blank_values=True))

    assert unquote(parsed.path) == "/database with spaces"
    assert query["sslmode"] == "verify-full"
    assert query["sslrootcert"] == ca_path


@pytest.mark.parametrize("uri", ["", "mysql://db.example/paca", "postgresql:///missing-host"])
def test_secure_database_uri_rejects_invalid_postgres_urls(uri: str, tmp_path: Path) -> None:
    with pytest.raises(RuntimeError, match="valid PostgreSQL URI"):
        backup.secure_database_uri(uri, str(tmp_path / "db-ca.pem"))



def test_audit_stored_backups_reports_orphan_without_deleting_it(
    capsys: pytest.CaptureFixture[str],
) -> None:
    orphan_key = "paca-test/interrupted-upload.pacaenc"

    class FakeS3:
        def list_objects_v2(self, **kwargs):
            assert kwargs["Prefix"] == "paca-test/"
            return {
                "Contents": [{"Key": orphan_key}],
                "IsTruncated": False,
            }

    with pytest.raises(RuntimeError, match="no authenticated recovery-evidence"):
        backup.audit_stored_backups(FakeS3(), "test-bucket", bytes.fromhex("ab" * 32), "paca-test")

    output = json.loads(capsys.readouterr().out)
    assert output["event"] == "PACA_PROTOTYPE_BACKUP_AUDIT_EMPTY"
    assert output["backup_objects_without_evidence"] == [orphan_key]


@pytest.mark.parametrize(
    ("manifest_format", "expected_verified"),
    [
        ("paca-postgresql-prototype-backup-v1", False),
        ("paca-postgresql-prototype-backup-v2", True),
    ],
)
def test_restore_test_bounds_postgres_startup_and_redirects_server_log(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
    manifest_format: str, expected_verified: bool,
) -> None:
    bundle_dir = tmp_path / "bundle"
    bundle_dir.mkdir()
    (bundle_dir / "globals.sql").write_text("-- synthetic globals", encoding="utf-8")
    (bundle_dir / "database-000.dump").write_bytes(b"synthetic dump")

    restore_root = tmp_path / "restore-root"
    commands: list[list[str]] = []
    stop_commands: list[list[str]] = []

    def fake_mkdtemp(*, prefix: str) -> str:
        assert prefix == "paca-restore-test-"
        restore_root.mkdir()
        return str(restore_root)

    def fake_run(args: list[str], *, stdout=None, env=None):
        commands.append(list(args))
        return type("Completed", (), {"stdout": "", "stderr": ""})()

    def fake_subprocess_run(args: list[str], **kwargs):
        stop_commands.append(list(args))
        return type("Completed", (), {"returncode": 0})()

    monkeypatch.setattr(backup.os, "geteuid", lambda: 1000)
    monkeypatch.setattr(backup.tempfile, "mkdtemp", fake_mkdtemp)
    monkeypatch.setattr(backup, "run", fake_run)
    monkeypatch.setattr(backup, "object_count", lambda db_url, env=None: 3)
    expected_fingerprint = {
        "algorithm": "sha256-paca-postgres-logical-dataset-v1",
        "sha256": "a" * 64,
        "relation_count": 1,
        "row_count": 2,
        "sequence_count": 0,
        "large_object_count": 0,
        "relations": [{"schema": "public", "name": "items", "kind": "r", "row_count": 2}],
        "scope": "test fixture",
    }
    monkeypatch.setattr(backup, "fingerprint_database_url", lambda database_url: expected_fingerprint)
    monkeypatch.setattr(backup.subprocess, "run", fake_subprocess_run)

    result = backup.restore_test(
        bundle_dir,
        {
            "format": manifest_format,
            "databases": [
                {
                    "name": "postgres", "archive": "database-000.dump",
                    "user_object_count": 3,
                    **({"data_fingerprint": expected_fingerprint} if expected_verified else {}),
                }
            ]
        },
    )

    start_command = next(command for command in commands if command[-1] == "start")
    assert "-l" in start_command
    assert start_command[start_command.index("-l") + 1].endswith("postgres.log")
    assert "-t" in start_command
    assert start_command[start_command.index("-t") + 1] == "60"
    assert any(command[-1] == "stop" for command in stop_commands)
    assert stop_commands[0][stop_commands[0].index("-t") + 1] == "10"
    restored = result["restored_databases"][0]
    assert restored["database"] == "postgres"
    assert restored["user_objects"] == 3
    assert restored["data_integrity_verified"] is expected_verified
    assert restored["verification_level"] == (
        "snapshot_consistent_logical_data" if expected_verified else "object_inventory_only"
    )
    assert result["globals_export_present"] is True



def test_exported_snapshot_fingerprint_is_stable_across_concurrent_commits(tmp_path: Path) -> None:
    """Use PostgreSQL CI to prove the fingerprint stays on its exported MVCC snapshot."""
    database_url = os.environ.get("PACA_TEST_ADMIN_DATABASE_URL", "").strip()
    if not database_url:
        pytest.skip("requires the PostgreSQL 18 CI database fixture")

    schema_name = "paca_backup_fp_" + uuid.uuid4().hex
    with psycopg.connect(database_url) as setup:
        setup.execute(sql.SQL("CREATE SCHEMA {}").format(sql.Identifier(schema_name)))
        setup.execute(
            sql.SQL('CREATE TABLE {}.{} ("odd col" text, payload jsonb, raw bytea)').format(
                sql.Identifier(schema_name), sql.Identifier("odd table")
            )
        )
        setup.execute(
            sql.SQL('INSERT INTO {}.{} VALUES (%s, %s::jsonb, %s), (%s, %s::jsonb, %s)').format(
                sql.Identifier(schema_name), sql.Identifier("odd table")
            ),
            ("duplicate", '{"b":2,"a":1}', bytes([0, 255]), "duplicate", '{"b":2,"a":1}', bytes([0, 255])),
        )
        setup.execute(
            sql.SQL('CREATE SEQUENCE {}.{} START WITH 41').format(
                sql.Identifier(schema_name), sql.Identifier("odd sequence")
            )
        )
        setup.execute(
            "SELECT nextval(%s::regclass)",
            (f'"{schema_name}"."odd sequence"',),
        )
        large_object_oid = setup.execute("SELECT lo_create(0)").fetchone()[0]
        large_object_fd = setup.execute(
            "SELECT lo_open(%s, 131072)", (large_object_oid,)
        ).fetchone()[0]
        setup.execute("SELECT lowrite(%s, %s)", (large_object_fd, bytes([0, 255])))
        setup.execute("SELECT lo_close(%s)", (large_object_fd,))

    snapshot_connection = None
    try:
        snapshot_connection, snapshot_id = backup.open_exported_snapshot(database_url)
        assert snapshot_id
        before = backup.fingerprint_database(snapshot_connection)
        assert before["row_count"] >= 2
        # The early unit-test invocation may precede client installation. The
        # complete PostgreSQL integration suite runs again after pg_dump is installed.
        if backup.shutil.which("pg_dump") is not None:
            dump_path = tmp_path / "exported-snapshot.dump"
            backup.run([
                "pg_dump", "--format=custom", "--compress=0",
                "--snapshot", snapshot_id, "--file", str(dump_path),
                "--dbname", database_url,
            ])
            assert dump_path.is_file()
            assert dump_path.stat().st_size > 0
        assert before["algorithm"] == "sha256-paca-postgres-logical-dataset-v1"
        assert before["sequence_count"] >= 1
        assert before["large_object_count"] >= 1

        with psycopg.connect(database_url) as writer:
            writer.execute(
                sql.SQL('INSERT INTO {}.{} VALUES (%s, %s::jsonb, %s)').format(
                    sql.Identifier(schema_name), sql.Identifier("odd table")
                ),
                ("committed-after-snapshot", '{"new":true}', bytes([16])),
            )

        during = backup.fingerprint_database(snapshot_connection)
        assert during == before

        snapshot_connection.execute("ROLLBACK")
        snapshot_connection.close()
        snapshot_connection = None
        with psycopg.connect(database_url) as fresh:
            after = backup.fingerprint_database(fresh)
        assert after["sha256"] != before["sha256"]
        assert after["row_count"] == before["row_count"] + 1

        with psycopg.connect(database_url) as writer:
            writer.execute(
                sql.SQL('UPDATE {}.{} SET "odd col" = %s WHERE "odd col" = %s').format(
                    sql.Identifier(schema_name), sql.Identifier("odd table")
                ),
                ("changed-value", "committed-after-snapshot"),
            )
        with psycopg.connect(database_url) as changed:
            changed_fingerprint = backup.fingerprint_database(changed)
        assert changed_fingerprint["sha256"] != after["sha256"]

        with psycopg.connect(database_url) as writer:
            writer.execute(
                sql.SQL('DELETE FROM {}.{} WHERE "odd col" = %s').format(
                    sql.Identifier(schema_name), sql.Identifier("odd table")
                ),
                ("changed-value",),
            )
        with psycopg.connect(database_url) as deleted:
            deleted_fingerprint = backup.fingerprint_database(deleted)
        assert deleted_fingerprint["sha256"] != changed_fingerprint["sha256"]
        assert deleted_fingerprint["row_count"] == changed_fingerprint["row_count"] - 1
    finally:
        if snapshot_connection is not None:
            snapshot_connection.execute("ROLLBACK")
            snapshot_connection.close()
        with psycopg.connect(database_url) as cleanup:
            cleanup.execute("SELECT lo_unlink(%s)", (large_object_oid,))
            cleanup.execute(
                sql.SQL("DROP SCHEMA IF EXISTS {} CASCADE").format(sql.Identifier(schema_name))
            )


def test_backup_key_escrow_wraps_key_without_exposing_plaintext() -> None:
    key = bytes.fromhex("ab" * 32)
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    public_key = private_key.public_key()
    public_pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("ascii")

    envelope = backup.wrap_backup_encryption_key(key, public_pem)
    wrapped = base64.b64decode(envelope["wrapped_key_base64"], validate=True)
    recovered = private_key.decrypt(
        wrapped,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=b"PACA-PROTOTYPE-BACKUP-KEY-ESCROW-V1",
        ),
    )

    assert envelope["event"] == "PACA_PROTOTYPE_BACKUP_KEY_ESCROW_WRAPPED"
    assert envelope["algorithm"] == "RSA-OAEP-SHA256"
    assert recovered == key
    assert key.hex() not in str(envelope)
    assert len(envelope["public_key_fingerprint_sha256"]) == 64


def test_backup_key_challenge_proof_verifies_wrapped_key_matches_configured_key() -> None:
    key = bytes.fromhex("ab" * 32)
    challenge_hex = "cd" * 32

    proof = backup.backup_key_challenge_proof(key, challenge_hex)
    expected = hmac.new(
        key,
        b"PACA-BACKUP-ESCROW-CHECK-V1\x00" + bytes.fromhex(challenge_hex),
        hashlib.sha256,
    ).hexdigest()

    assert proof == expected
    assert key.hex() not in proof


@pytest.mark.parametrize("challenge", ["", "aa" * 31, "gg" * 32])
def test_backup_key_challenge_proof_rejects_invalid_challenge(challenge: str) -> None:
    with pytest.raises(RuntimeError, match="exactly 32 bytes"):
        backup.backup_key_challenge_proof(bytes.fromhex("ab" * 32), challenge)


def test_backup_key_escrow_rejects_short_rsa_keys() -> None:
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_pem = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("ascii")
    with pytest.raises(RuntimeError, match="at least 3072 bits"):
        backup.wrap_backup_encryption_key(bytes.fromhex("ab" * 32), public_pem)

def test_database_audit_query_is_read_only_and_never_selects_hmac_material() -> None:
    sql = backup.DATABASE_AUDIT_SQL
    runtime_sql = backup.RUNTIME_AUDIT_SQL
    assert sql.lstrip().startswith("BEGIN READ ONLY;")
    assert runtime_sql.lstrip().startswith("BEGIN READ ONLY;")
    assert "SET LOCAL statement_timeout" in sql
    assert "tenant_context_keys" in sql
    assert "digest(key_material, 'sha256')" in sql
    assert "SELECT key_material" not in sql
    assert "has_table_privilege" in sql
    assert "relrowsecurity" in sql
    assert "paca_private" in runtime_sql
    assert "private_key_select" in runtime_sql
    assert "has_schema_privilege(current_user, private_schema.oid, 'USAGE')" in runtime_sql
    assert "has_table_privilege(current_user, private_table.oid, 'SELECT')" in runtime_sql
    assert "FROM pg_namespace AS private_schema" in runtime_sql
    assert "has_table_privilege(current_user, 'paca_private.tenant_context_keys'" not in runtime_sql


def test_runtime_audit_sql_executes_as_restricted_runtime_role() -> None:
    """Exercise the read-only probe once the least-privilege CI fixture exists."""
    database_url = os.environ.get("PACA_TEST_DATABASE_URL", "").strip()
    admin_database_url = os.environ.get("PACA_TEST_ADMIN_DATABASE_URL", "").strip()
    if not database_url or not admin_database_url:
        pytest.skip("requires the post-bootstrap least-privilege PostgreSQL CI fixture")

    fixture = backup.run([
        "psql", "--no-psqlrc", "--tuples-only", "--no-align",
        "--set=ON_ERROR_STOP=1", "--dbname", admin_database_url,
        "-c", "SELECT to_regclass('paca_private.tenant_context_keys') IS NOT NULL",
    ])
    if fixture.stdout.strip().lower() not in {"t", "true"}:
        pytest.skip("least-privilege PostgreSQL fixture has not been bootstrapped yet")

    result = backup.run([
        "psql", "--no-psqlrc", "--quiet", "--tuples-only", "--no-align",
        "--set=ON_ERROR_STOP=1", "--dbname", database_url,
        "-c", backup.RUNTIME_AUDIT_SQL,
    ])
    rows = [
        line.strip()
        for line in result.stdout.splitlines()
        if line.strip().startswith("{") and line.strip().endswith("}")
    ]
    assert len(rows) == 1
    report = json.loads(rows[0])
    assert report["current_user"] == "paca_runtime"
    assert report["session_user"] == "paca_runtime"
    assert report["private_schema_usage"] is False
    assert report["private_key_select"] is False


def test_database_audit_rejects_hmac_key_that_is_not_the_only_enabled_key(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    hmac_key = bytes.fromhex("12" * 32)
    admin_report = {
        "tenant_context_key_store": {
            "row_count": 2,
            "enabled_count": 2,
            "key_ids": ["v1", "v2"],
            "enabled_key_ids": ["v1", "v2"],
            "key_fingerprints_sha256": {
                "v1": hashlib.sha256(hmac_key).hexdigest(),
                "v2": hashlib.sha256(bytes.fromhex("34" * 32)).hexdigest(),
            },
        },
    }

    monkeypatch.setattr(
        backup,
        "run",
        lambda args, **kwargs: SimpleNamespace(stdout=json.dumps(admin_report)),
    )
    ca_pem = (
        "-----BEGIN CERTIFICATE-----\\n"
        "ZmFrZS1jZXJ0aWZpY2F0ZS1kYXRh\\n"
        "-----END CERTIFICATE-----\\n"
    )

    with pytest.raises(RuntimeError, match="not the only enabled database key"):
        backup.audit_database_read_only(
            "postgresql://admin:secret@db.example:5432/railway",
            ca_pem,
            hmac_key.hex(),
            "v1",
            "postgresql://paca_runtime:secret@db.example:5432/railway",
        )


def test_database_audit_rejects_overprivileged_api_runtime_role(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    hmac_key = bytes.fromhex("12" * 32)
    fingerprint = hashlib.sha256(hmac_key).hexdigest()
    admin_report = {
        "tenant_context_key_store": {
            "row_count": 1,
            "enabled_count": 1,
            "key_ids": ["v1"],
            "enabled_key_ids": ["v1"],
            "key_fingerprints_sha256": {"v1": fingerprint},
        },
    }
    runtime_report = {
        "current_user": "paca_runtime",
        "session_user": "paca_runtime",
        "private_schema_usage": False,
        "private_key_select": False,
        "role": {
            "superuser": True,
            "create_role": False,
            "create_database": False,
            "bypass_rls": False,
            "replication": False,
        },
        "database_create": False,
        "public_schema_create": False,
        "row_security_setting": "on",
        "memberships": [],
    }

    def fake_run(args: list[str], **kwargs):
        payload = runtime_report if args[-1] == backup.RUNTIME_AUDIT_SQL else admin_report
        return SimpleNamespace(stdout="BEGIN\nSET\n" + json.dumps(payload) + "\nCOMMIT\n")

    monkeypatch.setattr(backup, "run", fake_run)
    ca_pem = (
        "-----BEGIN CERTIFICATE-----\\n"
        "ZmFrZS1jZXJ0aWZpY2F0ZS1kYXRh\\n"
        "-----END CERTIFICATE-----\\n"
    )

    with pytest.raises(RuntimeError, match="least-privilege checks"):
        backup.audit_database_read_only(
            "postgresql://admin:secret@db.example:5432/railway",
            ca_pem,
            hmac_key.hex(),
            "v1",
            "postgresql://paca_runtime:secret@db.example:5432/railway",
        )


def test_database_audit_verifies_hmac_and_actual_api_runtime_login(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    captured: list[list[str]] = []
    hmac_key = bytes.fromhex("12" * 32)
    fingerprint = hashlib.sha256(hmac_key).hexdigest()
    admin_report = {
        "database": "railway",
        "non_connectable_database_count": 0,
        "runtime_role": {"exists": True, "superuser": False},
        "tenant_context_key_store": {
            "row_count": 1,
            "enabled_count": 1,
            "key_ids": ["v1"],
            "enabled_key_ids": ["v1"],
            "key_fingerprints_sha256": {"v1": fingerprint},
            "runtime_can_select": False,
        },
    }
    runtime_report = {
        "current_user": "paca_runtime",
        "session_user": "paca_runtime",
        "private_schema_usage": False,
        "private_key_select": False,
        "role": {"superuser": False, "create_role": False, "create_database": False, "bypass_rls": False, "replication": False},
        "database_create": False,
        "public_schema_create": False,
        "row_security_setting": "on",
        "memberships": [],
    }

    def fake_run(args: list[str], *, stdout=None, env=None):
        captured.append(args)
        payload = runtime_report if args[-1] == backup.RUNTIME_AUDIT_SQL else admin_report
        return SimpleNamespace(stdout="BEGIN\nSET\n" + json.dumps(payload) + "\nCOMMIT\n")

    monkeypatch.setattr(backup, "run", fake_run)
    ca_pem = (
        "-----BEGIN CERTIFICATE-----\n"
        "ZmFrZS1jZXJ0aWZpY2F0ZS1kYXRh\n"
        "-----END CERTIFICATE-----\n"
    )
    report = backup.audit_database_read_only(
        "postgresql://admin:secret@db.example:5432/railway",
        ca_pem,
        hmac_key.hex(),
        "v1",
        "postgresql://paca_runtime:runtime-secret@db.example:5432/railway",
    )

    assert len(captured) == 2
    for args in captured:
        database_uri_arg = args[args.index("--dbname") + 1]
        assert "sslmode=verify-full" in database_uri_arg
        assert "sslrootcert=" in database_uri_arg
    assert report["event"] == "PACA_PROTOTYPE_DATABASE_READONLY_AUDIT"
    assert report["sensitive_key_material_returned"] is False
    assert report["hmac_key_material_returned"] is False
    assert report["tenant_context_key_store"]["configured_key_matches_database"] is True
    assert report["api_runtime_connection"]["authenticated_as_runtime_role"] is True
    assert report["api_runtime_connection"]["private_key_store_is_inaccessible"] is True
    assert "key_fingerprints_sha256" not in json.dumps(report)
    assert hmac_key.hex() not in json.dumps(report)
    assert "runtime-secret" not in json.dumps(report)
    assert "secret" not in json.dumps(report)


def test_database_audit_rejects_hmac_mismatch_before_runtime_probe(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    hmac_key = bytes.fromhex("12" * 32)
    payload = {
        "tenant_context_key_store": {
            "row_count": 1,
            "enabled_count": 1,
            "key_ids": ["v1"],
            "key_fingerprints_sha256": {"v1": "0" * 64},
        }
    }
    calls = 0

    def fake_run(args: list[str], *, stdout=None, env=None):
        nonlocal calls
        calls += 1
        return SimpleNamespace(stdout=json.dumps(payload) + "\n")

    monkeypatch.setattr(backup, "run", fake_run)
    ca_pem = (
        "-----BEGIN CERTIFICATE-----\n"
        "ZmFrZS1jZXJ0aWZpY2F0ZS1kYXRh\n"
        "-----END CERTIFICATE-----\n"
    )
    with pytest.raises(RuntimeError, match="not the only enabled database key or its fingerprint does not match"):
        backup.audit_database_read_only(
            "postgresql://admin:secret@db.example:5432/railway",
            ca_pem, hmac_key.hex(), "v1",
            "postgresql://paca_runtime:runtime-secret@db.example:5432/railway",
        )
    assert calls == 1

def test_preupgrade_privilege_audit_requires_trusted_superuser_and_reports_read_only_inventory(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    captured: list[list[str]] = []
    identity = {
        "database": "railway",
        "current_user": "postgres",
        "session_user": "postgres",
        "superuser": True,
    }
    inventory_text = (
        "BEGIN TRANSACTION\n"
        "=== Database identity and paca_runtime role attributes ===\n"
        "railway | postgres | postgres\n"
        "=== Database ACL entries for PUBLIC and paca_runtime ===\n"
        "COMMIT\n"
    )

    def fake_run(args: list[str], *, stdout=None, env=None):
        captured.append(list(args))
        if "--file" in args:
            return SimpleNamespace(stdout=inventory_text)
        return SimpleNamespace(stdout=json.dumps(identity) + "\n")

    monkeypatch.setattr(backup, "run", fake_run)
    ca_pem = (
        "-----BEGIN CERTIFICATE-----\n"
        "ZmFrZS1jZXJ0aWZpY2F0ZS1kYXRh\n"
        "-----END CERTIFICATE-----\n"
    )
    report = backup.audit_pre_upgrade_privileges_read_only(
        "postgresql://postgres:database-secret@db.example:5432/railway",
        ca_pem,
    )

    assert len(captured) == 2
    assert "--file" not in captured[0]
    assert "--file" in captured[1]
    for args in captured:
        database_uri_arg = args[args.index("--dbname") + 1]
        assert "sslmode=verify-full" in database_uri_arg
        assert "sslrootcert=" in database_uri_arg
    assert report["event"] == "PACA_PROTOTYPE_PREUPGRADE_PRIVILEGE_AUDIT_PASS"
    assert "all login roles and memberships" in report["inventory_scope"]
    sql_text = Path(backup.__file__).with_name("audit_pre_upgrade_privileges.sql").read_text(
        encoding="utf-8"
    )
    for section in (
        "=== All direct role memberships ===",
        "=== All database ACL entries",
        "=== All non-system schema ACL entries ===",
        "=== All non-system relation ACL entries",
        "=== All non-system routine ACL entries",
        "=== All non-system type ACL entries ===",
        "=== All large-object ACL entries ===",
        "=== All configured default ACL entries ===",
        "=== Non-internal triggers in non-system schemas ===",
        "=== Row-level security policies in non-system schemas ===",
        "=== Constraints on non-system relations ===",
        "=== Sequences owned by legacy PACA tables ===",
        "=== Non-system views and materialized views with relation dependencies ===",
        "=== Current database sessions",
    ):
        assert section in sql_text
    assert "WHERE acl.grantee = 0" not in sql_text
    for legacy_name in (
        "ai_applications",
        "ai_application_reviews",
        "ai_applications_legacy",
        "ai_application_reviews_legacy",
        "ai_risks_legacy",
        "ai_risk_history_legacy",
        "incidents",
        "policy_assignments",
        "policy_versions",
    ):
        assert legacy_name in sql_text
    assert report["migration_operator"] == "postgres"
    assert report["operator_superuser"] is True
    assert report["changes_applied"] is False
    assert report["sensitive_key_material_returned"] is False
    assert report["connection_credentials_returned"] is False
    assert report["inventory_output"] == inventory_text.strip()
    assert report["inventory_output_sha256"] == hashlib.sha256(
        inventory_text.encode("utf-8")
    ).hexdigest()
    assert "database-secret" not in json.dumps(report)


@pytest.mark.parametrize(
    "identity",
    [
        {
            "database": "railway",
            "current_user": "paca_runtime",
            "session_user": "paca_runtime",
            "superuser": False,
        },
        {
            "database": "railway",
            "current_user": "operator",
            "session_user": "operator",
            "superuser": False,
        },
        {
            "database": "railway",
            "current_user": "postgres",
            "session_user": "other_login",
            "superuser": True,
        },
    ],
)
def test_preupgrade_privilege_audit_refuses_untrusted_database_identity(
    monkeypatch: pytest.MonkeyPatch,
    identity: dict[str, object],
) -> None:
    calls = 0

    def fake_run(args: list[str], *, stdout=None, env=None):
        nonlocal calls
        calls += 1
        return SimpleNamespace(stdout=json.dumps(identity) + "\n")

    monkeypatch.setattr(backup, "run", fake_run)
    ca_pem = (
        "-----BEGIN CERTIFICATE-----\n"
        "ZmFrZS1jZXJ0aWZpY2F0ZS1kYXRh\n"
        "-----END CERTIFICATE-----\n"
    )
    with pytest.raises(RuntimeError, match="direct trusted superuser session"):
        backup.audit_pre_upgrade_privileges_read_only(
            "postgresql://operator:secret@db.example:5432/railway",
            ca_pem,
        )
    assert calls == 1




def test_backup_identity_audit_sql_executes_read_only_on_postgresql_18() -> None:
    database_url = os.environ.get("PACA_TEST_ADMIN_DATABASE_URL", "").strip()
    if not database_url:
        pytest.skip("PACA_TEST_ADMIN_DATABASE_URL is not configured")
    server_version = int(backup.scalar(database_url, "SHOW server_version_num"))
    if server_version < 180000:
        pytest.skip("backup identity audit requires PostgreSQL 18 or newer")

    result = backup.run([
        "psql", "--no-psqlrc", "--tuples-only", "--no-align",
        "--set=ON_ERROR_STOP=1", "--dbname", database_url, "-c",
        backup.BACKUP_IDENTITY_AUDIT_SQL,
    ])
    output = [
        line.strip()
        for line in result.stdout.splitlines()
        if line.strip().startswith("{") and line.strip().endswith("}")
    ]
    assert len(output) == 1
    report = json.loads(output[0])
    assert report["server_version_num"] >= 180000
    assert report["current_user"] == report["session_user"]
    assert isinstance(report["schema_count"], int)
    assert isinstance(report["relation_maintain_privileges"], int)
    assert isinstance(report["grant_option_count"], int)
    assert isinstance(report["owned_object_count"], int)
    assert isinstance(report["large_object_select_missing"], int)


def test_backup_identity_audit_requires_the_exact_read_only_profile_across_all_databases(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ca_pem = (
        "-----BEGIN CERTIFICATE-----\n"
        "ZmFrZS1jZXJ0aWZpY2F0ZS1kYXRh\n"
        "-----END CERTIFICATE-----\n"
    )
    captured_databases: list[str] = []

    def fake_run(args: list[str], *, stdout=None, env=None):
        database_url = args[args.index("--dbname") + 1]
        database = unquote(urlsplit(database_url).path.lstrip("/"))
        captured_databases.append(database)
        report = {
            "database": database,
            "non_connectable_database_count": 0,
            "server_version_num": 180007,
            "current_user": "paca_backup",
            "session_user": "paca_backup",
            "role": {
                "login": True,
                "superuser": False,
                "create_role": False,
                "create_database": False,
                "inherit": True,
                "bypass_rls": True,
                "replication": False,
            },
            "effective_memberships": ["pg_read_all_data"],
        "pg_read_all_data_inherited": True,
        "pg_read_all_data_set_role_allowed": False,
        "pg_read_all_data_admin_option": False,
            "databases": [
                {"name": "analytics", "allow_connections": True, "connect": True, "create": False, "temporary": True},
                {"name": "railway", "allow_connections": True, "connect": True, "create": False, "temporary": False},
            ],
            "database_privileges": {
                "connect": True,
                "create": False,
                "temporary": database == "analytics",
            },
            "schema_count": 2,
            "schema_usage_missing": 0,
            "schema_create_grants": 0,
            "relation_count": 12,
            "relation_select_missing": 0,
            "relation_write_privileges": 0,
            "relation_maintain_privileges": 0,
            "foreign_table_count": 0,
            "sequence_count": 4,
            "sequence_select_missing": 0,
            "sequence_write_privileges": 0,
            "large_object_count": 2,
            "large_object_select_missing": 0,
            "large_object_update_privileges": 0,
            "security_definer_execute_count": 0,
        "grant_option_count": 0,
        "owned_object_count": 0,
        }
        return SimpleNamespace(stdout=json.dumps(report) + "\n")

    monkeypatch.setattr(backup, "run", fake_run)
    result = backup.audit_backup_identity_read_only(
        "postgresql://paca_backup:secret@db.example:5432/railway",
        ca_pem,
    )

    assert captured_databases == ["railway", "analytics"]
    assert result["event"] == "PACA_PROTOTYPE_BACKUP_IDENTITY_AUDIT_PASS"
    assert result["tested_databases"] == [
        {
            "database": "analytics",
            "schemas_checked": 2,
            "relations_checked": 12,
            "sequences_checked": 4,
            "large_objects_checked": 2,
        },
        {
            "database": "railway",
            "schemas_checked": 2,
            "relations_checked": 12,
            "sequences_checked": 4,
            "large_objects_checked": 2,
        },
    ]
    assert result["temporary_database_privilege_databases"] == ["analytics"]
    assert result["temporary_database_privilege_is_session_scoped"] is True
    assert result["changes_applied"] is False
    assert "secret" not in json.dumps(result)


@pytest.mark.parametrize(
    ("report_field", "report_value", "expected_error"),
    [
        ("effective_memberships", ["pg_read_all_data", "pg_write_all_data"],
         "must inherit only pg_read_all_data"),
        ("relation_write_privileges", 1,
         "read/write privileges are incomplete or unsafe"),
        ("relation_maintain_privileges", 1,
         "read/write privileges are incomplete or unsafe"),
        ("large_object_select_missing", 1,
         "read/write privileges are incomplete or unsafe"),
        ("large_object_update_privileges", 1,
         "read/write privileges are incomplete or unsafe"),
        ("security_definer_execute_count", 1,
         "read/write privileges are incomplete or unsafe"),
        ("grant_option_count", 1,
         "read/write privileges are incomplete or unsafe"),
        ("owned_object_count", 1,
         "read/write privileges are incomplete or unsafe"),
        ("non_connectable_database_count", 1,
         "found non-template databases with connections disabled"),
        ("pg_read_all_data_set_role_allowed", True,
         "must inherit only pg_read_all_data"),
        ("pg_read_all_data_admin_option", True,
         "must inherit only pg_read_all_data"),
    ],
)
def test_backup_identity_audit_fails_closed_on_privilege_drift(
    monkeypatch: pytest.MonkeyPatch,
    report_field: str,
    report_value: object,
    expected_error: str,
) -> None:
    ca_pem = (
        "-----BEGIN CERTIFICATE-----\n"
        "ZmFrZS1jZXJ0aWZpY2F0ZS1kYXRh\n"
        "-----END CERTIFICATE-----\n"
    )
    report = {
        "database": "railway",
        "non_connectable_database_count": 0,
        "server_version_num": 180007,
        "current_user": "paca_backup",
        "session_user": "paca_backup",
        "role": {
            "login": True, "superuser": False, "create_role": False,
            "create_database": False, "inherit": True, "bypass_rls": True,
            "replication": False,
        },
        "effective_memberships": ["pg_read_all_data"],
            "pg_read_all_data_inherited": True,
            "pg_read_all_data_set_role_allowed": False,
            "pg_read_all_data_admin_option": False,
        "databases": [
            {"name": "railway", "allow_connections": True, "connect": True, "create": False, "temporary": False},
        ],
        "database_privileges": {"connect": True, "create": False, "temporary": False},
        "schema_count": 1, "schema_usage_missing": 0, "schema_create_grants": 0,
        "relation_count": 2, "relation_select_missing": 0, "relation_write_privileges": 0,
        "relation_maintain_privileges": 0,
        "foreign_table_count": 0, "sequence_count": 1, "sequence_select_missing": 0,
        "sequence_write_privileges": 0, "large_object_count": 0,
        "large_object_select_missing": 0, "large_object_update_privileges": 0,
        "security_definer_execute_count": 0,
        "grant_option_count": 0,
            "owned_object_count": 0,
    }
    report[report_field] = report_value
    monkeypatch.setattr(
        backup,
        "run",
        lambda *_args, **_kwargs: SimpleNamespace(stdout=json.dumps(report) + "\n"),
    )

    with pytest.raises(RuntimeError, match=expected_error):
        backup.audit_backup_identity_read_only(
            "postgresql://paca_backup:secret@db.example:5432/railway",
            ca_pem,
        )


@pytest.mark.usefixtures("isolated_main_admin_environment")
def test_main_backup_identity_audit_is_isolated_from_backup_and_admin_modes(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.delenv("DATABASE_URL", raising=False)
    monkeypatch.setenv("PACA_PREUPGRADE_PRIVILEGE_AUDIT_ONLY", "false")
    monkeypatch.setenv("PACA_DATABASE_AUDIT_ONLY", "false")
    monkeypatch.setenv("PACA_BACKUP_IDENTITY_AUDIT_ONLY", "true")
    monkeypatch.setenv(
        "PACA_BACKUP_DATABASE_URL",
        "postgresql://paca_backup:secret@db.example:5432/railway",
    )
    monkeypatch.setenv("DB_CA_PEM", "private certificate material")
    monkeypatch.setattr(backup.signal, "signal", lambda *_args: None)
    expected = {
        "event": "PACA_PROTOTYPE_BACKUP_IDENTITY_AUDIT_PASS",
        "changes_applied": False,
    }
    captured: dict[str, object] = {}

    def fake_audit(database_url: str, ca_pem: str) -> dict[str, object]:
        captured["database_url"] = database_url
        captured["ca_pem"] = ca_pem
        return expected

    monkeypatch.setattr(backup, "audit_backup_identity_read_only", fake_audit)
    monkeypatch.setattr(
        backup,
        "create_s3_client",
        lambda *_args: (_ for _ in ()).throw(AssertionError("identity audit must not enter backup mode")),
    )

    backup.main()

    assert captured["database_url"] == "postgresql://paca_backup:secret@db.example:5432/railway"
    assert captured["ca_pem"] == "private certificate material"
    assert json.loads(capsys.readouterr().out) == expected


@pytest.mark.usefixtures("isolated_main_admin_environment")
def test_backup_runner_rejects_administrator_audit_mode(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("PACA_PREUPGRADE_PRIVILEGE_AUDIT_ONLY", "true")
    monkeypatch.setenv("PACA_DATABASE_AUDIT_ONLY", "false")
    monkeypatch.setenv("DATABASE_URL", "postgresql://postgres@db.example/railway")
    monkeypatch.setattr(backup.signal, "signal", lambda *_args: None)

    with pytest.raises(
        RuntimeError,
        match="administrator database audits must run outside the backup runner",
    ):
        backup.main()


@pytest.mark.usefixtures("isolated_main_admin_environment")
def test_backup_runner_rejects_administrator_database_url_even_with_backup_identity(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    for name in (
        "PACA_PREUPGRADE_PRIVILEGE_AUDIT_ONLY",
        "PACA_DATABASE_AUDIT_ONLY",
        "PACA_BACKUP_AUDIT_ONLY",
        "PACA_BACKUP_RECONCILE_ORPHAN_KEY",
    ):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv(
        "DATABASE_URL",
        "postgresql://postgres:admin-only@db.example/railway",
    )
    monkeypatch.setenv(
        "PACA_BACKUP_DATABASE_URL",
        "postgresql://paca_backup:backup-only@db.example/railway",
    )
    monkeypatch.setenv("PACA_BACKUP_IDENTITY_AUDIT_ONLY", "true")
    monkeypatch.setenv("DB_CA_PEM", "private certificate material")
    monkeypatch.setattr(backup.signal, "signal", lambda *_args: None)

    with pytest.raises(
        RuntimeError,
        match="administrator DATABASE_URL is forbidden in backup runner",
    ):
        backup.main()


@pytest.mark.usefixtures("isolated_main_admin_environment")
def test_main_rejects_conflicting_read_only_database_audit_modes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("PACA_PREUPGRADE_PRIVILEGE_AUDIT_ONLY", "true")
    monkeypatch.setenv("PACA_DATABASE_AUDIT_ONLY", "true")
    monkeypatch.setattr(backup.signal, "signal", lambda *_args: None)

    with pytest.raises(RuntimeError, match="select only one read-only database audit mode"):
        backup.main()



def test_fingerprint_covers_postgres_relation_classes_and_fails_closed_on_rls(
    tmp_path: Path,
) -> None:
    """Exercise the declared data scope, including partition/inheritance and RLS."""
    database_url = os.environ.get("PACA_TEST_ADMIN_DATABASE_URL", "").strip()
    if not database_url:
        pytest.skip("requires the PostgreSQL 18 CI database fixture")

    schema_name = "aaa_paca_backup_scope_" + uuid.uuid4().hex
    role_name = "paca_fp_rls_" + uuid.uuid4().hex
    with psycopg.connect(database_url) as setup:
        setup.execute(sql.SQL("CREATE SCHEMA {}").format(sql.Identifier(schema_name)))
        setup.execute(
            sql.SQL("CREATE TABLE {}.{} (id integer, value text) PARTITION BY RANGE (id)").format(
                sql.Identifier(schema_name), sql.Identifier("partitioned_parent")
            )
        )
        setup.execute(
            sql.SQL("CREATE TABLE {}.{} PARTITION OF {}.{} FOR VALUES FROM (0) TO (10)").format(
                sql.Identifier(schema_name), sql.Identifier("partition_leaf"),
                sql.Identifier(schema_name), sql.Identifier("partitioned_parent"),
            )
        )
        setup.execute(
            sql.SQL("INSERT INTO {}.{} VALUES (1, 'partition-row')").format(
                sql.Identifier(schema_name), sql.Identifier("partitioned_parent")
            )
        )
        setup.execute(
            sql.SQL("CREATE TABLE {}.{} (id integer, value text)").format(
                sql.Identifier(schema_name), sql.Identifier("inheritance_parent")
            )
        )
        setup.execute(
            sql.SQL("CREATE TABLE {}.{} (extra text) INHERITS ({}.{})").format(
                sql.Identifier(schema_name), sql.Identifier("inheritance_child"),
                sql.Identifier(schema_name), sql.Identifier("inheritance_parent"),
            )
        )
        setup.execute(
            sql.SQL("INSERT INTO {}.{} (id, value) VALUES (1, 'parent-row')").format(
                sql.Identifier(schema_name), sql.Identifier("inheritance_parent")
            )
        )
        setup.execute(
            sql.SQL("INSERT INTO {}.{} (id, value, extra) VALUES (2, 'child-row', 'extra')").format(
                sql.Identifier(schema_name), sql.Identifier("inheritance_child")
            )
        )
        setup.execute(
            sql.SQL("CREATE UNLOGGED TABLE {}.{} (id integer, nullable text)").format(
                sql.Identifier(schema_name), sql.Identifier("unlogged_rows")
            )
        )
        setup.execute(
            sql.SQL("INSERT INTO {}.{} VALUES (1, NULL)").format(
                sql.Identifier(schema_name), sql.Identifier("unlogged_rows")
            )
        )
        setup.execute(
            sql.SQL("CREATE TABLE {}.{} (id integer, value text)").format(
                sql.Identifier(schema_name), sql.Identifier("empty_rows")
            )
        )
        setup.execute(
            sql.SQL("CREATE TABLE {}.{} (tenant text, value text)").format(
                sql.Identifier(schema_name), sql.Identifier("a_rls_rows")
            )
        )
        setup.execute(
            sql.SQL("ALTER TABLE {}.{} ENABLE ROW LEVEL SECURITY").format(
                sql.Identifier(schema_name), sql.Identifier("a_rls_rows")
            )
        )
        setup.execute(
            sql.SQL("CREATE POLICY visible_tenant ON {}.{} USING (tenant = 'visible')").format(
                sql.Identifier(schema_name), sql.Identifier("a_rls_rows")
            )
        )
        setup.execute(
            sql.SQL("INSERT INTO {}.{} VALUES ('visible', 'one'), ('hidden', 'two')").format(
                sql.Identifier(schema_name), sql.Identifier("a_rls_rows")
            )
        )
        setup.execute(
            sql.SQL("CREATE MATERIALIZED VIEW {}.{} AS SELECT id, nullable FROM {}.{}").format(
                sql.Identifier(schema_name), sql.Identifier("materialized_rows"),
                sql.Identifier(schema_name), sql.Identifier("unlogged_rows"),
            )
        )
        setup.execute(
            sql.SQL("CREATE ROLE {} NOLOGIN NOBYPASSRLS").format(sql.Identifier(role_name))
        )
        setup.execute(
            sql.SQL("GRANT USAGE ON SCHEMA {} TO {}").format(
                sql.Identifier(schema_name), sql.Identifier(role_name)
            )
        )
        setup.execute(
            sql.SQL("GRANT SELECT ON {}.{} TO {}").format(
                sql.Identifier(schema_name), sql.Identifier("a_rls_rows"),
                sql.Identifier(role_name),
            )
        )

    try:
        with psycopg.connect(database_url, autocommit=True) as admin:
            admin.execute("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY")
            backup.set_fingerprint_session_settings(admin)
            fingerprint = backup.fingerprint_database(admin)
            admin.execute("ROLLBACK")

        relation_names = {
            (relation["schema"], relation["name"])
            for relation in fingerprint["relations"]
        }
        assert (schema_name, "partition_leaf") in relation_names
        assert (schema_name, "partitioned_parent") not in relation_names
        assert (schema_name, "inheritance_parent") in relation_names
        assert (schema_name, "inheritance_child") in relation_names
        assert (schema_name, "unlogged_rows") in relation_names
        assert (schema_name, "empty_rows") in relation_names
        assert (schema_name, "a_rls_rows") in relation_names
        assert (schema_name, "materialized_rows") in relation_names
        empty_relation = next(
            relation for relation in fingerprint["relations"]
            if relation["schema"] == schema_name and relation["name"] == "empty_rows"
        )
        assert empty_relation["row_count"] == 0
        # Superuser/BYPASSRLS fingerprinting must include both visible and hidden rows.
        assert next(
            relation["row_count"] for relation in fingerprint["relations"]
            if relation["schema"] == schema_name and relation["name"] == "a_rls_rows"
        ) == 2

        with psycopg.connect(database_url, autocommit=True) as restricted:
            restricted.execute("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY")
            restricted.execute(sql.SQL("SET LOCAL ROLE {}").format(sql.Identifier(role_name)))
            backup.set_fingerprint_session_settings(restricted)
            with pytest.raises(psycopg.errors.InsufficientPrivilege, match="row-level security"):
                backup.fingerprint_database(restricted)
            restricted.execute("ROLLBACK")
    finally:
        with psycopg.connect(database_url) as cleanup:
            cleanup.execute(sql.SQL("DROP OWNED BY {}").format(sql.Identifier(role_name)))
            cleanup.execute(sql.SQL("DROP ROLE {}").format(sql.Identifier(role_name)))
            cleanup.execute(
                sql.SQL("DROP SCHEMA IF EXISTS {} CASCADE").format(sql.Identifier(schema_name))
            )


def test_backup_audit_never_reports_full_integrity_for_an_empty_inventory(
    capsys: pytest.CaptureFixture[str],
) -> None:
    class EmptyS3:
        def list_objects_v2(self, **kwargs):
            return {"Contents": [], "IsTruncated": False}

    with pytest.raises(RuntimeError, match="no authenticated recovery-evidence"):
        backup.audit_stored_backups(
            EmptyS3(), "test-bucket", bytes.fromhex("ab" * 32), "paca-test"
        )
    output = json.loads(capsys.readouterr().out)
    assert output["event"] == "PACA_PROTOTYPE_BACKUP_AUDIT_EMPTY"
    assert "full_data_integrity_verified" not in output



@pytest.mark.parametrize("fingerprint_state", ["missing", "mismatch"])
def test_restore_test_fails_closed_on_missing_or_tampered_v2_fingerprint(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    fingerprint_state: str,
) -> None:
    bundle_dir = tmp_path / "bundle-negative"
    bundle_dir.mkdir()
    (bundle_dir / "globals.sql").write_text("-- synthetic globals", encoding="utf-8")
    (bundle_dir / "database-000.dump").write_bytes(b"synthetic dump")
    restore_root = tmp_path / "restore-negative"

    def fake_mkdtemp(*, prefix: str) -> str:
        assert prefix == "paca-restore-test-"
        restore_root.mkdir()
        return str(restore_root)

    def fake_run(args: list[str], *, stdout=None, env=None):
        return type("Completed", (), {"stdout": "", "stderr": ""})()

    def fake_subprocess_run(args: list[str], **kwargs):
        return type("Completed", (), {"returncode": 0})()

    monkeypatch.setattr(backup.os, "geteuid", lambda: 1000)
    monkeypatch.setattr(backup.tempfile, "mkdtemp", fake_mkdtemp)
    monkeypatch.setattr(backup, "run", fake_run)
    monkeypatch.setattr(backup, "object_count", lambda db_url, env=None: 3)
    monkeypatch.setattr(backup.subprocess, "run", fake_subprocess_run)

    expected = {
        "algorithm": "sha256-paca-postgres-logical-dataset-v1",
        "sha256": "a" * 64,
        "relation_count": 1,
        "row_count": 2,
        "sequence_count": 0,
        "large_object_count": 0,
        "relations": [{"schema": "public", "name": "items", "kind": "r", "row_count": 2}],
        "scope": "test fixture",
    }
    actual = {**expected, "sha256": "b" * 64}
    monkeypatch.setattr(
        backup, "fingerprint_database_url", lambda database_url: actual
    )
    manifest_entry = {
        "name": "postgres",
        "archive": "database-000.dump",
        "user_object_count": 3,
    }
    if fingerprint_state == "mismatch":
        manifest_entry["data_fingerprint"] = expected

    expected_error = (
        "version 2 backup is missing its source data fingerprint"
        if fingerprint_state == "missing"
        else "restored database data fingerprint differs from source"
    )
    with pytest.raises(RuntimeError, match=expected_error):
        backup.restore_test(
            bundle_dir,
            {"format": "paca-postgresql-prototype-backup-v2", "databases": [manifest_entry]},
        )



def test_fingerprint_rejects_foreign_tables_before_hashing() -> None:
    class ForeignRelationResult:
        def fetchone(self):
            return (1,)

    class ForeignRelationConnection:
        def execute(self, query):
            assert "c.relkind = 'f'" in query
            return ForeignRelationResult()

    with pytest.raises(RuntimeError, match="refuses databases containing foreign tables"):
        backup.fingerprint_database(ForeignRelationConnection())



@pytest.mark.parametrize(
    ("databases", "expected_error"),
    [
        ([], "must contain at least one database"),
        (
            [
                {"name": "db", "archive": "one.dump", "user_object_count": 0,
                 "data_fingerprint": {"sha256": "a" * 64}},
                {"name": "db", "archive": "two.dump", "user_object_count": 0,
                 "data_fingerprint": {"sha256": "b" * 64}},
            ],
            "duplicate database name",
        ),
        (
            [
                {"name": "db1", "archive": "same.dump", "user_object_count": 0,
                 "data_fingerprint": {"sha256": "a" * 64}},
                {"name": "db2", "archive": "same.dump", "user_object_count": 0,
                 "data_fingerprint": {"sha256": "a" * 64}},
            ],
            "invalid or duplicate database archive",
        ),
        (
            [{"name": "db", "archive": "../outside.dump", "user_object_count": 0,
              "data_fingerprint": {"sha256": "a" * 64}}],
            "invalid or duplicate database archive",
        ),
        (
            [{"name": "db", "archive": "one.dump", "user_object_count": True,
              "data_fingerprint": {"sha256": "a" * 64}}],
            "invalid object inventory count",
        ),
        (
            [{"name": "db", "archive": "one.dump", "user_object_count": 0}],
            "missing its source data fingerprint",
        ),
    ],
)
def test_restore_manifest_rejects_empty_ambiguous_or_incomplete_inputs(
    tmp_path: Path,
    databases: list[dict],
    expected_error: str,
) -> None:
    (tmp_path / "globals.sql").write_text("-- globals", encoding="utf-8")
    (tmp_path / "one.dump").write_bytes(b"dump")
    (tmp_path / "two.dump").write_bytes(b"dump")
    (tmp_path / "same.dump").write_bytes(b"dump")
    with pytest.raises(RuntimeError, match=expected_error):
        backup.validate_restore_manifest(
            tmp_path,
            {"format": "paca-postgresql-prototype-backup-v2", "databases": databases},
        )


def test_restore_manifest_rejects_missing_globals_and_empty_archives(
    tmp_path: Path,
) -> None:
    entry = {
        "name": "db",
        "archive": "database.dump",
        "user_object_count": 0,
        "data_fingerprint": {"sha256": "a" * 64},
    }
    with pytest.raises(RuntimeError, match="cluster role/grant export is missing or empty"):
        backup.validate_restore_manifest(
            tmp_path,
            {"format": "paca-postgresql-prototype-backup-v2", "databases": [entry]},
        )

    (tmp_path / "globals.sql").write_text("-- globals", encoding="utf-8")
    (tmp_path / "database.dump").write_bytes(b"")
    with pytest.raises(RuntimeError, match="missing or empty database archive"):
        backup.validate_restore_manifest(
            tmp_path,
            {"format": "paca-postgresql-prototype-backup-v2", "databases": [entry]},
        )



def test_sequence_state_fence_detects_non_mvcc_advances_during_backup() -> None:
    """Sequence state is not MVCC; the backup fence must observe live advances."""
    database_url = os.environ.get("PACA_TEST_ADMIN_DATABASE_URL", "").strip()
    if not database_url:
        pytest.skip("requires the PostgreSQL 18 CI database fixture")

    schema_name = "paca_sequence_fence_" + uuid.uuid4().hex
    with psycopg.connect(database_url) as setup:
        setup.execute(sql.SQL("CREATE SCHEMA {}").format(sql.Identifier(schema_name)))
        setup.execute(
            sql.SQL("CREATE SEQUENCE {}.{} START WITH 10").format(
                sql.Identifier(schema_name), sql.Identifier("fenced_sequence")
            )
        )

    snapshot_connection = None
    try:
        snapshot_connection, _snapshot_id = backup.open_exported_snapshot(database_url)
        before = backup.sequence_state_snapshot(snapshot_connection)
        with psycopg.connect(database_url) as writer:
            writer.execute(
                sql.SQL("SELECT nextval(%s::regclass)"),
                (f'"{schema_name}"."fenced_sequence"',),
            )
        after = backup.sequence_state_snapshot(snapshot_connection)
        assert before != after
    finally:
        if snapshot_connection is not None:
            snapshot_connection.execute("ROLLBACK")
            snapshot_connection.close()
        with psycopg.connect(database_url) as cleanup:
            cleanup.execute(
                sql.SQL("DROP SCHEMA IF EXISTS {} CASCADE").format(sql.Identifier(schema_name))
            )


def test_reconcile_orphan_backup_writes_authenticated_inventory_only_sidecar_without_overwrite(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    key = bytes.fromhex("ab" * 32)
    object_key = "paca-test/postgres-20261208T064518Z.pacaenc"
    evidence_key = object_key + ".evidence.pacaenc"
    manifest = {
        "format": "paca-postgresql-prototype-backup-v1",
        "created_at": "2026-12-08T06:45:18+00:00",
        "server_version": "18.7",
        "databases": [{
            "name": "railway",
            "archive": "database-000.dump",
            "user_object_count": 17,
        }],
        "globals_file": "globals.sql",
    }
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
        for name, payload in (
            ("manifest.json", json.dumps(manifest).encode("utf-8")),
            ("globals.sql", b"-- preserved legacy globals"),
            ("database-000.dump", b"synthetic legacy dump"),
        ):
            info = tarfile.TarInfo(name)
            info.size = len(payload)
            archive.addfile(info, io.BytesIO(payload))
    plaintext = buffer.getvalue()
    nonce = bytes.fromhex("cd" * 12)
    encrypted = backup.MAGIC + nonce + AESGCM(key).encrypt(
        nonce, plaintext, backup.AAD_PREFIX + object_key.encode("utf-8")
    )

    class FakeS3:
        def __init__(self):
            self.objects = {
                object_key: {
                    "body": encrypted,
                    "metadata": {"sha256": hashlib.sha256(encrypted).hexdigest()},
                }
            }

        def list_objects_v2(self, **kwargs):
            assert kwargs["Prefix"] == "paca-test/"
            return {
                "Contents": [{"Key": name} for name in self.objects],
                "IsTruncated": False,
            }

        def get_object(self, *, Bucket: str, Key: str):
            assert Bucket == "test-bucket"
            item = self.objects[Key]
            return {
                "Body": io.BytesIO(item["body"]),
                "Metadata": item["metadata"],
            }

        def put_object(self, *, Bucket: str, Key: str, Body: bytes, Metadata: dict, **kwargs):
            assert Bucket == "test-bucket"
            assert kwargs.get("IfNoneMatch") == "*"
            assert Key not in self.objects
            self.objects[Key] = {"body": Body, "metadata": Metadata}

    s3 = FakeS3()
    restored = {
        "globals_export_present": True,
        "restored_databases": [{
            "database": "railway",
            "user_objects": 17,
            "data_integrity_verified": False,
            "verification_level": "object_inventory_only",
        }],
    }
    monkeypatch.setattr(backup, "restore_test", lambda bundle_dir, checked_manifest: restored)

    # An authentication failure must leave the sole recovery object untouched.
    with monkeypatch.context() as guard:
        guard.setattr(backup, "restore_test", lambda *_: pytest.fail("unauthenticated restore"))
        with pytest.raises(RuntimeError, match="failed authentication"):
            backup.reconcile_orphan_backup(s3, "test-bucket", bytes(32), object_key, "paca-test")
    assert set(s3.objects) == {object_key}
    assert s3.objects[object_key]["body"] == encrypted

    read_only = SimpleNamespace(list_objects_v2=s3.list_objects_v2, get_object=s3.get_object)
    rehearsal = backup.rehearse_orphan_restore(read_only, "test-bucket", key, object_key, "paca-test")
    assert rehearsal == {
        "event": "PACA_ARCHIVE_REHEARSAL", "database_count": 1,
        "encrypted_sha256": hashlib.sha256(encrypted).hexdigest(),
        "data_integrity_verified": False, "verification_level": "object_inventory_only",
    }
    with pytest.raises(RuntimeError, match="failed authentication"):
        backup.rehearse_orphan_restore(read_only, "test-bucket", bytes(32), object_key, "paca-test")
    for change in ({"database": "different"}, {"user_objects": 18}, {"data_integrity_verified": True}):
        with monkeypatch.context() as guard:
            guard.setitem(restored, "restored_databases", [restored["restored_databases"][0] | change])
            with pytest.raises(RuntimeError, match="restored database inventory differs"):
                backup.reconcile_orphan_backup(s3, "test-bucket", key, object_key, "paca-test")
    assert set(s3.objects) == {object_key}
    assert s3.objects[object_key]["body"] == encrypted

    report = backup.reconcile_orphan_backup(s3, "test-bucket", key, object_key, "paca-test")
    assert report["event"] == "PACA_PROTOTYPE_BACKUP_RESTORE_INVENTORY_ONLY"
    assert report["data_integrity_verified"] is False
    assert report["verification_level"] == "object_inventory_only"
    assert report["evidence_object_key"] == evidence_key
    assert object_key in s3.objects
    assert evidence_key in s3.objects
    recovered = backup.decrypt_encrypted_object(s3.objects[evidence_key]["body"], key, evidence_key)
    evidence = json.loads(recovered)
    assert evidence["reconciled_orphan"] is True
    assert evidence["data_integrity_verified"] is False
    assert evidence["restore_test"] == restored

    audit = backup.audit_stored_backups(s3, "test-bucket", key, "paca-test")
    assert audit["orphan_backup_objects_without_evidence"] == []
    assert audit["full_data_integrity_verified"] is False
    assert audit["current_recovery_points_verified"] is False
    assert audit["historical_inventory_only_backup_count"] == 1

    with pytest.raises(RuntimeError, match="already exists"):
        backup.reconcile_orphan_backup(s3, "test-bucket", key, object_key, "paca-test")



@pytest.mark.parametrize("value", ["", "../other", "UPPER", "two/levels", "contains_underscore", "x" * 32])
def test_backup_namespace_rejects_unsafe_names(value: str) -> None:
    with pytest.raises(RuntimeError, match="backup namespace"):
        backup.backup_namespace(value)


def test_backup_namespace_requires_explicit_approval_for_switch(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("PACA_BACKUP_PREFIX", raising=False)
    monkeypatch.delenv("PACA_BACKUP_NAMESPACE_SWITCH_APPROVED", raising=False)
    assert backup.backup_namespace() == "paca-prototype"

    # A prefix alone cannot switch an automatically deployed scheduled runner.
    monkeypatch.setenv("PACA_BACKUP_PREFIX", "paca-plus-plus")
    assert backup.backup_namespace() == "paca-prototype"

    # Both a validated prefix and an explicit approval are required.
    monkeypatch.setenv("PACA_BACKUP_NAMESPACE_SWITCH_APPROVED", "true")
    assert backup.backup_namespace() == "paca-plus-plus"
    monkeypatch.setenv("PACA_BACKUP_PREFIX", "paca-validation")
    assert backup.backup_namespace() == "paca-validation"

    monkeypatch.setenv("PACA_BACKUP_NAMESPACE_SWITCH_APPROVED", "false")
    assert backup.backup_namespace() == "paca-prototype"


def test_backup_namespace_rejects_invalid_switch_approval(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("PACA_BACKUP_NAMESPACE_SWITCH_APPROVED", "yes")
    with pytest.raises(RuntimeError, match="approval must be true or false"):
        backup.backup_namespace()


def test_backup_keys_are_scoped_to_the_requested_namespace() -> None:
    timestamp = "20261208T123456Z"
    production_key, _ = backup.backup_object_keys(timestamp, "paca-plus-plus")
    validation_key, _ = backup.backup_object_keys(timestamp, "paca-validation")
    assert production_key.startswith("paca-plus-plus/")
    assert validation_key.startswith("paca-validation/")
    assert production_key != validation_key


def test_reconcile_refuses_object_from_another_namespace() -> None:
    with pytest.raises(RuntimeError, match="approved PACA backup namespace"):
        backup.reconcile_orphan_backup(
            object(), "test-bucket", bytes(32),
            "paca-plus-plus/postgres-20261208T000000Z.pacaenc", "paca-test"
        )


@pytest.mark.parametrize("failure", [RuntimeError("sensitive-test-marker"), KeyboardInterrupt()])
def test_runner_failure_signal_is_redacted(monkeypatch, capsys, failure):
    def fail():
        raise failure

    monkeypatch.setattr(backup, "main", fail)
    with pytest.raises(SystemExit) as exit_status:
        backup.run_cli()
    assert exit_status.value.code == 1
    captured = capsys.readouterr()
    assert captured.err == ""
    assert json.loads(captured.out) == {
        "event": "PACA_BACKUP_RUNNER_FAILED", "error_type": type(failure).__name__,
    }


def test_runner_success_does_not_manufacture_restore_evidence(monkeypatch, capsys):
    monkeypatch.setattr(backup, "main", lambda: None)
    assert backup.run_cli() == 0
    assert capsys.readouterr().out == ""


def test_backup_database_identity_requires_dedicated_login_without_revealing_url() -> None:
    backup.validate_backup_database_identity(
        "postgresql://paca_backup:nonprinted-password@db.example.test:5432/railway"
    )
    with pytest.raises(RuntimeError, match="backup_database_role_mismatch") as exc:
        backup.validate_backup_database_identity(
            "postgresql://postgres:nonprinted-password@db.example.test:5432/railway"
        )
    assert "nonprinted-password" not in str(exc.value)


def test_backup_database_identity_rejects_malformed_urls() -> None:
    for value in (
        "",
        "https://paca_backup:password@db.example.test/railway",
        "postgresql://paca_backup@db.example.test/railway",
        "postgresql://paca_backup:password@db.example.test/",
    ):
        with pytest.raises(RuntimeError, match="backup_database_url_invalid"):
            backup.validate_backup_database_identity(value)


@pytest.mark.usefixtures("isolated_main_admin_environment")
def test_normal_backup_requires_dedicated_database_url_and_never_falls_back_to_database_url(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    for name in (
        "PACA_PREUPGRADE_PRIVILEGE_AUDIT_ONLY",
        "PACA_DATABASE_AUDIT_ONLY",
        "PACA_BACKUP_IDENTITY_AUDIT_ONLY",
        "PACA_BACKUP_ESCROW_ONLY",
        "PACA_BACKUP_AUDIT_ONLY",
        "PACA_BACKUP_RECONCILE_ORPHAN_KEY",
    ):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("PACA_BACKUP_ENCRYPTION_KEY_HEX", "ab" * 32)
    monkeypatch.setenv("S3_BUCKET", "synthetic-bucket")
    monkeypatch.setenv("S3_ENDPOINT", "https://objects.example.test")
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "synthetic-access")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "synthetic-secret")
    monkeypatch.delenv("DATABASE_URL", raising=False)
    monkeypatch.delenv("PACA_BACKUP_DATABASE_URL", raising=False)
    monkeypatch.setattr(backup.signal, "signal", lambda *_args: None)
    monkeypatch.setattr(
        backup,
        "create_s3_client",
        lambda *_args: (_ for _ in ()).throw(
            AssertionError("backup must validate its database principal before creating the S3 client")
        ),
    )

    with pytest.raises(
        RuntimeError, match="required configuration missing: PACA_BACKUP_DATABASE_URL"
    ):
        backup.main()


    monkeypatch.setenv("PACA_BACKUP_DATABASE_URL", "postgresql://paca_backup:fixture@db.example/railway")
    monkeypatch.setenv("DB_CA_PEM", "fixture-ca")

    def reject_drift(url: str, ca: str) -> None:
        assert url == "postgresql://paca_backup:fixture@db.example/railway"
        assert ca == "fixture-ca"
        raise RuntimeError("unexpected write grant")

    monkeypatch.setattr(backup, "audit_backup_identity_read_only", reject_drift)
    with pytest.raises(RuntimeError, match="unexpected write grant"):
        backup.main()


def test_dedicated_backup_login_can_export_all_databases_and_rls_protected_rows(
    tmp_path: Path,
) -> None:
    """Prove the exact non-superuser backup profile can run the export commands."""
    admin_url = os.environ.get("PACA_TEST_ADMIN_DATABASE_URL", "").strip()
    if not admin_url:
        pytest.skip("requires the PostgreSQL 18 CI administrator fixture")

    parts = urlsplit(admin_url)
    if not parts.hostname:
        pytest.skip("PostgreSQL CI fixture must expose a TCP host for the backup-role export test")
    password = uuid.uuid4().hex
    schema_name = "paca_backup_export_" + uuid.uuid4().hex
    marker = "backup-rls-export-" + uuid.uuid4().hex
    database_names: list[str] = []
    role_created = False

    try:
        with psycopg.connect(admin_url, autocommit=True) as admin:
            if admin.execute(
                "SELECT 1 FROM pg_roles WHERE rolname = 'paca_backup'"
            ).fetchone():
                pytest.fail("PostgreSQL CI fixture unexpectedly already contains paca_backup")
            admin.execute(
                sql.SQL(
                    "CREATE ROLE paca_backup LOGIN PASSWORD {} BYPASSRLS "
                    "NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION"
                ).format(sql.Literal(password))
            )
            role_created = True
            admin.execute("GRANT pg_read_all_data TO paca_backup")
            database_names = [
                row[0]
                for row in admin.execute(
                    """
                    SELECT datname FROM pg_database
                    WHERE datallowconn AND NOT datistemplate
                    ORDER BY datname
                    """
                ).fetchall()
            ]
            for database in database_names:
                admin.execute(
                    sql.SQL("GRANT CONNECT ON DATABASE {} TO paca_backup").format(
                        sql.Identifier(database)
                    )
                )
            admin.execute(
                sql.SQL("CREATE SCHEMA {}").format(sql.Identifier(schema_name))
            )
            admin.execute(
                sql.SQL(
                    "CREATE TABLE {}.{} (tenant_id text NOT NULL, payload text NOT NULL)"
                ).format(sql.Identifier(schema_name), sql.Identifier("snapshot_rows"))
            )
            admin.execute(
                sql.SQL("ALTER TABLE {}.{} ENABLE ROW LEVEL SECURITY").format(
                    sql.Identifier(schema_name), sql.Identifier("snapshot_rows")
                )
            )
            # No policy is installed: an ordinary reader sees zero rows. The
            # dedicated backup role is explicitly BYPASSRLS and must export it.
            admin.execute(
                sql.SQL("INSERT INTO {}.{} VALUES (%s, %s)").format(
                    sql.Identifier(schema_name), sql.Identifier("snapshot_rows")
                ),
                ("tenant-isolated", marker),
            )

        query = dict(parse_qsl(parts.query, keep_blank_values=True))
        query["sslmode"] = "disable"  # CI-only local PostgreSQL service.
        host = parts.hostname
        if ":" in host:
            host = f"[{host}]"
        if parts.port is not None:
            host = f"{host}:{parts.port}"
        netloc = f"paca_backup:{quote(password, safe='')}@{host}"
        backup_urls = {
            database: urlunsplit(
                (parts.scheme, netloc, "/" + quote(database, safe=""), urlencode(query), "")
            )
            for database in database_names
        }
        if not backup_urls:
            pytest.fail("PostgreSQL CI fixture has no connectable databases")

        globals_dump = backup.run(
            [
                "pg_dumpall", "--no-password", "--globals-only",
                "--no-role-passwords", "--dbname", backup_urls[database_names[0]],
            ]
        ).stdout
        assert "CREATE ROLE paca_backup" in globals_dump
        assert password not in globals_dump

        for database, database_url in backup_urls.items():
            archive = tmp_path / (quote(database, safe="") + ".dump")
            backup.run(
                [
                    "pg_dump", "--no-password", "--format=custom",
                    "--file", str(archive), "--dbname", database_url,
                ]
            )
            assert archive.is_file() and archive.stat().st_size > 0

            if database == parts.path.lstrip("/"):
                restored_sql = tmp_path / "restored-data.sql"
                backup.run(
                    [
                        "pg_restore", "--data-only", "--file",
                        str(restored_sql), str(archive),
                    ]
                )
                assert marker in restored_sql.read_text(encoding="utf-8")

    finally:
        if role_created:
            with psycopg.connect(admin_url, autocommit=True) as admin:
                admin.execute(
                    sql.SQL("DROP SCHEMA IF EXISTS {} CASCADE").format(
                        sql.Identifier(schema_name)
                    )
                )
                for database in database_names:
                    admin.execute(
                        sql.SQL("REVOKE CONNECT ON DATABASE {} FROM paca_backup").format(
                            sql.Identifier(database)
                        )
                    )
                admin.execute("REVOKE pg_read_all_data FROM paca_backup")
                admin.execute("DROP ROLE paca_backup")


@pytest.mark.usefixtures("isolated_main_admin_environment")
@pytest.mark.parametrize("first,second", [
    ("PACA_BACKUP_IDENTITY_AUDIT_ONLY", "PACA_BACKUP_ESCROW_ONLY"),
    ("PACA_BACKUP_IDENTITY_AUDIT_ONLY", "PACA_BACKUP_AUDIT_ONLY"),
    ("PACA_BACKUP_IDENTITY_AUDIT_ONLY", "PACA_BACKUP_RECONCILE_ORPHAN_KEY"),
    ("PACA_BACKUP_ESCROW_ONLY", "PACA_BACKUP_AUDIT_ONLY"),
    ("PACA_BACKUP_ESCROW_ONLY", "PACA_BACKUP_RECONCILE_ORPHAN_KEY"),
    ("PACA_BACKUP_AUDIT_ONLY", "PACA_BACKUP_RECONCILE_ORPHAN_KEY"),
])
def test_conflicting_backup_maintenance_modes_fail_before_credentials(monkeypatch, first, second):
    for name in ("PACA_PREUPGRADE_PRIVILEGE_AUDIT_ONLY", "PACA_DATABASE_AUDIT_ONLY"):
        monkeypatch.delenv(name, raising=False)
    for name in (first, second):
        monkeypatch.setenv(name, "paca-prototype/postgres-20261208T064518Z.pacaenc"
                           if name.endswith("ORPHAN_KEY") else "true")
    monkeypatch.setattr(backup.signal, "signal", lambda *_args: None)
    monkeypatch.setattr(backup, "required", lambda *_args: pytest.fail("read credentials"))
    with pytest.raises(RuntimeError, match="select only one backup maintenance mode"):
        backup.main()


@pytest.mark.parametrize("linked", ["globals.sql", "database.dump"])
@pytest.mark.parametrize("kind", ["symlink", "hardlink"])
def test_restore_preflight_rejects_linked_inputs(tmp_path, linked, kind):
    root = tmp_path / "restore"
    root.mkdir()
    outside = tmp_path / "outside"
    outside.write_bytes(b"synthetic")
    for name in ("globals.sql", "database.dump"):
        path = root / name
        if name != linked:
            path.write_bytes(b"synthetic")
        elif kind == "symlink":
            path.symlink_to(outside)
        else:
            path.hardlink_to(outside)
    manifest = {
        "format": "paca-postgresql-prototype-backup-v1",
        "databases": [{"name": "db", "archive": "database.dump", "user_object_count": 0}],
    }
    with pytest.raises(RuntimeError, match="missing or empty"):
        backup.validate_restore_manifest(root, manifest)
    assert outside.read_bytes() == b"synthetic"


@pytest.mark.parametrize("change", [
    {"algorithm": "unknown"}, {"sha256": "g" * 64}, {"sha256": None},
    {"row_count": True}, {"sequence_count": -1}, {"large_object_count": 0.0},
    {"row_count": 0}, {"relation_count": 2}, {"relations": [None]},
    {"relations": [{"schema": "public", "name": "items", "row_count": True}]},
    {"relations": [{"schema": "public", "name": "items", "row_count": 1}] * 2,
     "row_count": 2, "relation_count": 2},
])
def test_v2_preflight_rejects_inconsistent_fingerprint_before_start(tmp_path, monkeypatch, change):
    (tmp_path / "globals.sql").write_bytes(b"roles")
    (tmp_path / "db.dump").write_bytes(b"archive")
    fingerprint = {
        "algorithm": "sha256-paca-postgres-logical-dataset-v1",
        "sha256": "a" * 64, "row_count": 1, "relation_count": 1,
        "sequence_count": 0, "large_object_count": 0,
        "relations": [{"schema": "public", "name": "items", "kind": "r", "row_count": 1}],
        "scope": "synthetic",
    }
    entry = {"name": "db", "archive": "db.dump", "user_object_count": 1,
             "data_fingerprint": fingerprint}
    manifest = {"format": "paca-postgresql-prototype-backup-v2", "databases": [entry]}
    assert backup.validate_restore_manifest(tmp_path, manifest) == [entry]
    fingerprint.update(change)
    monkeypatch.setattr(backup.tempfile, "mkdtemp", lambda **kw: pytest.fail("restore started"))
    with pytest.raises(RuntimeError, match="invalid backup source data fingerprint"):
        backup.restore_test(tmp_path, manifest)


@pytest.mark.parametrize("change", [
    {"database": "beta"}, {"user_objects": True}, {"row_count": True}, {"row_count": 2},
    {"data_fingerprint_sha256": "b" * 64}, {"verification_level": "object_inventory_only"},
    {"data_integrity_verified": False},
])
def test_restore_receipt_requires_exact_source_match(change):
    entries = [
        {"name": name, "user_object_count": 1,
         "data_fingerprint": {"sha256": digest, "row_count": 1}}
        for name, digest in (("alpha", "a" * 64), ("beta", "b" * 64))
    ]
    manifest = {"format": "paca-postgresql-prototype-backup-v2", "databases": entries}
    rows = [
        {"database": entry["name"], "user_objects": 1, "row_count": 1,
         "data_integrity_verified": True, "verification_level": "snapshot_consistent_logical_data",
         "data_fingerprint_sha256": entry["data_fingerprint"]["sha256"]}
        for entry in reversed(entries)
    ]
    receipt = {"globals_export_present": True, "restored_databases": rows}
    assert backup._check_restore_receipt(manifest, receipt) is True
    rows[1].update(change)
    with pytest.raises(RuntimeError, match="restored database inventory differs"):
        backup._check_restore_receipt(manifest, receipt)
