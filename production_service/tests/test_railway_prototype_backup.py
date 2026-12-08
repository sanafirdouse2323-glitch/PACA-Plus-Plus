"""Unit tests for the encrypted Railway PostgreSQL backup helper."""
from __future__ import annotations

import importlib.util
import io
import tarfile
from pathlib import Path
from urllib.parse import parse_qsl, unquote, urlsplit

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "railway_prototype_backup.py"
SPEC = importlib.util.spec_from_file_location("paca_railway_prototype_backup", SCRIPT)
assert SPEC is not None and SPEC.loader is not None
backup = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(backup)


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
    with tarfile.open(fileobj=archive_buffer, mode="r:") as archive:
        with pytest.raises(RuntimeError, match="unsafe|unsupported"):
            backup.safe_extract_archive(archive, destination)

    assert not (tmp_path / "escape.dump").exists()
    assert not (tmp_path / "outside").exists()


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
