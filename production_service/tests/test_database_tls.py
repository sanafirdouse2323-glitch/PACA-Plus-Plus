from __future__ import annotations

import stat
import tempfile
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import pytest

from paca_service.database_tls import database_url_with_sslrootcert

_ROOT_CA = (
    "-----BEGIN CERTIFICATE-----\n"
    "YWJj\n"
    "-----END CERTIFICATE-----\n"
)


def test_sslrootcert_is_written_with_private_permissions_and_verify_full_is_preserved(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))
    original = (
        "postgresql://runtime:secret@postgres.railway.internal:5432/paca"
        "?sslmode=verify-full&connect_timeout=5"
    )

    updated = database_url_with_sslrootcert(original, _ROOT_CA)
    parts = urlsplit(updated)
    params = parse_qs(parts.query, keep_blank_values=True)
    ca_path = Path(params["sslrootcert"][0])

    try:
        assert params["sslmode"] == ["verify-full"]
        assert params["connect_timeout"] == ["5"]
        assert ca_path.read_text(encoding="ascii") == _ROOT_CA
        assert stat.S_IMODE(ca_path.stat().st_mode) == 0o600
    finally:
        ca_path.unlink(missing_ok=True)


def test_sslrootcert_is_not_added_when_no_custom_ca_is_configured():
    original = "postgresql://runtime:secret@database:5432/paca"
    assert database_url_with_sslrootcert(original, "") == original


def test_sslrootcert_replaces_existing_url_parameter(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))
    original = (
        "postgresql://runtime:secret@postgres.railway.internal/paca"
        "?sslmode=verify-full&sslrootcert=/tmp/existing.crt&connect_timeout=5"
    )

    updated = database_url_with_sslrootcert(original, _ROOT_CA)
    params = parse_qs(urlsplit(updated).query, keep_blank_values=True)
    ca_path = Path(params["sslrootcert"][0])
    try:
        assert params["sslmode"] == ["verify-full"]
        assert params["connect_timeout"] == ["5"]
        assert str(ca_path) != "/tmp/existing.crt"
        assert ca_path.read_text(encoding="ascii") == _ROOT_CA
    finally:
        ca_path.unlink(missing_ok=True)
