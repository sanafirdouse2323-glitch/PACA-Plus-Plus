from __future__ import annotations

import pytest

from agent.host_anchor import HostAnchor, HostAnchorError


def test_anchor_explicit_bootstrap_identity_and_missing_file(tmp_path):
    path = tmp_path / "anchor.sqlite"
    anchor_id = HostAnchor.initialize(path)
    anchor = HostAnchor(path, anchor_id)
    with pytest.raises(HostAnchorError, match="bootstrap_failed"):
        HostAnchor.initialize(path)
    with anchor.locked() as conn:
        assert conn.execute("PRAGMA synchronous").fetchone() == (3,)
    with pytest.raises(HostAnchorError, match="identity_mismatch"):
        with HostAnchor(path, "0" * 64).locked():
            pass
    path.unlink()
    with pytest.raises(HostAnchorError, match="unavailable"):
        with anchor.locked():
            pass
    assert not path.exists()


def test_anchor_rejects_world_readable_file(tmp_path):
    path = tmp_path / "anchor.sqlite"
    anchor_id = HostAnchor.initialize(path)
    path.chmod(0o644)
    with pytest.raises(HostAnchorError, match="permissions_invalid"):
        with HostAnchor(path, anchor_id).locked():
            pass
