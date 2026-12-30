"""Independent host-local freshness anchor (Linux, local persistent filesystem).

Never initialize during runtime or restore this file with PostgreSQL backups.
The host and its local storage are trusted; this is not a hardware monotonic
counter or protection against restoring/compromising the host itself.
"""
from __future__ import annotations

import argparse
import fcntl
import os
import re
import secrets
import sqlite3
import stat
import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from .anchor_protocol import AnchorTransaction

_SCHEMA = """
CREATE TABLE anchor_identity (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    schema_version INTEGER NOT NULL CHECK (schema_version = 1),
    anchor_id TEXT NOT NULL
);
CREATE TABLE anchors (
    scope TEXT PRIMARY KEY,
    generation INTEGER NOT NULL CHECK (generation >= 0),
    digest TEXT NOT NULL CHECK (length(digest) = 64),
    migration_state TEXT NOT NULL DEFAULT 'fresh'
        CHECK (migration_state IN ('fresh', 'pending', 'imported')),
    in_flight INTEGER NOT NULL DEFAULT 0 CHECK (in_flight IN (0, 1)),
    proposed_digest TEXT CHECK (proposed_digest IS NULL OR length(proposed_digest) = 64)
);
"""


class HostAnchorError(RuntimeError):
    """The independent freshness reference cannot be trusted or reached."""


class HostAnchor:
    def __init__(self, path: str | Path, anchor_id: str):
        if not isinstance(anchor_id, str) or not re.fullmatch(r"[0-9a-f]{64}", anchor_id):
            raise HostAnchorError("checkpoint_anchor_identity_required")
        self.path = Path(path).absolute()
        self.anchor_id = anchor_id

    @classmethod
    def from_env(cls) -> HostAnchor:
        return cls(os.environ["PACA_CHECKPOINT_ANCHOR_FILE"],
                   os.environ["PACA_CHECKPOINT_ANCHOR_ID"])

    @staticmethod
    def initialize(path: str | Path) -> str:
        """Explicit, exclusive bootstrap for a new trust domain only."""
        path = Path(path).absolute()
        anchor_id = secrets.token_hex(32)
        try:
            fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
            os.close(fd)
            conn = sqlite3.connect(path.as_uri() + "?mode=rw", uri=True, isolation_level=None)
            try:
                conn.execute("PRAGMA journal_mode=DELETE")
                conn.execute("PRAGMA synchronous=EXTRA")
                conn.executescript("BEGIN IMMEDIATE;\n" + _SCHEMA)
                conn.execute("INSERT INTO anchor_identity VALUES (1, 1, ?)", (anchor_id,))
                conn.commit()
            finally:
                conn.close()
            directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
        except (OSError, sqlite3.Error):
            # Never overwrite or automatically delete existing evidence.
            raise HostAnchorError("checkpoint_anchor_bootstrap_failed") from None
        return anchor_id

    @contextmanager
    def locked(self, *, _offline_transfer: bool = False) -> Iterator[sqlite3.Connection]:
        """Hold a process-independent Linux lock across both commit phases."""
        fd = None
        conn = None
        try:
            fd = os.open(self.path, os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC)
            actual = os.fstat(fd)
            if (not stat.S_ISREG(actual.st_mode) or actual.st_uid != os.geteuid()
                    or stat.S_IMODE(actual.st_mode) & 0o077):
                raise HostAnchorError("checkpoint_anchor_permissions_invalid")
            deadline = time.monotonic() + 5
            while True:
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except BlockingIOError:
                    if time.monotonic() >= deadline:
                        raise HostAnchorError("checkpoint_anchor_lock_timeout") from None
                    time.sleep(0.02)
            current = self.path.stat(follow_symlinks=False)
            if (current.st_dev, current.st_ino) != (actual.st_dev, actual.st_ino):
                raise HostAnchorError("checkpoint_anchor_file_changed")
            conn = sqlite3.connect(self.path.as_uri() + "?mode=rw", uri=True,
                                   timeout=5, isolation_level=None)
            if conn.execute("PRAGMA journal_mode").fetchone()[0].lower() != "delete":
                raise HostAnchorError("checkpoint_anchor_journal_mode_invalid")
            conn.execute("PRAGMA synchronous=EXTRA")
            conn.execute("BEGIN IMMEDIATE")
            identity = conn.execute(
                "SELECT schema_version, anchor_id FROM anchor_identity WHERE singleton=1"
            ).fetchone()
            if identity != (1, self.anchor_id):
                raise HostAnchorError("checkpoint_anchor_identity_mismatch")
            retired = conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='anchor_retired'"
            ).fetchone()
            if retired and not _offline_transfer:
                raise HostAnchorError("checkpoint_local_anchor_retired")
            yield conn
            if conn.in_transaction:
                conn.commit()
        except (OSError, sqlite3.Error):
            raise HostAnchorError("checkpoint_anchor_unavailable") from None
        finally:
            if conn is not None:
                if conn.in_transaction:
                    conn.rollback()
                conn.close()
            if fd is not None:
                os.close(fd)


    @contextmanager
    def session(self, scope: str):
        with self.locked() as conn:
            yield AnchorTransaction(conn)

    def check_state(self, conn) -> None:
        # The local profile relies on its host/storage separation contract.
        return None

    def export_and_retire(self, destination: str):
        """Offline transfer only. Retire locally before publishing remotely."""
        with self.locked(_offline_transfer=True) as conn:
            rows = conn.execute(
                "SELECT scope,generation,digest,migration_state,in_flight,proposed_digest FROM anchors ORDER BY scope"
            ).fetchall()
            if any(row[4] or row[5] is not None for row in rows):
                raise HostAnchorError("checkpoint_anchor_transfer_requires_reconciliation")
            conn.execute("CREATE TABLE IF NOT EXISTS anchor_retired (destination TEXT PRIMARY KEY)")
            existing = conn.execute("SELECT destination FROM anchor_retired").fetchall()
            if existing and existing != [(destination,)]:
                raise HostAnchorError("checkpoint_anchor_transfer_destination_mismatch")
            conn.execute("INSERT INTO anchor_retired VALUES (?) ON CONFLICT DO NOTHING", (destination,))
            # Context manager commits retirement before returning the rows.
            return rows


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=["init"])
    parser.add_argument("path")
    parser.add_argument("--confirm-new-trust-domain", action="store_true", required=True)
    args = parser.parse_args()
    print(HostAnchor.initialize(args.path))


if __name__ == "__main__":
    main()
