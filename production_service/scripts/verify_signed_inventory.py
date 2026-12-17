"""Offline verification of a detached, independently signed inventory and local artifacts."""
from __future__ import annotations

import argparse
import hashlib
import json
from datetime import UTC, datetime
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from paca_service.inventory import Inventory

DOMAIN = b"PACA-inventory-v1\x00"


def _unique(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("ambiguous inventory")
        obj[key] = value
    return obj


def _read(path: Path, limit: int) -> bytes:
    if path.is_symlink() or not path.is_file():
        raise ValueError("regular file required")
    with path.open("rb") as stream:
        value = stream.read(limit + 1)
    if not value or len(value) > limit:
        raise ValueError("invalid input size")
    return value


def verify(*, manifest: Path, signature: Path, trusted_key: Path, artifacts: Path,
           tenant: str, environment: str, expected_sha256: str) -> dict:
    raw = _read(manifest, 4 * 1024 * 1024)
    key = _read(trusted_key, 32)
    Ed25519PublicKey.from_public_bytes(key).verify(_read(signature, 64), DOMAIN + raw)
    digest = hashlib.sha256(raw).hexdigest()
    if digest != expected_sha256:
        raise ValueError("unapproved revision")
    json.loads(raw, object_pairs_hook=_unique)
    inventory = Inventory.model_validate_json(raw)
    if inventory.tenant != tenant or artifacts.is_symlink() or not artifacts.is_dir():
        raise ValueError("scope mismatch")
    checked = set()
    applications = 0
    earliest = min(entry.expires for entry in inventory.entries)
    for entry in inventory.entries:
        if entry.environment != environment or len(set(entry.classes)) != len(entry.classes):
            raise ValueError("invalid processing scope")
        if entry.classes:
            applications += 1
        for node in entry.components:
            if len(set(node.depends_on)) != len(node.depends_on):
                raise ValueError("ambiguous dependencies")
            if node.sha256 in checked:
                continue
            path = artifacts / node.sha256
            if path.is_symlink() or not path.is_file():
                raise ValueError("artifact missing")
            with path.open("rb") as stream:
                if not stream.read(1):
                    raise ValueError("empty artifact")
                stream.seek(0)
                actual = hashlib.file_digest(stream, "sha256").hexdigest()
            if actual != node.sha256:
                raise ValueError("artifact mismatch")
            checked.add(actual)
    if not applications or not checked or earliest <= datetime.now(UTC):
        raise ValueError("no active processing scope or expired inventory")
    return {
        "event": "PACA_OFFLINE_ARTIFACT_CHECK",
        "manifest_sha256": digest, "signer_key_sha256": hashlib.sha256(key).hexdigest(),
        "distinct_artifacts": len(checked), "processing_entries": applications,
        "expires": earliest.isoformat(),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("manifest", "signature", "trusted-key", "artifacts"):
        parser.add_argument("--" + name, type=Path, required=True)
    for name in ("tenant", "environment", "expected-sha256"):
        parser.add_argument("--" + name, required=True)
    args = parser.parse_args()
    try:
        report = verify(**vars(args))
    except (ValueError, OSError, InvalidSignature, RecursionError):
        parser.exit(1, "Artifact verification failed. Do not release.\n")
    print(json.dumps(report, sort_keys=True))


if __name__ == "__main__":
    main()
