"""Offline release check for signed declarations and content-addressed local files."""
import hashlib
import sys
from datetime import UTC, datetime
from pathlib import Path

from .inventory import inventory_for_tenant


def verify(root: Path, tenant: str) -> int:
    inventory = inventory_for_tenant(tenant)
    if inventory is None or not inventory._signed or inventory.tenant != tenant:
        raise ValueError("signed tenant inventory required")
    checked = set()
    for entry in inventory.entries:
        if entry.expires <= datetime.now(UTC):
            raise ValueError("expired inventory")
        for component in entry.components:
            digest = component.sha256
            if digest in checked:
                continue
            path = root / digest
            if path.is_symlink() or not path.is_file():
                raise ValueError("missing artifact")
            with path.open("rb") as stream:
                if hashlib.file_digest(stream, "sha256").hexdigest() != digest:
                    raise ValueError("artifact mismatch")
            checked.add(digest)
    if not checked:
        raise ValueError("empty inventory")
    return len(checked)


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit("usage: python -m paca_service.verify_inventory DIRECTORY TENANT")
    try:
        count = verify(Path(sys.argv[1]), sys.argv[2])
    except (OSError, RuntimeError, ValueError):
        sys.exit("inventory verification failed")
    print(f"Verified signed inventory and {count} unique artifact(s)")
