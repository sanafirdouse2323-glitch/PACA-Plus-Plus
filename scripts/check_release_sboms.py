"""Summarize an extracted paca-container-sboms directory offline.

Run python scripts/check_release_sboms.py DIRECTORY > inventory.json.
Checks file coverage and basic SPDX structure only. Record the originating CI
run separately. File hashes do not prove image identity or build provenance.
"""

import argparse
import hashlib
import json
import re
from pathlib import Path

IMAGES = (
    "agent", "api", "api-railway", "backup-runner", "migration-runner",
    "opa", "opa-authenticated",
)
EXPECTED = {f"sbom-{image}.spdx.json" for image in IMAGES}
MAX_BYTES = 64 * 1024 * 1024


def inventory(directory: Path) -> list[dict]:
    if {item.name for item in directory.iterdir()} != EXPECTED:
        raise ValueError("expected exactly seven container SBOM files")
    records = []
    seen = set()
    for name in sorted(EXPECTED):
        path = directory / name
        if path.is_symlink() or not path.is_file():
            raise ValueError(f"{name}: expected a regular file")
        with path.open("rb") as stream:
            raw = stream.read(MAX_BYTES + 1)
        if len(raw) > MAX_BYTES:
            raise ValueError(f"{name}: file exceeds 64 MiB")
        digest = hashlib.sha256(raw).hexdigest()
        if digest in seen:
            raise ValueError(f"{name}: duplicate file content")
        seen.add(digest)
        try:
            doc = json.loads(raw.decode("utf-8"))
        except (ValueError, RecursionError) as exc:
            raise ValueError(f"{name}: invalid JSON") from exc
        if not isinstance(doc, dict) or doc.get("SPDXID") != "SPDXRef-DOCUMENT":
            raise ValueError(f"{name}: invalid document ID")
        version = doc.get("spdxVersion")
        if not isinstance(version, str) or not re.fullmatch(r"SPDX-2\.[23]", version):
            raise ValueError(f"{name}: expected SPDX 2.2 or 2.3")
        packages = doc.get("packages")
        if not isinstance(packages, list) or not packages or not all(
            isinstance(pkg, dict)
            and isinstance(pkg.get("name"), str)
            and pkg["name"].strip()
            for pkg in packages
        ):
            raise ValueError(f"{name}: expected named packages")
        records.append({"file": name, "sha256": digest, "packages": len(packages)})
    return records


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    args = parser.parse_args()
    try:
        print(json.dumps(inventory(args.directory), indent=2))
    except OSError:
        parser.error("unable to read SBOM directory or file")
    except ValueError as error:
        parser.error(str(error))
