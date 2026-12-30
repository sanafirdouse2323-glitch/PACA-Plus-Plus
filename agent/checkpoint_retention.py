"""Explicit offline authenticated checkpoint retention, never a runtime janitor."""
from __future__ import annotations

import argparse
import json
import os
import stat
from pathlib import Path

from psycopg.conninfo import conninfo_to_dict

from .checkpoint_crypto import PACACheckpointSerializer
from .data_ha import DataPlaneHA
from .distributed_anchor import anchor_from_env
from .secure_checkpoint import SecurePostgresSaver


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("retention_plan_duplicate_field")
        result[key] = value
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--plan", metavar="OPAQUE_SCOPE")
    group.add_argument("--apply", type=Path, metavar="REVIEWED_PLAN")
    parser.add_argument("--keep", type=int, default=100)
    parser.add_argument("--confirm-writers-stopped-and-effects-reconciled",
                        action="store_true", required=True)
    args = parser.parse_args()
    state_url = os.environ["PACA_CHECKPOINT_RETENTION_DATABASE_URL"]
    if conninfo_to_dict(state_url).get("user") != "paca_checkpoint_retention":
        raise ValueError("dedicated_checkpoint_retention_role_required")
    anchor = anchor_from_env()
    serializer = PACACheckpointSerializer.from_file(os.environ["PACA_CHECKPOINT_KEYRING_FILE"])
    saver = SecurePostgresSaver(state_url,
                                anchor, serializer, data_ha=DataPlaneHA.for_anchor(anchor))
    try:
        if args.plan:
            print(json.dumps(saver.retention_plan(args.plan, args.keep), sort_keys=True))
        else:
            with os.fdopen(os.open(args.apply, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC |
                                   os.O_NONBLOCK), "rb") as handle:
                info = os.fstat(handle.fileno())
                if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                        or info.st_size > 8192 or info.st_mode & 0o077):
                    raise ValueError("retention_plan_requires_private_bounded_file")
                raw = handle.read(8193)
            if len(raw) > 8192:
                raise ValueError("retention_plan_too_large")
            saver.prune_reviewed_history(json.loads(raw, object_pairs_hook=_unique_object))
            print("Pruned reviewed checkpoint prefix and advanced independent witness.")
    finally:
        saver.close()
        close = getattr(anchor, "close", None)
        if close is not None:
            close()


if __name__ == "__main__":
    main()
