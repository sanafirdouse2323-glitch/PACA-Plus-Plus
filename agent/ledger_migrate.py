"""Offline migration/recovery of independently anchored operation ledger."""
from __future__ import annotations

import argparse
import json
import os
import stat
from pathlib import Path

from .data_ha import DataPlaneHA
from .distributed_anchor import anchor_from_env
from .operation_ledger import PostgresOperationLedger

_MAX_MANIFEST_BYTES = 32 * 1024 * 1024


def _read_manifest(path: Path):
    info = path.stat()
    if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o022 or info.st_size > _MAX_MANIFEST_BYTES:
        raise ValueError("paca_ledger_manifest_permissions_or_size_invalid")
    with path.open("rb") as handle:
        value = handle.read(_MAX_MANIFEST_BYTES + 1)
    if len(value) > _MAX_MANIFEST_BYTES:
        raise ValueError("paca_ledger_manifest_too_large")
    return json.loads(value)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    actions = parser.add_mutually_exclusive_group(required=True)
    actions.add_argument("--snapshot", action="store_true")
    actions.add_argument("--bootstrap-empty", action="store_true")
    actions.add_argument("--import-manifest", type=Path)
    actions.add_argument("--reconcile-committed", nargs=2, metavar=("THREAD_HASH", "CALL_HASH"))
    parser.add_argument("--confirm-offline-reconciled", action="store_true", required=True)
    args = parser.parse_args()
    anchor = anchor_from_env()
    ledger = PostgresOperationLedger(os.environ["LANGGRAPH_LEDGER_DATABASE_URL"], anchor=anchor,
                                     data_ha=DataPlaneHA.for_anchor(anchor))
    try:
        ledger.open()
        if args.snapshot:
            print(json.dumps(ledger.snapshot_for_migration(), sort_keys=True, separators=(",", ":")))
        elif args.bootstrap_empty:
            ledger.initialize_empty()
            print("PACA_LEDGER_EMPTY_BOOTSTRAP_COMPLETE")
        elif args.import_manifest:
            ledger.import_reviewed_manifest(_read_manifest(args.import_manifest))
            print("PACA_LEDGER_REVIEWED_IMPORT_COMPLETE")
        else:
            ledger.reconcile_committed(tuple(args.reconcile_committed))
            print("PACA_LEDGER_RECONCILIATION_COMPLETE")
    finally:
        ledger.close()
        if hasattr(anchor, "close"):
            anchor.close()


if __name__ == "__main__":
    main()
