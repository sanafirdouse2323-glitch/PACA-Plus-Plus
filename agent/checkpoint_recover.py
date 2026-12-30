"""Offline completion of a pre-recorded, independently verified committed state."""
from __future__ import annotations

import argparse
import os
import re

from .checkpoint_crypto import PACACheckpointSerializer
from .distributed_anchor import anchor_from_env
from .data_ha import DataPlaneHA
from .secure_checkpoint import SecurePostgresSaver


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--scope", required=True)
    parser.add_argument("--confirm-writers-stopped-and-effects-reconciled",
                        action="store_true", required=True)
    args = parser.parse_args()
    if not re.fullmatch(r"paca-(?:lg|store)-[0-9a-f]{64}", args.scope):
        raise ValueError("checkpoint_recovery_scope_invalid")
    serializer = PACACheckpointSerializer.from_file(os.environ["PACA_CHECKPOINT_KEYRING_FILE"])
    anchor = anchor_from_env()
    saver = SecurePostgresSaver(os.environ["LANGGRAPH_DATABASE_URL"], anchor, serializer,
                                data_ha=DataPlaneHA.for_anchor(anchor))
    saver.reconcile_committed(args.scope)
    print("Finalized previously recorded matching committed state.")


if __name__ == "__main__":
    main()
