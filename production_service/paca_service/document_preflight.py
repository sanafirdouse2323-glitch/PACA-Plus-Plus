"""Read-only publisher bundle check. Never emit document or credential data."""
import os
from datetime import UTC, datetime, timedelta
from pathlib import Path

from .retrieval import validate_document_root


def main() -> int:
    try:
        count = validate_document_root(
            Path(os.environ["PACA_SIGNED_DOCUMENT_ROOT"]), os.getenv("PACA_FILE_ROOT"),
            release_deadline=datetime.now(UTC) + timedelta(days=1),
        )
    except (KeyError, OSError, RuntimeError, ValueError):
        print("Document bundle preflight failed")
        return 1
    print(f"Document bundle preflight passed for {count} documents")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
