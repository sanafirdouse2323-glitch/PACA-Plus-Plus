"""Compare a bounded local usage export with a pinned component inventory."""
from __future__ import annotations

import argparse
import hashlib
import json
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

from .inventory import Handle, Inventory, Label, _unique_fields

MAX_BYTES = 1_048_576


class Observation(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    event_id: UUID
    tenant: Handle
    environment: Handle
    source: Handle
    application_id: UUID
    provider: Handle
    model: Handle
    classification: Label


class Export(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    observations: tuple[Observation, ...] = Field(min_length=1, max_length=1000)


def _read(path: Path) -> bytes:
    if path.is_symlink() or not path.is_file():
        raise ValueError("regular file required")
    with path.open("rb") as stream:
        raw = stream.read(MAX_BYTES + 1)
    if not raw or len(raw) > MAX_BYTES:
        raise ValueError("invalid size")
    json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_fields)
    return raw


def reconcile(manifest: Path, usage: Path, expected_sha256: str, tenant: str,
              environment: str, source: str) -> dict:
    raw = _read(manifest)
    if hashlib.sha256(raw).hexdigest() != expected_sha256:
        raise ValueError("unexpected inventory revision")
    inventory = Inventory.model_validate_json(raw)
    if inventory.tenant != tenant or any(e.environment != environment for e in inventory.entries):
        raise ValueError("inventory scope mismatch")
    entries = {e.application_id: e for e in inventory.entries}
    observations = Export.model_validate_json(_read(usage)).observations
    seen = set()
    for row in observations:
        if (row.tenant, row.environment, row.source) != (tenant, environment, source):
            raise ValueError("usage scope mismatch")
        if row.event_id in seen:
            raise ValueError("duplicate observation")
        seen.add(row.event_id)

    now = datetime.now(UTC)
    counts: Counter[str] = Counter()
    findings = []
    for number, row in enumerate(observations, 1):
        entry = entries.get(row.application_id)
        reasons = []
        if entry is None:
            reasons.append("inventory_missing")
        else:
            if entry.expires <= now:
                reasons.append("inventory_review_expired")
            if (entry.provider, entry.model) != (row.provider, row.model):
                reasons.append("provider_binding_mismatch")
            if not entry.classes:
                reasons.append("processing_disabled")
            elif row.classification not in entry.classes:
                reasons.append("resource_classification_denied")
        if reasons:
            counts.update(reasons)
            findings.append({"row": number, "reasons": reasons})
    return {
        "event": "PACA_USAGE_RECONCILIATION_V1",
        "status": "review" if findings else "matched",
        "observations": len(observations),
        "matched": len(observations) - len(findings),
        "reason_counts": dict(counts),
        "findings": findings,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--manifest", required=True, type=Path)
    parser.add_argument("--usage", required=True, type=Path)
    for name in ("expected-sha256", "tenant", "environment", "source"):
        parser.add_argument("--" + name, required=True)
    try:
        report = reconcile(**vars(parser.parse_args()))
    except (OSError, ValueError, RecursionError):
        # Validation errors may include private data. Never echo them to a log.
        print('{"event":"PACA_USAGE_RECONCILIATION_V1","status":"invalid_input"}')
        return 2
    print(json.dumps(report, sort_keys=True))
    return 1 if report["findings"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
