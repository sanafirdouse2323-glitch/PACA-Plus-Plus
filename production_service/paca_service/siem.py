"""Offline, tenant-scoped projection of canonical audit events to JSON Lines."""
from __future__ import annotations

import argparse
import io
import json
import sys
from datetime import UTC, datetime
from typing import Any, BinaryIO, TextIO

MAX_LINE = 1_048_576
# Match the maximum canonical exporter batch size; bound total parsing work.
MAX_BATCH_RECORDS = 10_000
MAX_BATCH_BYTES = 64 * 1024 * 1024
KNOWN = frozenset({
    "ai_application_registered", "ai_application_status_changed",
    "authorization_denied", "workload_authorization_denied", "permit_issued",
    "permit_revoked", "execution_rejected", "execution_started", "execution_succeeded",
    "execution_failed", "execution_unknown", "governance_export_denied",
    "governance_export_authorized", "security_alert_ai_triaged",
    "enterprise_policy_activated", "enterprise_policy_deactivated",
    "data_protection_evaluated", "workload_execution_status_denied",
})


def _unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    fields: dict[str, Any] = {}
    for key, value in pairs:
        if key in fields:
            raise ValueError("duplicate_field")
        fields[key] = value
    return fields


def _reject_constant(_value: str) -> None:
    raise ValueError("invalid_constant")


def project(event: dict[str, Any], tenant: str) -> dict[str, Any]:
    """Only forward schema-defined fields. The consumer binds the destination tenant."""
    if not isinstance(event, dict) or type(event.get("schema_version")) is not int or event["schema_version"] != 1:
        raise ValueError("invalid_schema")
    if not isinstance(tenant, str) or not tenant.strip() or tenant != event.get("tenant_id"):
        raise ValueError("tenant_mismatch")
    ident = event.get("event_id")
    if type(ident) is not int or not 0 < ident < 2**63:
        raise ValueError("invalid_event_id")
    raw_time = event.get("occurred_at")
    if not isinstance(raw_time, str) or len(raw_time) > 40:
        raise ValueError("invalid_time")
    timestamp = datetime.fromisoformat(raw_time)
    if timestamp.tzinfo is None:
        raise ValueError("missing_timezone")
    kind = event.get("event_type")
    if not isinstance(kind, str) or not kind:
        raise ValueError("invalid_event_type")
    return {
        "@timestamp": timestamp.astimezone(UTC).isoformat(),
        "event": {"id": str(ident), "dataset": "paca.audit",
                  "action": kind if kind in KNOWN else "unclassified"},
    }


def convert(source: BinaryIO, sink: TextIO, tenant: str) -> int:
    """Validate a bounded batch before publishing any sanitized projection.

    Malformed or mixed-tenant input cannot publish an otherwise valid prefix.
    Sink I/O errors still require the caller to discard the destination batch.
    """
    count = 0
    total = 0
    with io.StringIO() as staged:
        while raw := source.readline(MAX_LINE + 1):
            if len(raw) > MAX_LINE:
                raise ValueError("oversized_record")
            total += len(raw)
            if count >= MAX_BATCH_RECORDS or total > MAX_BATCH_BYTES:
                raise ValueError("oversized_batch")
            event = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique,
                               parse_constant=_reject_constant)
            # Stage only the bounded, sanitized projection, never raw evidence.
            print(json.dumps(project(event, tenant), separators=(",", ":")), file=staged)
            count += 1
        if not count:
            raise ValueError("empty_feed")
        payload = staged.getvalue()
        if sink.write(payload) != len(payload):
            raise OSError("incomplete_output")
        sink.flush()
    return count


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tenant", required=True)
    args = parser.parse_args()
    try:
        convert(sys.stdin.buffer, sys.stdout, args.tenant)
    except (ValueError, OverflowError, RecursionError, OSError):
        print("PACA audit feed rejected. Discard partial output.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
