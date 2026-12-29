"""Offline invoice evidence and scope review. Never supply tokens or client secrets."""
import argparse
import json
import math
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REQUIRED = {"document:read", "invoice:classify"}
CHECKS = {
    "cross_tenant_permit_denied", "cross_tenant_receipt_denied",
    "suspension_enforced", "replay_denied", "budget_enforced",
}


def scope_review(registered, granted, stage):
    registered, granted = set(registered), set(granted)
    if stage not in ("pending", "dedicated"):
        raise ValueError("Unknown review stage")
    return {
        "missing_registration": len(REQUIRED - registered),
        "unregistered_grants": len(granted - registered),
        "premature_classification": int(stage == "pending" and "invoice:classify" in granted),
        "missing_dedicated_scopes": len(REQUIRED - granted) if stage == "dedicated" else 0,
        "extra_dedicated_scopes": len(granted - REQUIRED) if stage == "dedicated" else 0,
    }


def validate(report, commit):
    revision = json.loads((ROOT / "opa/data.json").read_text())["paca"]["meta"]["revision"]
    fields = {"kind", "commit", "policy_revision", "verified_executions", "latency_ms"}
    if (not isinstance(report, dict) or set(report) != fields | CHECKS
            or not re.fullmatch("[0-9a-f]{40}", commit) or report["commit"] != commit
            or report["policy_revision"] != revision
            or report["kind"] != "isolated_keycloak_postgres_opa_invoice"
            or type(report["verified_executions"]) is not int
            or report["verified_executions"] != 20
            or not all(report[key] is True for key in CHECKS)):
        raise ValueError("Incomplete or mismatched invoice evidence")
    latency = report["latency_ms"]
    if (not isinstance(latency, dict) or set(latency) != {"p50", "p95", "max"}
            or not all(type(v) in (float, int) and math.isfinite(v) for v in latency.values())
            or not 0 < latency["p50"] <= latency["p95"] <= latency["max"]):
        raise ValueError("Invalid measured latency")


def unique(pairs):
    if len(dict(pairs)) != len(pairs):
        raise ValueError("Duplicate field")
    return dict(pairs)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_subparsers(dest="mode", required=True)
    evidence = modes.add_parser("evidence")
    evidence.add_argument("path", type=Path)
    evidence.add_argument("--commit", required=True)
    scopes = modes.add_parser("scopes")
    scopes.add_argument("--registered", nargs="+", required=True)
    scopes.add_argument("--granted", nargs="*", required=True)
    scopes.add_argument("--stage", choices=["pending", "dedicated"], required=True)
    args = parser.parse_args()
    if args.mode == "scopes":
        result = scope_review(args.registered, args.granted, args.stage)
        print(json.dumps(result, sort_keys=True))
        return int(any(result.values()))
    try:
        with args.path.open("rb") as source:
            data = source.read(4097)
        if len(data) > 4096:
            raise ValueError("Unexpected size")
        validate(json.loads(data, object_pairs_hook=unique), args.commit)
    except (OSError, ValueError, RecursionError, OverflowError):
        raise SystemExit("Invoice evidence missing or invalid") from None
    print("Isolated invoice evidence validated")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
