"""Reproducible toy classifier. No payment or access decisions."""
import hashlib
import json
from pathlib import Path

NAME = "invoice-fixture-v1"
FEATURES = ["duplicate_reference", "total_mismatch", "unknown_supplier"]
# Hand-authored binary indicators and review labels. No real invoices.
ROWS = [
    ([0, 0, 0], "routine"), ([0, 0, 1], "routine"),
    ([1, 0, 0], "review"), ([0, 1, 0], "review"),
    ([1, 1, 0], "review"), ([1, 1, 1], "review"),
]


def encode(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode()


def build():
    # Store integer sums and counts to avoid floating-point serialization.
    groups = {}
    for label in ("routine", "review"):
        rows = [row for row, target in ROWS if target == label]
        groups[label] = {"count": len(rows), "sums": list(map(sum, zip(*rows, strict=True)))}
    return encode({"name": NAME, "algorithm": "nearest-centroid-v1",
                   "features": FEATURES, "groups": groups, "tie": "review",
                   "training_sha256": hashlib.sha256(encode(ROWS)).hexdigest()})


def predict(raw, features):
    if raw != build():
        raise ValueError("unrecognized fixture")
    if (not isinstance(features, list) or len(features) != len(FEATURES)
            or any(type(x) is not int or x not in (0, 1) for x in features)):
        raise ValueError("expected three binary indicators")
    distances = {}
    for label, group in json.loads(raw)["groups"].items():
        n = group["count"]
        distances[label] = sum((x * n - s) ** 2 for x, s in
                               zip(features, group["sums"], strict=True)) / (n * n)
    return "routine" if distances["routine"] < distances["review"] else "review"


if __name__ == "__main__":
    Path(NAME + ".json").write_bytes(build())
