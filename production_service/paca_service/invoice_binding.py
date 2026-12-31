"""Optional integrity checks for the single-application synthetic invoice demo."""
import base64
import json
import os
import re
from datetime import UTC, datetime
from functools import lru_cache
from hashlib import sha256

from .inventory import InventoryBundle, configured_inventory
from .security import canonical_digest

MODEL = "e0a63986739f6df6a977bf481f3a58554f96599564fae35e7b1abb7cd87d11c7"
POLICY = "d56acfe34cc7985439f1e72a3725c1aaae6679b19e8a5d36481a1f5dd3e9577d"

INFERENCE_POLICY = "2849c028c6d2a40b4def4638279d062948fe2565472a3cdf75d476a59fabd0da"


@lru_cache(maxsize=1)
def invoice_binding():
    encoded = os.getenv("PACA_INVOICE_MODEL_B64")
    policy = os.getenv("PACA_INVOICE_POLICY_SHA256")
    if encoded is None and policy is None:
        return None
    inventory = configured_inventory()
    error = "invalid invoice deployment binding"
    if (not encoded or len(encoded) > 4096 or policy not in (POLICY, INFERENCE_POLICY) or inventory is None
            or isinstance(inventory, InventoryBundle)
            or not inventory._signed or len(inventory.entries) != 1):
        raise RuntimeError(error)
    entry = inventory.entries[0]
    if policy == INFERENCE_POLICY and (
        entry.daily_execution_limit is None or entry.classes != ("internal",)
        or len(entry.components) != 2
        or [c.ref for c in entry.components if c.kind == "dataset"] != ["invoice-features-v1"]
    ):
        raise RuntimeError(error)
    try:
        raw = base64.b64decode(encoded, validate=True)
    except ValueError:
        raise RuntimeError(error) from None
    models = [c for c in entry.components if c.kind == "model"]
    if ((entry.provider, entry.model, entry.environment) != ("synthetic", "invoice-fixture-v1", "demo")
            or entry.expires <= datetime.now(UTC) or len(models) != 1
            or models[0].ref != entry.model or models[0].sha256 != MODEL
            or sha256(raw).hexdigest() != MODEL):
        raise RuntimeError(error)
    return inventory.tenant, str(entry.application_id)


def matches_invoice_policy(tenant, application_id, policy):
    binding = invoice_binding()
    if binding is None:
        return True
    expected = os.getenv("PACA_INVOICE_POLICY_SHA256")
    return (expected in (POLICY, INFERENCE_POLICY)
            and binding == (tenant, str(application_id)) and isinstance(policy, dict)
            and policy.get("definition_digest") == expected
            and canonical_digest(policy.get("definition")) == expected)


def validate_feature_text(text):
    if not re.fullmatch(r"\[[01],[01],[01]\]", text):
        raise ValueError("invalid synthetic feature vector")


def classify_invoice(tenant, application_id, policy, document):
    """Score only an authorized, verified synthetic feature document in memory."""
    if (invoice_binding() != (tenant, str(application_id))
            or not matches_invoice_policy(tenant, application_id, policy)
            or policy["definition_digest"] != INFERENCE_POLICY
            or document["ref"] != "invoice-features-v1"
            or document["classification"] != "internal"):
        raise PermissionError
    raw = base64.b64decode(os.environ["PACA_INVOICE_MODEL_B64"], validate=True)
    if sha256(raw).hexdigest() != MODEL:
        raise PermissionError
    validate_feature_text(document["text"])
    features = json.loads(document["text"])
    distances = {}
    for label, group in json.loads(raw)["groups"].items():
        n = group["count"]
        distances[label] = sum((x * n - s) ** 2 for x, s in
                               zip(features, group["sums"], strict=True)) / (n * n)
    return {"kind": "synthetic_invoice_classification",
            "label": "routine" if distances["routine"] < distances["review"] else "review"}
