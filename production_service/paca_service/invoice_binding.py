"""Optional integrity checks for the single-application synthetic invoice demo."""
import base64
import os
from datetime import UTC, datetime
from functools import lru_cache
from hashlib import sha256

from .inventory import configured_inventory
from .security import canonical_digest

MODEL = "e0a63986739f6df6a977bf481f3a58554f96599564fae35e7b1abb7cd87d11c7"
POLICY = "d56acfe34cc7985439f1e72a3725c1aaae6679b19e8a5d36481a1f5dd3e9577d"


@lru_cache(maxsize=1)
def invoice_binding():
    encoded = os.getenv("PACA_INVOICE_MODEL_B64")
    policy = os.getenv("PACA_INVOICE_POLICY_SHA256")
    if encoded is None and policy is None:
        return None
    inventory = configured_inventory()
    error = "invalid invoice deployment binding"
    if (not encoded or len(encoded) > 4096 or policy != POLICY or inventory is None
            or not inventory._signed or len(inventory.entries) != 1):
        raise RuntimeError(error)
    entry = inventory.entries[0]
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
    return (binding == (tenant, str(application_id)) and isinstance(policy, dict)
            and policy.get("definition_digest") == POLICY
            and canonical_digest(policy.get("definition")) == POLICY)
