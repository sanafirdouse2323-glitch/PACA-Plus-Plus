"""Offline contract between the reproducible synthetic fixture and release code."""
import base64
import itertools
import json
from pathlib import Path

import pytest

from paca_service import invoice_binding as binding
from paca_service.security import canonical_digest


def test_feature_format_is_closed():
    for invalid in ("[]", "[0,1]", "[1,0,2]", "[true,1,1]", "[1,0,1]\n", "invoice text", "[1, 0,1]"):
        with pytest.raises(ValueError):
            binding.validate_feature_text(invalid)


def test_pinned_model_all_vectors_and_revocation(monkeypatch):
    fixture = Path(__file__).resolve().parents[1] / "scripts" / "invoice-fixture-v1.json"
    monkeypatch.setenv("PACA_INVOICE_MODEL_B64", base64.b64encode(fixture.read_bytes()).decode())
    monkeypatch.setenv("PACA_INVOICE_POLICY_SHA256", binding.INFERENCE_POLICY)
    monkeypatch.setattr(binding, "invoice_binding", lambda: ("tenant", "app"))
    definition = {
        "schema_version": 1, "allowed_actions": ["invoice.classify"],
        "data_protection": [
            {"detector": name, "input_action": "block", "output_action": "block"}
            for name in ("email", "phone", "payment_card", "credential", "pan",
                         "iban", "ssn", "cloud_key", "private_key")
        ],
    }
    policy = {"definition": definition, "definition_digest": canonical_digest(definition)}
    document = {"classification": "internal", "ref": "invoice-features-v1"}
    for vector in itertools.product((0, 1), repeat=3):
        document["text"] = json.dumps(vector, separators=(",", ":"))
        result = binding.classify_invoice("tenant", "app", policy, document)
        assert result == {"kind": "synthetic_invoice_classification",
                          "label": "review" if any(vector[:2]) else "routine"}
    for tenant, app in (("other", "app"), ("tenant", "other")):
        with pytest.raises(PermissionError):
            binding.classify_invoice(tenant, app, policy, document)
    with pytest.raises(PermissionError):
        binding.classify_invoice("tenant", "app", policy, dict(document, classification="public"))
    definition["allowed_actions"] = ["document.read"]
    with pytest.raises(PermissionError):
        binding.classify_invoice("tenant", "app", policy, document)
