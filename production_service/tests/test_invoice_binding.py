import base64
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace as Record
from uuid import uuid4

import pytest

from paca_service import invoice_binding as binding


def test_signed_model_and_policy_pins(monkeypatch):
    raw = (Path(__file__).resolve().parents[1] / "scripts" / "invoice-fixture-v1.json").read_bytes()
    name = "invoice-fixture-v1"
    entry = Record(application_id=uuid4(), model=name, environment="demo", provider="synthetic",
                   expires=datetime(2099, 1, 1, tzinfo=UTC),
                   components=[Record(kind="model", ref=name, sha256=binding.MODEL)])
    inventory = Record(tenant="demo", entries=[entry], _signed=True)
    monkeypatch.setattr(binding, "configured_inventory", lambda: inventory)
    monkeypatch.setenv("PACA_INVOICE_POLICY_SHA256", binding.POLICY)
    monkeypatch.setenv("PACA_INVOICE_MODEL_B64", base64.b64encode(raw).decode())
    definition = {
        "schema_version": 1, "allowed_actions": ["document.read"],
        "data_protection": [
            {"detector": d, "input_action": "block", "output_action": "block"}
            for d in ["email", "phone", "payment_card", "credential", "pan",
                      "iban", "ssn", "cloud_key", "private_key"]
        ],
    }
    policy = {"definition": definition, "definition_digest": binding.POLICY}
    binding.invoice_binding.cache_clear()
    try:
        assert binding.matches_invoice_policy("demo", entry.application_id, policy)
        assert not binding.matches_invoice_policy("other", entry.application_id, policy)
        assert not binding.matches_invoice_policy("demo", uuid4(), policy)
        definition["allowed_actions"].append("document.write")
        assert not binding.matches_invoice_policy("demo", entry.application_id, policy)
        binding.invoice_binding.cache_clear()
        inventory._signed = False
        with pytest.raises(RuntimeError):
            binding.invoice_binding()
        inventory._signed = True
        monkeypatch.setenv("PACA_INVOICE_MODEL_B64", base64.b64encode(raw + b" ").decode())
        with pytest.raises(RuntimeError):
            binding.invoice_binding()
    finally:
        binding.invoice_binding.cache_clear()
