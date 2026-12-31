import json
from uuid import uuid4

import pytest

from paca_service.assurance import registry_review
from paca_service.inventory import configured_inventory, restriction


@pytest.fixture(autouse=True)
def clear_inventory():
    configured_inventory.cache_clear()
    yield
    configured_inventory.cache_clear()


def test_inventory_boundary(monkeypatch):
    app = {"application_id": str(uuid4()), "provider": "example", "model": "model1", "environment": "test"}
    node = {"ref": "data", "kind": "dataset", "source": "internal", "version": "v1", "sha256": "a" * 64}
    model = {**node, "kind": "model", "ref": "model1", "depends_on": ["data"]}
    entry = {**app, "expires": "2099-01-01T00:00:00Z", "classes": ["internal"], "components": [node, model]}

    def install():
        configured_inventory.cache_clear()
        monkeypatch.setenv("PACA_COMPONENT_INVENTORY", json.dumps({"tenant": "alpha", "entries": [entry]}))

    install()
    attrs = {"classification": "internal"}
    assert restriction("alpha", app, attrs) is None
    assert restriction("alpha", app, {}) == "resource_classification_denied"
    assert restriction("alpha", app, {"classification": "regulated"}) == "resource_classification_denied"
    assert restriction("alpha", dict(app, provider="other"), attrs) == "provider_binding_mismatch"
    assert restriction("alpha", dict(app, application_id=str(uuid4())), attrs) == "inventory_missing"
    snapshot = {"summary": {}, "items": {"applications": [app]}}
    assert registry_review(snapshot, "beta")["components"][0]["dependencies"] == []
    assert registry_review(snapshot, "alpha")["components"][0]["dependencies"][1]["depends_on"] == ["data"]
    entry["expires"] = "2000-01-01T00:00:00Z"
    install()
    assert restriction("alpha", app, attrs) == "inventory_review_expired"
    entry["components"] = [model, node]
    install()
    with pytest.raises(RuntimeError, match="invalid component inventory"):
        configured_inventory()


def test_pending_entry_and_overdue_review(monkeypatch):
    app = {"application_id": str(uuid4()), "provider": "demo", "model": "sample", "environment": "test"}
    risk = {"application_id": app["application_id"], "risk_id": "r", "review_due_at": "2001-01-01T00:00:00Z"}
    entry = {**app, "expires": "2099-01-01T00:00:00Z", "classes": [], "components": []}
    monkeypatch.setenv("PACA_COMPONENT_INVENTORY", json.dumps({"tenant": "demo", "entries": [entry]}))
    assert restriction("demo", app, {"classification": "public"}) == "resource_classification_denied"
    snapshot = {"summary": {}, "items": {"applications": [app], "risks": [risk]}}
    flags = registry_review(snapshot, "demo")["components"][0]["review_flags"]
    assert {"risk_reassessment_due", "processing_disabled", "no_components_declared"} <= set(flags)


@pytest.mark.parametrize("raw", [
    '{"tenant":"alpha","tenant":"beta","entries":[]}',
    '{"entries":[{"classes":[],"classes":["public"]}]}',
])
def test_duplicate_json_fields_rejected(raw):
    from paca_service.inventory import _unique_fields

    with pytest.raises(ValueError, match="duplicate inventory field"):
        json.loads(raw, object_pairs_hook=_unique_fields)


def test_declaration_and_reassessment(monkeypatch):
    app = {"application_id": str(uuid4()), "provider": "p", "model": "m", "environment": "test"}
    node = {"ref": "m", "kind": "model", "source": "s", "version": "v", "sha256": "a" * 64}
    entry = {**app, "expires": "2099-01-01T00:00:00Z", "classes": ["public"], "components": [node]}
    risk = {"application_id": app["application_id"], "risk_id": "r", "status": "accepted",
            "review_due_at": "2001-01-01T00:00:00Z"}
    snapshot = {"summary": {}, "items": {"applications": [app], "risks": [risk]}}

    def review():
        configured_inventory.cache_clear()
        monkeypatch.setenv("PACA_COMPONENT_INVENTORY", json.dumps({"tenant": "a", "entries": [entry]}))
        return registry_review(snapshot, "a")["components"][0]

    before = review()
    assert "risk_reassessment_due" in before["review_flags"]
    risk["status"] = "closed"
    node["sha256"] = "b" * 64
    after = review()
    assert "risk_reassessment_due" not in after["review_flags"]
    assert before["declaration_sha256"] != after["declaration_sha256"]
    assert before["registry_sha256"] == after["registry_sha256"]
    assert registry_review(snapshot, "other")["components"][0]["declaration_sha256"] is None
    entry["classes"] = ["public", "public"]
    with pytest.raises(RuntimeError, match="invalid component inventory"):
        review()
    entry["classes"] = ["public"]
    entry["components"].append({**node, "ref": "tool", "kind": "tool", "depends_on": ["m", "m"]})
    with pytest.raises(RuntimeError, match="invalid component inventory"):
        review()


def test_csv_declaration_matches_review_and_export_receipt():
    import csv
    import io

    from paca_service.app import _governance_csv

    component = {
        "registry_record": {"application_id": "app1"},
        "registry_sha256": "a" * 64, "declaration_sha256": "b" * 64,
        "review_flags": ["not_approved"], "dependencies": [],
    }
    snapshot = {
        "generated_at": "2026-12-17T00:00:00Z", "summary": {},
        "export_authorization": {"request_id": "req", "policy_revision": "rev"},
        "items": {k: [] for k in ("applications", "risks", "alerts", "incidents", "events")},
        "registry_review": {"components": [component]},
    }
    rows = list(csv.DictReader(io.StringIO(_governance_csv(snapshot))))
    declaration, = [r for r in rows if r["record_type"] == "declaration"]
    assert declaration["application_id"] == "app1"
    assert declaration["reason_or_action"] == component["declaration_sha256"]
    assert declaration["export_request_id"] == "req"
    assert declaration["export_policy_revision"] == "rev"
    component["declaration_sha256"] = None
    assert "declaration_sha256" not in _governance_csv(snapshot)

def test_signed_inventory_bundle_is_tenant_specific_and_fails_closed(monkeypatch):
    import base64

    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    app_a = {"application_id": str(uuid4()), "provider": "p", "model": "m", "environment": "test"}
    app_b = {**app_a, "application_id": str(uuid4())}
    model = {"ref": "m", "kind": "model", "source": "s", "version": "1", "sha256": "a" * 64}
    def entry(app):
        return {**app, "expires": "2099-01-01T00:00:00Z", "classes": ["public"],
                "components": [model], "daily_execution_limit": 2}
    bundle = {"inventories": [
        {"tenant": "alpha", "entries": [entry(app_a)]},
        {"tenant": "beta", "entries": [entry(app_b)]},
    ]}
    key = Ed25519PrivateKey.generate()
    def set_bundle(signed):
        configured_inventory.cache_clear()
        raw = json.dumps(bundle)
        monkeypatch.setenv("PACA_COMPONENT_INVENTORY", raw)
        if signed:
            monkeypatch.setenv("PACA_INVENTORY_PUBLIC_KEY_B64",
                               base64.b64encode(key.public_key().public_bytes_raw()).decode())
            monkeypatch.setenv("PACA_INVENTORY_SIGNATURE_B64",
                               base64.b64encode(key.sign(b"PACA++/inventory/v1\0" + raw.encode())).decode())
    set_bundle(False)
    with pytest.raises(RuntimeError):
        configured_inventory()
    set_bundle(True)
    attrs = {"classification": "public"}
    assert restriction("alpha", app_a, attrs) is None
    assert restriction("beta", app_b, attrs) is None
    assert restriction("alpha", app_b, attrs) == "inventory_missing"
    assert restriction("unknown", app_a, attrs) == "inventory_missing"
    bundle["inventories"][1]["tenant"] = "alpha"
    set_bundle(True)
    with pytest.raises(RuntimeError):
        configured_inventory()
