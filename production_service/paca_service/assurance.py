"""Bounded registry inventory and governance review. No policy decision is made here."""
from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from typing import Any

from .inventory import declaration


def registry_review(snapshot: dict[str, Any], tenant: str = "") -> dict[str, Any]:
    items = snapshot.get("items", {})
    sections = ("applications", "risks", "mitigations", "mitigation_evidence")
    complete = all(
        isinstance(items.get(key), list)
        and type(snapshot["summary"].get(key, {}).get("total")) is int
        and len(items[key]) == snapshot["summary"][key]["total"]
        for key in sections
    )
    components = []
    for app in items.get("applications", []):
        aid = str(app["application_id"])
        risks = [r for r in items.get("risks", []) if str(r.get("application_id")) == aid]
        risk_ids = {str(r["risk_id"]) for r in risks}
        tasks = [t for t in items.get("mitigations", []) if str(t.get("risk_id")) in risk_ids]
        pairs = {(str(t["risk_id"]), str(t["mitigation_id"])) for t in tasks}
        evidence = [e for e in items.get("mitigation_evidence", [])
                    if (str(e.get("risk_id")), str(e.get("mitigation_id"))) in pairs]
        record = {
            "application_id": aid, "provider": app.get("provider"), "model": app.get("model"),
            "environment": app.get("environment"), "source": app.get("provenance_source"),
            "scope_count": app.get("scope_count"), "scope_class": app.get("scope_class"),
            "status": app.get("status"), "updated_at": str(app.get("updated_at", "")),
        }
        encoded = json.dumps(record, sort_keys=True, separators=(",", ":")).encode("utf-8")
        flags = ["model_lineage_unverified", "data_classification_unverified"]
        entry = declaration(tenant, app)
        declaration_sha256 = None
        if entry is None:
            flags.append("component_inventory_missing")
        else:
            # Bind the declaration to its tenant without changing the registry digest.
            payload = {"schema": "paca.declaration.v1", "tenant": tenant,
                       "entry": entry.model_dump(mode="json")}
            declaration_sha256 = hashlib.sha256(
                json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
            ).hexdigest()
            if not entry.components:
                flags.append("no_components_declared")
            if not entry.classes:
                flags.append("processing_disabled")
            if entry.expires <= datetime.now(UTC):
                flags.append("inventory_review_expired")
            if any(app.get(k) != getattr(entry, k) for k in ("provider", "model", "environment")):
                flags.append("provider_binding_mismatch")
        for risk in risks:
            if risk.get("status") == "closed":
                continue
            try:
                due = datetime.fromisoformat(str(risk.get("review_due_at")))
                if due <= datetime.now(UTC):
                    flags.append("risk_reassessment_due")
            except (TypeError, ValueError):
                flags.append("review_date_missing")
        if not complete:
            flags.append("limited_snapshot")
        if app.get("status") != "approved":
            flags.append("not_approved")
        if not risks:
            flags.append("no_visible_risk_assessment")
        if any(r.get("status") not in ("closed", "accepted") for r in risks):
            flags.append("risk_treatment_open")
        if any(t.get("status") not in ("completed", "cancelled") for t in tasks):
            flags.append("task_open")
        required_pairs = {
            (str(t["risk_id"]), str(t["mitigation_id"]))
            for t in tasks if t.get("status") != "cancelled"
        }
        accepted_pairs = {
            (str(e["risk_id"]), str(e["mitigation_id"]))
            for e in evidence if e.get("verification_status") == "accepted"
        }
        if (
            not evidence
            or not required_pairs.issubset(accepted_pairs)
            or any(e.get("verification_status") != "accepted" for e in evidence)
        ):
            flags.append("evidence_review_required")
        components.append({
            "registry_record": record, "registry_sha256": hashlib.sha256(encoded).hexdigest(),
            "risk_ids": sorted(risk_ids), "mitigation_ids": sorted(t for _, t in pairs),
            "evidence_ids": sorted(str(e["evidence_id"]) for e in evidence),
            "dependencies": [node.model_dump(mode="json") for node in entry.components] if entry else [],
            "inventory_expires": entry.expires.isoformat() if entry else None,
            "permitted_classes": list(entry.classes) if entry else None,
            "declaration_sha256": declaration_sha256,
            "review_flags": list(dict.fromkeys(flags)),
        })
    return {"schema": "paca.registry-review.v1", "all_governance_rows_visible": complete,
            "components": components}
