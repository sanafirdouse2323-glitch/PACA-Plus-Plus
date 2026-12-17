"""Bounded registry inventory and governance review. No policy decision is made here."""
from __future__ import annotations

import hashlib
import json
from typing import Any


def registry_review(snapshot: dict[str, Any]) -> dict[str, Any]:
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
        if not evidence or any(e.get("verification_status") != "accepted" for e in evidence):
            flags.append("evidence_review_required")
        components.append({
            "registry_record": record, "registry_sha256": hashlib.sha256(encoded).hexdigest(),
            "risk_ids": sorted(risk_ids), "mitigation_ids": sorted(t for _, t in pairs),
            "evidence_ids": sorted(str(e["evidence_id"]) for e in evidence),
            "review_flags": flags,
        })
    return {"schema": "paca.registry-review.v1", "all_governance_rows_visible": complete,
            "components": components}
