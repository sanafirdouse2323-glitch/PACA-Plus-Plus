"""Pure serialization helpers for enterprise governance API responses and exports."""
from __future__ import annotations

import csv
import io
from datetime import datetime
from typing import Any

from .assurance import registry_review


def _security_incident_payload(row: dict[str, Any]) -> dict[str, Any]:
    payload = dict(row)
    for field in ("incident_id", "application_id", "alert_id"):
        if payload.get(field) is not None:
            payload[field] = str(payload[field])
    for field in ("created_at", "updated_at"):
        if payload.get(field) is not None:
            payload[field] = payload[field].isoformat()
    return payload


def _security_incident_history_payload(row: dict[str, Any]) -> dict[str, Any]:
    payload = dict(row)
    if "incident_id" in payload:
        payload["incident_id"] = str(payload["incident_id"])
    if payload.get("occurred_at") is not None:
        payload["occurred_at"] = payload["occurred_at"].isoformat()
    return payload


def _audit_event_payload(row: dict[str, Any]) -> dict[str, Any]:
    payload = dict(row)
    for field in ("permit_id", "execution_id"):
        if payload.get(field) is not None:
            payload[field] = str(payload[field])
    if payload.get("occurred_at") is not None:
        payload["occurred_at"] = payload["occurred_at"].isoformat()
    return payload


def _security_alert_payload(row: dict[str, Any]) -> dict[str, Any]:
    payload = dict(row)
    if "alert_id" in payload:
        payload["alert_id"] = str(payload["alert_id"])
    payload["evidence_event_ids"] = list(payload.get("evidence_event_ids") or [])
    for field in ("first_seen_at", "last_seen_at", "created_at", "updated_at"):
        if payload.get(field) is not None:
            payload[field] = payload[field].isoformat()
    return payload


def _security_alert_history_payload(row: dict[str, Any]) -> dict[str, Any]:
    payload = dict(row)
    if "alert_id" in payload:
        payload["alert_id"] = str(payload["alert_id"])
    if payload.get("occurred_at") is not None:
        payload["occurred_at"] = payload["occurred_at"].isoformat()
    return payload


def _risk_payload(row: dict[str, Any]) -> dict[str, Any]:
    payload = dict(row)
    for field in ("risk_id", "application_id"):
        if field in payload:
            payload[field] = str(payload[field])
    for field in ("review_due_at", "created_at", "updated_at"):
        if payload.get(field) is not None:
            payload[field] = payload[field].isoformat()
    payload["inherent_score"] = int(payload["likelihood"]) * int(payload["impact"])
    payload["inherent_severity"] = _risk_severity(payload["inherent_score"])
    payload["residual_score"] = (
        int(payload["residual_likelihood"]) * int(payload["residual_impact"])
        if payload.get("residual_likelihood") is not None else None
    )
    payload["residual_severity"] = (
        _risk_severity(payload["residual_score"])
        if payload["residual_score"] is not None else None
    )
    return payload


def _risk_severity(score: int) -> str:
    if score >= 20:
        return "critical"
    if score >= 12:
        return "high"
    if score >= 6:
        return "medium"
    return "low"


def _risk_history_payload(row: dict[str, Any]) -> dict[str, Any]:
    payload = dict(row)
    if "risk_id" in payload:
        payload["risk_id"] = str(payload["risk_id"])
    if payload.get("occurred_at") is not None:
        payload["occurred_at"] = payload["occurred_at"].isoformat()
    return payload


def _risk_mitigation_payload(row: dict[str, Any]) -> dict[str, Any]:
    payload = dict(row)
    for field in ("risk_id", "mitigation_id"):
        if field in payload:
            payload[field] = str(payload[field])
    for field in ("due_at", "created_at", "updated_at"):
        if payload.get(field) is not None:
            payload[field] = payload[field].isoformat()
    return payload


def _risk_mitigation_history_payload(row: dict[str, Any]) -> dict[str, Any]:
    payload = dict(row)
    for field in ("risk_id", "mitigation_id"):
        if field in payload:
            payload[field] = str(payload[field])
    if payload.get("occurred_at") is not None:
        payload["occurred_at"] = payload["occurred_at"].isoformat()
    return payload


def _risk_mitigation_evidence_payload(row: dict[str, Any]) -> dict[str, Any]:
    payload = dict(row)
    for field in ("risk_id", "mitigation_id", "evidence_id"):
        if field in payload:
            payload[field] = str(payload[field])
    for field in ("created_at", "verified_at"):
        if payload.get(field) is not None:
            payload[field] = payload[field].isoformat()
    return payload


def _risk_mitigation_evidence_history_payload(row: dict[str, Any]) -> dict[str, Any]:
    payload = dict(row)
    for field in ("risk_id", "mitigation_id", "evidence_id"):
        if field in payload:
            payload[field] = str(payload[field])
    if payload.get("occurred_at") is not None:
        payload["occurred_at"] = payload["occurred_at"].isoformat()
    return payload


def _application_payload(row: dict[str, Any]) -> dict[str, Any]:
    return {
        **row,
        "application_id": str(row["application_id"]),
        "created_at": row["created_at"].isoformat(),
        "updated_at": row["updated_at"].isoformat(),
    }


def _review_payload(row: dict[str, Any]) -> dict[str, Any]:
    return {
        **row,
        "application_id": str(row["application_id"]),
        "occurred_at": row["occurred_at"].isoformat(),
    }


def _csv_safe_cell(value: Any) -> Any:
    if value is None:
        return ""
    if isinstance(value, datetime):
        return value.isoformat()
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return value
    text = str(value)
    if text.lstrip(" \t\r\n\ufeff").startswith(("=", "+", "-", "@")):
        return "'" + text
    return text


def _with_evidence_counts(snapshot: dict[str, Any], tenant: str = "") -> dict[str, Any]:
    """Use tenant totals, never the limited detail page or audit activity."""
    summary = snapshot["summary"]
    counts = {}
    for key in ("applications", "risks", "mitigations", "mitigation_evidence", "alerts", "incidents"):
        total = summary.get(key, {}).get("total")
        if type(total) is int and total >= 0:
            counts[key] = total
    evidence = {
        "recorded_categories": sum(n > 0 for n in counts.values()),
        "empty_categories": sum(n == 0 for n in counts.values()),
        "unknown_categories": 6 - len(counts),
    }
    return {**snapshot, "summary": {**summary, "record_coverage": evidence},
            "registry_review": registry_review(snapshot, tenant)}


def _governance_csv(snapshot: dict[str, Any]) -> str:
    output = io.StringIO(newline="")
    writer = csv.writer(output, lineterminator="\r\n")
    writer.writerow([
        "record_type",
        "record_id",
        "status",
        "severity",
        "title",
        "owner_or_principal",
        "application_id",
        "category_or_event",
        "timestamp",
        "count",
        "reason_or_action",
        "export_request_id",
        "export_policy_revision",
        "event_request_id",
        "event_policy_revision",
        "event_resource_id",
    ])

    receipt = snapshot["export_authorization"]

    def write_row(*values: Any, event: dict[str, Any] | None = None) -> None:
        source = event or {}
        fields = (
            *values, receipt["request_id"], receipt["policy_revision"],
            source.get("request_id"), source.get("policy_revision"), source.get("resource_id"),
        )
        writer.writerow([_csv_safe_cell(value) for value in fields])

    generated_at = snapshot["generated_at"]
    for section, metrics in snapshot["summary"].items():
        for metric, value in metrics.items():
            if isinstance(value, dict):
                for key, count in value.items():
                    write_row(
                        "summary", f"{section}.{metric}.{key}", "", "", "",
                        "", "", key, generated_at, count, "",
                    )
            else:
                write_row(
                    "summary", f"{section}.{metric}", "", "", "",
                    "", "", metric, generated_at, value, "",
                )

    items = snapshot["items"]
    for row in items["applications"]:
        write_row(
            "application", row["application_id"], row["status"], "", row["name"],
            row["owner_subject"], row["application_id"],
            f"{row['provider']}/{row['model']}/{row['environment']}"
            f" | scopes={row.get('scope_count', 'unknown')} | {row.get('scope_class', 'unknown')}"
            f" | source=registry | registered={row.get('created_at', 'unknown')}",
            row["updated_at"], "", "",
        )
    for component in snapshot.get("registry_review", {}).get("components", []):
        aid = component["registry_record"]["application_id"]
        write_row(
            "registry_review", aid, "review_required", "", "", "", aid,
            "registry_sha256", generated_at, len(component["review_flags"]),
            component["registry_sha256"] + " | " + " ".join(component["review_flags"]),
        )
        if component.get("declaration_sha256"):
            write_row(
                "declaration", aid, "declared", "", "", "", aid,
                "declaration_sha256", generated_at, len(component["dependencies"]),
                component["declaration_sha256"],
            )
        for node in component["dependencies"]:
            write_row(
                "component", node["ref"], "declared", "", node["version"], "", aid,
                node["kind"], generated_at, len(node["depends_on"]),
                node["source"] + " | " + node["sha256"] + " | " + " ".join(node["depends_on"]),
            )
    for row in items.get("policies", []):
        write_row(
            "policy", row["policy_id"], row["status"], "", row["name"],
            "", row["application_id"], "recorded_policy_version",
            row["last_activated_at"], row["version_number"], row["definition_digest"],
        )
    for row in items.get("policy_assignments", []):
        write_row(
            "policy_assignment", row["assignment_id"], "", "", "", "", "",
            row["scope_type"], row["updated_at"], "",
            f"{row['scope_value']} | policy={row['policy_id']}",
        )
    for row in items["risks"]:
        write_row(
            "risk", row["risk_id"], row["status"], row["severity"], row["title"],
            row["owner_subject"], row["application_id"], row["category"],
            row["review_due_at"] or row["updated_at"],
            int(row["likelihood"]) * int(row["impact"]), "",
        )
    for row in items.get("mitigations", []):
        write_row(
            "mitigation", row["mitigation_id"], row["status"], "", row["title"],
            row["owner_subject"], "", row["risk_id"],
            row["due_at"] or row["updated_at"], row["version"], "",
        )
    for row in items.get("mitigation_evidence", []):
        write_row(
            "mitigation_evidence", row["evidence_id"], row["verification_status"], "",
            row["evidence_type"], row["submitted_by"], "",
            f"{row['risk_id']}:{row['mitigation_id']}:{row['evidence_reference']}",
            row["verified_at"] or row["created_at"], row["version"],
            f"sha256:{row['sha256']}",
        )
    for row in items["alerts"]:
        write_row(
            "alert", row["alert_id"], row["status"], row["severity"], row["title"],
            row["principal_id"], "", row["source_event_type"], row["last_seen_at"],
            row["event_count"], row["rule_id"],
        )
    for row in items["incidents"]:
        write_row(
            "incident", row["incident_id"], row["status"], row["severity"], row["title"],
            row["assigned_to"], row["application_id"], row["containment_action"],
            row["updated_at"], "", row["alert_id"],
        )
    for row in items["events"]:
        write_row(
            "event", row["event_id"], "", "", row["event_type"], row["principal_id"],
            "", row["action"], row["occurred_at"], "", row["reason_code"], event=row,
        )
    return output.getvalue()
