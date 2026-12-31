from __future__ import annotations

import base64
import csv
import hashlib
import io
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient

from paca_service.adapters import AdapterRouter, ToolRegistryAdapter
from paca_service.app import create_app
from paca_service.auth import AuthenticationError, Principal
from paca_service.config import Settings
from paca_service.data_protection import policy_definition_digest
from paca_service.opa import PolicyDecision, PolicyEngineUnavailable
from paca_service.store import (
    AlertUpdateError,
    AlertVersionConflict,
    ApplicationTransitionError,
    ClaimResult,
    EnterprisePolicyTransitionError,
    IncidentContainmentBlocked,
    IncidentUpdateError,
    IncidentVersionConflict,
    PermitRecord,
    RiskUpdateError,
    RiskVersionConflict,
    WorkloadApprovalError,
)

POLICY_REVISION = "sha256:dc455a493699ee658bb49e7123619b8d3c5e8cc7ed71dde06f8d2fd7eeacf2fd"


class FakeAuthenticator:
    def authenticate(self, token: str) -> Principal:
        identities = {
            "signed-by-test-idp": ("alice", "tenant-1", "jwt-test-id", (), "workload-support"),
            "signed-by-other-user": ("bob", "tenant-1", "jwt-other-user", (), None),
            "signed-by-other-tenant": ("alice", "tenant-2", "jwt-other-tenant", (), None),
            "signed-by-admin": ("admin-1", "tenant-1", "jwt-admin", ("admin",), None),
            "signed-by-security": ("security-1", "tenant-1", "jwt-security", ("security",), None),
            "signed-by-auditor": ("auditor-1", "tenant-1", "jwt-auditor", ("auditor",), None),
            "signed-by-unregistered-workload": (
                "alice", "tenant-1", "jwt-unregistered", (), "workload-not-registered"
            ),
            "signed-by-no-workload-claim": ("alice", "tenant-1", "jwt-no-workload", (), None),
            "signed-by-other-workload": ("alice", "tenant-1", "jwt-other-workload", (), "workload-other"),
            "signed-by-other-tenant-admin": (
                "admin-2", "tenant-2", "jwt-other-tenant-admin", ("admin",), None
            ),
        }
        identity = identities.get(token)
        if identity is None:
            raise AuthenticationError("invalid_bearer_token")
        subject, tenant_id, token_id, roles, workload_id = identity
        return Principal(
            subject=subject,
            tenant_id=tenant_id,
            roles=roles,
            scopes=("file:read", "document:read"),
            tools=("text.word_count",),
            token_id=token_id,
            workload_id=workload_id,
        )


class FakeOPA:
    def __init__(
        self, allowed: bool = True, policy_revision: str = POLICY_REVISION
    ) -> None:
        self.allowed = allowed
        self.policy_revision = policy_revision
        self.inputs: list[dict[str, Any]] = []
        self.fail = False
        self.after_evaluate: Any = None

    def evaluate(self, input_document: dict[str, Any]) -> PolicyDecision:
        self.inputs.append(input_document)
        if self.fail:
            raise PolicyEngineUnavailable("opa_unavailable")
        if self.after_evaluate is not None:
            callback = self.after_evaluate
            self.after_evaluate = None
            callback(input_document)
        return PolicyDecision(
            allowed=self.allowed,
            reason="test_allow" if self.allowed else "test_deny",
            policy_revision=self.policy_revision,
            decision_id="opa-decision-test",
        )

    def health(self) -> None:
        if self.fail:
            raise PolicyEngineUnavailable("opa_unavailable")

    def close(self) -> None:
        pass


class FakeStore:
    def __init__(self) -> None:
        self.resources: dict[tuple[str, str], dict[str, Any]] = {
            ("tenant-1", "file-1"): {
                "tenant_id": "tenant-1",
                "resource_id": "file-1",
                "owner_id": "alice",
                "kind": "file",
                "status": "active",
                "attributes": {"relative_path": "report.txt"},
            },
        }
        self.permits: dict[str, PermitRecord] = {}
        self.audits: list[dict[str, Any]] = []
        self.audit_events: list[dict[str, Any]] = []
        self.security_alerts: dict[tuple[str, str], dict[str, Any]] = {}
        self.security_alert_history: dict[tuple[str, str], list[dict[str, Any]]] = {}
        self.executions: dict[str, dict[str, Any]] = {}
        self.ai_applications: dict[tuple[str, str], dict[str, Any]] = {}
        self.ai_application_workloads: dict[tuple[str, str], str] = {}
        self.ai_application_reviews: dict[tuple[str, str], list[dict[str, Any]]] = {}
        self.ai_application_policies: dict[tuple[str, str], dict[str, Any]] = {}
        self.ai_application_policy_by_application: dict[tuple[str, str], str] = {}
        self.ai_application_policy_versions: dict[tuple[str, str, int], dict[str, Any]] = {}
        self.ai_application_policy_history: dict[tuple[str, str], list[dict[str, Any]]] = {}
        self.ai_policy_scope_assignments: dict[tuple[str, str, str], dict[str, Any]] = {}
        self.tenant_directory_members: dict[tuple[str, str], dict[str, Any]] = {}
        self.tenant_directory_enforcement: dict[str, bool] = {}
        self.ai_risks: dict[tuple[str, str], dict[str, Any]] = {}
        self.ai_risk_history: dict[tuple[str, str], list[dict[str, Any]]] = {}
        self.ai_risk_mitigations: dict[tuple[str, str, str], dict[str, Any]] = {}
        self.ai_risk_mitigation_history: dict[tuple[str, str, str], list[dict[str, Any]]] = {}
        self.ai_risk_mitigation_evidence: dict[tuple[str, str, str, str], dict[str, Any]] = {}
        self.ai_risk_mitigation_evidence_history: dict[tuple[str, str, str, str], list[dict[str, Any]]] = {}
        self.ai_risk_mitigation_evidence_blobs: dict[tuple[str, str, str, str], dict[str, Any]] = {}
        self.security_incidents: dict[tuple[str, str], dict[str, Any]] = {}
        self.security_incident_history: dict[tuple[str, str], list[dict[str, Any]]] = {}
        self.idempotency: dict[tuple[str, str, str], str] = {}
        self.opened = False
        self.claim_count = 0

    def open(self) -> None:
        self.opened = True

    def close(self) -> None:
        self.opened = False

    def ping(self) -> None:
        return None

    def _require_directory_subject(self, tenant_id: str, subject: str | None) -> None:
        if not self.tenant_directory_enforcement.get(tenant_id, False) or subject is None:
            return
        member = self.tenant_directory_members.get((tenant_id, subject))
        if member is None or member["status"] != "active":
            error = ValueError("directory_member_not_active")
            error.sqlstate = "23514"
            raise error

    def upsert_tenant_directory_member(self, **kwargs: Any) -> dict[str, Any]:
        key = (kwargs["tenant_id"], kwargs["subject"])
        previous = self.tenant_directory_members.get(key)
        row = {
            "tenant_id": kwargs["tenant_id"],
            "subject": kwargs["subject"],
            "display_name": kwargs["display_name"],
            "department_id": kwargs["department_id"],
            "status": kwargs["status"],
            "created_by": previous["created_by"] if previous else kwargs["actor_subject"],
            "updated_by": kwargs["actor_subject"],
            "created_at": previous["created_at"] if previous else datetime.now(UTC),
            "updated_at": datetime.now(UTC),
        }
        self.tenant_directory_members[key] = row
        self.record_audit(
            tenant_id=kwargs["tenant_id"], principal_id=kwargs["actor_subject"],
            request_id=kwargs["request_id"], event_type="tenant_directory_member_upserted",
            action="directory.member.upsert", resource_id=kwargs["subject"],
            reason_code="directory_member_updated",
            details={"subject": kwargs["subject"], "status": kwargs["status"]},
        )
        return dict(row)

    def list_tenant_directory_members(self, tenant_id: str, principal_id: str, *, limit: int = 250):
        return [
            dict(row) for (tenant, _), row in sorted(self.tenant_directory_members.items())
            if tenant == tenant_id
        ][:limit]

    def get_tenant_directory_settings(self, tenant_id: str, principal_id: str):
        return {
            "tenant_id": tenant_id,
            "enforcement_enabled": self.tenant_directory_enforcement.get(tenant_id, False),
            "updated_by": None,
            "updated_at": None,
        }

    def set_tenant_directory_enforcement(self, **kwargs: Any):
        tenant_id = kwargs["tenant_id"]
        enabled = kwargs["enabled"]
        active_subjects = {
            subject for (tenant, subject), member in self.tenant_directory_members.items()
            if tenant == tenant_id and member["status"] == "active"
        }
        if enabled and not active_subjects:
            raise ValueError("directory_enforcement_requires_active_member")
        if enabled:
            has_uncovered_risk = any(
                row["tenant_id"] == tenant_id
                and row["status"] not in {"accepted", "closed"}
                and row["owner_subject"] is not None
                and row["owner_subject"] not in active_subjects
                for row in self.ai_risks.values()
            )
            has_uncovered_mitigation = any(
                row["tenant_id"] == tenant_id
                and row["status"] in {"open", "in_progress"}
                and row["owner_subject"] is not None
                and row["owner_subject"] not in active_subjects
                for row in self.ai_risk_mitigations.values()
            )
            has_uncovered_incident = any(
                row["tenant_id"] == tenant_id
                and row["status"] not in {"resolved", "closed"}
                and row["assigned_to"] is not None
                and row["assigned_to"] not in active_subjects
                for row in self.security_incidents.values()
            )
            if has_uncovered_risk or has_uncovered_mitigation or has_uncovered_incident:
                raise ValueError("directory_existing_assignments_not_covered")
        self.tenant_directory_enforcement[tenant_id] = enabled
        self.record_audit(
            tenant_id=kwargs["tenant_id"], principal_id=kwargs["actor_subject"],
            request_id=kwargs["request_id"], event_type="tenant_directory_enforcement_changed",
            action="directory.enforcement.set",
            reason_code="directory_enforcement_enabled" if enabled else "directory_enforcement_disabled",
            details={"enabled": enabled},
        )
        return {"tenant_id": kwargs["tenant_id"], "enforcement_enabled": enabled,
                "updated_by": kwargs["actor_subject"], "updated_at": datetime.now(UTC)}

    def get_governance_snapshot(
        self, tenant_id: str, principal_id: str, *, limit: int = 100
    ) -> dict[str, Any]:
        if not isinstance(limit, int) or isinstance(limit, bool) or not 1 <= limit <= 250:
            raise ValueError("governance snapshot limit must be between 1 and 250")

        now = datetime.now(UTC)
        applications = [
            dict(row) for (tenant, _), row in self.ai_applications.items()
            if tenant == tenant_id
        ]
        risks = [
            dict(row) for (tenant, _), row in self.ai_risks.items()
            if tenant == tenant_id
        ]
        mitigations = [
            dict(row) for (tenant, _, _), row in self.ai_risk_mitigations.items()
            if tenant == tenant_id
        ]
        mitigation_evidence = [
            dict(row) for (tenant, _, _, _), row in self.ai_risk_mitigation_evidence.items()
            if tenant == tenant_id
        ]
        alerts = [
            dict(row) for (tenant, _), row in self.security_alerts.items()
            if tenant == tenant_id
        ]
        incidents = [
            dict(row) for (tenant, _), row in self.security_incidents.items()
            if tenant == tenant_id
        ]
        events = [
            dict(row) for row in self.audit_events
            if row["tenant_id"] == tenant_id
        ]

        def bucket(
            rows: list[dict[str, Any]], field: str, values: tuple[str, ...]
        ) -> dict[str, int]:
            result = {value: 0 for value in values}
            for row in rows:
                value = row[field]
                if value in result:
                    result[value] += 1
            return result

        application_statuses = ("pending", "approved", "suspended", "revoked")
        risk_statuses = ("open", "mitigating", "accepted", "closed")
        mitigation_statuses = ("open", "in_progress", "completed", "cancelled")
        evidence_statuses = ("pending", "accepted", "rejected")
        alert_statuses = ("open", "acknowledged", "resolved")
        incident_statuses = ("open", "investigating", "contained", "resolved", "closed")
        severities = ("low", "medium", "high", "critical")
        for row in risks:
            score = int(row["likelihood"]) * int(row["impact"])
            row["severity"] = (
                "critical" if score >= 20 else "high" if score >= 12
                else "medium" if score >= 6 else "low"
            )
        active_alerts = [row for row in alerts if row["status"] in {"open", "acknowledged"}]
        active_incidents = [
            row for row in incidents if row["status"] not in {"resolved", "closed"}
        ]
        since = now - timedelta(hours=24)
        recent_events = [
            row for row in events
            if row["occurred_at"] >= since
        ]
        overdue = sum(
            1 for row in risks
            if row.get("review_due_at") is not None
            and row["review_due_at"] <= now
            and row["status"] != "closed"
        )
        overdue_mitigations = sum(
            1 for row in mitigations
            if row.get("due_at") is not None
            and row["due_at"] <= now
            and row["status"] in {"open", "in_progress"}
        )

        applications.sort(key=lambda row: row["updated_at"], reverse=True)
        risks.sort(key=lambda row: row["updated_at"], reverse=True)
        mitigations.sort(key=lambda row: row["updated_at"], reverse=True)
        mitigation_evidence.sort(key=lambda row: row["created_at"], reverse=True)
        alerts.sort(key=lambda row: row["updated_at"], reverse=True)
        incidents.sort(key=lambda row: row["updated_at"], reverse=True)
        events.sort(key=lambda row: row["event_id"], reverse=True)

        return {
            "generated_at": now,
            "window": {"audit_events": "last_24_hours"},
            "summary": {
                "applications": {
                    "total": len(applications),
                    "by_status": bucket(applications, "status", application_statuses),
                },
                "risks": {
                    "total": len(risks),
                    "by_status": bucket(risks, "status", risk_statuses),
                    "by_severity": bucket(risks, "severity", severities),
                    "overdue_reviews": overdue,
                },
                "mitigations": {
                    "total": len(mitigations),
                    "by_status": bucket(mitigations, "status", mitigation_statuses),
                    "overdue": overdue_mitigations,
                },
                "mitigation_evidence": {
                    "total": len(mitigation_evidence),
                    "by_verification_status": bucket(
                        mitigation_evidence, "verification_status", evidence_statuses
                    ),
                },
                "alerts": {
                    "total": len(alerts),
                    "by_status": bucket(alerts, "status", alert_statuses),
                    "active_by_severity": bucket(active_alerts, "severity", severities),
                },
                "incidents": {
                    "total": len(incidents),
                    "by_status": bucket(incidents, "status", incident_statuses),
                    "active_by_severity": bucket(active_incidents, "severity", severities),
                },
                "events": {
                    "last_24_hours": len(recent_events),
                    "by_type": {
                        event_type: sum(
                            1 for row in recent_events if row["event_type"] == event_type
                        )
                        for event_type in sorted({row["event_type"] for row in recent_events})
                    },
                },
            },
            "items": {
                "applications": [
                    {
                        key: row[key] for key in (
                            "application_id", "name", "owner_subject", "provider",
                            "model", "environment", "status", "created_at", "updated_at",
                        )
                    }
                    for row in applications[:limit]
                ],
                "risks": [
                    {
                        key: row[key] for key in (
                            "risk_id", "application_id", "category", "title", "owner_subject",
                            "likelihood", "impact", "severity", "status", "review_due_at",
                            "version", "updated_at",
                        )
                    }
                    for row in risks[:limit]
                ],
                "mitigations": [
                    {
                        key: row[key] for key in (
                            "mitigation_id", "risk_id", "title", "owner_subject", "due_at",
                            "status", "version", "created_at", "updated_at",
                        )
                    }
                    for row in mitigations[:limit]
                ],
                "mitigation_evidence": [
                    {
                        key: row[key] for key in (
                            "evidence_id", "risk_id", "mitigation_id", "evidence_type",
                            "evidence_reference", "sha256", "submitted_by",
                            "verification_status", "version", "verified_by",
                            "verified_at", "created_at",
                        )
                    }
                    for row in mitigation_evidence[:limit]
                ],
                "alerts": [
                    {
                        key: row[key] for key in (
                            "alert_id", "severity", "status", "title", "principal_id",
                            "source_event_type", "event_count", "first_seen_at",
                            "last_seen_at", "rule_id", "version", "updated_at",
                        )
                    }
                    for row in alerts[:limit]
                ],
                "incidents": [
                    {
                        key: row[key] for key in (
                            "incident_id", "application_id", "alert_id", "severity", "status",
                            "title", "assigned_to", "containment_action", "version",
                            "created_at", "updated_at",
                        )
                    }
                    for row in incidents[:limit]
                ],
                "policies": [
                    {key: row.get(key) for key in (
                        "policy_id", "application_id", "name", "version_number",
                        "status", "definition_digest", "last_activated_at",
                    )}
                    for row in self.list_ai_application_policies(tenant_id, principal_id, limit=limit)
                ],
                "policy_assignments": [
                    {key: row[key] for key in (
                        "assignment_id", "scope_type", "scope_value", "policy_id", "updated_at",
                    )}
                    for row in self.list_ai_policy_scope_assignments(tenant_id, principal_id)[:limit]
                ],
                "events": [
                    {
                        key: row.get(key) for key in (
                            "event_id", "occurred_at", "principal_id", "event_type",
                            "action", "resource_id", "reason_code",
                            "request_id", "policy_revision",
                        )
                    }
                    for row in events[:limit]
                ],
            },
            "limit_per_category": limit,
        }

    def fetch_resource(self, tenant_id: str, principal_id: str, resource_id: str) -> dict[str, Any] | None:
        row = self.resources.get((tenant_id, resource_id))
        return dict(row) if row else None

    def fetch_ai_application_for_workload(
        self, tenant_id: str, principal_id: str, workload_subject: str
    ) -> dict[str, Any] | None:
        application_id = self.ai_application_workloads.get((tenant_id, workload_subject))
        if application_id is None:
            return None
        row = self.ai_applications.get((tenant_id, application_id))
        return dict(row) if row else None

    def fetch_active_ai_application_policy(
        self, tenant_id: str, principal_id: str, application_id: str
    ) -> dict[str, Any] | None:
        policy_id = self.ai_application_policy_by_application.get((tenant_id, str(application_id)))
        if policy_id is None:
            return None
        active = next(
            (row for (tenant, pid, _), row in self.ai_application_policy_versions.items()
             if tenant == tenant_id and pid == policy_id and row["status"] == "active"),
            None,
        )
        if active is None:
            return None
        policy = self.ai_application_policies[(tenant_id, policy_id)]
        return {
            "policy_id": policy_id,
            "application_id": str(application_id),
            "policy_version_id": active["policy_version_id"],
            "version_number": active["version_number"],
            "name": policy["name"],
            "definition": dict(active["definition"]),
            "definition_digest": active["definition_digest"],
        }

    def _record_policy_history(
        self, tenant_id: str, policy_id: str, policy_version_id: str | None,
        actor_subject: str, event_type: str, rationale: str | None = None,
        details: dict[str, Any] | None = None,
    ) -> None:
        key = (tenant_id, policy_id)
        events = self.ai_application_policy_history.setdefault(key, [])
        events.append({
            "history_id": len(events) + 1,
            "policy_id": policy_id,
            "policy_version_id": policy_version_id,
            "actor_subject": actor_subject,
            "event_type": event_type,
            "rationale": rationale,
            "details": dict(details or {}),
            "occurred_at": datetime.now(UTC),
        })

    def list_ai_application_policy_history(
        self, tenant_id: str, principal_id: str, policy_id: Any, *, limit: int = 100
    ):
        rows = self.ai_application_policy_history.get((tenant_id, str(policy_id)), [])
        return [dict(row) for row in reversed(rows[-limit:])]

    def set_ai_policy_scope_assignment(self, **kwargs: Any) -> dict[str, Any]:
        tenant_id = kwargs["tenant_id"]
        scope_type = kwargs["scope_type"]
        scope_value = kwargs["scope_value"]
        policy_id = str(kwargs["policy_id"])
        policy = self.ai_application_policies.get((tenant_id, policy_id))
        if policy is None:
            raise EnterprisePolicyTransitionError("policy_not_found")
        source_application = self.ai_applications.get(
            (tenant_id, str(policy["application_id"]))
        )
        active = next(
            (
                row for (tenant, candidate_policy, _), row
                in self.ai_application_policy_versions.items()
                if tenant == tenant_id and candidate_policy == policy_id
                and row["status"] == "active"
            ),
            None,
        )
        if source_application is None or source_application["status"] != "approved" or active is None:
            raise EnterprisePolicyTransitionError("policy_scope_assignment_not_permitted")
        if scope_type == "department":
            exists = any(
                tenant == tenant_id and row.get("department_id") == scope_value
                for (tenant, _), row in self.ai_applications.items()
            )
            if not exists:
                raise EnterprisePolicyTransitionError("policy_scope_not_found")
        elif scope_type == "environment":
            exists = any(
                tenant == tenant_id and row.get("environment") == scope_value
                for (tenant, _), row in self.ai_applications.items()
            )
            if not exists:
                raise EnterprisePolicyTransitionError("policy_scope_not_found")
        elif scope_type != "tenant" or scope_value != "*":
            raise EnterprisePolicyTransitionError("policy_scope_assignment_not_permitted")
        key = (tenant_id, scope_type, scope_value)
        previous = self.ai_policy_scope_assignments.get(key)
        row = {
            "assignment_id": previous["assignment_id"] if previous else str(uuid4()),
            "tenant_id": tenant_id,
            "scope_type": scope_type,
            "scope_value": scope_value,
            "policy_id": policy_id,
            "created_by": previous["created_by"] if previous else kwargs["actor_subject"],
            "updated_by": kwargs["actor_subject"],
            "created_at": previous["created_at"] if previous else datetime.now(UTC),
            "updated_at": datetime.now(UTC),
        }
        self.ai_policy_scope_assignments[key] = row
        self.record_audit(
            tenant_id=tenant_id,
            principal_id=kwargs["actor_subject"],
            request_id=kwargs["request_id"],
            event_type="enterprise_policy_scope_assigned",
            action="policy.scope.assign",
            resource_id=row["assignment_id"],
            reason_code="scope_policy_assigned",
            details={"scope_type": scope_type, "scope_value": scope_value, "policy_id": policy_id},
        )
        return dict(row)

    def list_ai_policy_scope_assignments(
        self, tenant_id: str, principal_id: str
    ) -> list[dict[str, Any]]:
        rows = [
            dict(row) for (tenant, _, _), row in self.ai_policy_scope_assignments.items()
            if tenant == tenant_id
        ]
        rows.sort(
            key=lambda row: (
                {"department": 1, "environment": 2, "tenant": 3}[row["scope_type"]],
                row["scope_value"],
            )
        )
        return rows

    def remove_ai_policy_scope_assignment(self, **kwargs: Any) -> bool:
        key = (kwargs["tenant_id"], kwargs["scope_type"], kwargs["scope_value"])
        row = self.ai_policy_scope_assignments.pop(key, None)
        if row is None:
            return False
        self.record_audit(
            tenant_id=kwargs["tenant_id"],
            principal_id=kwargs["actor_subject"],
            request_id=kwargs["request_id"],
            event_type="enterprise_policy_scope_removed",
            action="policy.scope.remove",
            resource_id=row["assignment_id"],
            reason_code="scope_policy_removed",
            details={
                "scope_type": row["scope_type"],
                "scope_value": row["scope_value"],
                "policy_id": row["policy_id"],
            },
        )
        return True

    def create_ai_application_policy(self, **kwargs: Any) -> dict[str, Any]:
        tenant_id = kwargs["tenant_id"]
        application_id = str(kwargs["application_id"])
        if (tenant_id, application_id) not in self.ai_applications:
            raise EnterprisePolicyTransitionError("application_not_found")
        if (tenant_id, application_id) in self.ai_application_policy_by_application:
            raise EnterprisePolicyTransitionError("application_policy_already_exists")
        policy_id = str(uuid4())
        version_id = str(uuid4())
        definition = dict(kwargs["definition"])
        now = datetime.now(UTC)
        policy = {
            "policy_id": policy_id, "tenant_id": tenant_id,
            "application_id": application_id, "name": kwargs["name"],
            "created_by": kwargs["actor_subject"], "created_at": now,
            "updated_at": now,
        }
        version = {
            "policy_id": policy_id, "policy_version_id": version_id,
            "version_number": 1, "definition": definition,
            "definition_digest": policy_definition_digest(definition),
            "status": "draft", "created_by": kwargs["actor_subject"],
            "created_at": now, "tested_by": None, "tested_at": None,
            "test_digest": None, "reviewed_by": None, "reviewed_at": None,
            "review_rationale": None, "last_activated_by": None,
            "last_activated_at": None,
        }
        self.ai_application_policies[(tenant_id, policy_id)] = policy
        self.ai_application_policy_by_application[(tenant_id, application_id)] = policy_id
        self.ai_application_policy_versions[(tenant_id, policy_id, 1)] = version
        self._record_policy_history(
            tenant_id, policy_id, version_id, kwargs["actor_subject"], "created",
            details={"version_number": 1, "definition_digest": version["definition_digest"]},
        )
        self.record_audit(
            tenant_id=tenant_id, principal_id=kwargs["actor_subject"],
            request_id=kwargs["request_id"], event_type="enterprise_policy_created",
            action="policy.create", resource_id=policy_id, reason_code="initial_version_draft",
            details={"policy_id": policy_id, "application_id": application_id,
                     "version_number": 1, "definition_digest": version["definition_digest"]},
        )
        return dict(version)

    def create_ai_application_policy_version(self, **kwargs: Any) -> dict[str, Any] | None:
        tenant_id, policy_id = kwargs["tenant_id"], str(kwargs["policy_id"])
        if (tenant_id, policy_id) not in self.ai_application_policies:
            return None
        versions = [v for (tenant, pid, _), v in self.ai_application_policy_versions.items()
                    if tenant == tenant_id and pid == policy_id]
        number = max(v["version_number"] for v in versions) + 1
        definition = dict(kwargs["definition"])
        now = datetime.now(UTC)
        row = {
            "policy_id": policy_id, "policy_version_id": str(uuid4()),
            "version_number": number, "definition": definition,
            "definition_digest": policy_definition_digest(definition),
            "status": "draft", "created_by": kwargs["actor_subject"],
            "created_at": now, "tested_by": None, "tested_at": None,
            "test_digest": None, "reviewed_by": None, "reviewed_at": None,
            "review_rationale": None, "last_activated_by": None,
            "last_activated_at": None,
        }
        self.ai_application_policy_versions[(tenant_id, policy_id, number)] = row
        self._record_policy_history(
            tenant_id, policy_id, row["policy_version_id"], kwargs["actor_subject"],
            "version_created",
            details={"version_number": number, "definition_digest": row["definition_digest"]},
        )
        return dict(row)

    def get_ai_application_policy_version(self, tenant_id: str, principal_id: str,
                                          policy_id: Any, version_number: int):
        row = self.ai_application_policy_versions.get(
            (tenant_id, str(policy_id), version_number)
        )
        if row is None:
            return None
        result = dict(row)
        result.update(self.ai_application_policies[(tenant_id, str(policy_id))])
        return result

    def list_ai_application_policy_versions(self, tenant_id: str, principal_id: str,
                                            policy_id: Any, *, limit: int = 100):
        rows = [
            self.get_ai_application_policy_version(tenant_id, principal_id, policy_id, n)
            for tenant, pid, n in self.ai_application_policy_versions
            if tenant == tenant_id and pid == str(policy_id)
        ]
        return [row for row in sorted(rows, key=lambda x: x["version_number"], reverse=True) if row][:limit]

    def list_ai_application_policies(self, tenant_id: str, principal_id: str, *, limit: int = 100):
        policy_ids = {
            policy_id for tenant, policy_id in self.ai_application_policies
            if tenant == tenant_id
        }
        rows = []
        for policy_id in policy_ids:
            versions = [
                self.get_ai_application_policy_version(
                    tenant_id, principal_id, policy_id, version_number
                )
                for tenant, candidate_id, version_number in self.ai_application_policy_versions
                if tenant == tenant_id and candidate_id == policy_id
            ]
            versions = [row for row in versions if row is not None]
            active = [row for row in versions if row["status"] == "active"]
            candidates = active or versions
            if candidates:
                rows.append(max(candidates, key=lambda row: row["version_number"]))
        rows.sort(key=lambda row: row.get("updated_at") or row["created_at"], reverse=True)
        return rows[:limit]

    def mark_ai_application_policy_tested(self, **kwargs: Any):
        key = (kwargs["tenant_id"], str(kwargs["policy_id"]), kwargs["version_number"])
        row = self.ai_application_policy_versions.get(key)
        if row is None or row["status"] != "draft":
            return None
        row.update({
            "tested_by": kwargs["actor_subject"], "tested_at": datetime.now(UTC),
            "test_digest": kwargs["test_digest"],
        })
        self._record_policy_history(
            kwargs["tenant_id"], str(kwargs["policy_id"]), row["policy_version_id"],
            kwargs["actor_subject"], "tested",
            details={"version_number": kwargs["version_number"],
                     "test_digest": kwargs["test_digest"]},
        )
        return dict(row)

    def review_ai_application_policy_version(self, **kwargs: Any):
        key = (kwargs["tenant_id"], str(kwargs["policy_id"]), kwargs["version_number"])
        row = self.ai_application_policy_versions.get(key)
        if row is None:
            return None
        if row["status"] != "draft" or row["tested_at"] is None:
            raise EnterprisePolicyTransitionError("policy_tests_required_or_version_not_draft")
        if kwargs["decision"] == "approved" and row["created_by"] == kwargs["reviewer_subject"]:
            raise EnterprisePolicyTransitionError("policy_author_cannot_approve_own_version")
        row.update({
            "status": kwargs["decision"], "reviewed_by": kwargs["reviewer_subject"],
            "reviewed_at": datetime.now(UTC), "review_rationale": kwargs["rationale"],
        })
        self._record_policy_history(
            kwargs["tenant_id"], str(kwargs["policy_id"]), row["policy_version_id"],
            kwargs["reviewer_subject"], kwargs["decision"], kwargs["rationale"],
            details={"version_number": kwargs["version_number"],
                     "definition_digest": row["definition_digest"]},
        )
        return dict(row)

    def activate_ai_application_policy_version(self, **kwargs: Any):
        tenant_id, policy_id = kwargs["tenant_id"], str(kwargs["policy_id"])
        policy = self.ai_application_policies.get((tenant_id, policy_id))
        target = self.ai_application_policy_versions.get(
            (tenant_id, policy_id, kwargs["version_number"])
        )
        if policy is None or target is None:
            return None
        application = self.ai_applications.get((tenant_id, policy["application_id"]))
        if target["status"] not in {"approved", "active"} or application is None or application["status"] != "approved":
            raise EnterprisePolicyTransitionError("policy_activation_not_permitted")
        previous = next(
            (v for (t, p, _), v in self.ai_application_policy_versions.items()
             if t == tenant_id and p == policy_id and v["status"] == "active"),
            None,
        )
        if previous is not None and previous is not target:
            previous["status"] = "approved"
        target.update({
            "status": "active", "last_activated_by": kwargs["actor_subject"],
            "last_activated_at": datetime.now(UTC),
        })
        event_type = (
            "rolled_back" if previous is not None
            and previous is not target
            and target["version_number"] < previous["version_number"]
            else "activated"
        )
        self._record_policy_history(
            tenant_id, policy_id, target["policy_version_id"], kwargs["actor_subject"],
            event_type, kwargs["rationale"],
            details={"version_number": target["version_number"],
                     "previous_version_number": previous["version_number"] if previous else None,
                     "definition_digest": target["definition_digest"]},
        )
        return dict(target)

    def deactivate_ai_application_policy(self, **kwargs: Any) -> bool:
        tenant_id, policy_id = kwargs["tenant_id"], str(kwargs["policy_id"])
        active = next(
            (v for (t, p, _), v in self.ai_application_policy_versions.items()
             if t == tenant_id and p == policy_id and v["status"] == "active"),
            None,
        )
        if active is None:
            return False
        active["status"] = "approved"
        self._record_policy_history(
            tenant_id, policy_id, active["policy_version_id"], kwargs["actor_subject"],
            "deactivated", kwargs["rationale"],
            details={"version_number": active["version_number"]},
        )
        return True

    def create_ai_application(self, **kwargs: Any) -> dict[str, Any]:
        key = (kwargs["tenant_id"], kwargs["workload_subject"])
        if key in self.ai_application_workloads:
            raise ValueError("workload_already_registered")
        application_id = str(uuid4())
        now = datetime.now(UTC)
        row = {
            "application_id": application_id,
            "tenant_id": kwargs["tenant_id"],
            "workload_subject": kwargs["workload_subject"],
            "name": kwargs["name"],
            "owner_subject": kwargs["owner_subject"],
            "department_id": kwargs["department_id"],
            "provider": kwargs["provider"],
            "model": kwargs["model"],
            "purpose": kwargs["purpose"],
            "environment": kwargs["environment"],
            "data_scopes": list(kwargs["data_scopes"]),
            "status": "pending",
            "conditions": {},
            "created_by": kwargs["actor_subject"],
            "created_at": now,
            "updated_at": now,
        }
        self.ai_applications[(kwargs["tenant_id"], application_id)] = row
        self.ai_application_workloads[key] = application_id
        self.ai_application_reviews[(kwargs["tenant_id"], application_id)] = []
        self.audits.append({
            "event_type": "ai_application_registered",
            "tenant_id": kwargs["tenant_id"],
            "principal_id": kwargs["actor_subject"],
            "request_id": kwargs["request_id"],
            "details": {"application_id": application_id},
        })
        return dict(row)

    def get_ai_application(self, tenant_id: str, principal_id: str, application_id: Any):
        row = self.ai_applications.get((tenant_id, str(application_id)))
        return dict(row) if row else None

    def list_ai_applications(self, tenant_id: str, principal_id: str, *, limit: int = 100):
        rows = [
            dict(row) for (tenant, _), row in self.ai_applications.items()
            if tenant == tenant_id
        ]
        rows.sort(key=lambda row: row["created_at"], reverse=True)
        return rows[:limit]

    def list_ai_application_reviews(
        self, tenant_id: str, principal_id: str, application_id: Any, *, limit: int = 100
    ):
        rows = self.ai_application_reviews.get((tenant_id, str(application_id)), [])
        return [dict(row) for row in reversed(rows[-limit:])]

    def review_ai_application(self, **kwargs: Any):
        key = (kwargs["tenant_id"], str(kwargs["application_id"]))
        row = self.ai_applications.get(key)
        if row is None:
            return None
        allowed = {
            "pending": {"approved", "revoked"},
            "approved": {"suspended", "revoked"},
            "suspended": {"approved", "revoked"},
            "revoked": set(),
        }
        previous = row["status"]
        new_status = kwargs["new_status"]
        if new_status == "approved" and kwargs["reviewer_subject"] in {
            row["created_by"], row["owner_subject"]
        }:
            from paca_service.store import ApplicationTransitionError
            raise ApplicationTransitionError("self_approval_not_permitted")
        if new_status not in allowed.get(previous, set()):
            from paca_service.store import ApplicationTransitionError
            raise ApplicationTransitionError("transition_not_allowed")
        now = datetime.now(UTC)
        review = {
            "review_id": len(self.ai_application_reviews[key]) + 1,
            "tenant_id": kwargs["tenant_id"],
            "application_id": str(kwargs["application_id"]),
            "reviewer_subject": kwargs["reviewer_subject"],
            "previous_status": previous,
            "new_status": new_status,
            "rationale": kwargs["rationale"],
            "conditions": dict(kwargs["conditions"]),
            "occurred_at": now,
        }
        self.ai_application_reviews[key].append(review)
        row["status"] = new_status
        row["conditions"] = dict(kwargs["conditions"])
        row["updated_at"] = now
        self.audits.append({
            "event_type": "ai_application_status_changed",
            "tenant_id": kwargs["tenant_id"],
            "principal_id": kwargs["reviewer_subject"],
            "request_id": kwargs["request_id"],
            "details": {
                "application_id": str(kwargs["application_id"]),
                "previous_status": previous,
                "new_status": new_status,
            },
        })
        return dict(row)

    def create_security_incident(self, **kwargs: Any) -> dict[str, Any]:
        self._require_directory_subject(kwargs["tenant_id"], kwargs["assigned_to"])
        app_key = (kwargs["tenant_id"], str(kwargs["application_id"]))
        if app_key not in self.ai_applications:
            raise ValueError("application_not_found")
        incident_id = str(kwargs["incident_id"])
        key = (kwargs["tenant_id"], incident_id)
        if key in self.security_incidents:
            raise ValueError("incident_already_exists")
        now = datetime.now(UTC)
        row = {
            "tenant_id": kwargs["tenant_id"], "incident_id": incident_id,
            "application_id": str(kwargs["application_id"]),
            "alert_id": str(kwargs["alert_id"]) if kwargs["alert_id"] else None,
            "severity": kwargs["severity"], "status": "open",
            "title": kwargs["title"], "description": kwargs["description"],
            "assigned_to": kwargs["assigned_to"], "containment_action": None,
            "resolution_summary": None, "version": 1,
            "created_by": kwargs["actor_subject"], "created_at": now, "updated_at": now,
        }
        self.security_incidents[key] = row
        self.security_incident_history[key] = [{
            "history_id": 1, "tenant_id": kwargs["tenant_id"],
            "incident_id": incident_id, "actor_subject": kwargs["actor_subject"],
            "event_type": "created",
            "rationale": "Incident registered from the authenticated governance workflow.",
            "previous_state": None, "new_state": dict(row), "occurred_at": now,
        }]
        self.audits.append({
            "event_type": "security_incident_created", "tenant_id": kwargs["tenant_id"],
            "principal_id": kwargs["actor_subject"], "request_id": kwargs["request_id"],
            "details": {"incident_id": incident_id, "application_id": str(kwargs["application_id"])},
        })
        return dict(row)

    def list_security_incidents(
        self, tenant_id: str, principal_id: str, *,
        status: str | None = None, application_id: Any = None,
        alert_id: Any = None, limit: int = 100,
    ):
        rows = [
            dict(row) for (tenant, _), row in self.security_incidents.items()
            if tenant == tenant_id
            and (status is None or row["status"] == status)
            and (application_id is None or row["application_id"] == str(application_id))
            and (alert_id is None or row["alert_id"] == str(alert_id))
        ]
        rows.sort(key=lambda row: row["updated_at"], reverse=True)
        return rows[:limit]

    def get_security_incident(self, tenant_id: str, principal_id: str, incident_id: Any):
        row = self.security_incidents.get((tenant_id, str(incident_id)))
        return dict(row) if row else None

    def list_security_incident_history(
        self, tenant_id: str, principal_id: str, incident_id: Any, *, limit: int = 100
    ):
        rows = self.security_incident_history.get((tenant_id, str(incident_id)), [])
        return [dict(row) for row in reversed(rows[-limit:])]

    def update_security_incident(self, **kwargs: Any):
        key = (kwargs["tenant_id"], str(kwargs["incident_id"]))
        row = self.security_incidents.get(key)
        if row is None:
            return None
        if row["version"] != kwargs["expected_version"]:
            raise IncidentVersionConflict("incident_version_conflict")
        if row["status"] == "closed":
            raise IncidentUpdateError("closed_incident_terminal")
        new_status = kwargs["new_status"]
        allowed = {
            "open": {"investigating"},
            "investigating": set(),
            "contained": {"resolved"},
            "resolved": {"closed"},
            "closed": set(),
        }
        same_status_assignment = (
            new_status == row["status"] and kwargs["assigned_to"] != row["assigned_to"]
        )
        if new_status not in allowed[row["status"]] and not same_status_assignment:
            raise IncidentUpdateError("invalid_incident_transition")
        if new_status in {"resolved", "closed"} and not kwargs["resolution_summary"]:
            raise IncidentUpdateError("resolution_summary_required")
        previous = dict(row)
        now = datetime.now(UTC)
        row.update({
            "status": new_status,
            "assigned_to": kwargs["assigned_to"],
            "resolution_summary": (
                kwargs["resolution_summary"]
                if new_status in {"resolved", "closed"} else row["resolution_summary"]
            ),
            "version": row["version"] + 1, "updated_at": now,
        })
        event_type = "assigned" if new_status == previous["status"] else new_status
        history = self.security_incident_history[key]
        history.append({
            "history_id": len(history) + 1, "tenant_id": kwargs["tenant_id"],
            "incident_id": str(kwargs["incident_id"]),
            "actor_subject": kwargs["actor_subject"], "event_type": event_type,
            "rationale": kwargs["rationale"], "previous_state": previous,
            "new_state": dict(row), "occurred_at": now,
        })
        self.audits.append({
            "event_type": "security_incident_updated", "tenant_id": kwargs["tenant_id"],
            "principal_id": kwargs["actor_subject"], "request_id": kwargs["request_id"],
            "details": {"incident_id": str(kwargs["incident_id"]), "status": new_status},
        })
        return dict(row)

    def contain_security_incident(self, **kwargs: Any):
        key = (kwargs["tenant_id"], str(kwargs["incident_id"]))
        incident = self.security_incidents.get(key)
        if incident is None:
            return None
        if incident["version"] != kwargs["expected_version"]:
            raise IncidentVersionConflict("incident_version_conflict")
        if incident["status"] not in {"open", "investigating"}:
            raise IncidentUpdateError("incident_not_eligible_for_containment")
        app_key = (kwargs["tenant_id"], incident["application_id"])
        application = self.ai_applications.get(app_key)
        if application is None:
            raise IncidentUpdateError("incident_application_not_found")
        if application["status"] == "approved":
            if any(
                execution.get("status") == "executing"
                and execution.get("workload_application_id") == incident["application_id"]
                for execution in self.executions.values()
            ):
                raise IncidentContainmentBlocked("active_execution_in_progress")
            self.review_ai_application(
                tenant_id=kwargs["tenant_id"],
                reviewer_subject=kwargs["actor_subject"],
                request_id=kwargs["request_id"],
                application_id=incident["application_id"],
                new_status="suspended",
                rationale=kwargs["rationale"],
                conditions={},
            )
            containment_action = "application_suspended"
        elif application["status"] == "pending":
            containment_action = "application_not_approved"
        elif application["status"] == "suspended":
            containment_action = "application_already_suspended"
        elif application["status"] == "revoked":
            containment_action = "application_already_revoked"
        else:
            raise IncidentUpdateError("unsupported_application_status")
        previous = dict(incident)
        now = datetime.now(UTC)
        incident.update({
            "status": "contained", "containment_action": containment_action,
            "version": incident["version"] + 1, "updated_at": now,
        })
        history = self.security_incident_history[key]
        history.append({
            "history_id": len(history) + 1, "tenant_id": kwargs["tenant_id"],
            "incident_id": str(kwargs["incident_id"]),
            "actor_subject": kwargs["actor_subject"], "event_type": "contained",
            "rationale": kwargs["rationale"], "previous_state": previous,
            "new_state": dict(incident), "occurred_at": now,
        })
        self.audits.append({
            "event_type": "security_incident_contained", "tenant_id": kwargs["tenant_id"],
            "principal_id": kwargs["actor_subject"], "request_id": kwargs["request_id"],
            "details": {
                "incident_id": str(kwargs["incident_id"]),
                "application_id": incident["application_id"],
                "containment_action": containment_action,
            },
        })
        return dict(incident)

    def issue_permit(self, **kwargs: Any) -> PermitRecord:
        application_id = kwargs.get("workload_application_id")
        if application_id is not None:
            application = self.ai_applications.get(
                (kwargs["tenant_id"], str(application_id))
            )
            if application is None:
                raise WorkloadApprovalError("workload_unregistered")
            if application.get("status") != "approved":
                reason = {
                    "pending": "workload_pending",
                    "suspended": "workload_suspended",
                    "revoked": "workload_revoked",
                }.get(application.get("status"), "workload_not_approved")
                raise WorkloadApprovalError(reason)
        permit_id = str(uuid4())
        permit = PermitRecord(
            permit_id=permit_id,
            tenant_id=kwargs["tenant_id"],
            principal_id=kwargs["principal_id"],
            action=kwargs["action"],
            resource_id=kwargs["resource_id"],
            arguments_digest=kwargs["arguments_digest"],
            context_digest=kwargs["context_digest"],
            policy_revision=kwargs["policy_revision"],
            decision_id=kwargs["decision_id"],
            status="issued",
            expires_at=datetime.now(UTC) + timedelta(seconds=kwargs["ttl_seconds"]),
        )
        self.permits[permit_id] = permit
        self.audits.append({"event_type": "permit_issued", **kwargs})
        return permit

    def get_permit(self, permit_id: Any, tenant_id: str, principal_id: str) -> PermitRecord | None:
        item = self.permits.get(str(permit_id))
        if item and (item.tenant_id, item.principal_id) == (tenant_id, principal_id):
            return item
        return None

    def revoke_permit(
        self, permit_id: Any, tenant_id: str, principal_id: str, reason: str,
        request_id: str | None,
    ) -> None:
        item = self.get_permit(permit_id, tenant_id, principal_id)
        if item and item.status == "issued":
            self.permits[item.permit_id] = replace(item, status="revoked")
            self.audits.append({"event_type": "permit_revoked", "reason_code": reason})

    def create_ai_risk(self, **kwargs: Any) -> dict[str, Any]:
        self._require_directory_subject(kwargs["tenant_id"], kwargs["owner_subject"])
        application_key = (kwargs["tenant_id"], str(kwargs["application_id"]))
        if application_key not in self.ai_applications:
            raise ValueError("application_not_found")
        risk_id = str(kwargs["risk_id"])
        key = (kwargs["tenant_id"], risk_id)
        if key in self.ai_risks:
            raise ValueError("risk_already_exists")
        now = datetime.now(UTC)
        row = {
            "tenant_id": kwargs["tenant_id"],
            "risk_id": risk_id,
            "application_id": str(kwargs["application_id"]),
            "category": kwargs["category"],
            "title": kwargs["title"],
            "description": kwargs["description"],
            "likelihood": kwargs["likelihood"],
            "impact": kwargs["impact"],
            "mitigation_plan": kwargs["mitigation_plan"],
            "owner_subject": kwargs["owner_subject"],
            "review_due_at": kwargs["review_due_at"],
            "status": "open",
            "residual_likelihood": None,
            "residual_impact": None,
            "version": 1,
            "created_by": kwargs["actor_subject"],
            "created_at": now,
            "updated_at": now,
        }
        self.ai_risks[key] = row
        self.ai_risk_history[key] = [{
            "history_id": 1, "tenant_id": kwargs["tenant_id"], "risk_id": risk_id,
            "actor_subject": kwargs["actor_subject"], "event_type": "created",
            "rationale": "Initial risk registration", "previous_state": None,
            "new_state": dict(row), "occurred_at": now,
        }]
        self.audits.append({
            "event_type": "ai_risk_created", "tenant_id": kwargs["tenant_id"],
            "principal_id": kwargs["actor_subject"], "request_id": kwargs["request_id"],
            "details": {"risk_id": risk_id, "application_id": str(kwargs["application_id"])},
        })
        return dict(row)

    def list_ai_risks(
        self, tenant_id: str, principal_id: str, *,
        application_id: Any = None, status: str | None = None, limit: int = 100,
    ):
        rows = [
            dict(row) for (tenant, _), row in self.ai_risks.items()
            if tenant == tenant_id
            and (application_id is None or row["application_id"] == str(application_id))
            and (status is None or row["status"] == status)
        ]
        rows.sort(key=lambda row: row["updated_at"], reverse=True)
        return rows[:limit]

    def get_ai_risk(self, tenant_id: str, principal_id: str, risk_id: Any):
        row = self.ai_risks.get((tenant_id, str(risk_id)))
        return dict(row) if row else None

    def list_ai_risk_history(
        self, tenant_id: str, principal_id: str, risk_id: Any, *, limit: int = 100
    ):
        rows = self.ai_risk_history.get((tenant_id, str(risk_id)), [])
        return [dict(row) for row in reversed(rows[-limit:])]

    def update_ai_risk(self, **kwargs: Any):
        self._require_directory_subject(kwargs["tenant_id"], kwargs["owner_subject"])
        key = (kwargs["tenant_id"], str(kwargs["risk_id"]))
        row = self.ai_risks.get(key)
        if row is None:
            return None
        if row["version"] != kwargs["expected_version"]:
            raise RiskVersionConflict("risk_version_conflict")
        if row["status"] == "closed":
            raise RiskUpdateError("closed_risk_terminal")
        if kwargs["status"] == "closed":
            active_tasks = any(
                item["tenant_id"] == kwargs["tenant_id"]
                and item["risk_id"] == str(kwargs["risk_id"])
                and item["status"] in {"open", "in_progress"}
                for item in self.ai_risk_mitigations.values()
            )
            pending_evidence = any(
                item["tenant_id"] == kwargs["tenant_id"]
                and item["risk_id"] == str(kwargs["risk_id"])
                and item["verification_status"] == "pending"
                for item in self.ai_risk_mitigation_evidence.values()
            )
            if active_tasks or pending_evidence:
                raise RiskUpdateError("risk_mitigations_or_evidence_unresolved")
        now = datetime.now(UTC)
        previous = dict(row)
        row.update({
            "category": kwargs["category"], "title": kwargs["title"],
            "description": kwargs["description"], "likelihood": kwargs["likelihood"],
            "impact": kwargs["impact"], "mitigation_plan": kwargs["mitigation_plan"],
            "owner_subject": kwargs["owner_subject"], "review_due_at": kwargs["review_due_at"],
            "status": kwargs["status"], "residual_likelihood": kwargs["residual_likelihood"],
            "residual_impact": kwargs["residual_impact"], "version": row["version"] + 1,
            "updated_at": now,
        })
        event_type = (
            "status_changed" if previous["status"] != row["status"]
            else "reassessed" if (
                previous["likelihood"] != row["likelihood"]
                or previous["impact"] != row["impact"]
                or previous["residual_likelihood"] != row["residual_likelihood"]
                or previous["residual_impact"] != row["residual_impact"]
            ) else "updated"
        )
        history = self.ai_risk_history[key]
        history.append({
            "history_id": len(history) + 1, "tenant_id": kwargs["tenant_id"],
            "risk_id": str(kwargs["risk_id"]), "actor_subject": kwargs["actor_subject"],
            "event_type": event_type, "rationale": kwargs["rationale"],
            "previous_state": previous, "new_state": dict(row), "occurred_at": now,
        })
        self.audits.append({
            "event_type": "ai_risk_updated", "tenant_id": kwargs["tenant_id"],
            "principal_id": kwargs["actor_subject"], "request_id": kwargs["request_id"],
            "details": {"risk_id": str(kwargs["risk_id"]), "version": row["version"]},
        })
        return dict(row)

    def create_ai_risk_mitigation(self, **kwargs: Any) -> dict[str, Any] | None:
        self._require_directory_subject(kwargs["tenant_id"], kwargs["owner_subject"])
        risk_key = (kwargs["tenant_id"], str(kwargs["risk_id"]))
        risk = self.ai_risks.get(risk_key)
        if risk is None:
            return None
        if risk["status"] not in {"open", "mitigating"}:
            raise RiskUpdateError("risk_not_open_for_mitigation")
        mitigation_id = str(kwargs["mitigation_id"])
        key = (kwargs["tenant_id"], str(kwargs["risk_id"]), mitigation_id)
        if key in self.ai_risk_mitigations:
            raise ValueError("mitigation_already_exists")
        now = datetime.now(UTC)
        row = {
            "tenant_id": kwargs["tenant_id"], "risk_id": str(kwargs["risk_id"]),
            "mitigation_id": mitigation_id, "title": kwargs["title"],
            "description": kwargs["description"], "owner_subject": kwargs["owner_subject"],
            "due_at": kwargs["due_at"], "status": "open", "version": 1,
            "created_by": kwargs["actor_subject"], "created_at": now, "updated_at": now,
        }
        self.ai_risk_mitigations[key] = row
        self.ai_risk_mitigation_history[key] = [{
            "history_id": 1, "tenant_id": kwargs["tenant_id"], "risk_id": str(kwargs["risk_id"]),
            "mitigation_id": mitigation_id, "actor_subject": kwargs["actor_subject"],
            "event_type": "created", "rationale": "Initial mitigation task assignment",
            "previous_state": None, "new_state": dict(row), "occurred_at": now,
        }]
        self.audits.append({
            "event_type": "ai_risk_mitigation_created", "tenant_id": kwargs["tenant_id"],
            "principal_id": kwargs["actor_subject"], "request_id": kwargs["request_id"],
            "details": {"risk_id": str(kwargs["risk_id"]), "mitigation_id": mitigation_id},
        })
        return dict(row)

    def list_ai_risk_mitigations(self, tenant_id, principal_id, risk_id, *, limit=100):
        rows = [
            dict(row) for (tenant, risk, _), row in self.ai_risk_mitigations.items()
            if tenant == tenant_id and risk == str(risk_id)
        ]
        rows.sort(key=lambda row: row["updated_at"], reverse=True)
        return rows[:limit]

    def get_ai_risk_mitigation(self, tenant_id, principal_id, risk_id, mitigation_id):
        row = self.ai_risk_mitigations.get((tenant_id, str(risk_id), str(mitigation_id)))
        return dict(row) if row else None

    def list_ai_risk_mitigation_history(
        self, tenant_id, principal_id, risk_id, mitigation_id, *, limit=100
    ):
        rows = self.ai_risk_mitigation_history.get(
            (tenant_id, str(risk_id), str(mitigation_id)), []
        )
        return [dict(row) for row in reversed(rows[-limit:])]

    def update_ai_risk_mitigation(self, **kwargs):
        self._require_directory_subject(kwargs["tenant_id"], kwargs["owner_subject"])
        key = (kwargs["tenant_id"], str(kwargs["risk_id"]), str(kwargs["mitigation_id"]))
        row = self.ai_risk_mitigations.get(key)
        if row is None:
            return None
        if row["version"] != kwargs["expected_version"]:
            raise RiskVersionConflict("mitigation_version_conflict")
        if row["status"] in {"completed", "cancelled"}:
            raise RiskUpdateError("mitigation_task_terminal")
        allowed = (
            row["status"] == kwargs["status"]
            or row["status"] == "open" and kwargs["status"] in {"in_progress", "completed", "cancelled"}
            or row["status"] == "in_progress" and kwargs["status"] in {"open", "completed", "cancelled"}
        )
        if not allowed:
            raise RiskUpdateError("invalid_mitigation_transition")
        evidence = [
            item for (tenant, risk, mitigation, _), item in self.ai_risk_mitigation_evidence.items()
            if (tenant, risk, mitigation) == key
        ]
        if kwargs["status"] == "completed" and (
            not any(item["verification_status"] == "accepted" for item in evidence)
            or any(item["verification_status"] == "pending" for item in evidence)
        ):
            raise RiskUpdateError("mitigation_completion_requires_accepted_evidence")
        before = dict(row)
        now = datetime.now(UTC)
        row.update({
            "title": kwargs["title"], "description": kwargs["description"],
            "owner_subject": kwargs["owner_subject"], "due_at": kwargs["due_at"],
            "status": kwargs["status"], "version": row["version"] + 1, "updated_at": now,
        })
        event_type = "status_changed" if before["status"] != row["status"] else "updated"
        history = self.ai_risk_mitigation_history[key]
        history.append({
            "history_id": len(history) + 1, "tenant_id": kwargs["tenant_id"],
            "risk_id": str(kwargs["risk_id"]), "mitigation_id": str(kwargs["mitigation_id"]),
            "actor_subject": kwargs["actor_subject"], "event_type": event_type,
            "rationale": kwargs["rationale"], "previous_state": before,
            "new_state": dict(row), "occurred_at": now,
        })
        self.audits.append({
            "event_type": "ai_risk_mitigation_updated", "tenant_id": kwargs["tenant_id"],
            "principal_id": kwargs["actor_subject"], "request_id": kwargs["request_id"],
            "details": {"risk_id": str(kwargs["risk_id"]), "mitigation_id": str(kwargs["mitigation_id"]),
                        "status": row["status"], "version": row["version"]},
        })
        return dict(row)

    def submit_ai_risk_mitigation_evidence(self, **kwargs):
        task_key = (kwargs["tenant_id"], str(kwargs["risk_id"]), str(kwargs["mitigation_id"]))
        risk = self.ai_risks.get((kwargs["tenant_id"], str(kwargs["risk_id"])))
        task = self.ai_risk_mitigations.get(task_key)
        if risk is None or task is None:
            return None
        if risk["status"] not in {"open", "mitigating"} or task["status"] not in {"open", "in_progress"}:
            raise RiskUpdateError("evidence_submission_not_allowed")
        evidence_id = str(kwargs["evidence_id"])
        key = (*task_key, evidence_id)
        if key in self.ai_risk_mitigation_evidence:
            raise ValueError("evidence_already_exists")
        now = datetime.now(UTC)
        row = {
            "tenant_id": kwargs["tenant_id"], "risk_id": str(kwargs["risk_id"]),
            "mitigation_id": str(kwargs["mitigation_id"]), "evidence_id": evidence_id,
            "evidence_type": kwargs["evidence_type"], "evidence_reference": kwargs["evidence_reference"],
            "sha256": kwargs["sha256"], "description": kwargs["description"],
            "submitted_by": kwargs["actor_subject"], "verification_status": "pending",
            "version": 1, "verified_by": None, "verification_rationale": None,
            "verified_at": None, "created_at": now,
        }
        self.ai_risk_mitigation_evidence[key] = row
        self.ai_risk_mitigation_evidence_history[key] = [{
            "history_id": 1, "tenant_id": kwargs["tenant_id"], "risk_id": str(kwargs["risk_id"]),
            "mitigation_id": str(kwargs["mitigation_id"]), "evidence_id": evidence_id,
            "actor_subject": kwargs["actor_subject"], "event_type": "submitted",
            "rationale": "Evidence submitted for independent review", "previous_state": None,
            "new_state": dict(row), "occurred_at": now,
        }]
        self.audits.append({
            "event_type": "ai_risk_mitigation_evidence_submitted", "tenant_id": kwargs["tenant_id"],
            "principal_id": kwargs["actor_subject"], "request_id": kwargs["request_id"],
            "details": {"risk_id": str(kwargs["risk_id"]), "mitigation_id": str(kwargs["mitigation_id"]),
                        "evidence_id": evidence_id, "evidence_type": kwargs["evidence_type"]},
        })
        return dict(row)

    def store_ai_risk_mitigation_evidence_blob(self, **kwargs: Any):
        key = (
            kwargs["tenant_id"], str(kwargs["risk_id"]),
            str(kwargs["mitigation_id"]), str(kwargs["evidence_id"]),
        )
        if key in self.ai_risk_mitigation_evidence_blobs:
            error = ValueError("evidence_artifact_already_exists")
            error.sqlstate = "23505"
            raise error
        evidence = self.ai_risk_mitigation_evidence.get(key)
        if evidence is None or evidence["verification_status"] != "pending":
            error = ValueError("evidence_artifact_upload_not_permitted")
            error.sqlstate = "22023"
            raise error
        if evidence["sha256"] != kwargs["sha256"]:
            error = ValueError("evidence_artifact_digest_mismatch")
            error.sqlstate = "22023"
            raise error
        now = datetime.now(UTC)
        row = {
            **{name: kwargs[name] for name in (
                "tenant_id", "risk_id", "mitigation_id", "evidence_id", "sha256",
                "content_type", "content_length", "encryption_key_id", "nonce", "ciphertext",
            )},
            "uploaded_by": kwargs["actor_subject"],
            "uploaded_at": now,
        }
        self.ai_risk_mitigation_evidence_blobs[key] = row
        self.record_audit(
            tenant_id=kwargs["tenant_id"],
            principal_id=kwargs["actor_subject"],
            request_id=kwargs["request_id"],
            event_type="ai_risk_evidence_artifact_uploaded",
            action="ai_risk_evidence.artifact.upload",
            resource_id=str(kwargs["evidence_id"]),
            reason_code="encrypted_artifact_stored",
            details={
                "sha256": kwargs["sha256"],
                "content_type": kwargs["content_type"],
                "content_length": kwargs["content_length"],
            },
        )
        return dict(row)

    def get_ai_risk_mitigation_evidence_blob(
        self, tenant_id: str, principal_id: str,
        risk_id: Any, mitigation_id: Any, evidence_id: Any,
    ):
        row = self.ai_risk_mitigation_evidence_blobs.get(
            (tenant_id, str(risk_id), str(mitigation_id), str(evidence_id))
        )
        return dict(row) if row else None

    def list_ai_risk_mitigation_evidence(
        self, tenant_id, principal_id, risk_id, mitigation_id, *, limit=100
    ):
        rows = [
            dict(row) for (tenant, risk, mitigation, _), row in self.ai_risk_mitigation_evidence.items()
            if (tenant, risk, mitigation) == (tenant_id, str(risk_id), str(mitigation_id))
        ]
        rows.sort(key=lambda row: row["created_at"], reverse=True)
        return rows[:limit]

    def get_ai_risk_mitigation_evidence(
        self, tenant_id, principal_id, risk_id, mitigation_id, evidence_id
    ):
        row = self.ai_risk_mitigation_evidence.get(
            (tenant_id, str(risk_id), str(mitigation_id), str(evidence_id))
        )
        return dict(row) if row else None

    def list_ai_risk_mitigation_evidence_history(
        self, tenant_id, principal_id, risk_id, mitigation_id, evidence_id, *, limit=100
    ):
        rows = self.ai_risk_mitigation_evidence_history.get(
            (tenant_id, str(risk_id), str(mitigation_id), str(evidence_id)), []
        )
        return [dict(row) for row in reversed(rows[-limit:])]

    def verify_ai_risk_mitigation_evidence(self, **kwargs):
        key = (
            kwargs["tenant_id"], str(kwargs["risk_id"]),
            str(kwargs["mitigation_id"]), str(kwargs["evidence_id"]),
        )
        risk = self.ai_risks.get((kwargs["tenant_id"], str(kwargs["risk_id"])))
        row = self.ai_risk_mitigation_evidence.get(key)
        if risk is None or row is None:
            return None
        if risk["status"] == "closed" or row["verification_status"] != "pending":
            raise RiskUpdateError("evidence_not_pending")
        if row["version"] != kwargs["expected_version"]:
            raise RiskVersionConflict("evidence_version_conflict")
        if row["submitted_by"] == kwargs["actor_subject"]:
            raise RiskUpdateError("evidence_submitter_cannot_verify")
        before = dict(row)
        now = datetime.now(UTC)
        row.update({
            "verification_status": kwargs["decision"], "version": row["version"] + 1,
            "verified_by": kwargs["actor_subject"], "verification_rationale": kwargs["rationale"],
            "verified_at": now,
        })
        history = self.ai_risk_mitigation_evidence_history[key]
        history.append({
            "history_id": len(history) + 1, "tenant_id": kwargs["tenant_id"],
            "risk_id": str(kwargs["risk_id"]), "mitigation_id": str(kwargs["mitigation_id"]),
            "evidence_id": str(kwargs["evidence_id"]), "actor_subject": kwargs["actor_subject"],
            "event_type": "verified", "rationale": kwargs["rationale"],
            "previous_state": before, "new_state": dict(row), "occurred_at": now,
        })
        self.audits.append({
            "event_type": "ai_risk_mitigation_evidence_verified", "tenant_id": kwargs["tenant_id"],
            "principal_id": kwargs["actor_subject"], "request_id": kwargs["request_id"],
            "details": {"risk_id": str(kwargs["risk_id"]), "mitigation_id": str(kwargs["mitigation_id"]),
                        "evidence_id": str(kwargs["evidence_id"]), "version": row["version"]},
        })
        return dict(row)

    def record_audit(self, **kwargs: Any) -> None:
        self.audits.append(kwargs)
        self.audit_events.append({
            "event_id": len(self.audit_events) + 1,
            "occurred_at": datetime.now(UTC),
            "request_id": kwargs.get("request_id"),
            "tenant_id": kwargs["tenant_id"],
            "principal_id": kwargs["principal_id"],
            "event_type": kwargs["event_type"],
            "action": kwargs.get("action"),
            "resource_id": kwargs.get("resource_id"),
            "permit_id": kwargs.get("permit_id"),
            "execution_id": kwargs.get("execution_id"),
            "reason_code": kwargs.get("reason_code"),
            "policy_revision": kwargs.get("policy_revision"),
            "decision_id": kwargs.get("decision_id"),
            "details": dict(kwargs.get("details") or {}),
        })

    def list_audit_events(
        self, tenant_id: str, principal_id: str, *,
        event_type: str | None = None, since: datetime | None = None,
        before_event_id: int | None = None, limit: int = 100,
    ):
        rows = [
            dict(row) for row in self.audit_events
            if row["tenant_id"] == tenant_id
            and (event_type is None or row["event_type"] == event_type)
            and (since is None or row["occurred_at"] >= since)
            and (before_event_id is None or row["event_id"] < before_event_id)
        ]
        rows.sort(key=lambda row: row["event_id"], reverse=True)
        return rows[:limit]

    def get_audit_events_by_ids(
        self, tenant_id: str, principal_id: str, event_ids: list[int]
    ):
        selected = set(event_ids)
        rows = [
            dict(row) for row in self.audit_events
            if row["tenant_id"] == tenant_id and row["event_id"] in selected
        ]
        rows.sort(key=lambda row: row["event_id"], reverse=True)
        return rows

    def evaluate_internal_security_alerts(
        self, *, tenant_id: str, actor_subject: str, request_id: str | None,
        threshold: int = 5, window_seconds: int = 300,
    ) -> int:
        # Scope-only in-memory fixture; PostgreSQL tests exercise shared locks and receipts.
        return self.evaluate_security_alerts(
            tenant_id=tenant_id, actor_subject=actor_subject, request_id=request_id,
            threshold=threshold, window_seconds=window_seconds,
        )

    def evaluate_security_alerts(
        self, *, tenant_id: str, actor_subject: str, request_id: str | None,
        threshold: int = 5, window_seconds: int = 300,
    ) -> int:
        from collections import defaultdict
        from datetime import timedelta
        groups: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
        cutoff = datetime.now(UTC) - timedelta(seconds=window_seconds)
        for event in self.audit_events:
            if (
                event["tenant_id"] == tenant_id
                and event["principal_id"]
                and event["event_type"] in {"authorization_denied", "workload_authorization_denied"}
                and event["occurred_at"] >= cutoff
            ):
                groups[(event["principal_id"], event["event_type"])].append(event)
        changed = 0
        for (principal_id, event_type), events in groups.items():
            if len(events) < threshold:
                continue
            fingerprint = f"{tenant_id}:{principal_id}:{event_type}"
            key = (tenant_id, fingerprint)
            now = datetime.now(UTC)
            alert = self.security_alerts.get(key)
            inserted = alert is None or alert["status"] == "resolved"
            if inserted:
                alert = {
                    "tenant_id": tenant_id, "alert_id": str(uuid4()),
                    "rule_id": "repeated_authorization_denials_v1",
                    "fingerprint": fingerprint,
                    "severity": "critical" if len(events) >= 20 else "high" if len(events) >= 10 else "medium",
                    "status": "open", "title": "Repeated authorization denials",
                    "description": "Repeated authorization denials exceeded the configured event threshold.",
                    "principal_id": principal_id, "source_event_type": event_type,
                    "first_seen_at": min(item["occurred_at"] for item in events),
                    "last_seen_at": max(item["occurred_at"] for item in events),
                    "event_count": len(events),
                    "evidence_event_ids": [item["event_id"] for item in sorted(events,key=lambda x:x["event_id"],reverse=True)[:100]],
                    "acknowledged_by": None, "resolved_by": None,
                    "version": 1, "created_at": now, "updated_at": now,
                }
                self.security_alerts[key] = alert
                history_event = "created"
            else:
                latest = max(item["occurred_at"] for item in events)
                if latest == alert["last_seen_at"] and len(events) == alert["event_count"]:
                    continue
                alert.update({
                    "last_seen_at": latest, "event_count": len(events),
                    "evidence_event_ids": [item["event_id"] for item in sorted(events,key=lambda x:x["event_id"],reverse=True)[:100]],
                    "version": alert["version"] + 1, "updated_at": now,
                })
                history_event = "refreshed"
            history = self.security_alert_history.setdefault(key, [])
            history.append({
                "history_id": len(history) + 1, "tenant_id": tenant_id,
                "alert_id": alert["alert_id"], "actor_subject": actor_subject,
                "event_type": history_event,
                "rationale": "Repeated-denial detection rule evaluated against recent audit events.",
                "snapshot": dict(alert), "occurred_at": now,
            })
            self.audits.append({
                "event_type": "security_alert_created" if inserted else "security_alert_refreshed",
                "tenant_id": tenant_id, "principal_id": actor_subject,
                "request_id": request_id, "details": {"alert_id": alert["alert_id"]},
            })
            changed += 1
        return changed

    def list_security_alerts(
        self, tenant_id: str, principal_id: str, *,
        status: str | None = None, limit: int = 100,
    ):
        rows = [
            dict(row) for (tenant, _), row in self.security_alerts.items()
            if tenant == tenant_id and (status is None or row["status"] == status)
        ]
        rows.sort(key=lambda row: row["updated_at"], reverse=True)
        return rows[:limit]

    def get_security_alert(self, tenant_id: str, principal_id: str, alert_id: Any):
        row = next((
            item for (tenant, _), item in self.security_alerts.items()
            if tenant == tenant_id and item["alert_id"] == str(alert_id)
        ), None)
        return dict(row) if row else None

    def list_security_alert_history(
        self, tenant_id: str, principal_id: str, alert_id: Any, *, limit: int = 100
    ):
        key = next((
            key for key, item in self.security_alerts.items()
            if key[0] == tenant_id and item["alert_id"] == str(alert_id)
        ), None)
        rows = self.security_alert_history.get(key, []) if key else []
        return [dict(row) for row in reversed(rows[-limit:])]

    def update_security_alert(self, **kwargs: Any):
        key = next((
            key for key, item in self.security_alerts.items()
            if key[0] == kwargs["tenant_id"] and item["alert_id"] == str(kwargs["alert_id"])
        ), None)
        if key is None:
            return None
        row = self.security_alerts[key]
        if row["version"] != kwargs["expected_version"]:
            raise AlertVersionConflict("alert_version_conflict")
        allowed = {
            "open": {"acknowledged", "resolved"},
            "acknowledged": {"resolved"},
            "resolved": set(),
        }
        new_status = kwargs["new_status"]
        if new_status not in allowed[row["status"]]:
            raise AlertUpdateError("invalid_alert_transition")
        row["status"] = new_status
        if new_status == "acknowledged":
            row["acknowledged_by"] = kwargs["actor_subject"]
        if new_status == "resolved":
            row["resolved_by"] = kwargs["actor_subject"]
        row["version"] += 1
        row["updated_at"] = datetime.now(UTC)
        history = self.security_alert_history[key]
        history.append({
            "history_id": len(history) + 1, "tenant_id": kwargs["tenant_id"],
            "alert_id": row["alert_id"], "actor_subject": kwargs["actor_subject"],
            "event_type": new_status, "rationale": kwargs["rationale"],
            "snapshot": dict(row), "occurred_at": row["updated_at"],
        })
        self.audits.append({
            "event_type": "security_alert_status_changed",
            "tenant_id": kwargs["tenant_id"], "principal_id": kwargs["actor_subject"],
            "request_id": kwargs["request_id"], "details": {"alert_id": row["alert_id"], "status": new_status},
        })
        return dict(row)

    def claim_execution(self, **kwargs: Any) -> ClaimResult:
        self.claim_count += 1
        key = (kwargs["tenant_id"], kwargs["principal_id"], kwargs["idempotency_key"])
        req_hash = (
            kwargs["permit_id"], kwargs["action"], kwargs["resource_id"],
            kwargs["arguments_digest"], kwargs["context_digest"], kwargs["policy_revision"],
        )
        workload = kwargs["context"].get("workload")
        if workload is not None:
            application = self.ai_applications.get(
                (kwargs["tenant_id"], str(workload.get("application_id")))
            )
            if application is None:
                reason = "workload_unregistered"
            elif application.get("status") != "approved":
                reason = {
                    "pending": "workload_pending",
                    "suspended": "workload_suspended",
                    "revoked": "workload_revoked",
                }.get(application.get("status"), "workload_not_approved")
            else:
                reason = None
            if reason is not None:
                permit = self.get_permit(
                    kwargs["permit_id"], kwargs["tenant_id"], kwargs["principal_id"]
                )
                if permit is not None and permit.status == "issued":
                    self.revoke_permit(
                        kwargs["permit_id"], kwargs["tenant_id"], kwargs["principal_id"],
                        reason, kwargs.get("request_id"),
                    )
                self.audits.append({
                    "event_type": "execution_rejected",
                    "tenant_id": kwargs["tenant_id"],
                    "principal_id": kwargs["principal_id"],
                    "reason_code": reason,
                    "permit_id": kwargs["permit_id"],
                })
                return ClaimResult("rejected", reason=reason)
        previous_id = self.idempotency.get(key)
        replay_execution_id = kwargs.get("replay_execution_id")
        if replay_execution_id is not None and str(replay_execution_id) != previous_id:
            return ClaimResult("rejected", reason="prior_execution_not_found")
        if previous_id:
            previous = self.executions[previous_id]
            if previous["request"] != req_hash:
                return ClaimResult("conflict", reason="idempotency_key_reused_for_different_request")
            if previous["status"] == "succeeded":
                return ClaimResult(
                    "replayed_success", execution_id=previous_id,
                    status="succeeded", result=previous["result"],
                )
            if previous["status"] == "executing":
                return ClaimResult("in_progress", execution_id=previous_id, status="executing")
            if previous["status"] == "unknown":
                return ClaimResult("outcome_unknown", execution_id=previous_id, status="unknown")
            return ClaimResult("failed", execution_id=previous_id, status="failed")
        permit = self.get_permit(kwargs["permit_id"], kwargs["tenant_id"], kwargs["principal_id"])
        if not permit:
            return ClaimResult("rejected", reason="invalid_permit")
        if permit.status != "issued":
            prior = self.executions.get(permit.permit_id)
            if prior:
                return ClaimResult("in_progress", execution_id=permit.permit_id, status=prior["status"])
            return ClaimResult("rejected", reason="permit_not_issued")
        if permit.expires_at <= datetime.now(UTC):
            return ClaimResult("rejected", reason="permit_expired")
        if (permit.action, permit.resource_id) != (kwargs["action"], kwargs["resource_id"]):
            return ClaimResult("rejected", reason="operation_mismatch")
        if permit.arguments_digest != kwargs["arguments_digest"]:
            return ClaimResult("rejected", reason="arguments_mismatch")
        if permit.context_digest != kwargs["context_digest"]:
            return ClaimResult("rejected", reason="context_changed")
        if permit.policy_revision != kwargs["policy_revision"]:
            return ClaimResult("rejected", reason="stale_policy")
        execution_id = str(uuid4())
        self.idempotency[key] = execution_id
        self.executions[execution_id] = {
            "request": req_hash, "status": "executing", "result": None,
            "tenant_id": kwargs["tenant_id"], "principal_id": kwargs["principal_id"],
            "permit_id": permit.permit_id, "action": kwargs["action"],
            "resource_id": kwargs["resource_id"],
            "workload_subject": (kwargs["context"].get("workload") or {}).get("subject"),
        }
        self.permits[permit.permit_id] = replace(permit, status="executing")
        return ClaimResult("claimed", execution_id=execution_id, status="executing")

    def finish_execution(
        self, *, execution_id: str, tenant_id: str, principal_id: str,
        outcome: str, result: dict[str, Any] | None,
        error_code: str | None, request_id: str | None,
    ) -> None:
        item = self.executions[execution_id]
        if (item["tenant_id"], item["principal_id"]) != (tenant_id, principal_id):
            raise RuntimeError("execution tenant/principal mismatch")
        item["status"] = outcome
        item["result"] = result
        item["error_code"] = error_code
        permit = self.permits[item["permit_id"]]
        self.permits[item["permit_id"]] = replace(permit, status=outcome)

    def get_execution_status(
        self,
        execution_id: Any,
        tenant_id: str,
        principal_id: str,
        *,
        workload_subject: str | None = None,
    ) -> dict[str, Any] | None:
        item = self.executions.get(str(execution_id))
        if not item or (item["tenant_id"], item["principal_id"]) != (tenant_id, principal_id):
            return None
        if workload_subject is not None:
            if item.get("workload_subject") != workload_subject:
                return None
            application = self.ai_applications.get(
                (tenant_id, self.ai_application_workloads.get((tenant_id, workload_subject), ""))
            )
            if application is None or application.get("status") != "approved":
                return None
        return {
            "execution_id": str(execution_id),
            "status": item["status"],
            "error_code": item.get("error_code"),
            "action": item["action"],
            "resource_id": item["resource_id"],
            "policy_revision": POLICY_REVISION,
            "created_at": datetime.now(UTC).isoformat(),
            "started_at": datetime.now(UTC).isoformat(),
            "finished_at": datetime.now(UTC).isoformat() if item["status"] != "executing" else None,
        }


class RecordingAdapter:
    def __init__(self, actions: set[str] | None = None) -> None:
        self.actions = actions or {"file.read"}
        self.requests = []

    def supports(self, action: str, arguments: dict[str, Any], context: dict[str, Any]) -> bool:
        return action in self.actions

    def execute(self, request: Any) -> dict[str, Any]:
        self.requests.append(request)
        return {"ok": True, "resource_id": request.resource_id}


def make_settings(
    *, enforce_ai_application_registry: bool = False,
    enforce_enterprise_policy: bool = False,
) -> Settings:
    return Settings(
        database_url="postgresql://test:test@localhost/test",
        tenant_context_hmac_key=bytes.fromhex("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"),
        tenant_context_key_id="v1",
        opa_url="http://opa:8181",
        opa_decision_path="/v1/data/paca/authz/decision",
        opa_timeout_seconds=2,
        expected_policy_revision=POLICY_REVISION,
        jwt_issuer="https://identity.example.org/",
        jwt_audience="paca-api",
        jwt_jwks_url="https://identity.example.org/.well-known/jwks.json",
        jwt_timeout_seconds=5,
        permit_ttl_seconds=30,
        execution_timeout_seconds=10,
        api_base_url=None,
        api_routes={},
        api_bearer_token=None,
        file_root=None,
        evidence_encryption_key=bytes.fromhex("22" * 32),
        evidence_encryption_key_id="test-evidence-v1",
        enforce_ai_application_registry=enforce_ai_application_registry,
        enforce_enterprise_policy=enforce_enterprise_policy,
    )


def make_client(
    store: FakeStore | None = None,
    opa: FakeOPA | None = None,
    adapter: Any = None,
    *,
    enforce_ai_application_registry: bool = False,
    enforce_enterprise_policy: bool = False,
):
    store = store or FakeStore()
    opa = opa or FakeOPA()
    adapter = adapter or RecordingAdapter()
    settings = make_settings(
        enforce_ai_application_registry=enforce_ai_application_registry,
        enforce_enterprise_policy=enforce_enterprise_policy,
    )
    app = create_app(
        settings=settings,
        store=store,
        opa=opa,  # type: ignore[arg-type]
        authenticator=FakeAuthenticator(),  # type: ignore[arg-type]
        adapter_router=AdapterRouter([adapter]),  # type: ignore[list-item]
    )
    return app, store, opa, adapter


def test_enforcement_readiness_requires_both_controls_and_healthy_dependencies():
    for registry, policy, expected in ((False, False, 503), (True, False, 503), (True, True, 200)):
        app, _, opa, _ = make_client(
            enforce_ai_application_registry=registry, enforce_enterprise_policy=policy,
        )
        with TestClient(app) as client:
            assert client.get("/readyz").status_code == 200
            response = client.get("/readyz/enforcement")
            assert response.status_code == expected
            assert response.headers["cache-control"] == "no-store"
            opa.fail = True
            assert client.get("/readyz/enforcement").status_code == 503


def auth_headers(token: str = "signed-by-test-idp") -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def authorize(client: TestClient, action: str = "file.read", resource_id: str = "file-1") -> dict[str, Any]:
    response = client.post(
        "/v1/authorizations",
        headers=auth_headers(),
        json={"action": action, "resource_id": resource_id, "arguments": {}},
    )
    assert response.status_code == 201, response.text
    return response.json()


def execute(
    client: TestClient, permit_id: str, action: str = "file.read",
    resource_id: str = "file-1", idempotency_key: str = "request-1",
):
    return client.post(
        "/v1/executions",
        headers={**auth_headers(), "Idempotency-Key": idempotency_key},
        json={
            "permit_id": permit_id, "action": action,
            "resource_id": resource_id, "arguments": {},
        },
    )


def test_internal_metrics_endpoint_requires_its_separate_bearer_token():
    token = "metrics-token-" + ("x" * 40)
    settings = replace(
        make_settings(),
        metrics_enabled=True,
        metrics_bearer_token=token,
    )
    store = FakeStore()
    app = create_app(
        settings=settings,
        store=store,
        opa=FakeOPA(),
        authenticator=FakeAuthenticator(),  # type: ignore[arg-type]
        adapter_router=AdapterRouter([RecordingAdapter()]),
    )
    with TestClient(app) as client:
        missing = client.get("/metrics")
        invalid = client.get("/metrics", headers={"Authorization": "Bearer wrong"})
        valid = client.get("/metrics", headers={"Authorization": f"Bearer {token}"})

    assert missing.status_code == 401
    assert invalid.status_code == 401
    assert valid.status_code == 200
    assert "paca_http_requests_total" in valid.text
    assert "paca_http_request_duration_seconds" in valid.text


def test_authentication_is_required_before_authorization():
    app, store, _, _ = make_client()
    with TestClient(app) as client:
        response = client.post(
            "/v1/authorizations",
            json={"action": "file.read", "resource_id": "file-1", "arguments": {}},
        )
    assert response.status_code == 401
    assert store.permits == {}


def test_authorization_rejects_caller_supplied_identity_fields():
    app, store, _opa, _adapter = make_client()
    with TestClient(app) as client:
        response = client.post(
            "/v1/authorizations",
            headers=auth_headers(),
            json={
                "action": "file.read",
                "resource_id": "file-1",
                "arguments": {},
                "tenant_id": "attacker-tenant",
                "principal_id": "attacker",
            },
        )
    assert response.status_code == 422
    assert store.permits == {}


def test_authorization_response_returns_verified_identity_and_context_binding():
    app, _store, _opa, _adapter = make_client()
    with TestClient(app) as client:
        authorization = authorize(client)

    assert authorization["tenant_id"] == "tenant-1"
    assert authorization["principal_id"] == "alice"
    assert len(authorization["context_digest"]) == 64
    assert all(ch in "0123456789abcdef" for ch in authorization["context_digest"])
    assert authorization["policy_revision"] == POLICY_REVISION


def test_successful_operation_replays_result_without_calling_adapter_twice():
    app, _store, opa, adapter = make_client()
    with TestClient(app) as client:
        permit = authorize(client)
        first = execute(client, permit["permit_id"])
        second = execute(client, permit["permit_id"])
        assert first.status_code == 200, first.text
        assert first.json()["status"] == "succeeded"
        assert second.status_code == 200, second.text
        assert second.json()["idempotent_replay"] is True
    assert len(adapter.requests) == 1
    assert len(opa.inputs) == 5


def test_replay_only_never_creates_an_effect_and_requires_original_execution_id():
    app, store, _opa, adapter = make_client()
    with TestClient(app) as client:
        permit = authorize(client)
        body = {
            "permit_id": permit["permit_id"], "action": "file.read",
            "resource_id": "file-1", "arguments": {},
            "replay_execution_id": str(uuid4()),
        }
        headers = {**auth_headers(), "Idempotency-Key": "request-1"}
        missing = client.post("/v1/executions", headers=headers, json=body)
        assert missing.status_code == 409
        assert missing.json()["detail"]["code"] == "prior_execution_not_found"
        assert not store.executions
        assert not adapter.requests

        first = execute(client, permit["permit_id"])
        assert first.status_code == 200
        wrong = client.post("/v1/executions", headers=headers, json=body)
        assert wrong.status_code == 409
        body["replay_execution_id"] = first.json()["execution_id"]
        replay = client.post("/v1/executions", headers=headers, json=body)
        assert replay.status_code == 200
        assert replay.json()["idempotent_replay"] is True
        assert replay.json()["execution_id"] == body["replay_execution_id"]
        assert len(adapter.requests) == 1


@pytest.mark.parametrize("change", ["owner", "deleted", "attributes", "denied", "revision", "unavailable"])
def test_output_release_rechecks_resource_and_opa_after_effect(change: str):
    store = FakeStore()
    opa = FakeOPA()

    class BoundaryChangingAdapter(RecordingAdapter):
        def execute(self, request: Any) -> dict[str, Any]:
            self.requests.append(request)
            if change == "owner":
                store.resources[("tenant-1", "file-1")]["owner_id"] = "mallory"
            elif change == "deleted":
                del store.resources[("tenant-1", "file-1")]
            elif change == "attributes":
                store.resources[("tenant-1", "file-1")]["attributes"]["relative_path"] = "other.txt"
            elif change == "denied":
                opa.allowed = False
            elif change == "revision":
                opa.policy_revision = "sha256:" + "a" * 64
            else:
                opa.fail = True
            return {"content": "protected-synthetic-output"}

    app, _, _, adapter = make_client(store=store, opa=opa, adapter=BoundaryChangingAdapter())
    with TestClient(app) as client:
        permit = authorize(client)
        response = execute(client, permit["permit_id"])
        assert response.status_code == 202, (change, response.text)
        body = response.json()
        assert body["retry_safe"] is False
        assert "protected-synthetic-output" not in response.text
        assert store.executions[body["execution_id"]]["result"] is None
        # Even if a denied/unavailable engine recovers, the operation must
        # not be invoked again using the spent permit.
        opa.allowed = True
        opa.fail = False
        opa.policy_revision = POLICY_REVISION
        retry = execute(client, permit["permit_id"])
        assert retry.status_code != 200
        assert len(adapter.requests) == 1


def test_cached_result_cannot_escape_resource_change_after_replay_claim():
    class ChangedReplayStore(FakeStore):
        def claim_execution(self, **kwargs: Any) -> ClaimResult:
            claim = super().claim_execution(**kwargs)
            if claim.disposition == "replayed_success":
                self.resources[("tenant-1", "file-1")]["owner_id"] = "mallory"
            return claim

    store = ChangedReplayStore()
    app, _, _, adapter = make_client(store=store)
    with TestClient(app) as client:
        permit = authorize(client)
        assert execute(client, permit["permit_id"]).status_code == 200
        replay = execute(client, permit["permit_id"])
        assert replay.status_code == 403, replay.text
        assert replay.json()["detail"]["code"] == "workload_output_withheld"
        assert "result" not in replay.json()
        assert len(adapter.requests) == 1


def test_resource_context_change_revokes_permit_before_effect():
    app, store, _, adapter = make_client()
    with TestClient(app) as client:
        permit = authorize(client)
        store.resources[("tenant-1", "file-1")]["owner_id"] = "mallory"
        response = execute(client, permit["permit_id"])
    assert response.status_code == 409
    assert response.json()["detail"]["code"] == "context_changed_reauthorize"
    assert adapter.requests == []
    assert store.permits[permit["permit_id"]].status == "revoked"


def test_policy_denial_is_audited_and_never_reaches_adapter():
    app, store, _, adapter = make_client(opa=FakeOPA(allowed=False))
    with TestClient(app) as client:
        response = client.post(
            "/v1/authorizations", headers=auth_headers(),
            json={"action": "file.read", "resource_id": "file-1", "arguments": {}},
        )
    assert response.status_code == 403
    assert any(item.get("event_type") == "authorization_denied" for item in store.audits)
    assert adapter.requests == []


def test_opa_failure_fails_closed_without_issuing_permit():
    opa = FakeOPA()
    opa.fail = True
    app, store, _, _ = make_client(opa=opa)
    with TestClient(app) as client:
        response = client.post(
            "/v1/authorizations", headers=auth_headers(),
            json={"action": "file.read", "resource_id": "file-1", "arguments": {}},
        )
    assert response.status_code == 503
    assert store.permits == {}


def test_unregistered_action_has_no_effect_adapter_and_is_not_claimed():
    app, store, _, adapter = make_client()
    with TestClient(app) as client:
        permit = authorize(client, action="document.read")
        response = execute(client, permit["permit_id"], action="document.read")
    assert response.status_code == 422
    assert response.json()["detail"]["code"] == "no_adapter_for_operation"
    assert store.claim_count == 0
    assert adapter.requests == []


def test_execution_status_is_scoped_to_authenticated_principal():
    app, _, _, _ = make_client()
    with TestClient(app) as client:
        permit = authorize(client)
        done = execute(client, permit["permit_id"])
        execution_id = done.json()["execution_id"]
        status = client.get(
            f"/v1/executions/{execution_id}", headers=auth_headers()
        )
        assert status.status_code == 200
        assert status.json()["status"] == "succeeded"
        other = client.get(
            f"/v1/executions/{execution_id}",
            headers={"Authorization": "Bearer not-valid"},
        )
        assert other.status_code == 401


def test_expired_permit_is_rejected_before_protected_effect():
    app, store, _opa, adapter = make_client()
    with TestClient(app) as client:
        permit = authorize(client)
        stored = store.permits[permit["permit_id"]]
        store.permits[permit["permit_id"]] = replace(
            stored, expires_at=datetime.now(UTC) - timedelta(seconds=1)
        )
        response = execute(client, permit["permit_id"])

    assert response.status_code == 409
    assert response.json()["detail"]["code"] == "permit_expired"
    assert adapter.requests == []


def test_argument_tampering_is_rejected_before_protected_effect():
    app, _store, _opa, adapter = make_client()
    with TestClient(app) as client:
        permit = authorize(client)
        response = client.post(
            "/v1/executions",
            headers={**auth_headers(), "Idempotency-Key": "tampered-arguments"},
            json={
                "permit_id": permit["permit_id"],
                "action": "file.read",
                "resource_id": "file-1",
                "arguments": {"path": "../../other-tenant/secret.txt"},
            },
        )

    assert response.status_code == 409
    assert response.json()["detail"]["code"] == "arguments_mismatch"
    assert adapter.requests == []


def test_action_and_resource_tampering_are_rejected_before_protected_effect():
    app, _store, _opa, adapter = make_client()
    with TestClient(app) as client:
        permit = authorize(client)
        action_mismatch = execute(
            client, permit["permit_id"], action="file.write",
            idempotency_key="tampered-action",
        )
        resource_mismatch = execute(
            client, permit["permit_id"], resource_id="file-2",
            idempotency_key="tampered-resource",
        )

    assert action_mismatch.status_code == 409
    assert action_mismatch.json()["detail"]["code"] == "operation_mismatch"
    assert resource_mismatch.status_code == 409
    assert resource_mismatch.json()["detail"]["code"] == "operation_mismatch"
    assert adapter.requests == []


def test_policy_denial_at_execution_revokes_permit_before_effect():
    app, store, opa, adapter = make_client()
    with TestClient(app) as client:
        permit = authorize(client)
        opa.allowed = False
        response = execute(client, permit["permit_id"])

    assert response.status_code == 403
    assert response.json()["detail"]["code"] == "authorization_denied_at_execution"
    assert store.permits[permit["permit_id"]].status == "revoked"
    assert any(
        item.get("event_type") == "execution_rejected"
        for item in store.audits
    )
    assert adapter.requests == []


def test_policy_revision_change_revokes_stale_permit_before_effect():
    app, store, opa, adapter = make_client()
    with TestClient(app) as client:
        permit = authorize(client)
        opa.policy_revision = "paca-test-new-policy-revision"
        response = execute(client, permit["permit_id"])

    assert response.status_code == 409
    assert response.json()["detail"]["code"] == "stale_policy_reauthorize"
    assert store.permits[permit["permit_id"]].status == "revoked"
    assert adapter.requests == []


def test_execution_status_is_not_disclosed_to_other_principals_or_tenants():
    app, _store, _opa, _adapter = make_client()
    with TestClient(app) as client:
        permit = authorize(client)
        done = execute(client, permit["permit_id"])
        execution_id = done.json()["execution_id"]
        same_tenant_other_principal = client.get(
            f"/v1/executions/{execution_id}",
            headers=auth_headers("signed-by-other-user"),
        )
        other_tenant = client.get(
            f"/v1/executions/{execution_id}",
            headers=auth_headers("signed-by-other-tenant"),
        )

    assert same_tenant_other_principal.status_code == 404
    assert other_tenant.status_code == 404


def register_test_application(
    client: TestClient, workload_subject: str = "workload-support"
) -> dict[str, Any]:
    response = client.post(
        "/v1/applications",
        headers=auth_headers("signed-by-admin"),
        json={
            "workload_subject": workload_subject,
            "name": "Customer Support AI",
            "owner_subject": "alice",
            "department_id": "customer-service",
            "provider": "example-provider",
            "model": "support-model-v1",
            "purpose": "Answer customer support questions using approved support records.",
            "environment": "demo",
            "data_scopes": ["support-records"],
        },
    )
    assert response.status_code == 201, response.text
    return response.json()


def review_test_application(
    client: TestClient,
    application_id: str,
    new_status: str,
    token: str = "signed-by-admin",
) -> Any:
    return client.post(
        f"/v1/applications/{application_id}/reviews",
        headers=auth_headers(token),
        json={
            "new_status": new_status,
            "rationale": f"Reviewed change to {new_status} for prototype validation.",
            "conditions": {"review_ticket": "DEMO-001"},
        },
    )


def test_ai_application_registry_routes_require_governance_roles_and_start_pending():
    app, store, _, _ = make_client()
    registration = {
        "workload_subject": "workload-support",
        "name": "Customer Support AI",
        "owner_subject": "alice",
        "department_id": "customer-service",
        "provider": "example-provider",
        "model": "support-model-v1",
        "purpose": "Answer customer support questions.",
        "environment": "demo",
        "data_scopes": ["support-records"],
    }
    with TestClient(app) as client:
        non_admin = client.post(
            "/v1/applications", headers=auth_headers(), json=registration
        )
        caller_selected_status = client.post(
            "/v1/applications",
            headers=auth_headers("signed-by-admin"),
            json={**registration, "status": "approved"},
        )
        created = client.post(
            "/v1/applications",
            headers=auth_headers("signed-by-admin"),
            json=registration,
        )
        inventory = client.get(
            "/v1/applications", headers=auth_headers("signed-by-security")
        )
        other_tenant_inventory = client.get(
            "/v1/applications",
            headers=auth_headers("signed-by-other-tenant-admin"),
        )

    assert non_admin.status_code == 403
    assert caller_selected_status.status_code == 422
    assert created.status_code == 201, created.text
    assert created.json()["status"] == "pending"
    assert created.json()["created_by"] == "admin-1"
    assert inventory.status_code == 200
    assert len(inventory.json()["items"]) == 1
    assert other_tenant_inventory.status_code == 200
    assert other_tenant_inventory.json()["items"] == []
    assert len(store.ai_applications) == 1
    assert any(audit.get("event_type") == "ai_application_registered" for audit in store.audits)


def test_ai_application_review_requires_rationale_and_preserves_terminal_revocation():
    app, store, _, _ = make_client()
    with TestClient(app) as client:
        application = register_test_application(client)
        application_id = application["application_id"]
        short_rationale = client.post(
            f"/v1/applications/{application_id}/reviews",
            headers=auth_headers("signed-by-security"),
            json={"new_status": "approved", "rationale": "ok", "conditions": {}},
        )
        self_approval = review_test_application(
            client, application_id, "approved", "signed-by-admin"
        )
        approved = review_test_application(
            client, application_id, "approved", "signed-by-security"
        )
        suspended = review_test_application(client, application_id, "suspended")
        restored = review_test_application(
            client, application_id, "approved", "signed-by-security"
        )
        revoked = review_test_application(client, application_id, "revoked")
        reapprove_revoked = review_test_application(
            client, application_id, "approved", "signed-by-security"
        )
        history = client.get(
            f"/v1/applications/{application_id}/reviews",
            headers=auth_headers("signed-by-auditor"),
        )

    assert short_rationale.status_code == 422
    assert self_approval.status_code == 409
    assert self_approval.json()["detail"]["code"] == "invalid_application_transition"
    assert approved.status_code == 200 and approved.json()["status"] == "approved"
    assert suspended.status_code == 200 and suspended.json()["status"] == "suspended"
    assert restored.status_code == 200 and restored.json()["status"] == "approved"
    assert revoked.status_code == 200 and revoked.json()["status"] == "revoked"
    assert reapprove_revoked.status_code == 409
    assert history.status_code == 200
    items = history.json()["items"]
    assert [item["new_status"] for item in reversed(items)] == [
        "approved", "suspended", "approved", "revoked"
    ]
    assert items[0]["reviewer_subject"] == "admin-1"
    assert items[0]["rationale"]
    assert len(store.ai_application_reviews[("tenant-1", application_id)]) == 4
    assert sum(
        audit.get("event_type") == "ai_application_status_changed"
        for audit in store.audits
    ) == 4


def test_active_execution_review_conflict_is_returned_to_reviewer():
    app, store, _, _ = make_client()
    with TestClient(app) as client:
        application = register_test_application(client)
        approved = review_test_application(
            client, application["application_id"], "approved", "signed-by-security"
        )
        assert approved.status_code == 200

        def reject_transition_while_effect_is_active(**_kwargs: Any):
            raise ApplicationTransitionError("active_execution_in_progress")

        # The PostgreSQL integration test exercises the real execution/row-lock
        # condition; this route test verifies its domain error reaches the reviewer
        # as a conflict rather than being converted into a generic service failure.
        store.review_ai_application = reject_transition_while_effect_is_active
        conflict = review_test_application(
            client, application["application_id"], "suspended", "signed-by-security"
        )

    assert conflict.status_code == 409
    assert conflict.json()["detail"] == {
        "code": "invalid_application_transition",
        "reason": "active_execution_in_progress",
    }


def test_registry_enforcement_denies_unregistered_and_pending_workloads_before_opa():
    app, store, opa, _ = make_client(enforce_ai_application_registry=True)
    with TestClient(app) as client:
        register_test_application(client, "workload-support")
        pending = client.post(
            "/v1/authorizations",
            headers=auth_headers(),
            json={"action": "file.read", "resource_id": "file-1", "arguments": {}},
        )
        unregistered = client.post(
            "/v1/authorizations",
            headers=auth_headers("signed-by-unregistered-workload"),
            json={"action": "file.read", "resource_id": "file-1", "arguments": {}},
        )

    assert pending.status_code == 403
    assert pending.json()["detail"]["reason"] == "workload_pending"
    assert unregistered.status_code == 403
    assert unregistered.json()["detail"]["reason"] == "workload_unregistered"
    assert store.permits == {}
    assert opa.inputs == []
    denied = [
        item for item in store.audits
        if item.get("event_type") == "workload_authorization_denied"
    ]
    assert {item["reason_code"] for item in denied} == {
        "workload_pending", "workload_unregistered"
    }


def test_approved_workload_is_bound_to_registry_identity_and_can_receive_permit():
    app, store, opa, _ = make_client(enforce_ai_application_registry=True)
    with TestClient(app) as client:
        application = register_test_application(client)
        approved = review_test_application(
            client, application["application_id"], "approved", "signed-by-security"
        )
        authorization = client.post(
            "/v1/authorizations",
            headers=auth_headers(),
            json={"action": "file.read", "resource_id": "file-1", "arguments": {}},
        )

    assert approved.status_code == 200, approved.text
    assert authorization.status_code == 201, authorization.text
    workload = opa.inputs[-1]["workload"]
    assert workload["application_id"] == application["application_id"]
    assert workload["subject"] == "workload-support"
    assert workload["status"] == "approved"
    assert authorization.json()["context_digest"] == next(
        permit.context_digest for permit in store.permits.values()
    )


def test_suspension_after_authorization_revokes_permit_before_any_effect():
    app, store, _, adapter = make_client(enforce_ai_application_registry=True)
    with TestClient(app) as client:
        application = register_test_application(client)
        approved = review_test_application(
            client, application["application_id"], "approved", "signed-by-security"
        )
        permit = authorize(client)
        suspended = review_test_application(
            client, application["application_id"], "suspended"
        )
        response = execute(client, permit["permit_id"])

    assert approved.status_code == 200
    assert suspended.status_code == 200
    assert response.status_code == 403
    assert response.json()["detail"]["code"] == "workload_not_approved"
    assert response.json()["detail"]["reason"] == "workload_suspended"
    assert store.permits[permit["permit_id"]].status == "revoked"
    assert store.claim_count == 0
    assert adapter.requests == []
    assert any(
        audit.get("event_type") == "execution_rejected"
        and audit.get("reason_code") == "workload_suspended"
        for audit in store.audits
    )


def test_workload_suspension_during_effect_withholds_result_and_disallows_retry():
    class SuspendingAdapter(RecordingAdapter):
        def execute(self, request: Any) -> dict[str, Any]:
            self.requests.append(request)
            application = next(iter(store.ai_applications.values()))
            application["status"] = "suspended"
            return {"content": "synthetic withheld result"}

    for enforce_policy in (False, True):
        store = FakeStore()
        adapter = SuspendingAdapter()
        app, store, _, _ = make_client(
            store=store, adapter=adapter, enforce_ai_application_registry=True,
            enforce_enterprise_policy=enforce_policy,
        )
        with TestClient(app) as client:
            application = register_test_application(client)
            approved = review_test_application(
                client, application["application_id"], "approved", "signed-by-security"
            )
            assert approved.status_code == 200
            if enforce_policy:
                activate_test_policy(
                    client, application["application_id"], enterprise_policy_definition()
                )
            permit = authorize(client)
            response = execute(client, permit["permit_id"])
            assert response.status_code == 202, response.text
            body = response.json()
            assert body["code"] == "workload_output_withheld"
            assert body["retry_safe"] is False
            assert "synthetic withheld result" not in response.text
            assert store.executions[body["execution_id"]]["result"] is None
            retry = execute(client, permit["permit_id"])
            assert retry.status_code == 403
            assert len(adapter.requests) == 1
            assert any(
                event["event_type"] == "execution_output_withheld"
                for event in store.audit_events
            )


def test_replay_withholds_cached_result_if_workload_is_suspended_after_claim():
    class SuspendedReplayStore(FakeStore):
        def claim_execution(self, **kwargs: Any) -> ClaimResult:
            claim = super().claim_execution(**kwargs)
            if claim.disposition == "replayed_success":
                next(iter(self.ai_applications.values()))["status"] = "suspended"
            return claim

    store = SuspendedReplayStore()
    app, _, _, adapter = make_client(store=store, enforce_ai_application_registry=True)
    with TestClient(app) as client:
        application = register_test_application(client)
        assert review_test_application(
            client, application["application_id"], "approved", "signed-by-security"
        ).status_code == 200
        permit = authorize(client)
        assert execute(client, permit["permit_id"]).status_code == 200
        replay = execute(client, permit["permit_id"])
        assert replay.status_code == 403
        assert replay.json()["detail"]["code"] == "workload_output_withheld"
        assert "result" not in replay.json()
        assert len(adapter.requests) == 1


def test_verified_subject_is_the_workload_identity_when_workload_claim_is_absent():
    app, _store, opa, _ = make_client(enforce_ai_application_registry=True)
    with TestClient(app) as client:
        application = register_test_application(client, "alice")
        approved = review_test_application(
            client, application["application_id"], "approved", "signed-by-security"
        )
        response = client.post(
            "/v1/authorizations",
            headers=auth_headers("signed-by-no-workload-claim"),
            json={"action": "file.read", "resource_id": "file-1", "arguments": {}},
        )

    assert approved.status_code == 200
    assert response.status_code == 201, response.text
    assert opa.inputs[-1]["workload"]["subject"] == "alice"

def test_workload_suspension_between_opa_decision_and_execution_claim_blocks_adapter():
    app, store, opa, adapter = make_client(enforce_ai_application_registry=True)
    with TestClient(app) as client:
        application = register_test_application(client)
        approved = review_test_application(
            client, application["application_id"], "approved", "signed-by-security"
        )
        permit = authorize(client)

        def suspend_after_opa(_decision_input: dict[str, Any]) -> None:
            store.review_ai_application(
                tenant_id="tenant-1",
                reviewer_subject="security-1",
                request_id="test-suspend-between-policy-and-claim",
                application_id=application["application_id"],
                new_status="suspended",
                rationale="Suspended during execution race test.",
                conditions={"reason": "race-test"},
            )

        opa.after_evaluate = suspend_after_opa
        response = execute(client, permit["permit_id"])

    assert approved.status_code == 200
    assert response.status_code == 403
    assert response.json()["detail"]["code"] == "workload_not_approved"
    assert response.json()["detail"]["reason"] == "workload_suspended"
    assert adapter.requests == []
    assert store.permits[permit["permit_id"]].status == "revoked"
    assert any(
        event.get("event_type") == "execution_rejected"
        and event.get("reason_code") == "workload_suspended"
        for event in store.audits
    )


def test_suspended_workload_cannot_read_previous_execution_result():
    app, store, _opa, _adapter = make_client(enforce_ai_application_registry=True)
    with TestClient(app) as client:
        application = register_test_application(client)
        approved = review_test_application(
            client, application["application_id"], "approved", "signed-by-security"
        )
        permit = authorize(client)
        completed = execute(client, permit["permit_id"])
        execution_id = completed.json()["execution_id"]
        readable = client.get(
            f"/v1/executions/{execution_id}",
            headers=auth_headers(),
        )
        suspended = review_test_application(
            client, application["application_id"], "suspended"
        )
        denied = client.get(
            f"/v1/executions/{execution_id}",
            headers=auth_headers(),
        )

    assert approved.status_code == 200
    assert completed.status_code == 200
    assert readable.status_code == 200
    assert suspended.status_code == 200
    assert denied.status_code == 403
    assert denied.json()["detail"]["code"] == "workload_not_approved"
    assert denied.json()["detail"]["reason"] == "workload_suspended"
    assert any(
        event.get("event_type") == "workload_execution_status_denied"
        and event.get("reason_code") == "workload_suspended"
        for event in store.audits
    )

def test_execution_status_is_bound_to_the_originating_workload_not_only_actor():
    app, _store, _opa, _adapter = make_client(enforce_ai_application_registry=True)
    with TestClient(app) as client:
        first = register_test_application(client, "workload-support")
        second = register_test_application(client, "workload-other")
        first_approval = review_test_application(
            client, first["application_id"], "approved", "signed-by-security"
        )
        second_approval = review_test_application(
            client, second["application_id"], "approved", "signed-by-security"
        )
        permit = authorize(client)
        completed = execute(client, permit["permit_id"])
        execution_id = completed.json()["execution_id"]
        same_workload = client.get(
            f"/v1/executions/{execution_id}",
            headers=auth_headers("signed-by-test-idp"),
        )
        different_workload_same_actor = client.get(
            f"/v1/executions/{execution_id}",
            headers=auth_headers("signed-by-other-workload"),
        )

    assert first_approval.status_code == 200
    assert second_approval.status_code == 200
    assert completed.status_code == 200
    assert same_workload.status_code == 200
    assert different_workload_same_actor.status_code == 404

def test_suspension_during_opa_evaluation_prevents_permit_issuance():
    app, store, opa, _adapter = make_client(enforce_ai_application_registry=True)
    with TestClient(app) as client:
        application = register_test_application(client)
        approved = review_test_application(
            client, application["application_id"], "approved", "signed-by-security"
        )

        def suspend_after_opa(_decision_input: dict[str, Any]) -> None:
            store.review_ai_application(
                tenant_id="tenant-1",
                reviewer_subject="security-1",
                request_id="test-suspend-before-permit-issue",
                application_id=application["application_id"],
                new_status="suspended",
                rationale="Suspended before permit issuance race test.",
                conditions={"reason": "permit-issue-race"},
            )

        opa.after_evaluate = suspend_after_opa
        response = client.post(
            "/v1/authorizations",
            headers=auth_headers(),
            json={"action": "file.read", "resource_id": "file-1", "arguments": {}},
        )

    assert approved.status_code == 200
    assert response.status_code == 403
    assert response.json()["detail"]["code"] == "workload_not_approved"
    assert response.json()["detail"]["reason"] == "workload_suspended"
    assert store.permits == {}
    assert any(
        event.get("event_type") == "workload_authorization_denied"
        and event.get("reason_code") == "workload_suspended"
        for event in store.audits
    )



def test_ai_risk_register_requires_governance_roles_and_is_tenant_scoped():
    app, store, _, _ = make_client()
    with TestClient(app) as client:
        application = register_test_application(client)
        payload = {
            "application_id": application["application_id"],
            "category": "data_exposure",
            "title": "Unapproved sensitive-data access",
            "description": "The workload may attempt to access confidential customer records.",
            "likelihood": 4,
            "impact": 5,
            "mitigation_plan": "Restrict access to approved support records and test denial paths.",
            "owner_subject": "security-owner",
        }
        unauthenticated = client.post("/v1/risks", json=payload)
        ordinary_write = client.post(
            "/v1/risks", headers=auth_headers(), json=payload
        )
        assert unauthenticated.status_code == 401
        assert ordinary_write.status_code == 403

        created = client.post(
            "/v1/risks", headers=auth_headers("signed-by-security"), json=payload
        )
        assert created.status_code == 201, created.text
        risk = created.json()
        assert risk["inherent_score"] == 20
        assert risk["inherent_severity"] == "critical"
        assert risk["residual_score"] is None
        assert risk["version"] == 1

        ordinary_read = client.get(
            "/v1/risks", headers=auth_headers("signed-by-test-idp")
        )
        auditor_read = client.get(
            "/v1/risks", headers=auth_headers("signed-by-auditor")
        )
        assert ordinary_read.status_code == 403
        assert auditor_read.status_code == 200
        assert [item["risk_id"] for item in auditor_read.json()["items"]] == [risk["risk_id"]]

        assert any(
            event["event_type"] == "ai_risk_created"
            for event in store.audits
        )


def test_ai_risk_update_uses_optimistic_version_and_preserves_history():
    app, store, _, _ = make_client()
    with TestClient(app) as client:
        application = register_test_application(client)
        payload = {
            "application_id": application["application_id"],
            "category": "prompt_injection",
            "title": "Prompt injection may misuse tools",
            "description": "Untrusted retrieved content may influence tool selection.",
            "likelihood": 3,
            "impact": 4,
            "mitigation_plan": "Constrain tool capabilities and validate every protected action.",
            "owner_subject": "security-owner",
        }
        created = client.post(
            "/v1/risks", headers=auth_headers("signed-by-admin"), json=payload
        )
        assert created.status_code == 201, created.text
        risk_id = created.json()["risk_id"]

        update_payload = {
            **{key: value for key, value in payload.items() if key != "application_id"},
            "expected_version": 1,
            "status": "mitigating",
            "residual_likelihood": None,
            "residual_impact": None,
            "rationale": "Mitigation controls have been assigned and are in progress.",
        }
        updated = client.patch(
            f"/v1/risks/{risk_id}",
            headers=auth_headers("signed-by-security"),
            json=update_payload,
        )
        assert updated.status_code == 200, updated.text
        assert updated.json()["version"] == 2
        assert updated.json()["status"] == "mitigating"

        stale = client.patch(
            f"/v1/risks/{risk_id}",
            headers=auth_headers("signed-by-security"),
            json=update_payload,
        )
        assert stale.status_code == 409
        assert stale.json()["detail"]["code"] == "risk_version_conflict"

        accepted_payload = {
            **{key: value for key, value in payload.items() if key != "application_id"},
            "expected_version": 2,
            "status": "accepted",
            "residual_likelihood": 2,
            "residual_impact": 2,
            "rationale": "Residual exposure is accepted with documented safeguards.",
        }
        accepted = client.patch(
            f"/v1/risks/{risk_id}",
            headers=auth_headers("signed-by-admin"),
            json=accepted_payload,
        )
        assert accepted.status_code == 200, accepted.text
        assert accepted.json()["version"] == 3
        assert accepted.json()["residual_score"] == 4
        assert accepted.json()["residual_severity"] == "low"

        history = client.get(
            f"/v1/risks/{risk_id}/history",
            headers=auth_headers("signed-by-auditor"),
        )
        assert history.status_code == 200, history.text
        assert [item["event_type"] for item in reversed(history.json()["items"])] == [
            "created", "status_changed", "status_changed"
        ]
        assert len(store.ai_risk_history[("tenant-1", risk_id)]) == 3


def test_ai_risk_update_rejects_invalid_residual_and_status_payloads():
    app, _, _, _ = make_client()
    with TestClient(app) as client:
        application = register_test_application(client)
        payload = {
            "application_id": application["application_id"],
            "category": "excessive_permissions",
            "title": "Excessive tool permissions",
            "description": "The AI system has a wider tool set than its purpose requires.",
            "likelihood": 3,
            "impact": 3,
            "mitigation_plan": "Reduce the tool allow-list to the minimum required operations.",
            "owner_subject": "security-owner",
        }
        created = client.post(
            "/v1/risks", headers=auth_headers("signed-by-admin"), json=payload
        )
        risk_id = created.json()["risk_id"]
        invalid = {
            **{key: value for key, value in payload.items() if key != "application_id"},
            "expected_version": 1,
            "status": "accepted",
            "residual_likelihood": 2,
            "residual_impact": None,
            "rationale": "Residual assessment is incomplete and must be rejected.",
        }
        response = client.patch(
            f"/v1/risks/{risk_id}",
            headers=auth_headers("signed-by-admin"),
            json=invalid,
        )
        assert response.status_code == 422


def test_ai_risk_mitigation_requires_independent_evidence_and_resolved_work_before_closure():
    app, store, _, _ = make_client()
    with TestClient(app) as client:
        application = register_test_application(client)
        risk_payload = {
            "application_id": application["application_id"],
            "category": "data_exposure",
            "title": "Sensitive data may reach an unauthorized AI workload",
            "description": "The approved workload could expose data outside its declared scope.",
            "likelihood": 4,
            "impact": 5,
            "mitigation_plan": "Limit access to approved support records and preserve review evidence.",
            "owner_subject": "security-owner",
        }
        risk_response = client.post(
            "/v1/risks", headers=auth_headers("signed-by-admin"), json=risk_payload
        )
        assert risk_response.status_code == 201, risk_response.text
        risk_id = risk_response.json()["risk_id"]

        task_payload = {
            "title": "Restrict workload access to approved support data",
            "description": "Apply and test the approved resource/data-scope allow-list.",
            "owner_subject": "security-owner",
        }
        ordinary_task_write = client.post(
            f"/v1/risks/{risk_id}/mitigations",
            headers=auth_headers("signed-by-test-idp"),
            json=task_payload,
        )
        assert ordinary_task_write.status_code == 403

        created_task = client.post(
            f"/v1/risks/{risk_id}/mitigations",
            headers=auth_headers("signed-by-security"),
            json=task_payload,
        )
        assert created_task.status_code == 201, created_task.text
        task = created_task.json()
        assert task["status"] == "open"
        assert task["version"] == 1
        mitigation_id = task["mitigation_id"]

        evidence_payload = {
            "evidence_type": "test_run",
            "evidence_reference": "ci-run-47978715302",
            "sha256": "a" * 64,
            "description": "Regression run proves unauthorized cross-scope requests are denied.",
        }
        submitted = client.post(
            f"/v1/risks/{risk_id}/mitigations/{mitigation_id}/evidence",
            headers=auth_headers("signed-by-security"),
            json=evidence_payload,
        )
        assert submitted.status_code == 201, submitted.text
        evidence = submitted.json()
        assert evidence["verification_status"] == "pending"
        assert evidence["submitted_by"] == "security-1"
        assert evidence["sha256"] == evidence_payload["sha256"]

        completed_before_review = client.patch(
            f"/v1/risks/{risk_id}/mitigations/{mitigation_id}",
            headers=auth_headers("signed-by-security"),
            json={
                **task_payload,
                "expected_version": 1,
                "status": "completed",
                "rationale": "Attempt to complete before independent evidence review.",
            },
        )
        assert completed_before_review.status_code == 422
        assert completed_before_review.json()["detail"]["code"] == "invalid_mitigation_update"

        closed_before_review = client.patch(
            f"/v1/risks/{risk_id}",
            headers=auth_headers("signed-by-admin"),
            json={
                **{key: value for key, value in risk_payload.items() if key != "application_id"},
                "expected_version": 1,
                "status": "closed",
                "residual_likelihood": 2,
                "residual_impact": 2,
                "rationale": "Cannot close while mitigation and evidence review are outstanding.",
            },
        )
        assert closed_before_review.status_code == 422

        self_review = client.post(
            f"/v1/risks/{risk_id}/mitigations/{mitigation_id}/evidence/{evidence['evidence_id']}/verify",
            headers=auth_headers("signed-by-security"),
            json={
                "expected_version": 1,
                "decision": "accepted",
                "rationale": "The submitter must not approve their own evidence.",
            },
        )
        assert self_review.status_code == 403
        assert self_review.json()["detail"]["code"] == "evidence_submitter_cannot_verify"

        independently_verified = client.post(
            f"/v1/risks/{risk_id}/mitigations/{mitigation_id}/evidence/{evidence['evidence_id']}/verify",
            headers=auth_headers("signed-by-admin"),
            json={
                "expected_version": 1,
                "decision": "accepted",
                "rationale": "Independent reviewer checked the referenced test evidence.",
            },
        )
        assert independently_verified.status_code == 200, independently_verified.text
        assert independently_verified.json()["verification_status"] == "accepted"
        assert independently_verified.json()["verified_by"] == "admin-1"
        assert independently_verified.json()["version"] == 2

        completed = client.patch(
            f"/v1/risks/{risk_id}/mitigations/{mitigation_id}",
            headers=auth_headers("signed-by-security"),
            json={
                **task_payload,
                "expected_version": 1,
                "status": "completed",
                "rationale": "Independent evidence was accepted and the control is implemented.",
            },
        )
        assert completed.status_code == 200, completed.text
        assert completed.json()["status"] == "completed"
        assert completed.json()["version"] == 2

        task_history = client.get(
            f"/v1/risks/{risk_id}/mitigations/{mitigation_id}/history",
            headers=auth_headers("signed-by-auditor"),
        )
        evidence_history = client.get(
            f"/v1/risks/{risk_id}/mitigations/{mitigation_id}/evidence/{evidence['evidence_id']}/history",
            headers=auth_headers("signed-by-auditor"),
        )
        assert task_history.status_code == 200
        assert [item["event_type"] for item in reversed(task_history.json()["items"])] == [
            "created", "status_changed"
        ]
        assert evidence_history.status_code == 200
        assert [item["event_type"] for item in reversed(evidence_history.json()["items"])] == [
            "submitted", "verified"
        ]

        closed = client.patch(
            f"/v1/risks/{risk_id}",
            headers=auth_headers("signed-by-admin"),
            json={
                **{key: value for key, value in risk_payload.items() if key != "application_id"},
                "expected_version": 1,
                "status": "closed",
                "residual_likelihood": 2,
                "residual_impact": 2,
                "rationale": "Mitigation task complete and supporting evidence independently accepted.",
            },
        )
        assert closed.status_code == 200, closed.text
        assert closed.json()["status"] == "closed"

        other_tenant = client.get(
            f"/v1/risks/{risk_id}/mitigations",
            headers=auth_headers("signed-by-other-tenant-admin"),
        )
        assert other_tenant.status_code == 404

        safe_audit = [
            event for event in store.audits
            if event.get("event_type") == "ai_risk_mitigation_evidence_submitted"
        ]
        assert len(safe_audit) == 1
        assert evidence_payload["description"] not in str(safe_audit[0])
        assert evidence_payload["sha256"] not in str(safe_audit[0])


def test_ai_risk_mitigation_evidence_rejects_external_urls_and_invalid_digests():
    app, _store, _, _ = make_client()
    with TestClient(app) as client:
        application = register_test_application(client)
        risk = client.post(
            "/v1/risks",
            headers=auth_headers("signed-by-admin"),
            json={
                "application_id": application["application_id"],
                "category": "data_exposure",
                "title": "Evidence must be referenced, not fetched",
                "description": "Evidence references are identifiers only and are never dereferenced.",
                "likelihood": 2,
                "impact": 3,
                "mitigation_plan": "Retain a reviewer-verifiable identifier and digest.",
                "owner_subject": "security-owner",
            },
        ).json()
        task = client.post(
            f"/v1/risks/{risk['risk_id']}/mitigations",
            headers=auth_headers("signed-by-security"),
            json={
                "title": "Validate evidence reference handling",
                "description": "Ensure evidence references cannot become arbitrary network fetch targets.",
                "owner_subject": "security-owner",
            },
        ).json()
        invalid_reference = client.post(
            f"/v1/risks/{risk['risk_id']}/mitigations/{task['mitigation_id']}/evidence",
            headers=auth_headers("signed-by-security"),
            json={
                "evidence_type": "document_reference",
                "evidence_reference": "https://example.test/private",
                "sha256": "b" * 64,
                "description": "Invalid URL-shaped reference.",
            },
        )
        invalid_digest = client.post(
            f"/v1/risks/{risk['risk_id']}/mitigations/{task['mitigation_id']}/evidence",
            headers=auth_headers("signed-by-security"),
            json={
                "evidence_type": "document_reference",
                "evidence_reference": "ticket-123",
                "sha256": "not-a-digest",
                "description": "Invalid digest format.",
            },
        )
        assert invalid_reference.status_code == 422
        assert invalid_digest.status_code == 422


def test_security_event_feed_is_governance_role_protected_and_tenant_scoped():
    app, store, _, _ = make_client()
    store.record_audit(
        event_type="authorization_denied", tenant_id="tenant-1",
        principal_id="alice", request_id="event-tenant-one",
        reason_code="policy_denied", details={"synthetic": True},
    )
    store.record_audit(
        event_type="execution_rejected", tenant_id="tenant-1",
        principal_id="bob", request_id="event-tenant-one-second",
        reason_code="permit_invalid", details={"synthetic": True},
    )
    store.record_audit(
        event_type="authorization_denied", tenant_id="tenant-2",
        principal_id="alice", request_id="event-other-tenant",
        reason_code="policy_denied", details={"synthetic": True},
    )
    with TestClient(app) as client:
        denied = client.get("/v1/events", headers=auth_headers())
        auditor = client.get(
            "/v1/events?event_type=authorization_denied",
            headers=auth_headers("signed-by-auditor"),
        )
    assert denied.status_code == 403
    assert auditor.status_code == 200, auditor.text
    items = auditor.json()["items"]
    assert len(items) == 1
    assert items[0]["tenant_id"] == "tenant-1"
    assert items[0]["event_type"] == "authorization_denied"
    assert items[0]["details"] == {"synthetic": True}


def test_repeated_authorization_denials_create_deduplicated_alerts_and_auditable_lifecycle():
    app, store, _, _ = make_client()
    for index in range(3):
        store.record_audit(
            event_type="authorization_denied",
            tenant_id="tenant-1",
            principal_id="alice",
            request_id=f"denial-{index}",
            reason_code="policy_denied",
            details={"attempt": index + 1},
        )
    with TestClient(app) as client:
        ordinary_evaluation = client.post(
            "/v1/alerts/evaluate",
            headers=auth_headers(),
            json={"threshold": 3, "window_seconds": 300},
        )
        evaluated = client.post(
            "/v1/alerts/evaluate",
            headers=auth_headers("signed-by-security"),
            json={"threshold": 3, "window_seconds": 300},
        )
        assert ordinary_evaluation.status_code == 403
        assert evaluated.status_code == 200, evaluated.text
        assert evaluated.json()["alerts_created_or_refreshed"] == 1

        listed = client.get(
            "/v1/alerts?status=open",
            headers=auth_headers("signed-by-auditor"),
        )
        assert listed.status_code == 200, listed.text
        alert = listed.json()["items"][0]
        alert_id = alert["alert_id"]
        assert alert["severity"] == "medium"
        assert alert["event_count"] == 3
        assert len(alert["evidence_event_ids"]) == 3
        assert alert["status"] == "open"

        repeated = client.post(
            "/v1/alerts/evaluate",
            headers=auth_headers("signed-by-security"),
            json={"threshold": 3, "window_seconds": 300},
        )
        assert repeated.status_code == 200
        assert repeated.json()["alerts_created_or_refreshed"] == 0

        update = {
            "expected_version": 1,
            "new_status": "acknowledged",
            "rationale": "Security team has accepted ownership of this alert.",
        }
        unauthorized_update = client.patch(
            f"/v1/alerts/{alert_id}", headers=auth_headers(), json=update
        )
        acknowledged = client.patch(
            f"/v1/alerts/{alert_id}",
            headers=auth_headers("signed-by-security"),
            json=update,
        )
        stale = client.patch(
            f"/v1/alerts/{alert_id}",
            headers=auth_headers("signed-by-security"),
            json=update,
        )
        assert unauthorized_update.status_code == 403
        assert acknowledged.status_code == 200, acknowledged.text
        assert acknowledged.json()["status"] == "acknowledged"
        assert stale.status_code == 409

        resolved = client.patch(
            f"/v1/alerts/{alert_id}",
            headers=auth_headers("signed-by-admin"),
            json={
                "expected_version": 2,
                "new_status": "resolved",
                "rationale": "The repeated denial pattern was investigated and resolved.",
            },
        )
        assert resolved.status_code == 200, resolved.text
        assert resolved.json()["status"] == "resolved"

        history = client.get(
            f"/v1/alerts/{alert_id}/history",
            headers=auth_headers("signed-by-auditor"),
        )
        assert history.status_code == 200
        assert [item["event_type"] for item in reversed(history.json()["items"])] == [
            "created", "acknowledged", "resolved"
        ]


def _approve_test_application(client: TestClient, application: dict[str, Any]) -> None:
    response = client.post(
        f"/v1/applications/{application['application_id']}/reviews",
        headers=auth_headers("signed-by-security"),
        json={
            "new_status": "approved",
            "rationale": "Independent security reviewer approved the test workload.",
            "conditions": {},
        },
    )
    assert response.status_code == 200, response.text


def test_security_incident_lifecycle_atomically_contains_application():
    app, store, _, _ = make_client()
    with TestClient(app) as client:
        application = register_test_application(client)
        _approve_test_application(client, application)
        payload = {
            "application_id": application["application_id"],
            "severity": "high",
            "title": "Suspicious tool-use pattern",
            "description": "Repeated unauthorized tool attempts require investigation.",
            "assigned_to": "incident-responder",
        }
        denied = client.post("/v1/incidents", headers=auth_headers(), json=payload)
        created = client.post(
            "/v1/incidents", headers=auth_headers("signed-by-security"), json=payload
        )
        assert denied.status_code == 403
        assert created.status_code == 201, created.text
        incident = created.json()
        incident_id = incident["incident_id"]
        assert incident["status"] == "open"
        assert incident["version"] == 1

        investigating = client.patch(
            f"/v1/incidents/{incident_id}",
            headers=auth_headers("signed-by-security"),
            json={
                "expected_version": 1,
                "new_status": "investigating",
                "assigned_to": "incident-responder",
                "rationale": "Responder has started investigating the security event.",
            },
        )
        assert investigating.status_code == 200, investigating.text
        assert investigating.json()["version"] == 2

        contained = client.post(
            f"/v1/incidents/{incident_id}/contain",
            headers=auth_headers("signed-by-security"),
            json={
                "expected_version": 2,
                "rationale": "Suspend the affected workload and revoke its outstanding permits.",
            },
        )
        assert contained.status_code == 200, contained.text
        assert contained.json()["status"] == "contained"
        assert contained.json()["containment_action"] == "application_suspended"
        assert contained.json()["version"] == 3
        app_after = store.get_ai_application(
            "tenant-1", "security-reviewer", application["application_id"]
        )
        assert app_after["status"] == "suspended"
        app_reviews = store.list_ai_application_reviews(
            "tenant-1", "security-reviewer", application["application_id"]
        )
        assert app_reviews[0]["new_status"] == "suspended"

        resolved = client.patch(
            f"/v1/incidents/{incident_id}",
            headers=auth_headers("signed-by-admin"),
            json={
                "expected_version": 3,
                "new_status": "resolved",
                "resolution_summary": "The workload was suspended and access was contained.",
                "rationale": "Containment evidence was reviewed and resolution is approved.",
            },
        )
        assert resolved.status_code == 200, resolved.text
        assert resolved.json()["status"] == "resolved"

        closed = client.patch(
            f"/v1/incidents/{incident_id}",
            headers=auth_headers("signed-by-admin"),
            json={
                "expected_version": 4,
                "new_status": "closed",
                "resolution_summary": "Incident closure was approved after follow-up review.",
                "rationale": "All required incident follow-up actions are complete.",
            },
        )
        assert closed.status_code == 200, closed.text
        assert closed.json()["status"] == "closed"

        closed_reassignment = client.patch(
            f"/v1/incidents/{incident_id}",
            headers=auth_headers("signed-by-admin"),
            json={
                "expected_version": 5,
                "new_status": "closed",
                "assigned_to": "replacement-responder",
                "resolution_summary": "The incident remains closed after closure approval.",
                "rationale": "A closed incident must remain immutable.",
            },
        )
        assert closed_reassignment.status_code == 422
        assert closed_reassignment.json()["detail"]["code"] == "invalid_incident_update"

        history = client.get(
            f"/v1/incidents/{incident_id}/history",
            headers=auth_headers("signed-by-auditor"),
        )
        assert history.status_code == 200, history.text
        assert [item["event_type"] for item in reversed(history.json()["items"])] == [
            "created", "investigating", "contained", "resolved", "closed"
        ]
        assert any(
            event["event_type"] == "security_incident_contained"
            for event in store.audits
        )


def test_security_incident_containment_fails_closed_during_active_execution():
    app, store, _, _ = make_client()
    with TestClient(app) as client:
        application = register_test_application(client)
        _approve_test_application(client, application)
        created = client.post(
            "/v1/incidents",
            headers=auth_headers("signed-by-security"),
            json={
                "application_id": application["application_id"],
                "severity": "critical",
                "title": "Potential active workload compromise",
                "description": "Containment must not race an in-flight protected adapter effect.",
            },
        )
        assert created.status_code == 201, created.text
        incident_id = created.json()["incident_id"]
        investigating = client.patch(
            f"/v1/incidents/{incident_id}",
            headers=auth_headers("signed-by-security"),
            json={
                "expected_version": 1,
                "new_status": "investigating",
                "rationale": "Investigation started while the workload remains active.",
            },
        )
        assert investigating.status_code == 200
        store.executions["active-execution"] = {
            "status": "executing",
            "workload_application_id": application["application_id"],
        }
        blocked = client.post(
            f"/v1/incidents/{incident_id}/contain",
            headers=auth_headers("signed-by-security"),
            json={
                "expected_version": 2,
                "rationale": "Attempt containment while an adapter effect is still running.",
            },
        )
        assert blocked.status_code == 409
        assert blocked.json()["detail"]["code"] == "active_execution_in_progress"
        incident_after = store.get_security_incident("tenant-1", "security-reviewer", incident_id)
        application_after = store.get_ai_application(
            "tenant-1", "security-reviewer", application["application_id"]
        )
        assert incident_after["status"] == "investigating"
        assert application_after["status"] == "approved"


def test_security_incident_resolution_requires_a_summary():
    app, _, _, _ = make_client()
    with TestClient(app) as client:
        application = register_test_application(client)
        created = client.post(
            "/v1/incidents",
            headers=auth_headers("signed-by-security"),
            json={
                "application_id": application["application_id"],
                "severity": "medium",
                "title": "Missing review evidence",
                "description": "A governance record needs follow-up.",
            },
        )
        assert created.status_code == 201, created.text
        response = client.patch(
            f"/v1/incidents/{created.json()['incident_id']}",
            headers=auth_headers("signed-by-security"),
            json={
                "expected_version": 1,
                "new_status": "resolved",
                "rationale": "Resolution cannot proceed without a summary.",
            },
        )
        assert response.status_code == 422


def test_governance_dashboard_and_reports_are_role_protected_and_csv_safe():
    app, store, _, _ = make_client()
    with TestClient(app) as client:
        application = register_test_application(client)
        application_id = application["application_id"]
        store.ai_applications[("tenant-1", application_id)]["name"] = (
            '=HYPERLINK("https://attacker.invalid","open")'
        )
        risk = store.create_ai_risk(
            tenant_id="tenant-1",
            actor_subject="security-1",
            request_id="dashboard-risk-create",
            risk_id=uuid4(),
            application_id=application_id,
            category="data_exposure",
            title="Sensitive data could be disclosed",
            description="PRIVATE_RISK_DESCRIPTION_MUST_NOT_BE_EXPORTED",
            likelihood=4,
            impact=5,
            mitigation_plan="PRIVATE_MITIGATION_PLAN_MUST_NOT_BE_EXPORTED",
            owner_subject="risk-owner",
            review_due_at=datetime.now(UTC) - timedelta(days=1),
        )
        mitigation = store.create_ai_risk_mitigation(
            tenant_id="tenant-1",
            actor_subject="security-1",
            request_id="dashboard-mitigation-create",
            risk_id=risk["risk_id"],
            mitigation_id=uuid4(),
            title="Restrict workload to approved data",
            description="PRIVATE_MITIGATION_TASK_DESCRIPTION_MUST_NOT_BE_EXPORTED",
            owner_subject="risk-owner",
            due_at=datetime.now(UTC) - timedelta(days=1),
        )
        mitigation = store.update_ai_risk_mitigation(
            tenant_id="tenant-1",
            actor_subject="security-1",
            request_id="dashboard-mitigation-start",
            risk_id=risk["risk_id"],
            mitigation_id=mitigation["mitigation_id"],
            expected_version=1,
            title=mitigation["title"],
            description=mitigation["description"],
            owner_subject=mitigation["owner_subject"],
            due_at=mitigation["due_at"],
            status="in_progress",
            rationale="Work began and needs tracking in the governance view.",
        )
        evidence = store.submit_ai_risk_mitigation_evidence(
            tenant_id="tenant-1",
            actor_subject="security-1",
            request_id="dashboard-evidence-submit",
            risk_id=risk["risk_id"],
            mitigation_id=mitigation["mitigation_id"],
            evidence_id=uuid4(),
            evidence_type="test_run",
            evidence_reference="ci-run-dashboard-001",
            sha256="d" * 64,
            description="PRIVATE_EVIDENCE_DESCRIPTION_MUST_NOT_BE_EXPORTED",
        )
        store.verify_ai_risk_mitigation_evidence(
            tenant_id="tenant-1",
            actor_subject="admin-1",
            request_id="dashboard-evidence-verify",
            risk_id=risk["risk_id"],
            mitigation_id=mitigation["mitigation_id"],
            evidence_id=evidence["evidence_id"],
            expected_version=1,
            decision="accepted",
            rationale="Independent reviewer checked the referenced CI evidence.",
        )
        store.record_audit(
            event_type="authorization_denied",
            tenant_id="tenant-1",
            principal_id="alice",
            request_id="dashboard-event",
            action="file.read",
            resource_id="file-1",
            reason_code="policy_denied",
            details={"private_payload": "PRIVATE_AUDIT_PAYLOAD_MUST_NOT_BE_EXPORTED"},
        )
        for index in range(3):
            store.record_audit(
                event_type="authorization_denied",
                tenant_id="tenant-1",
                principal_id="alice",
                request_id=f"dashboard-denial-{index}",
                action="file.read",
                resource_id="file-1",
                reason_code="policy_denied",
                details={"attempt": index},
            )
        assert store.evaluate_security_alerts(
            tenant_id="tenant-1",
            actor_subject="security-1",
            request_id="dashboard-alert-evaluate",
            threshold=3,
            window_seconds=300,
        ) == 1
        alert = store.list_security_alerts("tenant-1", "security-1")[0]
        incident = store.create_security_incident(
            tenant_id="tenant-1",
            actor_subject="security-1",
            request_id="dashboard-incident-create",
            incident_id=uuid4(),
            application_id=application_id,
            alert_id=alert["alert_id"],
            severity="high",
            title="Repeated authorization denials require investigation",
            description="PRIVATE_INCIDENT_DESCRIPTION_MUST_NOT_BE_EXPORTED",
            assigned_to="incident-responder",
        )
        assert incident["status"] == "open"

        store.record_audit(
            event_type="authorization_denied",
            tenant_id="tenant-2",
            principal_id="other-tenant-user",
            request_id="other-dashboard-event",
            action="file.read",
            resource_id="other-file",
            reason_code="policy_denied",
            details={},
        )

        unauthenticated = client.get("/v1/governance/dashboard")
        ordinary_user = client.get(
            "/v1/governance/dashboard", headers=auth_headers("signed-by-test-idp")
        )
        dashboard = client.get(
            "/v1/governance/dashboard?limit=25",
            headers=auth_headers("signed-by-auditor"),
        )
        invalid_limit = client.get(
            "/v1/governance/dashboard?limit=0",
            headers=auth_headers("signed-by-auditor"),
        )
        assert unauthenticated.status_code == 401
        assert ordinary_user.status_code == 403
        assert dashboard.status_code == 200, dashboard.text
        assert dashboard.headers["cache-control"] == "no-store"
        assert invalid_limit.status_code == 422

        data = dashboard.json()
        assert data["summary"]["applications"]["total"] == 1
        assert data["summary"]["applications"]["by_status"]["pending"] == 1
        assert data["summary"]["risks"]["total"] == 1
        assert data["summary"]["risks"]["by_severity"]["critical"] == 1
        assert data["summary"]["risks"]["overdue_reviews"] == 1
        assert data["summary"]["mitigations"]["total"] == 1
        assert data["summary"]["mitigations"]["by_status"]["in_progress"] == 1
        assert data["summary"]["mitigations"]["overdue"] == 1
        assert data["summary"]["mitigation_evidence"]["total"] == 1
        assert data["summary"]["mitigation_evidence"]["by_verification_status"]["accepted"] == 1
        assert data["summary"]["alerts"]["total"] == 1
        assert data["summary"]["alerts"]["active_by_severity"]["medium"] == 1
        assert data["summary"]["incidents"]["total"] == 1
        assert data["summary"]["events"]["last_24_hours"] == 4
        assert len(data["items"]["alerts"]) == 1
        assert data["items"]["alerts"][0]["rule_id"] == "repeated_authorization_denials_v1"
        assert len(data["items"]["incidents"]) == 1
        assert data["items"]["incidents"][0]["alert_id"] is not None
        assert len(data["items"]["events"]) == 4
        assert data["items"]["events"][0]["principal_id"] == "alice"
        assert "details" not in data["items"]["events"][0]
        assert "description" not in data["items"]["risks"][0]
        assert "description" not in data["items"]["incidents"][0]
        assert "mitigation_plan" not in data["items"]["risks"][0]
        assert len(data["items"]["mitigations"]) == 1
        assert data["items"]["mitigations"][0]["status"] == "in_progress"
        assert "description" not in data["items"]["mitigations"][0]
        assert len(data["items"]["mitigation_evidence"]) == 1
        assert data["items"]["mitigation_evidence"][0]["verification_status"] == "accepted"
        assert data["items"]["mitigation_evidence"][0]["evidence_reference"] == "ci-run-dashboard-001"
        assert data["items"]["mitigation_evidence"][0]["sha256"] == "d" * 64
        assert "description" not in data["items"]["mitigation_evidence"][0]
        assert data["items"]["applications"][0]["name"].startswith("=HYPERLINK")

        json_report = client.get(
            "/v1/governance/report?format=json",
            headers=auth_headers("signed-by-auditor"),
        )
        csv_report = client.get(
            "/v1/governance/report?format=csv",
            headers=auth_headers("signed-by-auditor"),
        )
        invalid_format = client.get(
            "/v1/governance/report?format=xml",
            headers=auth_headers("signed-by-auditor"),
        )
        assert json_report.status_code == 200
        assert json_report.headers["content-disposition"].endswith(
            'filename="paca-governance-report.json"'
        )
        assert json_report.json()["summary"]["risks"]["total"] == 1
        coverage = data["summary"]["record_coverage"]
        assert coverage == {"recorded_categories": 6, "empty_categories": 0, "unknown_categories": 0}
        assert json_report.json()["summary"]["record_coverage"] == coverage
        assert "record_coverage.recorded_categories" in csv_report.text
        assert csv_report.status_code == 200
        assert "alert," in csv_report.text
        assert "incident," in csv_report.text
        assert "mitigation," in csv_report.text
        assert "mitigation_evidence," in csv_report.text
        assert "ci-run-dashboard-001" in csv_report.text
        assert f"sha256:{'d' * 64}" in csv_report.text
        assert "PRIVATE_MITIGATION_TASK_DESCRIPTION_MUST_NOT_BE_EXPORTED" not in csv_report.text
        assert "PRIVATE_EVIDENCE_DESCRIPTION_MUST_NOT_BE_EXPORTED" not in csv_report.text
        assert csv_report.headers["content-type"].startswith("text/csv")
        assert csv_report.headers["content-disposition"].endswith(
            'filename="paca-governance-report.csv"'
        )
        assert "'=HYPERLINK(" in csv_report.text
        assert "PRIVATE_RISK_DESCRIPTION_MUST_NOT_BE_EXPORTED" not in csv_report.text
        assert "PRIVATE_MITIGATION_PLAN_MUST_NOT_BE_EXPORTED" not in csv_report.text
        assert "PRIVATE_INCIDENT_DESCRIPTION_MUST_NOT_BE_EXPORTED" not in csv_report.text
        assert "PRIVATE_AUDIT_PAYLOAD_MUST_NOT_BE_EXPORTED" not in csv_report.text
        assert invalid_format.status_code == 422


def enterprise_policy_definition(
    *,
    allowed_actions: list[str] | None = None,
    input_email: str = "redact",
    output_email: str = "redact",
    input_phone: str = "redact",
    output_phone: str = "redact",
    input_card: str = "block",
    output_card: str = "block",
    input_credential: str = "block",
    output_credential: str = "block",
    input_pan: str = "block",
    output_pan: str = "block",
) -> dict[str, Any]:
    return {
        "schema_version": 1,
        "allowed_actions": allowed_actions or ["file.read"],
        "data_protection": [
            {"detector": "email", "input_action": input_email, "output_action": output_email},
            {"detector": "phone", "input_action": input_phone, "output_action": output_phone},
            {"detector": "payment_card", "input_action": input_card, "output_action": output_card},
            {"detector": "credential", "input_action": input_credential, "output_action": output_credential},
            {"detector": "pan", "input_action": input_pan, "output_action": output_pan},
        ],
    }


def enterprise_policy_test_cases(definition: dict[str, Any]) -> list[dict[str, Any]]:
    samples = {
        "email": {"message": "Contact user@example.test"},
        "phone": {"message": "Call +1 (202) 555-0123"},
        "payment_card": {"message": "4111 1111 1111 1111"},
        "credential": {"password": "synthetic-secret-value-that-must-not-leak"},
        "pan": {"message": "ABCDE1234F"},
        "iban": {"message": "GB82 WEST 1234 5698 7654 32"},
        "ssn": {"message": "123-45-6789"},
        "cloud_key": {"message": "AKIAIOSFODNN7EXAMPLE"},
        "private_key": {
            "message": (
                "-----BEGIN PRIVATE KEY-----\\n"
                "synthetic-private-key-material\\n"
                "-----END PRIVATE KEY-----"
            )
        },
    }
    cases: list[dict[str, Any]] = [
        {
            "action": "file.read",
            "channel": "input",
            "payload": {"message": "ordinary synthetic text"},
            "expected_outcome": "allow",
        }
    ]
    for rule in definition["data_protection"]:
        detector = rule["detector"]
        payload = samples[detector]
        for channel in ("input", "output"):
            cases.append({
                "action": "file.read",
                "channel": channel,
                "payload": payload,
                "expected_outcome": rule[f"{channel}_action"],
            })
    denied_action = "file.export"
    if denied_action in definition["allowed_actions"]:
        denied_action = "policy.test.denied"
    cases.append({
        "action": denied_action,
        "channel": "input",
        "payload": {"message": "ordinary synthetic text"},
        "expected_outcome": "block",
    })
    return cases


def activate_test_policy(client: TestClient, application_id: str,
                         definition: dict[str, Any]) -> str:
    created = client.post(
        "/v1/policies",
        headers=auth_headers("signed-by-security"),
        json={
            "application_id": application_id,
            "name": "Customer Support Data Handling",
            "definition": definition,
        },
    )
    assert created.status_code == 201, created.text
    policy_id = created.json()["policy_id"]
    tests = client.post(
        f"/v1/policies/{policy_id}/versions/1/test",
        headers=auth_headers("signed-by-security"),
        json={"cases": enterprise_policy_test_cases(definition)},
    )
    assert tests.status_code == 200, tests.text
    reviewed = client.post(
        f"/v1/policies/{policy_id}/versions/1/review",
        headers=auth_headers("signed-by-admin"),
        json={
            "decision": "approved",
            "rationale": "Independent review of tested policy and data handling.",
        },
    )
    assert reviewed.status_code == 200, reviewed.text
    activated = client.post(
        f"/v1/policies/{policy_id}/versions/1/activate",
        headers=auth_headers("signed-by-security"),
        json={"rationale": "Activate approved policy for synthetic workload."},
    )
    assert activated.status_code == 200, activated.text
    return policy_id


def test_enterprise_policy_requires_test_and_independent_review_then_redacts_before_adapter():
    class EmailOutputAdapter(RecordingAdapter):
        def execute(self, request: Any) -> dict[str, Any]:
            self.requests.append(request)
            return {"content": "Contact output@example.test for support"}

    adapter = EmailOutputAdapter()
    app, store, opa, _ = make_client(
        adapter=adapter,
        enforce_ai_application_registry=True,
        enforce_enterprise_policy=True,
    )
    with TestClient(app) as client:
        application = register_test_application(client)
        approved = review_test_application(
            client, application["application_id"], "approved", "signed-by-security"
        )
        assert approved.status_code == 200

        definition = enterprise_policy_definition()
        created = client.post(
            "/v1/policies",
            headers=auth_headers("signed-by-security"),
            json={
                "application_id": application["application_id"],
                "name": "Customer Support Data Handling",
                "definition": definition,
            },
        )
        assert created.status_code == 201, created.text
        policy_id = created.json()["policy_id"]

        # Review before a successful test suite is not permitted.
        review_before_test = client.post(
            f"/v1/policies/{policy_id}/versions/1/review",
            headers=auth_headers("signed-by-security"),
            json={
                "decision": "approved",
                "rationale": "Attempted self approval of draft policy.",
            },
        )
        premature_activation = client.post(
            f"/v1/policies/{policy_id}/versions/1/activate",
            headers=auth_headers("signed-by-security"),
            json={"rationale": "Attempted early policy activation."},
        )
        assert review_before_test.status_code == 409
        assert premature_activation.status_code == 409

        # A DLP block on an otherwise allowed action is not proof that the
        # explicit action allow-list is enforced during policy activation.
        dlp_only_tests = client.post(
            f"/v1/policies/{policy_id}/versions/1/test",
            headers=auth_headers("signed-by-security"),
            json={
                "cases": [
                    {"action": "file.read", "channel": "input",
                     "payload": {"message": "ordinary synthetic text"},
                     "expected_outcome": "allow"},
                    {"action": "file.read", "channel": "input",
                     "payload": {"message": "Contact user@example.test"},
                     "expected_outcome": "redact"},
                    {"action": "file.read", "channel": "input",
                     "payload": {"message": "4111 1111 1111 1111"},
                     "expected_outcome": "block"},
                ]
            },
        )
        assert dlp_only_tests.status_code == 422
        assert dlp_only_tests.json()["detail"]["code"] == (
            "policy_test_action_denial_case_required"
        )

        incomplete_coverage = client.post(
            f"/v1/policies/{policy_id}/versions/1/test",
            headers=auth_headers("signed-by-security"),
            json={
                "cases": [
                    {"action": "file.read", "channel": "input",
                     "payload": {"message": "ordinary synthetic text"},
                     "expected_outcome": "allow"},
                    {"action": "file.read", "channel": "input",
                     "payload": {"message": "Contact user@example.test"},
                     "expected_outcome": "redact"},
                    {"action": "file.read", "channel": "input",
                     "payload": {"message": "4111 1111 1111 1111"},
                     "expected_outcome": "block"},
                    {"action": "file.export", "channel": "input",
                     "payload": {"message": "ordinary synthetic text"},
                     "expected_outcome": "block"},
                ]
            },
        )
        assert incomplete_coverage.status_code == 422
        assert incomplete_coverage.json()["detail"]["code"] == (
            "policy_test_detector_channel_coverage_required"
        )
        tests = client.post(
            f"/v1/policies/{policy_id}/versions/1/test",
            headers=auth_headers("signed-by-security"),
            json={"cases": enterprise_policy_test_cases(definition)},
        )
        assert tests.status_code == 200, tests.text
        assert tests.json()["tested"] is True
        self_review_after_testing = client.post(
            f"/v1/policies/{policy_id}/versions/1/review",
            headers=auth_headers("signed-by-security"),
            json={
                "decision": "approved",
                "rationale": "Policy author attempts to approve a tested version.",
            },
        )
        assert self_review_after_testing.status_code == 409
        reviewed = client.post(
            f"/v1/policies/{policy_id}/versions/1/review",
            headers=auth_headers("signed-by-admin"),
            json={
                "decision": "approved",
                "rationale": "Independent review of tested policy and data handling.",
            },
        )
        assert reviewed.status_code == 200, reviewed.text
        activated = client.post(
            f"/v1/policies/{policy_id}/versions/1/activate",
            headers=auth_headers("signed-by-security"),
            json={"rationale": "Activate approved policy for synthetic workload."},
        )
        assert activated.status_code == 200, activated.text

        arguments = {"message": "Please contact user@example.test"}
        authorization = client.post(
            "/v1/authorizations",
            headers=auth_headers(),
            json={"action": "file.read", "resource_id": "file-1", "arguments": arguments},
        )
        assert authorization.status_code == 201, authorization.text
        assert authorization.json()["enterprise_policy"]["version_number"] == 1
        assert opa.inputs[-1]["data_protection"]["outcome"] == "redact"
        assert "user@example.test" not in repr(opa.inputs[-1]["data_protection"])

        execution = client.post(
            "/v1/executions",
            headers={**auth_headers(), "Idempotency-Key": "dlp-redaction-output"},
            json={
                "permit_id": authorization.json()["permit_id"],
                "action": "file.read",
                "resource_id": "file-1",
                "arguments": arguments,
            },
        )

    assert execution.status_code == 200, execution.text
    assert adapter.requests[0].arguments == {
        "message": "Please contact [REDACTED:EMAIL]"
    }
    assert adapter.requests[0].context["arguments"] == {
        "message": "Please contact [REDACTED:EMAIL]"
    }
    assert execution.json()["result"]["content"] == (
        "Contact [REDACTED:EMAIL] for support"
    )
    data_events = [
        event for event in store.audit_events
        if event["event_type"] == "data_protection_evaluated"
    ]
    assert len(data_events) >= 2
    assert all("user@example.test" not in repr(event) for event in data_events)
    assert all("output@example.test" not in repr(event) for event in data_events)


def test_enterprise_policy_blocks_restricted_input_and_never_calls_adapter_or_opa():
    adapter = RecordingAdapter()
    app, store, opa, _ = make_client(
        adapter=adapter,
        enforce_ai_application_registry=True,
        enforce_enterprise_policy=True,
    )
    with TestClient(app) as client:
        application = register_test_application(client)
        approved = review_test_application(
            client, application["application_id"], "approved", "signed-by-security"
        )
        assert approved.status_code == 200
        activate_test_policy(
            client, application["application_id"],
            enterprise_policy_definition(input_card="block"),
        )
        response = client.post(
            "/v1/authorizations",
            headers=auth_headers(),
            json={
                "action": "file.read", "resource_id": "file-1",
                "arguments": {"body": "4111 1111 1111 1111"},
            },
        )
    assert response.status_code == 403
    assert response.json()["detail"]["code"] == "data_protection_blocked"
    assert adapter.requests == []
    assert opa.inputs == []
    assert not store.permits
    events = [event for event in store.audit_events
              if event["event_type"] == "data_protection_evaluated"]
    assert len(events) == 1
    assert "4111 1111 1111 1111" not in repr(events)


def test_policy_activation_invalidates_existing_permit_and_rollback_restores_approved_version():
    adapter = RecordingAdapter()
    app, store, _opa, _ = make_client(
        adapter=adapter,
        enforce_ai_application_registry=True,
        enforce_enterprise_policy=True,
    )
    with TestClient(app) as client:
        application = register_test_application(client)
        approved = review_test_application(
            client, application["application_id"], "approved", "signed-by-security"
        )
        assert approved.status_code == 200
        policy_id = activate_test_policy(
            client, application["application_id"], enterprise_policy_definition()
        )
        old_permit = authorize(client)

        version2_definition = enterprise_policy_definition(
            input_email="redact", output_email="allow"
        )
        version2 = client.post(
            f"/v1/policies/{policy_id}/versions",
            headers=auth_headers("signed-by-security"),
            json={"definition": version2_definition},
        )
        assert version2.status_code == 201, version2.text
        tests = client.post(
            f"/v1/policies/{policy_id}/versions/2/test",
            headers=auth_headers("signed-by-security"),
            json={"cases": enterprise_policy_test_cases(version2_definition)},
        )
        assert tests.status_code == 200, tests.text
        reviewed = client.post(
            f"/v1/policies/{policy_id}/versions/2/review",
            headers=auth_headers("signed-by-admin"),
            json={
                "decision": "approved",
                "rationale": "Approve revised handling after successful policy tests.",
            },
        )
        assert reviewed.status_code == 200, reviewed.text
        activated = client.post(
            f"/v1/policies/{policy_id}/versions/2/activate",
            headers=auth_headers("signed-by-security"),
            json={"rationale": "Activate the newly approved version."},
        )
        assert activated.status_code == 200, activated.text

        stale = execute(client, old_permit["permit_id"])
        assert stale.status_code == 409
        assert stale.json()["detail"]["code"] == "context_changed_reauthorize"
        assert store.permits[old_permit["permit_id"]].status == "revoked"
        assert adapter.requests == []

        rolled_back = client.post(
            f"/v1/policies/{policy_id}/versions/1/activate",
            headers=auth_headers("signed-by-security"),
            json={"rationale": "Restore the previously reviewed policy version."},
        )
        assert rolled_back.status_code == 200, rolled_back.text
        versions = client.get(
            f"/v1/policies/{policy_id}/versions",
            headers=auth_headers("signed-by-auditor"),
        )
        assert versions.status_code == 200
        states = {item["version_number"]: item["status"] for item in versions.json()["items"]}
        assert states == {1: "active", 2: "approved"}


def test_policy_activated_during_adapter_call_controls_output_release():
    class ActivatingAdapter(RecordingAdapter):
        def __init__(self, store: FakeStore) -> None:
            super().__init__()
            self.store = store
            self.policy_id: str | None = None
            self.activation_result: dict[str, Any] | None = None

        def execute(self, request: Any) -> dict[str, Any]:
            self.requests.append(request)
            assert self.policy_id is not None
            self.activation_result = self.store.activate_ai_application_policy_version(
                tenant_id="tenant-1",
                actor_subject="security-1",
                request_id="policy-changed-during-effect",
                policy_id=self.policy_id,
                version_number=2,
                rationale="Activate revised output policy while adapter is running.",
            )
            return {"message": "Contact latest-output@example.test"}

    store = FakeStore()
    adapter = ActivatingAdapter(store)
    app, store, _, _ = make_client(
        store=store,
        adapter=adapter,
        enforce_ai_application_registry=True,
        enforce_enterprise_policy=True,
    )
    with TestClient(app) as client:
        application = register_test_application(client)
        approved = review_test_application(
            client, application["application_id"], "approved", "signed-by-security"
        )
        assert approved.status_code == 200
        policy_id = activate_test_policy(
            client, application["application_id"],
            enterprise_policy_definition(output_email="allow"),
        )
        adapter.policy_id = policy_id

        # Stage an independently tested/approved version which blocks output
        # email, but leave version one active until the adapter is executing.
        version2_definition = enterprise_policy_definition(output_email="block")
        version = client.post(
            f"/v1/policies/{policy_id}/versions",
            headers=auth_headers("signed-by-security"),
            json={"definition": version2_definition},
        )
        assert version.status_code == 201, version.text
        tested = client.post(
            f"/v1/policies/{policy_id}/versions/2/test",
            headers=auth_headers("signed-by-security"),
            json={"cases": enterprise_policy_test_cases(version2_definition)},
        )
        assert tested.status_code == 200, tested.text
        reviewed = client.post(
            f"/v1/policies/{policy_id}/versions/2/review",
            headers=auth_headers("signed-by-admin"),
            json={
                "decision": "approved",
                "rationale": "Independently approve stricter output policy.",
            },
        )
        assert reviewed.status_code == 200, reviewed.text

        permit = authorize(client)
        response = execute(
            client, permit["permit_id"], idempotency_key="policy-change-during-effect"
        )

    assert adapter.activation_result is not None
    assert adapter.activation_result["status"] == "active"
    assert response.status_code == 403
    assert response.json()["detail"]["code"] == "data_protection_blocked"
    assert "latest-output@example.test" not in response.text
    output_events = [
        event for event in store.audit_events
        if event["event_type"] == "data_protection_evaluated"
        and event["details"]["channel"] == "output"
    ]
    assert len(output_events) == 1
    assert output_events[0]["details"]["version_number"] == 2
    assert output_events[0]["details"]["outcome"] == "block"
    assert "latest-output@example.test" not in repr(output_events)


def test_replayed_effect_is_rechecked_against_current_output_policy():
    class ReplayPolicyStore(FakeStore):
        def __init__(self, revised_action: str) -> None:
            super().__init__()
            self.revised_action = revised_action
            self.replay_claimed = False

        def claim_execution(self, **kwargs: Any) -> ClaimResult:
            claim = super().claim_execution(**kwargs)
            if claim.disposition == "replayed_success":
                self.replay_claimed = True
            return claim

        def fetch_active_ai_application_policy(
            self, tenant_id: str, principal_id: str, application_id: str
        ) -> dict[str, Any] | None:
            policy = super().fetch_active_ai_application_policy(
                tenant_id, principal_id, application_id
            )
            if not self.replay_claimed or policy is None:
                return policy
            if self.revised_action == "unavailable":
                return None
            definition = enterprise_policy_definition(output_email=self.revised_action)
            return {
                **policy,
                "version_number": 2,
                "definition": definition,
                "definition_digest": policy_definition_digest(definition),
            }

    class EmailAdapter(RecordingAdapter):
        def execute(self, request: Any) -> dict[str, Any]:
            self.requests.append(request)
            return {"content": "Contact replay@example.test"}

    for revised_action, expected_status in (("block", 403), ("redact", 200), ("unavailable", 503)):
        adapter = EmailAdapter()
        store = ReplayPolicyStore(revised_action)
        app, store, _, _ = make_client(
            store=store, adapter=adapter,
            enforce_ai_application_registry=True,
            enforce_enterprise_policy=True,
        )
        with TestClient(app) as client:
            application = register_test_application(client)
            approved = review_test_application(
                client, application["application_id"], "approved", "signed-by-security"
            )
            assert approved.status_code == 200
            activate_test_policy(
                client, application["application_id"],
                enterprise_policy_definition(output_email="allow"),
            )
            permit = authorize(client)
            first = execute(client, permit["permit_id"], idempotency_key="replay-output-policy")
            assert first.status_code == 200
            assert "replay@example.test" in first.text
            replay = execute(client, permit["permit_id"], idempotency_key="replay-output-policy")
        assert store.replay_claimed
        assert replay.status_code == expected_status, (revised_action, replay.text)
        assert "replay@example.test" not in replay.text
        assert len(adapter.requests) == 1
        if revised_action == "redact":
            assert replay.json()["idempotent_replay"] is True
        if revised_action != "unavailable":
            output_events = [
                event for event in store.audit_events
                if event["event_type"] == "data_protection_evaluated"
                and event["details"]["channel"] == "output"
            ]
            assert output_events[-1]["details"]["version_number"] == 2
            assert output_events[-1]["details"]["outcome"] == revised_action
            assert "replay@example.test" not in repr(output_events)


class BlockedOutputAdapter(RecordingAdapter):
    def execute(self, request: Any) -> dict[str, Any]:
        self.requests.append(request)
        return {"document": "restricted card 4111 1111 1111 1111"}


def test_enterprise_policy_blocks_sensitive_output_before_client_release():
    adapter = BlockedOutputAdapter()
    app, store, _, _ = make_client(
        adapter=adapter,
        enforce_ai_application_registry=True,
        enforce_enterprise_policy=True,
    )
    with TestClient(app) as client:
        application = register_test_application(client)
        approved = review_test_application(
            client, application["application_id"], "approved", "signed-by-security"
        )
        assert approved.status_code == 200
        activate_test_policy(
            client, application["application_id"],
            enterprise_policy_definition(output_card="block"),
        )
        permit = authorize(client)
        response = execute(client, permit["permit_id"], idempotency_key="dlp-output-block")
        replay = execute(client, permit["permit_id"], idempotency_key="dlp-output-block")
    assert response.status_code == 403
    assert response.json()["detail"]["code"] == "data_protection_blocked"
    assert replay.status_code == 403
    assert replay.json()["detail"]["code"] == "data_protection_blocked"
    assert "4111 1111 1111 1111" not in response.text
    assert "4111 1111 1111 1111" not in replay.text
    assert len(adapter.requests) == 1
    assert store.executions
    data_events = [
        event for event in store.audit_events
        if event["event_type"] == "data_protection_evaluated"
    ]
    assert any(event["details"]["channel"] == "output"
               and event["details"]["outcome"] == "block" for event in data_events)
    assert all("4111 1111 1111 1111" not in repr(event) for event in data_events)



def test_enterprise_policy_routes_enforce_governance_roles_and_list_one_active_version():
    app, _, _, _ = make_client(
        enforce_ai_application_registry=True,
        enforce_enterprise_policy=True,
    )
    with TestClient(app) as client:
        denied_create = client.post(
            "/v1/policies",
            headers=auth_headers("signed-by-test-idp"),
            json={
                "application_id": str(uuid4()),
                "name": "Unauthorized policy",
                "definition": enterprise_policy_definition(),
            },
        )
        denied_list = client.get(
            "/v1/policies", headers=auth_headers("signed-by-test-idp")
        )
        auditor_list = client.get(
            "/v1/policies", headers=auth_headers("signed-by-auditor")
        )
        assert denied_create.status_code == 403
        assert denied_list.status_code == 403
        assert auditor_list.status_code == 200
        assert auditor_list.json()["items"] == []

        application = register_test_application(client)
        approved = review_test_application(
            client, application["application_id"], "approved", "signed-by-security"
        )
        assert approved.status_code == 200
        policy_id = activate_test_policy(
            client, application["application_id"], enterprise_policy_definition()
        )

        second = client.post(
            f"/v1/policies/{policy_id}/versions",
            headers=auth_headers("signed-by-security"),
            json={
                "definition": enterprise_policy_definition(
                    input_email="allow", output_email="allow"
                )
            },
        )
        assert second.status_code == 201, second.text
        policies = client.get(
            "/v1/policies", headers=auth_headers("signed-by-auditor")
        )
        assert policies.status_code == 200
        assert len(policies.json()["items"]) == 1
        assert policies.json()["items"][0]["version_number"] == 1
        assert policies.json()["items"][0]["status"] == "active"
        history = client.get(
            f"/v1/policies/{policy_id}/history",
            headers=auth_headers("signed-by-auditor"),
        )
        assert history.status_code == 200
        assert [item["event_type"] for item in history.json()["items"]][:4] == [
            "version_created", "activated", "approved", "tested"
        ]

        duplicate = client.post(
            "/v1/policies",
            headers=auth_headers("signed-by-security"),
            json={
                "application_id": application["application_id"],
                "name": "Duplicate application policy",
                "definition": enterprise_policy_definition(),
            },
        )
        assert duplicate.status_code == 409
        assert duplicate.json()["detail"]["code"] == "application_policy_already_exists"


def test_ai_security_triage_is_grounded_audited_and_never_executes_recommendations():
    app, store, _, _ = make_client()
    for index, action in enumerate(("file.read", "file.export", "file.export")):
        store.record_audit(
            event_type="authorization_denied",
            tenant_id="tenant-1",
            principal_id="synthetic-workload",
            request_id=f"triage-denial-{index}",
            action=action,
            reason_code="policy_denied",
            details={"synthetic": True},
        )
    with TestClient(app) as client:
        created = client.post(
            "/v1/alerts/evaluate",
            headers=auth_headers("signed-by-security"),
            json={"threshold": 3, "window_seconds": 300},
        )
        assert created.status_code == 200
        alert = client.get(
            "/v1/alerts", headers=auth_headers("signed-by-security")
        ).json()["items"][0]

        denied = client.post(
            f"/v1/alerts/{alert['alert_id']}/triage",
            headers=auth_headers("signed-by-auditor"),
        )
        triaged = client.post(
            f"/v1/alerts/{alert['alert_id']}/triage",
            headers=auth_headers("signed-by-security"),
        )

    assert denied.status_code == 403
    assert triaged.status_code == 200, triaged.text
    analysis = triaged.json()
    assert analysis["analysis_mode"] == "rules_fallback"
    assert analysis["model_status"] == "not_configured"
    assert analysis["evidence_event_ids"]
    assert set(analysis["evidence_event_ids"]).issubset(set(alert["evidence_event_ids"]))
    assert analysis["autonomous_actions_taken"] == []
    audit = next(
        event for event in store.audits
        if event.get("event_type") == "security_alert_ai_triaged"
    )
    assert "assessment" not in audit["details"]
    assert audit["details"]["analysis_mode"] == "rules_fallback"



def test_policy_scope_assignment_routes_require_governance_roles_and_are_tenant_scoped():
    app, store, _, _ = make_client(
        enforce_ai_application_registry=True,
        enforce_enterprise_policy=True,
    )
    with TestClient(app) as client:
        denied = client.post(
            f"/v1/policies/{uuid4()}/assignments",
            headers=auth_headers("signed-by-auditor"),
            json={"scope_type": "tenant", "scope_value": "*"},
        )
        assert denied.status_code == 403

        application = register_test_application(client)
        approved = review_test_application(
            client, application["application_id"], "approved", "signed-by-security"
        )
        assert approved.status_code == 200
        policy_id = activate_test_policy(
            client, application["application_id"], enterprise_policy_definition()
        )

        created = client.post(
            f"/v1/policies/{policy_id}/assignments",
            headers=auth_headers("signed-by-security"),
            json={"scope_type": "department", "scope_value": "customer-service"},
        )
        assert created.status_code == 201, created.text
        assert created.json()["scope_type"] == "department"
        assert created.json()["scope_value"] == "customer-service"

        listed = client.get(
            "/v1/policies/assignments", headers=auth_headers("signed-by-auditor")
        )
        assert listed.status_code == 200
        assert len(listed.json()["items"]) == 1
        assert listed.json()["items"][0]["policy_id"] == policy_id

        dashboard = client.get("/v1/governance/dashboard", headers=auth_headers("signed-by-auditor"))
        assert dashboard.status_code == 200
        items = dashboard.json()["items"]
        assert items["policies"][0]["policy_id"] == policy_id
        assert items["policies"][0]["status"] == "active"
        assert "definition" not in items["policies"][0]
        assert items["policy_assignments"][0]["scope_type"] == "department"
        report = client.get(
            "/v1/governance/report?format=csv", headers=auth_headers("signed-by-auditor")
        )
        assert report.status_code == 200, report.text
        records = list(csv.DictReader(io.StringIO(report.text)))
        assert any(row["record_type"] == "policy" and row["record_id"] == policy_id for row in records)
        assert any(row["record_type"] == "policy_assignment" for row in records)

        invalid_tenant_scope = client.post(
            f"/v1/policies/{policy_id}/assignments",
            headers=auth_headers("signed-by-security"),
            json={"scope_type": "tenant", "scope_value": "support"},
        )
        invalid_department = client.post(
            f"/v1/policies/{policy_id}/assignments",
            headers=auth_headers("signed-by-security"),
            json={"scope_type": "department", "scope_value": "unknown-department"},
        )
        assert invalid_tenant_scope.status_code == 422
        assert invalid_department.status_code == 409

        removed = client.request(
            "DELETE",
            "/v1/policies/assignments",
            headers=auth_headers("signed-by-security"),
            json={"scope_type": "department", "scope_value": "customer-service"},
        )
        assert removed.status_code == 200, removed.text
        assert removed.json()["removed"] is True
        assert store.list_ai_policy_scope_assignments("tenant-1", "security-1") == []


def test_tenant_directory_router_preserves_route_and_openapi_contract():
    app, _, _, _ = make_client()
    openapi = app.openapi()
    expected_routes = {
        "/v1/directory": {"get"},
        "/v1/directory/members/{subject}": {"put"},
        "/v1/directory/enforcement": {"put"},
    }
    for path, methods in expected_routes.items():
        assert path in openapi["paths"]
        assert set(openapi["paths"][path]) == methods
        for method in methods:
            operation = openapi["paths"][path][method]
            assert isinstance(operation.get("operationId"), str)
            assert operation["operationId"]

    member_body = openapi["paths"]["/v1/directory/members/{subject}"]["put"]["requestBody"]
    assert member_body["content"]["application/json"]["schema"] == {
        "$ref": "#/components/schemas/TenantDirectoryMemberRequest"
    }
    enforcement_body = openapi["paths"]["/v1/directory/enforcement"]["put"]["requestBody"]
    assert enforcement_body["content"]["application/json"]["schema"] == {
        "$ref": "#/components/schemas/TenantDirectoryEnforcementRequest"
    }
    limit_parameter = openapi["paths"]["/v1/directory"]["get"]["parameters"]
    assert any(
        parameter["name"] == "limit"
        and parameter["in"] == "query"
        and parameter["schema"].get("default") == 250
        for parameter in limit_parameter
    )


def test_tenant_directory_routes_and_owner_assignment_validation():
    app, store, _, _ = make_client(enforce_ai_application_registry=True)
    with TestClient(app) as client:
        denied_write = client.put(
            "/v1/directory/members/risk-owner",
            headers=auth_headers("signed-by-auditor"),
            json={"display_name": "Risk Owner", "department_id": "risk", "status": "active"},
        )
        assert denied_write.status_code == 403

        app_record = register_test_application(client)
        approved = review_test_application(
            client, app_record["application_id"], "approved", "signed-by-security"
        )
        assert approved.status_code == 200

        for subject, display_name, status in (
            ("risk-owner", "Risk Owner", "active"),
            ("mitigation-owner", "Mitigation Owner", "active"),
            ("incident-responder", "Incident Responder", "active"),
            ("inactive-member", "Inactive Member", "inactive"),
        ):
            added = client.put(
                f"/v1/directory/members/{subject}",
                headers=auth_headers("signed-by-security"),
                json={"display_name": display_name, "department_id": "security", "status": status},
            )
            assert added.status_code == 200, added.text

        roster = client.get("/v1/directory", headers=auth_headers("signed-by-auditor"))
        assert roster.status_code == 200
        assert len(roster.json()["items"]) == 4
        assert roster.json()["settings"]["enforcement_enabled"] is False

        enabled = client.put(
            "/v1/directory/enforcement",
            headers=auth_headers("signed-by-security"),
            json={"enabled": True},
        )
        assert enabled.status_code == 200
        assert enabled.json()["enforcement_enabled"] is True

        risk_body = {
            "application_id": app_record["application_id"],
            "category": "data_protection",
            "title": "Directory validation test risk",
            "description": "A synthetic risk used to test tenant directory validation.",
            "likelihood": 2,
            "impact": 3,
            "mitigation_plan": "Assign only to active directory members.",
            "owner_subject": "not-in-directory",
            "review_due_at": None,
        }
        denied_risk = client.post(
            "/v1/risks", headers=auth_headers("signed-by-security"), json=risk_body
        )
        assert denied_risk.status_code == 422
        assert denied_risk.json()["detail"]["code"] == "directory_member_not_active"

        risk_body["owner_subject"] = "risk-owner"
        created_risk = client.post(
            "/v1/risks", headers=auth_headers("signed-by-security"), json=risk_body
        )
        assert created_risk.status_code == 201, created_risk.text
        risk_id = created_risk.json()["risk_id"]

        mitigation_body = {
            "title": "Validate mitigation owner",
            "description": "A task whose owner must be in the tenant directory.",
            "owner_subject": "inactive-member",
            "due_at": None,
        }
        denied_mitigation = client.post(
            f"/v1/risks/{risk_id}/mitigations",
            headers=auth_headers("signed-by-security"),
            json=mitigation_body,
        )
        assert denied_mitigation.status_code == 422
        assert denied_mitigation.json()["detail"]["code"] == "directory_member_not_active"

        mitigation_body["owner_subject"] = "mitigation-owner"
        created_mitigation = client.post(
            f"/v1/risks/{risk_id}/mitigations",
            headers=auth_headers("signed-by-security"),
            json=mitigation_body,
        )
        assert created_mitigation.status_code == 201, created_mitigation.text

        incident_body = {
            "application_id": app_record["application_id"],
            "severity": "medium",
            "title": "Directory assignee validation",
            "description": "A synthetic incident to validate the assigned responder.",
            "assigned_to": "unknown-responder",
        }
        denied_incident = client.post(
            "/v1/incidents", headers=auth_headers("signed-by-security"), json=incident_body
        )
        assert denied_incident.status_code == 422
        assert denied_incident.json()["detail"]["code"] == "directory_member_not_active"

        incident_body["assigned_to"] = "incident-responder"
        created_incident = client.post(
            "/v1/incidents", headers=auth_headers("signed-by-security"), json=incident_body
        )
        assert created_incident.status_code == 201, created_incident.text

        audit_types = [row["event_type"] for row in store.audit_events]
        assert "tenant_directory_member_upserted" in audit_types
        assert "tenant_directory_enforcement_changed" in audit_types


def test_encrypted_evidence_artifact_upload_download_and_digest_verification():
    app, store, _, _ = make_client()
    artifact = b"Synthetic reviewer evidence: test-run-2026-12-08"
    digest = hashlib.sha256(artifact).hexdigest()
    with TestClient(app) as client:
        application = register_test_application(client)
        approved = review_test_application(
            client, application["application_id"], "approved", "signed-by-security"
        )
        assert approved.status_code == 200

        risk_response = client.post(
            "/v1/risks",
            headers=auth_headers("signed-by-security"),
            json={
                "application_id": application["application_id"],
                "category": "data_protection",
                "title": "Evidence artifact test risk",
                "description": "Synthetic risk for testing encrypted artifact storage.",
                "likelihood": 2,
                "impact": 3,
                "mitigation_plan": "Upload and verify a bounded encrypted test artifact.",
                "owner_subject": "risk-owner",
                "review_due_at": None,
            },
        )
        assert risk_response.status_code == 201, risk_response.text
        risk_id = risk_response.json()["risk_id"]

        mitigation_response = client.post(
            f"/v1/risks/{risk_id}/mitigations",
            headers=auth_headers("signed-by-security"),
            json={
                "title": "Upload test artifact",
                "description": "Attach a small synthetic test file.",
                "owner_subject": "mitigation-owner",
                "due_at": None,
            },
        )
        assert mitigation_response.status_code == 201, mitigation_response.text
        mitigation_id = mitigation_response.json()["mitigation_id"]

        evidence_response = client.post(
            f"/v1/risks/{risk_id}/mitigations/{mitigation_id}/evidence",
            headers=auth_headers("signed-by-security"),
            json={
                "evidence_type": "test_run",
                "evidence_reference": "ci-run-20261208",
                "sha256": digest,
                "description": "Synthetic reviewer evidence uploaded to the PACA vault.",
            },
        )
        assert evidence_response.status_code == 201, evidence_response.text
        evidence_id = evidence_response.json()["evidence_id"]
        artifact_url = (
            f"/v1/risks/{risk_id}/mitigations/{mitigation_id}/evidence/{evidence_id}/artifact"
        )

        denied = client.post(
            artifact_url,
            headers=auth_headers("signed-by-auditor"),
            json={
                "content_type": "text/plain",
                "content_base64": base64.b64encode(artifact).decode("ascii"),
            },
        )
        assert denied.status_code == 403

        mismatch = client.post(
            artifact_url,
            headers=auth_headers("signed-by-security"),
            json={
                "content_type": "text/plain",
                "content_base64": base64.b64encode(b"different content").decode("ascii"),
            },
        )
        assert mismatch.status_code == 409
        assert mismatch.json()["detail"]["code"] == "evidence_artifact_digest_mismatch"

        uploaded = client.post(
            artifact_url,
            headers=auth_headers("signed-by-security"),
            json={
                "content_type": "text/plain",
                "content_base64": base64.b64encode(artifact).decode("ascii"),
            },
        )
        assert uploaded.status_code == 201, uploaded.text
        assert uploaded.json()["encrypted"] is True
        assert uploaded.json()["sha256"] == digest
        stored = store.get_ai_risk_mitigation_evidence_blob(
            "tenant-1", "security-1", risk_id, mitigation_id, evidence_id
        )
        assert stored is not None
        assert artifact not in stored["ciphertext"]

        downloaded = client.get(artifact_url, headers=auth_headers("signed-by-auditor"))
        assert downloaded.status_code == 200
        assert downloaded.content == artifact
        assert downloaded.headers["content-type"] == "application/octet-stream"
        assert downloaded.headers["cache-control"] == "no-store"
        assert downloaded.headers["x-content-type-options"] == "nosniff"
        assert "attachment;" in downloaded.headers["content-disposition"]

        cross_tenant = client.get(
            artifact_url, headers=auth_headers("signed-by-other-tenant-admin")
        )
        assert cross_tenant.status_code == 404

        key = ("tenant-1", risk_id, mitigation_id, evidence_id)
        stored["ciphertext"] = stored["ciphertext"][:-1] + bytes([stored["ciphertext"][-1] ^ 1])
        store.ai_risk_mitigation_evidence_blobs[key] = stored
        tampered = client.get(artifact_url, headers=auth_headers("signed-by-security"))
        assert tampered.status_code == 503
        assert tampered.json()["detail"]["code"] == "evidence_artifact_integrity_failure"


def test_directory_enforcement_returns_conflict_for_unregistered_legacy_owners():
    app, _store, _, _ = make_client()
    with TestClient(app) as client:
        application = register_test_application(client)
        approved = review_test_application(
            client, application["application_id"], "approved", "signed-by-security"
        )
        assert approved.status_code == 200

        legacy_risk = client.post(
            "/v1/risks",
            headers=auth_headers("signed-by-security"),
            json={
                "application_id": application["application_id"],
                "category": "data_protection",
                "title": "Legacy owner reconciliation",
                "description": "Existing assignments must be reconciled before directory enforcement.",
                "likelihood": 2,
                "impact": 3,
                "mitigation_plan": "Add the legacy owner to the roster.",
                "owner_subject": "legacy-owner",
                "review_due_at": None,
            },
        )
        assert legacy_risk.status_code == 201, legacy_risk.text

        added = client.put(
            "/v1/directory/members/ordinary-member",
            headers=auth_headers("signed-by-security"),
            json={"display_name": "Ordinary Member", "department_id": "security", "status": "active"},
        )
        assert added.status_code == 200, added.text

        rejected = client.put(
            "/v1/directory/enforcement",
            headers=auth_headers("signed-by-security"),
            json={"enabled": True},
        )
        assert rejected.status_code == 409
        assert rejected.json()["detail"]["code"] == "directory_existing_assignments_not_covered"

        reconciled = client.put(
            "/v1/directory/members/legacy-owner",
            headers=auth_headers("signed-by-security"),
            json={"display_name": "Legacy Owner", "department_id": "security", "status": "active"},
        )
        assert reconciled.status_code == 200, reconciled.text
        enabled = client.put(
            "/v1/directory/enforcement",
            headers=auth_headers("signed-by-security"),
            json={"enabled": True},
        )
        assert enabled.status_code == 200, enabled.text
        assert enabled.json()["enforcement_enabled"] is True


def test_governance_export_needs_policy_and_durable_audit(monkeypatch):
    app, store, opa, _ = make_client()
    headers = auth_headers("signed-by-auditor")
    path = "/v1/governance/report?format=json&limit=10"
    with TestClient(app) as client:
        assert client.get(path).status_code == 401
        assert client.get(path, headers=auth_headers("signed-by-test-idp")).status_code == 403
        assert not opa.inputs
        assert client.get(path, headers=headers).status_code == 200
        context = opa.inputs[-1]
        assert context["resource"]["tenant_id"] == context["principal"]["tenant_id"] == "tenant-1"
        assert context["arguments"] == {"format": "json", "limit": 10}
        assert store.audits[-1]["event_type"] == "governance_export_authorized"
        assert store.audits[-1]["policy_revision"] == POLICY_REVISION
        assert store.audits[-1]["request_id"]
        assert store.audits[-1]["decision_id"] == "opa-decision-test"

        def unavailable(*args, **kwargs):
            raise RuntimeError("unavailable")

        monkeypatch.setattr(store, "get_governance_snapshot", unavailable)
        opa.allowed = False
        assert client.get(path, headers=headers).status_code == 403
        assert store.audits[-1]["event_type"] == "governance_export_denied"
        opa.fail = True
        assert client.get(path, headers=headers).json()["detail"]["code"] == "policy_decision_unavailable"
        opa.allowed, opa.fail = True, False
        monkeypatch.setattr(store, "record_audit", unavailable)
        denied = client.get(path, headers=headers)
        assert denied.status_code == 503
        assert denied.json()["detail"]["code"] == "audit_store_unavailable"


def test_export_receipts_correlate_with_audit_in_both_formats():
    app, store, _, _ = make_client()
    headers = {**auth_headers("signed-by-auditor"), "X-Request-ID": "untrusted"}
    with TestClient(app) as client:
        path = "/v1/governance/report?limit=1&format="
        first = client.get(path + "json", headers=headers)
        assert first.status_code == 200
        receipt = first.json()["export_authorization"]
        assert receipt == {
            "request_id": first.headers["x-request-id"],
            "policy_revision": POLICY_REVISION, "format": "json", "limit": 1,
        }
        assert receipt["request_id"] != "untrusted"
        assert receipt["request_id"] == store.audits[-1]["request_id"]
        second = client.get(path + "csv", headers=headers)
        assert second.status_code == 200
        rid = second.headers["x-request-id"]
        assert rid != receipt["request_id"]
        assert rid == store.audits[-1]["request_id"]
        rows = list(csv.DictReader(io.StringIO(second.text)))
        assert rows and all(None not in row and None not in row.values() for row in rows)
        assert all(row["export_request_id"] == rid for row in rows)
        assert all(row["export_policy_revision"] == POLICY_REVISION for row in rows)
        events = [row for row in rows if row["record_type"] == "event"]
        assert len(events) == 1
        assert events[0]["event_request_id"] == rid
        assert events[0]["event_resource_id"] == "csv"
        assert events[0]["event_policy_revision"] == POLICY_REVISION


def test_record_coverage_distinguishes_empty_unknown_and_audit_only():
    from paca_service.app import _with_evidence_counts

    snapshot = {"summary": {"applications": {"total": 0}, "events": {"last_24_hours": 9},
                            "alerts": {"total": False}, "risks": {"total": -1}}, "items": {}}
    result = _with_evidence_counts(snapshot)
    assert result["summary"]["record_coverage"] == {
        "recorded_categories": 0, "empty_categories": 1, "unknown_categories": 5,
    }
    assert "record_coverage" not in snapshot["summary"]


def test_synthetic_governance_dashboard_lifecycle():
    app, _, _, _ = make_client()
    admin = auth_headers("signed-by-admin")
    with TestClient(app) as client:
        registration = {
            "name": "Synthetic · Invoice review",
            "owner_subject": "synthetic-governance-owner",
            "workload_subject": "synthetic-invoice-" + str(uuid4()),
            "department_id": "synthetic", "provider": "synthetic",
            "model": "invoice-fixture-v1", "environment": "demo",
            "purpose": "Exercise governance using fictional invoices only.", "data_scopes": [],
        }
        assert client.post("/v1/applications", json=registration,
                           headers=auth_headers("signed-by-auditor")).status_code == 403
        created = client.post("/v1/applications", json=registration, headers=admin)
        assert created.status_code == 201, created.text
        ident = created.json()["application_id"]
        assert created.json()["status"] == "pending"
        detail = client.get(f"/v1/applications/{ident}", headers=admin).json()
        assert detail["data_scopes"] == []
        assert detail["workload_subject"] == registration["workload_subject"]
        risk = client.post("/v1/risks", headers=admin, json={
            "application_id": ident, "category": "data_exposure",
            "title": "Synthetic · Invoice disclosure",
            "description": "Simulated exposure scenario for fictional invoices only.",
            "likelihood": 2, "impact": 3, "owner_subject": registration["owner_subject"],
            "mitigation_plan": "Use generated invoices with no external providers.",
        })
        assert risk.status_code == 201, risk.text
        rid = risk.json()["risk_id"]
        base = f"/v1/risks/{rid}"
        original = client.get(base, headers=admin).json()
        patch = {key: original[key] for key in (
            "category", "title", "description", "likelihood", "impact", "owner_subject", "mitigation_plan"
        )}
        due = (datetime.now(UTC) + timedelta(days=30)).isoformat()
        patch.update(expected_version=original["version"], status="mitigating", review_due_at=due,
                     rationale="Record isolation measures for this pending synthetic application.")
        auditor = auth_headers("signed-by-auditor")
        assert client.patch(base, headers=auditor, json=patch).status_code == 403
        changed = client.patch(base, headers=admin, json=patch)
        assert changed.status_code == 200, changed.text
        assert changed.json()["review_due_at"]
        task = client.post(base + "/mitigations", headers=admin, json={
            "title": "Synthetic · Keep invoice fixture isolated", "owner_subject": original["owner_subject"],
            "description": "Review registered synthetic scopes only.", "due_at": due,
        })
        assert task.status_code == 201, task.text
        mid = task.json()["mitigation_id"]
        observation = "Pending fixture with empty data scopes"
        evidence = client.post(f"{base}/mitigations/{mid}/evidence", headers=admin, json={
            "evidence_type": "document_reference", "description": observation,
            "evidence_reference": f"fixture-scope-{mid}",
            "sha256": hashlib.sha256(observation.encode()).hexdigest(),
        })
        assert evidence.status_code == 201, evidence.text
        assert evidence.json()["verification_status"] == "pending"
        assert client.post("/v1/alerts/evaluate", headers=auditor, json={}).status_code == 403
        assert client.post("/v1/alerts/evaluate", headers=admin, json={}).status_code == 200
        pending = client.get("/v1/governance/dashboard", headers=admin).json()["items"]
        assert pending["applications"][0]["status"] == "pending"
        assert pending["mitigation_evidence"][0]["mitigation_id"] == mid
        assert review_test_application(client, ident, "approved").status_code == 409
        for status, token in (("approved", "signed-by-security"), ("suspended", "signed-by-admin"),
                              ("approved", "signed-by-security"), ("revoked", "signed-by-admin")):
            assert review_test_application(client, ident, status, token).status_code == 200
            snapshot = client.get("/v1/governance/dashboard", headers=admin).json()
            assert snapshot["items"]["applications"][0]["status"] == status
            assert snapshot["items"]["risks"][0]["application_id"] == ident
        other = client.get("/v1/governance/dashboard",
                           headers=auth_headers("signed-by-other-tenant-admin")).json()
        assert not other["items"]["applications"] and not other["items"]["risks"]


def test_internal_monitor_isolates_same_subject_and_rejects_foreign_alert_changes():
    from paca_service.monitor import evaluate

    app, store, _, _ = make_client()

    def deny(tenant, index):
        store.record_audit(
            event_type="authorization_denied", tenant_id=tenant, principal_id="alice",
            request_id=f"{tenant}-denial-{index}", reason_code="policy_denied", details={},
        )

    with TestClient(app) as client:
        local = auth_headers("signed-by-security")
        foreign = auth_headers("signed-by-other-tenant-admin")
        for index in range(4):
            deny("tenant-1", index)
        deny("tenant-2", 0)
        for tenant in ("tenant-1", "tenant-2"):
            assert evaluate(store, tenant)
        for headers in (local, foreign):
            assert client.get("/v1/alerts", headers=headers).json()["items"] == []

        deny("tenant-1", 4)
        assert evaluate(store, "tenant-1")
        assert evaluate(store, "tenant-1")
        alert, = client.get("/v1/alerts", headers=local).json()["items"]
        assert alert["event_count"] == 5
        path = f"/v1/alerts/{alert['alert_id']}"
        assert client.get(path, headers=foreign).status_code == 404
        update = {
            "expected_version": alert["version"], "new_status": "acknowledged",
            "rationale": "Security team has accepted ownership of this alert.",
        }
        assert client.patch(path, headers=foreign, json=update).status_code == 404
        assert client.get(path, headers=local).json()["status"] == "open"
        assert client.patch(path, headers=local, json=update).status_code == 200


def test_security_incident_router_preserves_openapi_contract():
    app, _, _, _ = make_client()
    openapi = app.openapi()
    expected_routes = {
        "/v1/incidents": {"get", "post"},
        "/v1/incidents/{incident_id}": {"get", "patch"},
        "/v1/incidents/{incident_id}/history": {"get"},
        "/v1/incidents/{incident_id}/contain": {"post"},
    }
    for path, methods in expected_routes.items():
        assert path in openapi["paths"]
        assert set(openapi["paths"][path]) == methods
        for method in methods:
            operation = openapi["paths"][path][method]
            assert isinstance(operation.get("operationId"), str)
            assert operation["operationId"]

    create_schema = openapi["paths"]["/v1/incidents"]["post"]["requestBody"]
    assert create_schema["content"]["application/json"]["schema"] == {
        "$ref": "#/components/schemas/SecurityIncidentCreateRequest"
    }
    update_schema = openapi["paths"]["/v1/incidents/{incident_id}"]["patch"]["requestBody"]
    assert update_schema["content"]["application/json"]["schema"] == {
        "$ref": "#/components/schemas/SecurityIncidentUpdateRequest"
    }
    contain_schema = openapi["paths"][
        "/v1/incidents/{incident_id}/contain"
    ]["post"]["requestBody"]
    assert contain_schema["content"]["application/json"]["schema"] == {
        "$ref": "#/components/schemas/SecurityIncidentContainRequest"
    }

def test_tool_invoke_is_resource_bound_through_full_authorize_execute_path():
    store = FakeStore()
    resource = {
        "tenant_id": "tenant-1",
        "resource_id": "tool-resource",
        "owner_id": "alice",
        "kind": "tool",
        "status": "active",
        "attributes": {"tool_name": "text.word_count"},
    }
    store.resources[("tenant-1", "tool-resource")] = dict(resource)

    calls = []
    tools = ToolRegistryAdapter()
    tools.register(
        "text.word_count",
        lambda data, request: calls.append(request) or {
            "word_count": len(data["text"].split())
        },
    )

    class ToolScopeAuthenticator(FakeAuthenticator):
        def authenticate(self, token: str) -> Principal:
            principal = super().authenticate(token)
            return replace(
                principal,
                scopes=("tool:invoke",),
                tools=("text.word_count",),
            )

    opa = FakeOPA()
    app = create_app(
        settings=make_settings(),
        store=store,
        opa=opa,  # type: ignore[arg-type]
        authenticator=ToolScopeAuthenticator(),  # type: ignore[arg-type]
        adapter_router=AdapterRouter([tools]),
    )
    arguments = {
        "name": "text.word_count",
        "input": {"text": "one two three"},
    }

    with TestClient(app) as client:
        authorization = client.post(
            "/v1/authorizations",
            headers=auth_headers(),
            json={
                "action": "tool.invoke",
                "resource_id": "tool-resource",
                "arguments": arguments,
            },
        )
        assert authorization.status_code == 201, authorization.text

        # A resource/tool substitution after authorization must invalidate the
        # permit before the adapter is dispatched.
        store.resources[("tenant-1", "tool-resource")]["attributes"] = {
            "tool_name": "text.other"
        }
        changed_resource = client.post(
            "/v1/executions",
            headers={**auth_headers(), "Idempotency-Key": "tool-resource-substitution"},
            json={
                "permit_id": authorization.json()["permit_id"],
                "action": "tool.invoke",
                "resource_id": "tool-resource",
                "arguments": arguments,
            },
        )
        assert changed_resource.status_code == 404
        assert calls == []

        store.resources[("tenant-1", "tool-resource")] = dict(resource)
        authorized_again = client.post(
            "/v1/authorizations",
            headers=auth_headers(),
            json={
                "action": "tool.invoke",
                "resource_id": "tool-resource",
                "arguments": arguments,
            },
        )
        assert authorized_again.status_code == 201, authorized_again.text

        executed = client.post(
            "/v1/executions",
            headers={**auth_headers(), "Idempotency-Key": "tool-resource-bound-success"},
            json={
                "permit_id": authorized_again.json()["permit_id"],
                "action": "tool.invoke",
                "resource_id": "tool-resource",
                "arguments": arguments,
            },
        )

    assert executed.status_code == 200, executed.text
    assert executed.json()["result"] == {"word_count": 3}
    assert len(calls) == 1
    assert calls[0].context["resource"]["attributes"]["tool_name"] == "text.word_count"
    assert opa.inputs[-1]["arguments"] == arguments


def test_gateway_enforces_sender_binding_target_replay_and_shared_revocation(monkeypatch):
    import json
    from types import SimpleNamespace

    import jwt
    from cryptography.hazmat.primitives.asymmetric import ec, rsa

    from paca_service.auth import JWTAuthenticator

    settings = replace(
        make_settings(), dpop_public_origin="https://gateway.example",
        require_dpop=True, shared_revocation_enabled=True,
    )
    issuer_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    proof_key = ec.generate_private_key(ec.SECP256R1())
    jwk = json.loads(jwt.algorithms.ECAlgorithm.to_jwk(proof_key.public_key()))
    thumbprint = json.dumps(
        {name: jwk[name] for name in ("crv", "kty", "x", "y")},
        sort_keys=True, separators=(",", ":"),
    )
    def b64(raw):
        return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")

    now = int(datetime.now(UTC).timestamp())
    token = jwt.encode({
        "sub": "alice", "iss": settings.jwt_issuer, "aud": settings.jwt_audience,
        "iat": now, "exp": now + 300, "tenant_id": "tenant-1",
        "token_use": "access", "scope": "file:read", "roles": [], "tools": [],
        "cnf": {"jkt": b64(hashlib.sha256(thumbprint.encode()).digest())},
    }, issuer_key, algorithm="RS256")
    auth = JWTAuthenticator(
        settings.jwt_issuer, settings.jwt_audience, settings.jwt_jwks_url,
        jwks_client=SimpleNamespace(
            get_signing_key_from_jwt=lambda _: SimpleNamespace(key=issuer_key.public_key())
        ),
    )
    store, adapter = FakeStore(), RecordingAdapter()
    seen = set()
    state = {"active": True, "available": True}

    def consume(_tenant, _subject, jkt, jti, _expiry):
        if not state["available"]:
            raise RuntimeError("offline")
        key = (jkt, jti)
        if key in seen:
            return False
        seen.add(key)
        return True

    monkeypatch.setattr(store, "identity_controls_ready", lambda **_: None, raising=False)
    monkeypatch.setattr(store, "consume_dpop_proof", consume, raising=False)
    monkeypatch.setattr(store, "token_is_active", lambda *_: state["active"], raising=False)

    def headers(target="https://gateway.example/v1/authorizations"):
        proof = jwt.encode({
            "jti": uuid4().hex, "iat": int(datetime.now(UTC).timestamp()),
            "htm": "POST", "htu": target, "ath": b64(hashlib.sha256(token.encode()).digest()),
        }, proof_key, algorithm="ES256", headers={"typ": "dpop+jwt", "jwk": jwk})
        return {"Authorization": f"DPoP {token}", "DPoP": proof, "Host": "forged.example"}

    body = {"action": "file.read", "resource_id": "file-1", "arguments": {}}
    app = create_app(
        settings=settings, store=store, opa=FakeOPA(), authenticator=auth,
        adapter_router=AdapterRouter([adapter]),
    )
    with TestClient(app) as client:
        admitted = headers()
        assert client.post("/v1/authorizations", headers=admitted, json=body).status_code == 201
        assert client.post("/v1/authorizations", headers=admitted, json=body).status_code == 401
        wrong = headers("https://forged.example/v1/authorizations")
        assert client.post("/v1/authorizations", headers=wrong, json=body).status_code == 401
        assert client.post("/v1/authorizations", headers=auth_headers(token), json=body).status_code == 401
        state["available"] = False
        assert client.post("/v1/authorizations", headers=headers(), json=body).status_code == 503
        state["available"] = True
        state["active"] = False
        assert client.post("/v1/authorizations", headers=headers(), json=body).status_code == 401
    assert not adapter.requests


@pytest.mark.parametrize("phase", ["before_dispatch", "before_disclosure"])
def test_shared_revocation_fences_dispatch_and_disclosure(monkeypatch, phase):
    class IssuedAuthenticator(FakeAuthenticator):
        def authenticate(self, token):
            return replace(super().authenticate(token), issued_at=123)

    store = FakeStore()
    active = True
    checks = 0

    def is_active(*_):
        nonlocal checks
        checks += 1
        return active and not (phase == "before_dispatch" and checks >= 3)

    class RevokingAdapter(RecordingAdapter):
        def execute(self, request):
            nonlocal active
            result = super().execute(request)
            active = False
            return result

    adapter = RevokingAdapter()
    monkeypatch.setattr(store, "identity_controls_ready", lambda **_: None, raising=False)
    monkeypatch.setattr(store, "token_is_active", is_active, raising=False)
    app = create_app(
        settings=replace(make_settings(), shared_revocation_enabled=True),
        store=store, opa=FakeOPA(), authenticator=IssuedAuthenticator(),
        adapter_router=AdapterRouter([adapter]),
    )
    with TestClient(app) as client:
        permit = authorize(client)
        checks = 0
        response = execute(client, permit["permit_id"])
        assert response.status_code == (401 if phase == "before_dispatch" else 202)
        if phase == "before_disclosure":
            assert response.json()["code"] == "workload_output_withheld"
        assert "result" not in response.json()
    assert len(adapter.requests) == (0 if phase == "before_dispatch" else 1)


def test_expired_token_during_effect_withholds_output_without_shared_revocation(monkeypatch):
    fixed_now = datetime.now(UTC)
    state = {"now": fixed_now}

    class ExpiringAuthenticator(FakeAuthenticator):
        def authenticate(self, token):
            return replace(super().authenticate(token), expires_at=int(fixed_now.timestamp()) + 10)

    class ExpiringAdapter(RecordingAdapter):
        def execute(self, request):
            result = super().execute(request)
            state["now"] = fixed_now + timedelta(seconds=15)
            return result

    monkeypatch.setattr("paca_service.app.time", lambda: state["now"].timestamp())
    store, adapter = FakeStore(), ExpiringAdapter()
    app = create_app(
        settings=make_settings(), store=store, opa=FakeOPA(),
        authenticator=ExpiringAuthenticator(), adapter_router=AdapterRouter([adapter]),
    )
    with TestClient(app) as client:
        permit = authorize(client)
        response = execute(client, permit["permit_id"])
        assert response.status_code == 202
        assert response.json()["code"] == "workload_output_withheld"
        assert "result" not in response.json()
    assert len(adapter.requests) == 1
