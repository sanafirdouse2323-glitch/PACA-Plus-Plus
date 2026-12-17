from __future__ import annotations

import base64
import binascii
import csv
import hmac
import io
import logging
import re
from contextlib import asynccontextmanager
from datetime import datetime
from typing import Any, Literal
from uuid import UUID, uuid4

from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request, Response
from fastapi.encoders import jsonable_encoder
from fastapi.responses import JSONResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from .adapters import (
    AdapterNotFound,
    AdapterRouter,
    EffectOutcomeUnknown,
    EffectRejected,
    EffectRequest,
)
from .assurance import registry_review
from .auth import AuthenticationError, IdentityProviderUnavailable, JWTAuthenticator, Principal
from .config import Settings
from .context import (
    AuthorizationContextProvider,
    PolicyNotAssigned,
    ResourceNotFound,
    WorkloadNotApproved,
)
from .data_protection import (
    DataProtectionError,
    PolicyDefinitionError,
    inspect_and_transform,
    policy_definition_digest,
    policy_definition_document,
)
from .demo_console import create_demo_console_router
from .evidence_vault import (
    MAX_EVIDENCE_BYTES,
    EvidenceVault,
    EvidenceVaultIntegrityError,
    EvidenceVaultUnavailable,
    EvidenceVaultValidationError,
)
from .governance_console import create_governance_console_router
from .http_boundary import RequestBoundaryMiddleware
from .inventory import configured_inventory
from .metrics import render_prometheus_metrics
from .monitor import internal_monitor
from .opa import OPAClient, PolicyEngineUnavailable
from .security import InvalidCanonicalValue, canonical_digest
from .security_analyst import AnalystConfig, SecurityAnalyst
from .store import (
    AlertUpdateError,
    AlertVersionConflict,
    ApplicationTransitionError,
    EnterprisePolicyTransitionError,
    IncidentContainmentBlocked,
    IncidentUpdateError,
    IncidentVersionConflict,
    RiskUpdateError,
    RiskVersionConflict,
    WorkloadApprovalError,
)
from .telemetry import RequestObservabilityMiddleware

logger = logging.getLogger("paca_service")
_ACTION_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_.:-]{0,127}$")
_IDEMPOTENCY_RE = re.compile(r"^[A-Za-z0-9._~-]{1,128}$")


class OperationRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    action: str = Field(min_length=1, max_length=128)
    resource_id: str = Field(min_length=1, max_length=256)
    arguments: dict[str, Any] = Field(default_factory=dict)

    @field_validator("action")
    @classmethod
    def valid_action(cls, value: str) -> str:
        if not _ACTION_RE.fullmatch(value):
            raise ValueError("invalid_action_identifier")
        return value

    @field_validator("resource_id")
    @classmethod
    def valid_resource_id(cls, value: str) -> str:
        if not value.strip() or "\x00" in value:
            raise ValueError("invalid_resource_identifier")
        return value

    @field_validator("arguments")
    @classmethod
    def finite_json_arguments(cls, value: dict[str, Any]) -> dict[str, Any]:
        try:
            canonical_digest(value)
        except InvalidCanonicalValue as exc:
            raise ValueError("arguments_must_be_finite_json") from exc
        if len(str(value)) > 250_000:
            raise ValueError("arguments_size_limit_exceeded")
        return value




class ExecuteRequest(OperationRequest):
    permit_id: UUID


class AIApplicationRegistrationRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    workload_subject: str = Field(min_length=1, max_length=256)
    name: str = Field(min_length=1, max_length=200)
    owner_subject: str = Field(min_length=1, max_length=256)
    department_id: str | None = Field(default=None, max_length=128)
    provider: str = Field(min_length=1, max_length=128)
    model: str = Field(min_length=1, max_length=200)
    purpose: str = Field(min_length=1, max_length=2000)
    environment: str = Field(min_length=1, max_length=64)
    data_scopes: list[str] = Field(default_factory=list, max_length=64)

    @field_validator("workload_subject", "name", "owner_subject", "provider", "model", "purpose", "environment")
    @classmethod
    def trimmed_nonempty_text(cls, value: str) -> str:
        if value != value.strip() or not value or chr(0) in value:
            raise ValueError("must be non-empty trimmed text without NUL")
        return value

    @field_validator("department_id")
    @classmethod
    def valid_department(cls, value: str | None) -> str | None:
        if value is not None and (value != value.strip() or not value or chr(0) in value):
            raise ValueError("department_id must be non-empty trimmed text")
        return value

    @field_validator("data_scopes")
    @classmethod
    def valid_data_scopes(cls, value: list[str]) -> list[str]:
        if any(not isinstance(item, str) or not item or item != item.strip() or len(item) > 128 or chr(0) in item for item in value):
            raise ValueError("data_scopes must contain non-empty trimmed strings")
        if len(value) != len(set(value)):
            raise ValueError("data_scopes must not contain duplicates")
        return value


class AIApplicationReviewRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    new_status: Literal["approved", "suspended", "revoked"]
    rationale: str = Field(min_length=12, max_length=1000)
    conditions: dict[str, Any] = Field(default_factory=dict)

    @field_validator("rationale")
    @classmethod
    def valid_rationale(cls, value: str) -> str:
        value = value.strip()
        if len(value) < 12 or chr(0) in value:
            raise ValueError("rationale must contain at least 12 non-NUL characters")
        return value

    @field_validator("conditions")
    @classmethod
    def finite_conditions(cls, value: dict[str, Any]) -> dict[str, Any]:
        try:
            canonical_digest(value)
        except InvalidCanonicalValue as exc:
            raise ValueError("conditions_must_be_finite_json") from exc
        if len(str(value)) > 32000:
            raise ValueError("conditions_size_limit_exceeded")
        return value


class AIApplicationPolicyCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    application_id: UUID
    name: str = Field(min_length=1, max_length=200)
    definition: dict[str, Any]

    @field_validator("name")
    @classmethod
    def clean_policy_name(cls, value: str) -> str:
        if value != value.strip() or not value or chr(0) in value:
            raise ValueError("policy name must be non-empty trimmed text")
        return value

    @field_validator("definition")
    @classmethod
    def validate_definition(cls, value: dict[str, Any]) -> dict[str, Any]:
        try:
            document = policy_definition_document(value)
            if len(canonical_digest(document)) != 64 or len(str(document)) > 32768:
                raise ValueError("policy definition size limit exceeded")
            return document
        except PolicyDefinitionError as exc:
            raise ValueError("invalid enterprise policy definition") from exc


class TenantDirectoryMemberRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    display_name: str = Field(min_length=1, max_length=160)
    department_id: str | None = Field(default=None, min_length=1, max_length=128)
    status: Literal["active", "inactive"] = "active"

    @field_validator("display_name", "department_id")
    @classmethod
    def clean_directory_member_text(cls, value: str | None) -> str | None:
        if value is None:
            return None
        if value != value.strip() or not value or chr(0) in value:
            raise ValueError("directory member text must be non-empty trimmed text without NUL")
        return value


class TenantDirectoryEnforcementRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    enabled: bool


class AIPolicyScopeAssignmentRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    scope_type: Literal["tenant", "department", "environment"]
    scope_value: str = Field(min_length=1, max_length=128)

    @field_validator("scope_value")
    @classmethod
    def clean_scope_value(cls, value: str) -> str:
        if value != value.strip() or not value or chr(0) in value:
            raise ValueError("scope_value must be non-empty trimmed text without NUL")
        return value

    @model_validator(mode="after")
    def validate_scope_key(self) -> AIPolicyScopeAssignmentRequest:
        if (self.scope_type == "tenant") != (self.scope_value == "*"):
            raise ValueError("tenant scope must use '*' and other scopes must use a concrete value")
        return self


class AIApplicationPolicyVersionCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    definition: dict[str, Any]

    @field_validator("definition")
    @classmethod
    def validate_definition(cls, value: dict[str, Any]) -> dict[str, Any]:
        try:
            document = policy_definition_document(value)
            if len(str(document)) > 32768:
                raise ValueError("policy definition size limit exceeded")
            return document
        except PolicyDefinitionError as exc:
            raise ValueError("invalid enterprise policy definition") from exc


class EnterprisePolicyTestCase(BaseModel):
    model_config = ConfigDict(extra="forbid")

    action: str = Field(min_length=1, max_length=128)
    channel: Literal["input", "output"]
    payload: dict[str, Any]
    expected_outcome: Literal["allow", "redact", "block"]

    @field_validator("action")
    @classmethod
    def validate_action(cls, value: str) -> str:
        if not _ACTION_RE.fullmatch(value):
            raise ValueError("invalid policy test action")
        return value

    @field_validator("payload")
    @classmethod
    def validate_payload(cls, value: dict[str, Any]) -> dict[str, Any]:
        try:
            canonical_digest(value)
        except InvalidCanonicalValue as exc:
            raise ValueError("policy test payload must be finite JSON") from exc
        if len(str(value)) > 250000:
            raise ValueError("policy test payload exceeds size limit")
        return value


class EnterprisePolicyTestRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    cases: list[EnterprisePolicyTestCase] = Field(min_length=3, max_length=100)

    @model_validator(mode="after")
    def require_all_outcomes(self) -> EnterprisePolicyTestRequest:
        outcomes = {case.expected_outcome for case in self.cases}
        if outcomes != {"allow", "redact", "block"}:
            raise ValueError("policy test suite must include allow, redact and block cases")
        return self


class EnterprisePolicyReviewRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    decision: Literal["approved", "rejected"]
    rationale: str = Field(min_length=12, max_length=1000)

    @field_validator("rationale")
    @classmethod
    def validate_rationale(cls, value: str) -> str:
        value = value.strip()
        if len(value) < 12 or chr(0) in value:
            raise ValueError("rationale must contain at least 12 non-NUL characters")
        return value


class EnterprisePolicyActionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    rationale: str = Field(min_length=12, max_length=1000)

    @field_validator("rationale")
    @classmethod
    def validate_rationale(cls, value: str) -> str:
        value = value.strip()
        if len(value) < 12 or chr(0) in value:
            raise ValueError("rationale must contain at least 12 non-NUL characters")
        return value


class SecurityIncidentCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    application_id: UUID
    alert_id: UUID | None = None
    severity: Literal["low", "medium", "high", "critical"]
    title: str = Field(min_length=1, max_length=200)
    description: str = Field(min_length=1, max_length=4000)
    assigned_to: str | None = Field(default=None, min_length=1, max_length=256)

    @field_validator("title", "description")
    @classmethod
    def clean_incident_text(cls, value: str) -> str:
        if value != value.strip() or not value or chr(0) in value:
            raise ValueError("incident text must be non-empty trimmed text without NUL")
        return value

    @field_validator("assigned_to")
    @classmethod
    def clean_assigned_to(cls, value: str | None) -> str | None:
        if value is not None and (value != value.strip() or not value or chr(0) in value):
            raise ValueError("assigned_to must be a non-empty trimmed identity reference")
        return value


class SecurityIncidentUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    expected_version: int = Field(ge=1)
    new_status: Literal["investigating", "resolved", "closed"]
    assigned_to: str | None = Field(default=None, min_length=1, max_length=256)
    resolution_summary: str | None = Field(default=None, min_length=12, max_length=2000)
    rationale: str = Field(min_length=12, max_length=1000)

    @field_validator("assigned_to", "resolution_summary", "rationale")
    @classmethod
    def clean_incident_update_text(cls, value: str | None) -> str | None:
        if value is None:
            return None
        value = value.strip()
        if not value or chr(0) in value:
            raise ValueError("incident update text must be non-empty and contain no NUL")
        return value

    @model_validator(mode="after")
    def require_resolution_summary(self) -> SecurityIncidentUpdateRequest:
        if self.new_status in {"resolved", "closed"} and self.resolution_summary is None:
            raise ValueError("resolved and closed incidents require a resolution summary")
        return self


class SecurityIncidentContainRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    expected_version: int = Field(ge=1)
    rationale: str = Field(min_length=12, max_length=1000)

    @field_validator("rationale")
    @classmethod
    def clean_containment_rationale(cls, value: str) -> str:
        value = value.strip()
        if len(value) < 12 or chr(0) in value:
            raise ValueError("containment rationale must contain at least 12 non-NUL characters")
        return value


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


class AlertEvaluationRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    threshold: int = Field(default=5, ge=3, le=100)
    window_seconds: int = Field(default=300, ge=60, le=3600)


class SecurityAlertUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    expected_version: int = Field(ge=1)
    new_status: Literal["acknowledged", "resolved"]
    rationale: str = Field(min_length=12, max_length=1000)

    @field_validator("rationale")
    @classmethod
    def clean_alert_rationale(cls, value: str) -> str:
        value = value.strip()
        if len(value) < 12 or chr(0) in value:
            raise ValueError("rationale must contain at least 12 non-NUL characters")
        return value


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


class AIRiskFields(BaseModel):
    model_config = ConfigDict(extra="forbid")

    category: str = Field(min_length=1, max_length=64)
    title: str = Field(min_length=1, max_length=200)
    description: str = Field(min_length=1, max_length=4000)
    likelihood: int = Field(ge=1, le=5)
    impact: int = Field(ge=1, le=5)
    mitigation_plan: str = Field(min_length=1, max_length=4000)
    owner_subject: str = Field(min_length=1, max_length=256)
    review_due_at: datetime | None = None

    @field_validator("category", "title", "description", "mitigation_plan", "owner_subject")
    @classmethod
    def clean_risk_text(cls, value: str) -> str:
        if value != value.strip() or not value or chr(0) in value:
            raise ValueError("risk text must be non-empty trimmed text without NUL")
        return value

    @field_validator("review_due_at")
    @classmethod
    def require_timezone_for_due_date(cls, value: datetime | None) -> datetime | None:
        if value is not None and (value.tzinfo is None or value.utcoffset() is None):
            raise ValueError("review_due_at must include a timezone")
        return value


class AIRiskCreateRequest(AIRiskFields):
    application_id: UUID


class AIRiskUpdateRequest(AIRiskFields):
    expected_version: int = Field(ge=1)
    status: Literal["open", "mitigating", "accepted", "closed"]
    residual_likelihood: int | None = Field(default=None, ge=1, le=5)
    residual_impact: int | None = Field(default=None, ge=1, le=5)
    rationale: str = Field(min_length=12, max_length=1000)

    @field_validator("rationale")
    @classmethod
    def clean_rationale(cls, value: str) -> str:
        value = value.strip()
        if len(value) < 12 or chr(0) in value:
            raise ValueError("rationale must contain at least 12 non-NUL characters")
        return value

    @model_validator(mode="after")
    def validate_residual_state(self) -> AIRiskUpdateRequest:
        if (self.residual_likelihood is None) != (self.residual_impact is None):
            raise ValueError("residual likelihood and impact must be supplied together")
        if self.status in {"accepted", "closed"} and self.residual_likelihood is None:
            raise ValueError("accepted or closed risks require residual likelihood and impact")
        return self


class AIRiskMitigationFields(BaseModel):
    model_config = ConfigDict(extra="forbid")

    title: str = Field(min_length=1, max_length=200)
    description: str = Field(min_length=1, max_length=2000)
    owner_subject: str = Field(min_length=1, max_length=256)
    due_at: datetime | None = None

    @field_validator("title", "description", "owner_subject")
    @classmethod
    def clean_mitigation_text(cls, value: str) -> str:
        if value != value.strip() or not value or chr(0) in value:
            raise ValueError("mitigation text must be non-empty trimmed text without NUL")
        return value

    @field_validator("due_at")
    @classmethod
    def require_timezone_for_due_date(cls, value: datetime | None) -> datetime | None:
        if value is not None and (value.tzinfo is None or value.utcoffset() is None):
            raise ValueError("due_at must include a timezone")
        return value


class AIRiskMitigationCreateRequest(AIRiskMitigationFields):
    pass


class AIRiskMitigationUpdateRequest(AIRiskMitigationFields):
    expected_version: int = Field(ge=1)
    status: Literal["open", "in_progress", "completed", "cancelled"]
    rationale: str = Field(min_length=12, max_length=1000)

    @field_validator("rationale")
    @classmethod
    def clean_rationale(cls, value: str) -> str:
        value = value.strip()
        if len(value) < 12 or chr(0) in value:
            raise ValueError("rationale must contain at least 12 non-NUL characters")
        return value


class AIRiskMitigationEvidenceCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    evidence_type: Literal["test_run", "change_ticket", "policy_review", "document_reference", "other"]
    evidence_reference: str = Field(min_length=1, max_length=256, pattern=r"^[A-Za-z0-9][A-Za-z0-9._#-]{0,255}$")
    sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    description: str = Field(min_length=1, max_length=2000)

    @field_validator("description")
    @classmethod
    def clean_evidence_description(cls, value: str) -> str:
        if value != value.strip() or not value or chr(0) in value:
            raise ValueError("evidence description must be non-empty trimmed text without NUL")
        return value


class AIRiskMitigationEvidenceArtifactUploadRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    content_type: Literal[
        "application/pdf", "application/json", "text/plain",
        "image/png", "application/octet-stream"
    ]
    content_base64: str = Field(max_length=1_398_104)

    @field_validator("content_base64")
    @classmethod
    def validate_artifact_base64(cls, value: str) -> str:
        try:
            decoded = base64.b64decode(value, validate=True)
        except (binascii.Error, ValueError) as exc:
            raise ValueError("content_base64 must be valid standard base64") from exc
        if not 1 <= len(decoded) <= MAX_EVIDENCE_BYTES:
            raise ValueError("evidence artifact must be between 1 byte and 1 MiB")
        return value


class AIRiskMitigationEvidenceVerifyRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    expected_version: int = Field(ge=1)
    decision: Literal["accepted", "rejected"]
    rationale: str = Field(min_length=12, max_length=1000)

    @field_validator("rationale")
    @classmethod
    def clean_rationale(cls, value: str) -> str:
        value = value.strip()
        if len(value) < 12 or chr(0) in value:
            raise ValueError("rationale must contain at least 12 non-NUL characters")
        return value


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


def create_app(
    settings: Settings,
    store: Any,
    opa: OPAClient,
    authenticator: JWTAuthenticator,
    adapter_router: AdapterRouter,
    context_provider: AuthorizationContextProvider | None = None,
    security_analyst: SecurityAnalyst | None = None,
) -> FastAPI:
    if security_analyst is None:
        security_analyst = SecurityAnalyst(
            AnalystConfig(
                api_url=settings.security_analyst_api_url,
                model=settings.security_analyst_model,
                api_key=settings.security_analyst_api_key,
                timeout_seconds=settings.security_analyst_timeout_seconds,
            )
        )
    evidence_vault = EvidenceVault(
        settings.evidence_encryption_key, settings.evidence_encryption_key_id
    )
    if configured_inventory() is not None and (
        not settings.enforce_ai_application_registry or context_provider is not None
    ):
        raise ValueError("inventory requires the built-in registry enforcement provider")
    if context_provider is None:
        context_provider = AuthorizationContextProvider(
            store,
            enforce_ai_application_registry=settings.enforce_ai_application_registry,
            enforce_enterprise_policy=settings.enforce_enterprise_policy,
        )
    elif settings.enforce_ai_application_registry and not getattr(
        context_provider, "enforce_ai_application_registry", False
    ):
        raise ValueError(
            "AI application registry enforcement cannot be bypassed by a custom context provider"
        )
    if settings.enforce_enterprise_policy and not getattr(
        context_provider, "enforce_enterprise_policy", False
    ):
        raise ValueError(
            "enterprise policy enforcement cannot be bypassed by a custom context provider"
        )

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        try:
            store.open()
            store.ping()
            # Cross-tenant stale-execution recovery is administrator-only.
            with internal_monitor(store):
                yield
        finally:
            try:
                adapter_router.close()
            finally:
                try:
                    opa.close()
                finally:
                    store.close()

    app = FastAPI(
        title="PACA++ Authorization Service",
        version="0.1.0",
        description=(
            "Authorization enforcement gateway. OPA makes policy decisions; this service "
            "validates identity, retrieves trusted context, and guards external effects."
        ),
        lifespan=lifespan,
    )
    app.add_middleware(RequestBoundaryMiddleware)
    app.include_router(create_demo_console_router(settings.demo_console_enabled))
    app.include_router(
        create_governance_console_router(issuer=settings.jwt_issuer, audience=settings.jwt_audience)
    )
    bearer = HTTPBearer(auto_error=False)

    app.add_middleware(RequestObservabilityMiddleware)

    def current_principal(
        credentials: HTTPAuthorizationCredentials | None = Depends(bearer),
    ) -> Principal:
        if credentials is None or credentials.scheme.lower() != "bearer":
            raise HTTPException(
                status_code=401,
                detail={"code": "bearer_token_required"},
                headers={"WWW-Authenticate": "Bearer"},
            )
        try:
            return authenticator.authenticate(credentials.credentials)
        except AuthenticationError as exc:
            raise HTTPException(
                status_code=401,
                detail={"code": str(exc)},
                headers={"WWW-Authenticate": "Bearer"},
            ) from exc
        except IdentityProviderUnavailable as exc:
            raise HTTPException(status_code=503, detail={"code": str(exc)}) from exc

    def request_id(request: Request) -> str:
        return request.state.request_id

    if settings.metrics_enabled:
        @app.get("/metrics", include_in_schema=False)
        def prometheus_metrics(authorization: str | None = Header(default=None)) -> Response:
            scheme, separator, supplied = (authorization or "").partition(" ")
            expected = settings.metrics_bearer_token or ""
            if (
                scheme.lower() != "bearer"
                or not separator
                or not supplied
                or not hmac.compare_digest(supplied.encode("utf-8"), expected.encode("utf-8"))
            ):
                raise HTTPException(
                    status_code=401,
                    detail={"code": "metrics_bearer_token_required"},
                    headers={"WWW-Authenticate": "Bearer"},
                )
            payload, content_type = render_prometheus_metrics()
            return Response(content=payload, headers={"Content-Type": content_type})

    def require_governance_role(principal: Principal, *, write: bool = False) -> None:
        permitted = {"admin", "security"} if write else {"admin", "security", "auditor"}
        if not permitted.intersection(principal.roles):
            raise HTTPException(
                status_code=403,
                detail={"code": "governance_role_required"},
            )

    def record_audit_or_503(**kwargs: Any) -> None:
        try:
            store.record_audit(**kwargs)
        except Exception as exc:
            logger.exception("durable audit write failed")
            raise HTTPException(status_code=503, detail={"code": "audit_store_unavailable"}) from exc

    def build_context_or_respond(
        principal: Principal, operation: OperationRequest, request_id_value: str
    ) -> dict[str, Any]:
        try:
            context = context_provider.build(
                principal, operation.action, operation.resource_id, operation.arguments
            )
            canonical_digest(context)
            return context
        except PolicyNotAssigned as exc:
            record_audit_or_503(
                event_type="enterprise_policy_denied",
                tenant_id=principal.tenant_id,
                principal_id=principal.subject,
                request_id=request_id_value,
                action=operation.action,
                resource_id=operation.resource_id,
                reason_code=exc.reason_code,
                details={"workload_subject": principal.workload_id or principal.subject},
            )
            raise HTTPException(
                status_code=403,
                detail={"code": "enterprise_policy_not_assigned", "reason": exc.reason_code},
            ) from exc
        except WorkloadNotApproved as exc:
            record_audit_or_503(
                event_type="workload_authorization_denied",
                tenant_id=principal.tenant_id,
                principal_id=principal.subject,
                request_id=request_id_value,
                action=operation.action,
                resource_id=operation.resource_id,
                reason_code=exc.reason_code,
                details={
                    "workload_subject": principal.workload_id or principal.subject,
                },
            )
            raise HTTPException(
                status_code=403,
                detail={"code": "workload_not_approved", "reason": exc.reason_code},
            ) from exc
        except ResourceNotFound as exc:
            raise HTTPException(status_code=404, detail={"code": "resource_not_found"}) from exc
        except InvalidCanonicalValue as exc:
            logger.exception("trusted authorization context is not canonical JSON")
            raise HTTPException(status_code=503, detail={"code": "authorization_context_invalid"}) from exc
        except HTTPException:
            raise
        except Exception as exc:
            logger.exception("trusted context retrieval failed")
            raise HTTPException(status_code=503, detail={"code": "authorization_context_unavailable"}) from exc

    def evaluate_or_503(context: dict[str, Any]) -> Any:
        try:
            return opa.evaluate(context)
        except PolicyEngineUnavailable as exc:
            logger.warning("OPA decision unavailable: %s", str(exc))
            raise HTTPException(status_code=503, detail={"code": "policy_decision_unavailable"}) from exc
        except Exception as exc:
            logger.exception("unexpected policy decision failure")
            raise HTTPException(status_code=503, detail={"code": "policy_decision_unavailable"}) from exc

    def inspect_policy_payload(
        context: dict[str, Any],
        operation: OperationRequest,
        principal: Principal,
        request_id_value: str,
        *,
        channel: Literal["input", "output"],
        value: Any,
    ) -> Any | None:
        policy = context.get("enterprise_policy")
        if policy is None:
            return None
        try:
            definition = policy["definition"]
            calculated_digest = policy_definition_digest(definition)
            if calculated_digest != policy.get("definition_digest"):
                raise PolicyDefinitionError("enterprise_policy_digest_mismatch")
            result = inspect_and_transform(
                definition, value, channel=channel, action=operation.action
            )
        except (
            DataProtectionError, PolicyDefinitionError, InvalidCanonicalValue, KeyError, TypeError
        ) as exc:
            logger.error("active enterprise policy could not be verified or evaluated")
            raise HTTPException(
                status_code=503, detail={"code": "data_protection_unavailable"}
            ) from exc

        summary = result.audit_summary(channel=channel)
        details = {
            "policy_id": str(policy.get("policy_id", "")),
            "application_id": str(policy.get("application_id", "")),
            "policy_version_id": str(policy.get("policy_version_id", "")),
            "version_number": policy.get("version_number"),
            "definition_digest": calculated_digest,
            **summary,
        }
        record_audit_or_503(
            event_type="data_protection_evaluated",
            tenant_id=principal.tenant_id,
            principal_id=principal.subject,
            request_id=request_id_value,
            action=operation.action,
            resource_id=operation.resource_id,
            reason_code=result.reason,
            details=details,
        )
        if channel == "input":
            context["data_protection"] = {
                "policy_id": str(policy.get("policy_id", "")),
                "version_number": policy.get("version_number"),
                "definition_digest": calculated_digest,
                **summary,
            }
        return result

    @app.get("/healthz")
    def healthz() -> dict[str, str]:
        return {"status": "alive"}

    @app.get("/readyz")
    def readyz() -> dict[str, str]:
        try:
            store.ping()
            opa.health()
        except Exception as exc:
            logger.warning("readiness check failed")
            raise HTTPException(status_code=503, detail={"status": "not_ready"}, headers={"Cache-Control": "no-store"}) from exc
        return {"status": "ready"}

    @app.get("/readyz/enforcement")
    def enforcement_ready(response: Response) -> dict[str, str]:
        response.headers["Cache-Control"] = "no-store"
        if not (settings.enforce_ai_application_registry and settings.enforce_enterprise_policy):
            response.status_code = 503
            return {"status": "not_ready"}
        return readyz()

    @app.post("/v1/applications", status_code=201)
    def register_ai_application(
        payload: AIApplicationRegistrationRequest,
        request: Request,
        principal: Principal = Depends(current_principal),
    ) -> dict[str, Any]:
        require_governance_role(principal, write=True)
        try:
            row = store.create_ai_application(
                tenant_id=principal.tenant_id,
                actor_subject=principal.subject,
                request_id=request_id(request),
                workload_subject=payload.workload_subject,
                name=payload.name,
                owner_subject=payload.owner_subject,
                department_id=payload.department_id,
                provider=payload.provider,
                model=payload.model,
                purpose=payload.purpose,
                environment=payload.environment,
                data_scopes=payload.data_scopes,
            )
        except Exception as exc:
            if getattr(exc, "sqlstate", None) == "23505":
                raise HTTPException(
                    status_code=409,
                    detail={"code": "workload_already_registered"},
                ) from exc
            logger.exception("AI application registration failed")
            raise HTTPException(
                status_code=503,
                detail={"code": "application_registry_unavailable"},
            ) from exc
        return _application_payload(row)


    @app.get("/v1/applications")
    def list_ai_applications(
        limit: int = 100,
        principal: Principal = Depends(current_principal),
    ) -> dict[str, Any]:
        require_governance_role(principal)
        if not 1 <= limit <= 250:
            raise HTTPException(status_code=422, detail={"code": "invalid_application_list_limit"})
        try:
            rows = store.list_ai_applications(
                principal.tenant_id, principal.subject, limit=limit
            )
        except Exception as exc:
            logger.exception("AI application inventory lookup failed")
            raise HTTPException(
                status_code=503,
                detail={"code": "application_registry_unavailable"},
            ) from exc
        return {"items": [_application_payload(row) for row in rows], "limit": limit}


    @app.get("/v1/applications/{application_id}")
    def get_ai_application(
        application_id: UUID,
        principal: Principal = Depends(current_principal),
    ) -> dict[str, Any]:
        require_governance_role(principal)
        try:
            row = store.get_ai_application(
                principal.tenant_id, principal.subject, application_id
            )
        except Exception as exc:
            logger.exception("AI application lookup failed")
            raise HTTPException(
                status_code=503,
                detail={"code": "application_registry_unavailable"},
            ) from exc
        if row is None:
            raise HTTPException(status_code=404, detail={"code": "application_not_found"})
        return _application_payload(row)


    @app.get("/v1/applications/{application_id}/reviews")
    def list_ai_application_reviews(
        application_id: UUID,
        limit: int = 100,
        principal: Principal = Depends(current_principal),
    ) -> dict[str, Any]:
        require_governance_role(principal)
        if not 1 <= limit <= 250:
            raise HTTPException(status_code=422, detail={"code": "invalid_review_list_limit"})
        try:
            application = store.get_ai_application(
                principal.tenant_id, principal.subject, application_id
            )
            if application is None:
                raise HTTPException(
                    status_code=404, detail={"code": "application_not_found"}
                )
            reviews = store.list_ai_application_reviews(
                principal.tenant_id, principal.subject, application_id, limit=limit
            )
        except HTTPException:
            raise
        except Exception as exc:
            logger.exception("AI application review history lookup failed")
            raise HTTPException(
                status_code=503,
                detail={"code": "application_registry_unavailable"},
            ) from exc
        return {"items": [_review_payload(row) for row in reviews], "limit": limit}


    @app.post("/v1/applications/{application_id}/reviews")
    def review_ai_application(
        application_id: UUID,
        payload: AIApplicationReviewRequest,
        request: Request,
        principal: Principal = Depends(current_principal),
    ) -> dict[str, Any]:
        require_governance_role(principal, write=True)
        try:
            row = store.review_ai_application(
                tenant_id=principal.tenant_id,
                reviewer_subject=principal.subject,
                request_id=request_id(request),
                application_id=application_id,
                new_status=payload.new_status,
                rationale=payload.rationale,
                conditions=payload.conditions,
            )
        except ApplicationTransitionError as exc:
            raise HTTPException(
                status_code=409,
                detail={
                    "code": "invalid_application_transition",
                    "reason": exc.reason_code,
                },
            ) from exc
        except Exception as exc:
            logger.exception("AI application review transaction failed")
            raise HTTPException(
                status_code=503,
                detail={"code": "application_registry_unavailable"},
            ) from exc
        if row is None:
            raise HTTPException(status_code=404, detail={"code": "application_not_found"})
        return _application_payload(row)

    @app.post("/v1/policies", status_code=201)
    def create_enterprise_policy(
        payload: AIApplicationPolicyCreateRequest,
        request: Request,
        principal: Principal = Depends(current_principal),
    ) -> dict[str, Any]:
        require_governance_role(principal, write=True)
        try:
            version = store.create_ai_application_policy(
                tenant_id=principal.tenant_id,
                actor_subject=principal.subject,
                request_id=request_id(request),
                application_id=payload.application_id,
                name=payload.name,
                definition=payload.definition,
            )
        except EnterprisePolicyTransitionError as exc:
            status = 404 if exc.reason_code == "application_not_found" else 409
            raise HTTPException(status_code=status, detail={"code": exc.reason_code}) from exc
        except Exception as exc:
            logger.exception("enterprise policy creation failed")
            raise HTTPException(
                status_code=503, detail={"code": "enterprise_policy_store_unavailable"}
            ) from exc
        return jsonable_encoder(version)

    @app.get("/v1/policies")
    def list_enterprise_policies(
        limit: int = 100,
        principal: Principal = Depends(current_principal),
    ) -> dict[str, Any]:
        require_governance_role(principal)
        if not 1 <= limit <= 250:
            raise HTTPException(status_code=422, detail={"code": "invalid_policy_list_limit"})
        try:
            rows = store.list_ai_application_policies(
                principal.tenant_id, principal.subject, limit=limit
            )
        except Exception as exc:
            logger.exception("enterprise policy listing failed")
            raise HTTPException(
                status_code=503, detail={"code": "enterprise_policy_store_unavailable"}
            ) from exc
        return jsonable_encoder({"items": rows, "limit": limit})

    @app.get("/v1/policies/{policy_id}/versions")
    def list_enterprise_policy_versions(
        policy_id: UUID,
        limit: int = 100,
        principal: Principal = Depends(current_principal),
    ) -> dict[str, Any]:
        require_governance_role(principal)
        if not 1 <= limit <= 250:
            raise HTTPException(status_code=422, detail={"code": "invalid_policy_version_list_limit"})
        try:
            rows = store.list_ai_application_policy_versions(
                principal.tenant_id, principal.subject, policy_id, limit=limit
            )
        except Exception as exc:
            logger.exception("enterprise policy version listing failed")
            raise HTTPException(
                status_code=503, detail={"code": "enterprise_policy_store_unavailable"}
            ) from exc
        if not rows:
            raise HTTPException(status_code=404, detail={"code": "policy_not_found"})
        return jsonable_encoder({"items": rows, "limit": limit})

    @app.get("/v1/policies/{policy_id}/history")
    def list_enterprise_policy_history(
        policy_id: UUID,
        limit: int = 100,
        principal: Principal = Depends(current_principal),
    ) -> dict[str, Any]:
        require_governance_role(principal)
        if not 1 <= limit <= 250:
            raise HTTPException(status_code=422, detail={"code": "invalid_policy_history_limit"})
        try:
            rows = store.list_ai_application_policy_history(
                principal.tenant_id, principal.subject, policy_id, limit=limit
            )
        except Exception as exc:
            logger.exception("enterprise policy history lookup failed")
            raise HTTPException(
                status_code=503, detail={"code": "enterprise_policy_store_unavailable"}
            ) from exc
        if not rows:
            raise HTTPException(status_code=404, detail={"code": "policy_not_found"})
        return jsonable_encoder({"items": rows, "limit": limit})

    @app.post("/v1/policies/{policy_id}/versions", status_code=201)
    def create_enterprise_policy_version(
        policy_id: UUID,
        payload: AIApplicationPolicyVersionCreateRequest,
        request: Request,
        principal: Principal = Depends(current_principal),
    ) -> dict[str, Any]:
        require_governance_role(principal, write=True)
        try:
            row = store.create_ai_application_policy_version(
                tenant_id=principal.tenant_id,
                actor_subject=principal.subject,
                request_id=request_id(request),
                policy_id=policy_id,
                definition=payload.definition,
            )
        except EnterprisePolicyTransitionError as exc:
            raise HTTPException(status_code=409, detail={"code": exc.reason_code}) from exc
        except Exception as exc:
            logger.exception("enterprise policy version creation failed")
            raise HTTPException(
                status_code=503, detail={"code": "enterprise_policy_store_unavailable"}
            ) from exc
        if row is None:
            raise HTTPException(status_code=404, detail={"code": "policy_not_found"})
        return jsonable_encoder(row)

    @app.post("/v1/policies/{policy_id}/versions/{version_number}/test")
    def test_enterprise_policy_version(
        policy_id: UUID,
        version_number: int,
        payload: EnterprisePolicyTestRequest,
        request: Request,
        principal: Principal = Depends(current_principal),
    ) -> dict[str, Any]:
        require_governance_role(principal, write=True)
        if version_number < 1:
            raise HTTPException(status_code=422, detail={"code": "invalid_policy_version"})
        try:
            version = store.get_ai_application_policy_version(
                principal.tenant_id, principal.subject, policy_id, version_number
            )
        except Exception as exc:
            logger.exception("enterprise policy version lookup failed")
            raise HTTPException(
                status_code=503, detail={"code": "enterprise_policy_store_unavailable"}
            ) from exc
        if version is None:
            raise HTTPException(status_code=404, detail={"code": "policy_version_not_found"})
        try:
            calculated_digest = policy_definition_digest(version["definition"])
            if calculated_digest != version["definition_digest"]:
                raise PolicyDefinitionError("policy_definition_digest_mismatch")
            outcomes = {"allow": 0, "redact": 0, "block": 0}
            detector_counts: dict[str, int] = {}
            detector_channels: dict[str, set[str]] = {}
            failures = 0
            allowed_actions = set(version["definition"]["allowed_actions"])
            required_detectors = {
                rule["detector"] for rule in version["definition"]["data_protection"]
            }
            action_denial_cases = 0
            for case in payload.cases:
                result = inspect_and_transform(
                    version["definition"],
                    case.payload,
                    channel=case.channel,
                    action=case.action,
                )
                outcomes[result.outcome] += 1
                action_denied = (
                    case.action not in allowed_actions
                    and result.outcome == "block"
                    and result.reason == "enterprise_policy_action_denied"
                    and any(
                        finding.get("detector") == "action_policy"
                        for finding in result.findings
                    )
                )
                if action_denied:
                    action_denial_cases += 1
                for finding in result.findings:
                    detector = finding["detector"]
                    detector_counts[detector] = detector_counts.get(detector, 0) + int(finding["count"])
                    if detector in required_detectors:
                        detector_channels.setdefault(detector, set()).add(case.channel)
                if result.outcome != case.expected_outcome:
                    failures += 1
            if action_denial_cases < 1:
                record_audit_or_503(
                    event_type="enterprise_policy_test_failed",
                    tenant_id=principal.tenant_id,
                    principal_id=principal.subject,
                    request_id=request_id(request),
                    action="policy.test",
                    resource_id=str(policy_id),
                    reason_code="policy_test_action_denial_case_required",
                    details={
                        "policy_id": str(policy_id),
                        "version_number": version_number,
                        "case_count": len(payload.cases),
                    },
                )
                raise HTTPException(
                    status_code=422,
                    detail={"code": "policy_test_action_denial_case_required"},
                )
            missing_detector_channels = sorted(
                detector
                for detector in required_detectors
                if not {"input", "output"}.issubset(detector_channels.get(detector, set()))
            )
            if missing_detector_channels:
                record_audit_or_503(
                    event_type="enterprise_policy_test_failed",
                    tenant_id=principal.tenant_id,
                    principal_id=principal.subject,
                    request_id=request_id(request),
                    action="policy.test",
                    resource_id=str(policy_id),
                    reason_code="policy_test_detector_channel_coverage_required",
                    details={
                        "policy_id": str(policy_id),
                        "version_number": version_number,
                        "case_count": len(payload.cases),
                        "missing_detectors": missing_detector_channels,
                    },
                )
                raise HTTPException(
                    status_code=422,
                    detail={
                        "code": "policy_test_detector_channel_coverage_required",
                        "detectors": missing_detector_channels,
                    },
                )
            summary = {
                "case_count": len(payload.cases),
                "outcomes": outcomes,
                "detector_counts": detector_counts,
                "action_denial_cases": action_denial_cases,
                "failed_cases": failures,
            }
            test_digest = canonical_digest({
                "definition_digest": calculated_digest,
                "cases": [case.model_dump(mode="json") for case in payload.cases],
                "summary": summary,
            })
        except (DataProtectionError, PolicyDefinitionError, InvalidCanonicalValue) as exc:
            logger.warning("enterprise policy test could not be safely evaluated")
            raise HTTPException(
                status_code=422, detail={"code": "policy_test_evaluation_failed"}
            ) from exc

        if failures:
            record_audit_or_503(
                event_type="enterprise_policy_test_failed",
                tenant_id=principal.tenant_id,
                principal_id=principal.subject,
                request_id=request_id(request),
                action="policy.test",
                resource_id=str(policy_id),
                reason_code="policy_test_expectation_mismatch",
                details={
                    "policy_id": str(policy_id),
                    "version_number": version_number,
                    **summary,
                },
            )
            raise HTTPException(
                status_code=422,
                detail={"code": "policy_test_expectation_mismatch", **summary},
            )
        try:
            tested = store.mark_ai_application_policy_tested(
                tenant_id=principal.tenant_id,
                actor_subject=principal.subject,
                request_id=request_id(request),
                policy_id=policy_id,
                version_number=version_number,
                test_digest=test_digest,
                test_summary=summary,
            )
        except EnterprisePolicyTransitionError as exc:
            raise HTTPException(status_code=409, detail={"code": exc.reason_code}) from exc
        except Exception as exc:
            logger.exception("enterprise policy test evidence could not be persisted")
            raise HTTPException(
                status_code=503, detail={"code": "enterprise_policy_store_unavailable"}
            ) from exc
        if tested is None:
            raise HTTPException(
                status_code=409, detail={"code": "policy_version_not_draft"}
            )
        return {
            "policy_id": str(policy_id),
            "version_number": version_number,
            "tested": True,
            **summary,
        }

    @app.post("/v1/policies/{policy_id}/versions/{version_number}/review")
    def review_enterprise_policy_version(
        policy_id: UUID,
        version_number: int,
        payload: EnterprisePolicyReviewRequest,
        request: Request,
        principal: Principal = Depends(current_principal),
    ) -> dict[str, Any]:
        require_governance_role(principal, write=True)
        try:
            row = store.review_ai_application_policy_version(
                tenant_id=principal.tenant_id,
                reviewer_subject=principal.subject,
                request_id=request_id(request),
                policy_id=policy_id,
                version_number=version_number,
                decision=payload.decision,
                rationale=payload.rationale,
            )
        except EnterprisePolicyTransitionError as exc:
            raise HTTPException(status_code=409, detail={"code": exc.reason_code}) from exc
        except Exception as exc:
            logger.exception("enterprise policy review failed")
            raise HTTPException(
                status_code=503, detail={"code": "enterprise_policy_store_unavailable"}
            ) from exc
        if row is None:
            raise HTTPException(status_code=404, detail={"code": "policy_version_not_found"})
        return jsonable_encoder(row)

    @app.post("/v1/policies/{policy_id}/versions/{version_number}/activate")
    def activate_enterprise_policy_version(
        policy_id: UUID,
        version_number: int,
        payload: EnterprisePolicyActionRequest,
        request: Request,
        principal: Principal = Depends(current_principal),
    ) -> dict[str, Any]:
        require_governance_role(principal, write=True)
        try:
            row = store.activate_ai_application_policy_version(
                tenant_id=principal.tenant_id,
                actor_subject=principal.subject,
                request_id=request_id(request),
                policy_id=policy_id,
                version_number=version_number,
                rationale=payload.rationale,
            )
        except EnterprisePolicyTransitionError as exc:
            raise HTTPException(status_code=409, detail={"code": exc.reason_code}) from exc
        except Exception as exc:
            logger.exception("enterprise policy activation failed")
            raise HTTPException(
                status_code=503, detail={"code": "enterprise_policy_store_unavailable"}
            ) from exc
        if row is None:
            raise HTTPException(status_code=404, detail={"code": "policy_version_not_found"})
        return jsonable_encoder(row)

    @app.post("/v1/policies/{policy_id}/deactivate")
    def deactivate_enterprise_policy(
        policy_id: UUID,
        payload: EnterprisePolicyActionRequest,
        request: Request,
        principal: Principal = Depends(current_principal),
    ) -> dict[str, Any]:
        require_governance_role(principal, write=True)
        try:
            changed = store.deactivate_ai_application_policy(
                tenant_id=principal.tenant_id,
                actor_subject=principal.subject,
                request_id=request_id(request),
                policy_id=policy_id,
                rationale=payload.rationale,
            )
        except EnterprisePolicyTransitionError as exc:
            raise HTTPException(status_code=409, detail={"code": exc.reason_code}) from exc
        except Exception as exc:
            logger.exception("enterprise policy deactivation failed")
            raise HTTPException(
                status_code=503, detail={"code": "enterprise_policy_store_unavailable"}
            ) from exc
        if not changed:
            raise HTTPException(
                status_code=404, detail={"code": "active_policy_not_found"}
            )
        return {"policy_id": str(policy_id), "deactivated": True}

    @app.get("/v1/policies/assignments")
    def list_ai_policy_scope_assignments(
        principal: Principal = Depends(current_principal),
    ) -> dict[str, Any]:
        require_governance_role(principal)
        try:
            rows = store.list_ai_policy_scope_assignments(
                principal.tenant_id, principal.subject
            )
        except Exception as exc:
            logger.exception("AI policy scope assignment listing failed")
            raise HTTPException(
                status_code=503, detail={"code": "policy_assignment_store_unavailable"}
            ) from exc
        return {"items": rows}

    @app.post("/v1/policies/{policy_id}/assignments", status_code=201)
    def set_ai_policy_scope_assignment(
        policy_id: UUID,
        payload: AIPolicyScopeAssignmentRequest,
        request: Request,
        principal: Principal = Depends(current_principal),
    ) -> dict[str, Any]:
        require_governance_role(principal, write=True)
        try:
            row = store.set_ai_policy_scope_assignment(
                tenant_id=principal.tenant_id,
                actor_subject=principal.subject,
                request_id=request_id(request),
                scope_type=payload.scope_type,
                scope_value=payload.scope_value,
                policy_id=policy_id,
            )
        except EnterprisePolicyTransitionError as exc:
            raise HTTPException(status_code=409, detail={"code": exc.reason_code}) from exc
        except Exception as exc:
            logger.exception("AI policy scope assignment failed")
            raise HTTPException(
                status_code=503, detail={"code": "policy_assignment_store_unavailable"}
            ) from exc
        return row

    @app.delete("/v1/policies/assignments")
    def remove_ai_policy_scope_assignment(
        payload: AIPolicyScopeAssignmentRequest,
        request: Request,
        principal: Principal = Depends(current_principal),
    ) -> dict[str, Any]:
        require_governance_role(principal, write=True)
        try:
            changed = store.remove_ai_policy_scope_assignment(
                tenant_id=principal.tenant_id,
                actor_subject=principal.subject,
                request_id=request_id(request),
                scope_type=payload.scope_type,
                scope_value=payload.scope_value,
            )
        except EnterprisePolicyTransitionError as exc:
            raise HTTPException(status_code=422, detail={"code": exc.reason_code}) from exc
        except Exception as exc:
            logger.exception("AI policy scope assignment removal failed")
            raise HTTPException(
                status_code=503, detail={"code": "policy_assignment_store_unavailable"}
            ) from exc
        if not changed:
            raise HTTPException(status_code=404, detail={"code": "policy_assignment_not_found"})
        return {"removed": True, "scope_type": payload.scope_type, "scope_value": payload.scope_value}

    @app.get("/v1/directory")
    def get_tenant_directory(
        limit: int = 250,
        principal: Principal = Depends(current_principal),
    ) -> dict[str, Any]:
        require_governance_role(principal)
        if not 1 <= limit <= 250:
            raise HTTPException(status_code=422, detail={"code": "invalid_directory_list_limit"})
        try:
            members = store.list_tenant_directory_members(
                principal.tenant_id, principal.subject, limit=limit
            )
            settings = store.get_tenant_directory_settings(
                principal.tenant_id, principal.subject
            )
        except Exception as exc:
            logger.exception("tenant directory lookup failed")
            raise HTTPException(status_code=503, detail={"code": "tenant_directory_unavailable"}) from exc
        return {"items": jsonable_encoder(members), "settings": jsonable_encoder(settings), "limit": limit}

    @app.put("/v1/directory/members/{subject}")
    def upsert_tenant_directory_member(
        subject: str,
        payload: TenantDirectoryMemberRequest,
        request: Request,
        principal: Principal = Depends(current_principal),
    ) -> dict[str, Any]:
        require_governance_role(principal, write=True)
        if not subject or subject != subject.strip() or len(subject) > 256 or chr(0) in subject:
            raise HTTPException(status_code=422, detail={"code": "invalid_directory_subject"})
        try:
            row = store.upsert_tenant_directory_member(
                tenant_id=principal.tenant_id,
                actor_subject=principal.subject,
                request_id=request_id(request),
                subject=subject,
                display_name=payload.display_name,
                department_id=payload.department_id,
                status=payload.status,
            )
        except ValueError as exc:
            if str(exc) == "directory_member_has_active_assignments":
                raise HTTPException(
                    status_code=409, detail={"code": "directory_member_has_active_assignments"}
                ) from exc
            raise HTTPException(status_code=422, detail={"code": "invalid_directory_member"}) from exc
        except Exception as exc:
            logger.exception("tenant directory member upsert failed")
            raise HTTPException(status_code=503, detail={"code": "tenant_directory_unavailable"}) from exc
        return jsonable_encoder(row)

    @app.put("/v1/directory/enforcement")
    def set_tenant_directory_enforcement(
        payload: TenantDirectoryEnforcementRequest,
        request: Request,
        principal: Principal = Depends(current_principal),
    ) -> dict[str, Any]:
        require_governance_role(principal, write=True)
        try:
            row = store.set_tenant_directory_enforcement(
                tenant_id=principal.tenant_id,
                actor_subject=principal.subject,
                request_id=request_id(request),
                enabled=payload.enabled,
            )
        except ValueError as exc:
            code = str(exc)
            if code not in {
                "directory_enforcement_requires_active_member",
                "directory_existing_assignments_not_covered",
            }:
                code = "directory_enforcement_invalid"
            raise HTTPException(status_code=409, detail={"code": code}) from exc
        except Exception as exc:
            logger.exception("tenant directory enforcement update failed")
            raise HTTPException(status_code=503, detail={"code": "tenant_directory_unavailable"}) from exc
        return jsonable_encoder(row)

    @app.post("/v1/incidents", status_code=201)
    def create_security_incident(
        payload: SecurityIncidentCreateRequest,
        request: Request,
        principal: Principal = Depends(current_principal),
    ) -> dict[str, Any]:
        require_governance_role(principal, write=True)
        try:
            row = store.create_security_incident(
                tenant_id=principal.tenant_id,
                actor_subject=principal.subject,
                request_id=request_id(request),
                incident_id=uuid4(),
                application_id=payload.application_id,
                alert_id=payload.alert_id,
                severity=payload.severity,
                title=payload.title,
                description=payload.description,
                assigned_to=payload.assigned_to,
            )
        except Exception as exc:
            if getattr(exc, "sqlstate", None) == "23514":
                raise HTTPException(status_code=422, detail={"code": "directory_member_not_active"}) from exc
            if getattr(exc, "sqlstate", None) == "23503":
                raise HTTPException(status_code=404, detail={"code": "incident_reference_not_found"}) from exc
            if getattr(exc, "sqlstate", None) == "23505":
                raise HTTPException(status_code=409, detail={"code": "incident_already_exists"}) from exc
            logger.exception("security incident registration failed")
            raise HTTPException(status_code=503, detail={"code": "incident_store_unavailable"}) from exc
        return _security_incident_payload(row)

    @app.get("/v1/incidents")
    def list_security_incidents(
        status: Literal["open", "investigating", "contained", "resolved", "closed"] | None = None,
        application_id: UUID | None = None,
        alert_id: UUID | None = None,
        limit: int = 100,
        principal: Principal = Depends(current_principal),
    ) -> dict[str, Any]:
        require_governance_role(principal)
        if not 1 <= limit <= 250:
            raise HTTPException(status_code=422, detail={"code": "invalid_incident_list_limit"})
        try:
            rows = store.list_security_incidents(
                principal.tenant_id, principal.subject,
                status=status, application_id=application_id, alert_id=alert_id, limit=limit,
            )
        except Exception as exc:
            logger.exception("security incident inventory lookup failed")
            raise HTTPException(status_code=503, detail={"code": "incident_store_unavailable"}) from exc
        return {"items": [_security_incident_payload(row) for row in rows], "limit": limit}

    @app.get("/v1/incidents/{incident_id}/history")
    def list_security_incident_history(
        incident_id: UUID,
        limit: int = 100,
        principal: Principal = Depends(current_principal),
    ) -> dict[str, Any]:
        require_governance_role(principal)
        if not 1 <= limit <= 250:
            raise HTTPException(status_code=422, detail={"code": "invalid_incident_history_limit"})
        try:
            incident = store.get_security_incident(
                principal.tenant_id, principal.subject, incident_id
            )
            if incident is None:
                raise HTTPException(status_code=404, detail={"code": "incident_not_found"})
            rows = store.list_security_incident_history(
                principal.tenant_id, principal.subject, incident_id, limit=limit
            )
        except HTTPException:
            raise
        except Exception as exc:
            logger.exception("security incident history lookup failed")
            raise HTTPException(status_code=503, detail={"code": "incident_store_unavailable"}) from exc
        return {"items": [_security_incident_history_payload(row) for row in rows], "limit": limit}

    @app.get("/v1/incidents/{incident_id}")
    def get_security_incident(
        incident_id: UUID,
        principal: Principal = Depends(current_principal),
    ) -> dict[str, Any]:
        require_governance_role(principal)
        try:
            row = store.get_security_incident(
                principal.tenant_id, principal.subject, incident_id
            )
        except Exception as exc:
            logger.exception("security incident lookup failed")
            raise HTTPException(status_code=503, detail={"code": "incident_store_unavailable"}) from exc
        if row is None:
            raise HTTPException(status_code=404, detail={"code": "incident_not_found"})
        return _security_incident_payload(row)

    @app.patch("/v1/incidents/{incident_id}")
    def update_security_incident(
        incident_id: UUID,
        payload: SecurityIncidentUpdateRequest,
        request: Request,
        principal: Principal = Depends(current_principal),
    ) -> dict[str, Any]:
        require_governance_role(principal, write=True)
        try:
            current = store.get_security_incident(
                principal.tenant_id, principal.subject, incident_id
            )
            if current is None:
                raise HTTPException(status_code=404, detail={"code": "incident_not_found"})
            assigned_to = (
                payload.assigned_to
                if "assigned_to" in payload.model_fields_set
                else current["assigned_to"]
            )
            resolution_summary = (
                payload.resolution_summary
                if "resolution_summary" in payload.model_fields_set
                else current["resolution_summary"]
            )
            row = store.update_security_incident(
                tenant_id=principal.tenant_id,
                actor_subject=principal.subject,
                request_id=request_id(request),
                incident_id=incident_id,
                expected_version=payload.expected_version,
                new_status=payload.new_status,
                assigned_to=assigned_to,
                resolution_summary=resolution_summary,
                rationale=payload.rationale,
            )
        except IncidentVersionConflict as exc:
            raise HTTPException(status_code=409, detail={"code": "incident_version_conflict"}) from exc
        except IncidentUpdateError as exc:
            raise HTTPException(status_code=422, detail={"code": "invalid_incident_update"}) from exc
        except HTTPException:
            raise
        except Exception as exc:
            if getattr(exc, "sqlstate", None) == "23514":
                raise HTTPException(status_code=422, detail={"code": "directory_member_not_active"}) from exc
            logger.exception("security incident update failed")
            raise HTTPException(status_code=503, detail={"code": "incident_store_unavailable"}) from exc
        if row is None:
            raise HTTPException(status_code=404, detail={"code": "incident_not_found"})
        return _security_incident_payload(row)

    @app.post("/v1/incidents/{incident_id}/contain")
    def contain_security_incident(
        incident_id: UUID,
        payload: SecurityIncidentContainRequest,
        request: Request,
        principal: Principal = Depends(current_principal),
    ) -> dict[str, Any]:
        require_governance_role(principal, write=True)
        try:
            row = store.contain_security_incident(
                tenant_id=principal.tenant_id,
                actor_subject=principal.subject,
                request_id=request_id(request),
                incident_id=incident_id,
                expected_version=payload.expected_version,
                rationale=payload.rationale,
            )
        except IncidentContainmentBlocked as exc:
            raise HTTPException(
                status_code=409, detail={"code": "active_execution_in_progress"}
            ) from exc
        except IncidentVersionConflict as exc:
            raise HTTPException(status_code=409, detail={"code": "incident_version_conflict"}) from exc
        except IncidentUpdateError as exc:
            raise HTTPException(status_code=409, detail={"code": "incident_not_eligible_for_containment"}) from exc
        except Exception as exc:
            logger.exception("security incident containment failed")
            raise HTTPException(status_code=503, detail={"code": "incident_containment_unavailable"}) from exc
        if row is None:
            raise HTTPException(status_code=404, detail={"code": "incident_not_found"})
        return _security_incident_payload(row)

    @app.get("/v1/governance/dashboard")
    def get_governance_dashboard(
        response: Response,
        limit: int = 100,
        principal: Principal = Depends(current_principal),
    ) -> dict[str, Any]:
        require_governance_role(principal)
        response.headers["Cache-Control"] = "no-store"
        if not 1 <= limit <= 250:
            raise HTTPException(
                status_code=422, detail={"code": "invalid_governance_snapshot_limit"}
            )
        try:
            snapshot = store.get_governance_snapshot(
                principal.tenant_id, principal.subject, limit=limit
            )
        except ValueError as exc:
            raise HTTPException(
                status_code=422, detail={"code": "invalid_governance_snapshot"}
            ) from exc
        except Exception as exc:
            logger.exception("governance dashboard snapshot failed")
            raise HTTPException(
                status_code=503, detail={"code": "governance_snapshot_unavailable"}
            ) from exc
        return jsonable_encoder(_with_evidence_counts(snapshot, principal.tenant_id))

    @app.get("/v1/governance/report")
    def export_governance_report(
        request: Request,
        report_format: Literal["json", "csv"] = Query(default="json", alias="format"),
        limit: int = 100,
        principal: Principal = Depends(current_principal),
    ) -> Response:
        require_governance_role(principal)
        if not 1 <= limit <= 250:
            raise HTTPException(
                status_code=422, detail={"code": "invalid_governance_snapshot_limit"}
            )
        context = {
            "channel": "governance",
            "action": "governance.report.export",
            "principal": {
                "id": principal.subject,
                "tenant_id": principal.tenant_id,
                "roles": list(principal.roles),
            },
            "resource": {
                "kind": "governance_report",
                "tenant_id": principal.tenant_id,
                "status": "active",
            },
            "arguments": {"format": report_format, "limit": limit},
        }
        decision = evaluate_or_503(context)
        # An authorization record is not a claim that the browser received the file.
        record_audit_or_503(
            event_type="governance_export_authorized" if decision.allowed else "governance_export_denied",
            tenant_id=principal.tenant_id,
            principal_id=principal.subject,
            request_id=request_id(request),
            action=context["action"],
            resource_id=report_format,
            reason_code=decision.reason,
            decision_id=decision.decision_id,
            policy_revision=decision.policy_revision,
            context_digest=canonical_digest(context),
            details=context["arguments"],
        )
        if not decision.allowed:
            raise HTTPException(status_code=403, detail={"code": "governance_export_denied"})
        try:
            snapshot = store.get_governance_snapshot(
                principal.tenant_id, principal.subject, limit=limit
            )
        except ValueError as exc:
            raise HTTPException(
                status_code=422, detail={"code": "invalid_governance_snapshot"}
            ) from exc
        except Exception as exc:
            logger.exception("governance report snapshot failed")
            raise HTTPException(
                status_code=503, detail={"code": "governance_snapshot_unavailable"}
            ) from exc

        # The event list is limited and concurrent exports can move its window.
        # Bind this response to its own decision, independently of the visible rows.
        snapshot = {
            **_with_evidence_counts(snapshot, principal.tenant_id),
            "export_authorization": {
                "request_id": request_id(request),
                "policy_revision": decision.policy_revision,
                "format": report_format,
                "limit": limit,
            },
        }
        headers = {"Cache-Control": "no-store"}
        if report_format == "csv":
            headers["Content-Disposition"] = (
                'attachment; filename="paca-governance-report.csv"'
            )
            return Response(
                content=_governance_csv(snapshot),
                media_type="text/csv; charset=utf-8",
                headers=headers,
            )

        headers["Content-Disposition"] = (
            'attachment; filename="paca-governance-report.json"'
        )
        return JSONResponse(
            content=jsonable_encoder(snapshot),
            headers=headers,
        )

    @app.get("/v1/events")
    def list_audit_events(
        event_type: str | None = None,
        since: datetime | None = None,
        before_event_id: int | None = None,
        limit: int = 100,
        principal: Principal = Depends(current_principal),
    ) -> dict[str, Any]:
        require_governance_role(principal)
        if since is not None and (since.tzinfo is None or since.utcoffset() is None):
            raise HTTPException(status_code=422, detail={"code": "event_since_requires_timezone"})
        if not 1 <= limit <= 250:
            raise HTTPException(status_code=422, detail={"code": "invalid_event_list_limit"})
        try:
            rows = store.list_audit_events(
                principal.tenant_id, principal.subject,
                event_type=event_type, since=since,
                before_event_id=before_event_id, limit=limit,
            )
        except ValueError as exc:
            raise HTTPException(status_code=422, detail={"code": "invalid_event_filter"}) from exc
        except Exception as exc:
            logger.exception("security event feed lookup failed")
            raise HTTPException(status_code=503, detail={"code": "event_store_unavailable"}) from exc
        next_cursor = rows[-1]["event_id"] if len(rows) == limit else None
        return {
            "items": [_audit_event_payload(row) for row in rows],
            "limit": limit,
            "next_before_event_id": next_cursor,
        }

    @app.post("/v1/alerts/evaluate")
    def evaluate_security_alerts(
        payload: AlertEvaluationRequest,
        request: Request,
        principal: Principal = Depends(current_principal),
    ) -> dict[str, int]:
        require_governance_role(principal, write=True)
        try:
            changed = store.evaluate_security_alerts(
                tenant_id=principal.tenant_id,
                actor_subject=principal.subject,
                request_id=request_id(request),
                threshold=payload.threshold,
                window_seconds=payload.window_seconds,
            )
        except Exception as exc:
            if getattr(exc, "sqlstate", None) == "22023":
                raise HTTPException(status_code=422, detail={"code": "invalid_alert_evaluation"}) from exc
            logger.exception("security alert evaluation failed")
            raise HTTPException(status_code=503, detail={"code": "alert_evaluator_unavailable"}) from exc
        return {"alerts_created_or_refreshed": changed}

    @app.get("/v1/alerts")
    def list_security_alerts(
        status: Literal["open", "acknowledged", "resolved"] | None = None,
        limit: int = 100,
        principal: Principal = Depends(current_principal),
    ) -> dict[str, Any]:
        require_governance_role(principal)
        if not 1 <= limit <= 250:
            raise HTTPException(status_code=422, detail={"code": "invalid_alert_list_limit"})
        try:
            rows = store.list_security_alerts(
                principal.tenant_id, principal.subject, status=status, limit=limit
            )
        except Exception as exc:
            logger.exception("security alert inventory lookup failed")
            raise HTTPException(status_code=503, detail={"code": "alert_store_unavailable"}) from exc
        return {"items": [_security_alert_payload(row) for row in rows], "limit": limit}

    @app.get("/v1/alerts/{alert_id}/history")
    def list_security_alert_history(
        alert_id: UUID,
        limit: int = 100,
        principal: Principal = Depends(current_principal),
    ) -> dict[str, Any]:
        require_governance_role(principal)
        if not 1 <= limit <= 250:
            raise HTTPException(status_code=422, detail={"code": "invalid_alert_history_limit"})
        try:
            alert = store.get_security_alert(principal.tenant_id, principal.subject, alert_id)
            if alert is None:
                raise HTTPException(status_code=404, detail={"code": "alert_not_found"})
            rows = store.list_security_alert_history(
                principal.tenant_id, principal.subject, alert_id, limit=limit
            )
        except HTTPException:
            raise
        except Exception as exc:
            logger.exception("security alert history lookup failed")
            raise HTTPException(status_code=503, detail={"code": "alert_store_unavailable"}) from exc
        return {"items": [_security_alert_history_payload(row) for row in rows], "limit": limit}

    @app.get("/v1/alerts/{alert_id}")
    def get_security_alert(
        alert_id: UUID,
        principal: Principal = Depends(current_principal),
    ) -> dict[str, Any]:
        require_governance_role(principal)
        try:
            row = store.get_security_alert(principal.tenant_id, principal.subject, alert_id)
        except Exception as exc:
            logger.exception("security alert lookup failed")
            raise HTTPException(status_code=503, detail={"code": "alert_store_unavailable"}) from exc
        if row is None:
            raise HTTPException(status_code=404, detail={"code": "alert_not_found"})
        return _security_alert_payload(row)

    @app.post("/v1/alerts/{alert_id}/triage")
    def triage_security_alert(
        alert_id: UUID,
        request: Request,
        response: Response,
        principal: Principal = Depends(current_principal),
    ) -> dict[str, Any]:
        require_governance_role(principal, write=True)
        response.headers["Cache-Control"] = "no-store"
        try:
            alert = store.get_security_alert(
                principal.tenant_id, principal.subject, alert_id
            )
            if alert is None:
                raise HTTPException(status_code=404, detail={"code": "alert_not_found"})
            evidence_ids = alert.get("evidence_event_ids") or []
            events = store.get_audit_events_by_ids(
                principal.tenant_id, principal.subject, evidence_ids
            )
            ai_context = None
            application = store.fetch_ai_application_for_workload(
                principal.tenant_id, principal.subject, str(alert.get("principal_id", ""))
            )
            if application is not None:
                policy = store.fetch_active_ai_application_policy(
                    principal.tenant_id, principal.subject, str(application["application_id"])
                )
                definition = policy.get("definition") if policy else {}
                allowed_actions = (
                    definition.get("allowed_actions", []) if isinstance(definition, dict) else []
                )
                ai_context = {
                    "application_id": str(application["application_id"]),
                    "status": application.get("status"),
                    "active_policy_version": policy.get("version_number") if policy else None,
                    "allowed_actions": allowed_actions if isinstance(allowed_actions, list) else [],
                }
            analysis = security_analyst.analyze(alert, events, ai_context=ai_context)
        except HTTPException:
            raise
        except ValueError as exc:
            raise HTTPException(
                status_code=503, detail={"code": "alert_evidence_unavailable"}
            ) from exc
        except Exception as exc:
            logger.exception("AI security alert triage failed")
            raise HTTPException(
                status_code=503, detail={"code": "security_analyst_unavailable"}
            ) from exc
        record_audit_or_503(
            event_type="security_alert_ai_triaged",
            tenant_id=principal.tenant_id,
            principal_id=principal.subject,
            request_id=request_id(request),
            action="security.alert.triage",
            resource_id=str(alert_id),
            reason_code=analysis["analysis_mode"],
            details={
                "analysis_mode": analysis["analysis_mode"],
                "model_status": analysis["model_status"],
                "model": analysis["model"],
                "classification": analysis["classification"],
                "severity": analysis["severity"],
                "confidence": analysis["confidence"],
                "evidence_event_ids": analysis["evidence_event_ids"],
                "recommended_actions": analysis["recommended_actions"],
                "ai_application_id": ai_context["application_id"] if ai_context else None,
                "active_policy_version": ai_context["active_policy_version"] if ai_context else None,
            },
        )
        if ai_context is not None:
            analysis["ai_workload"] = {
                "registered": True,
                **ai_context,
            }
        return {"alert_id": str(alert_id), **analysis}

    @app.patch("/v1/alerts/{alert_id}")
    def update_security_alert(
        alert_id: UUID,
        payload: SecurityAlertUpdateRequest,
        request: Request,
        principal: Principal = Depends(current_principal),
    ) -> dict[str, Any]:
        require_governance_role(principal, write=True)
        try:
            row = store.update_security_alert(
                tenant_id=principal.tenant_id,
                actor_subject=principal.subject,
                request_id=request_id(request),
                alert_id=alert_id,
                expected_version=payload.expected_version,
                new_status=payload.new_status,
                rationale=payload.rationale,
            )
        except AlertVersionConflict as exc:
            raise HTTPException(status_code=409, detail={"code": "alert_version_conflict"}) from exc
        except AlertUpdateError as exc:
            raise HTTPException(status_code=422, detail={"code": "invalid_alert_update"}) from exc
        except Exception as exc:
            logger.exception("security alert update failed")
            raise HTTPException(status_code=503, detail={"code": "alert_store_unavailable"}) from exc
        if row is None:
            raise HTTPException(status_code=404, detail={"code": "alert_not_found"})
        return _security_alert_payload(row)

    @app.post("/v1/risks", status_code=201)
    def create_ai_risk(
        payload: AIRiskCreateRequest,
        request: Request,
        principal: Principal = Depends(current_principal),
    ) -> dict[str, Any]:
        require_governance_role(principal, write=True)
        try:
            row = store.create_ai_risk(
                tenant_id=principal.tenant_id,
                actor_subject=principal.subject,
                request_id=request_id(request),
                risk_id=uuid4(),
                application_id=payload.application_id,
                category=payload.category,
                title=payload.title,
                description=payload.description,
                likelihood=payload.likelihood,
                impact=payload.impact,
                mitigation_plan=payload.mitigation_plan,
                owner_subject=payload.owner_subject,
                review_due_at=payload.review_due_at,
            )
        except Exception as exc:
            if getattr(exc, "sqlstate", None) == "23514":
                raise HTTPException(status_code=422, detail={"code": "directory_member_not_active"}) from exc
            if getattr(exc, "sqlstate", None) == "23503":
                raise HTTPException(status_code=404, detail={"code": "application_not_found"}) from exc
            if getattr(exc, "sqlstate", None) == "23505":
                raise HTTPException(status_code=409, detail={"code": "risk_already_exists"}) from exc
            logger.exception("AI risk registration failed")
            raise HTTPException(status_code=503, detail={"code": "risk_registry_unavailable"}) from exc
        return _risk_payload(row)

    @app.get("/v1/risks")
    def list_ai_risks(
        application_id: UUID | None = None,
        status: Literal["open", "mitigating", "accepted", "closed"] | None = None,
        limit: int = 100,
        principal: Principal = Depends(current_principal),
    ) -> dict[str, Any]:
        require_governance_role(principal)
        if not 1 <= limit <= 250:
            raise HTTPException(status_code=422, detail={"code": "invalid_risk_list_limit"})
        try:
            rows = store.list_ai_risks(
                principal.tenant_id, principal.subject,
                application_id=application_id, status=status, limit=limit,
            )
        except Exception as exc:
            logger.exception("AI risk inventory lookup failed")
            raise HTTPException(status_code=503, detail={"code": "risk_registry_unavailable"}) from exc
        return {"items": [_risk_payload(row) for row in rows], "limit": limit}

    @app.get("/v1/risks/{risk_id}/history")
    def list_ai_risk_history(
        risk_id: UUID,
        limit: int = 100,
        principal: Principal = Depends(current_principal),
    ) -> dict[str, Any]:
        require_governance_role(principal)
        if not 1 <= limit <= 250:
            raise HTTPException(status_code=422, detail={"code": "invalid_risk_history_limit"})
        try:
            risk = store.get_ai_risk(principal.tenant_id, principal.subject, risk_id)
            if risk is None:
                raise HTTPException(status_code=404, detail={"code": "risk_not_found"})
            rows = store.list_ai_risk_history(
                principal.tenant_id, principal.subject, risk_id, limit=limit
            )
        except HTTPException:
            raise
        except Exception as exc:
            logger.exception("AI risk history lookup failed")
            raise HTTPException(status_code=503, detail={"code": "risk_registry_unavailable"}) from exc
        return {"items": [_risk_history_payload(row) for row in rows], "limit": limit}

    @app.get("/v1/risks/{risk_id}")
    def get_ai_risk(
        risk_id: UUID,
        principal: Principal = Depends(current_principal),
    ) -> dict[str, Any]:
        require_governance_role(principal)
        try:
            row = store.get_ai_risk(principal.tenant_id, principal.subject, risk_id)
        except Exception as exc:
            logger.exception("AI risk lookup failed")
            raise HTTPException(status_code=503, detail={"code": "risk_registry_unavailable"}) from exc
        if row is None:
            raise HTTPException(status_code=404, detail={"code": "risk_not_found"})
        return _risk_payload(row)

    @app.patch("/v1/risks/{risk_id}")
    def update_ai_risk(
        risk_id: UUID,
        payload: AIRiskUpdateRequest,
        request: Request,
        principal: Principal = Depends(current_principal),
    ) -> dict[str, Any]:
        require_governance_role(principal, write=True)
        try:
            row = store.update_ai_risk(
                tenant_id=principal.tenant_id,
                actor_subject=principal.subject,
                request_id=request_id(request),
                risk_id=risk_id,
                expected_version=payload.expected_version,
                category=payload.category,
                title=payload.title,
                description=payload.description,
                likelihood=payload.likelihood,
                impact=payload.impact,
                mitigation_plan=payload.mitigation_plan,
                owner_subject=payload.owner_subject,
                review_due_at=payload.review_due_at,
                status=payload.status,
                residual_likelihood=payload.residual_likelihood,
                residual_impact=payload.residual_impact,
                rationale=payload.rationale,
            )
        except RiskVersionConflict as exc:
            raise HTTPException(status_code=409, detail={"code": "risk_version_conflict"}) from exc
        except RiskUpdateError as exc:
            raise HTTPException(status_code=422, detail={"code": "invalid_risk_update"}) from exc
        except Exception as exc:
            if getattr(exc, "sqlstate", None) == "23514":
                raise HTTPException(status_code=422, detail={"code": "directory_member_not_active"}) from exc
            logger.exception("AI risk update failed")
            raise HTTPException(status_code=503, detail={"code": "risk_registry_unavailable"}) from exc
        if row is None:
            raise HTTPException(status_code=404, detail={"code": "risk_not_found"})
        return _risk_payload(row)

    @app.post("/v1/risks/{risk_id}/mitigations", status_code=201)
    def create_ai_risk_mitigation(
        risk_id: UUID,
        payload: AIRiskMitigationCreateRequest,
        request: Request,
        principal: Principal = Depends(current_principal),
    ) -> dict[str, Any]:
        require_governance_role(principal, write=True)
        try:
            row = store.create_ai_risk_mitigation(
                tenant_id=principal.tenant_id,
                actor_subject=principal.subject,
                request_id=request_id(request),
                risk_id=risk_id,
                mitigation_id=uuid4(),
                title=payload.title,
                description=payload.description,
                owner_subject=payload.owner_subject,
                due_at=payload.due_at,
            )
        except Exception as exc:
            if getattr(exc, "sqlstate", None) == "23514":
                raise HTTPException(status_code=422, detail={"code": "directory_member_not_active"}) from exc
            if getattr(exc, "sqlstate", None) == "23503":
                raise HTTPException(status_code=404, detail={"code": "risk_or_application_not_found"}) from exc
            if getattr(exc, "sqlstate", None) == "23505":
                raise HTTPException(status_code=409, detail={"code": "mitigation_already_exists"}) from exc
            if getattr(exc, "sqlstate", None) == "22023":
                raise HTTPException(status_code=422, detail={"code": "invalid_mitigation_create"}) from exc
            logger.exception("AI risk mitigation creation failed")
            raise HTTPException(status_code=503, detail={"code": "risk_mitigation_unavailable"}) from exc
        if row is None:
            raise HTTPException(status_code=404, detail={"code": "risk_not_found"})
        return _risk_mitigation_payload(row)

    @app.get("/v1/risks/{risk_id}/mitigations")
    def list_ai_risk_mitigations(
        risk_id: UUID,
        limit: int = 100,
        principal: Principal = Depends(current_principal),
    ) -> dict[str, Any]:
        require_governance_role(principal)
        if not 1 <= limit <= 250:
            raise HTTPException(status_code=422, detail={"code": "invalid_mitigation_list_limit"})
        try:
            risk = store.get_ai_risk(principal.tenant_id, principal.subject, risk_id)
            if risk is None:
                raise HTTPException(status_code=404, detail={"code": "risk_not_found"})
            rows = store.list_ai_risk_mitigations(
                principal.tenant_id, principal.subject, risk_id, limit=limit
            )
        except HTTPException:
            raise
        except Exception as exc:
            logger.exception("AI risk mitigation lookup failed")
            raise HTTPException(status_code=503, detail={"code": "risk_mitigation_unavailable"}) from exc
        return {"items": [_risk_mitigation_payload(row) for row in rows], "limit": limit}

    @app.get("/v1/risks/{risk_id}/mitigations/{mitigation_id}/history")
    def list_ai_risk_mitigation_history(
        risk_id: UUID,
        mitigation_id: UUID,
        limit: int = 100,
        principal: Principal = Depends(current_principal),
    ) -> dict[str, Any]:
        require_governance_role(principal)
        if not 1 <= limit <= 250:
            raise HTTPException(status_code=422, detail={"code": "invalid_mitigation_history_limit"})
        try:
            mitigation = store.get_ai_risk_mitigation(
                principal.tenant_id, principal.subject, risk_id, mitigation_id
            )
            if mitigation is None:
                raise HTTPException(status_code=404, detail={"code": "mitigation_not_found"})
            rows = store.list_ai_risk_mitigation_history(
                principal.tenant_id, principal.subject, risk_id, mitigation_id, limit=limit
            )
        except HTTPException:
            raise
        except Exception as exc:
            logger.exception("AI risk mitigation history lookup failed")
            raise HTTPException(status_code=503, detail={"code": "risk_mitigation_unavailable"}) from exc
        return {"items": [_risk_mitigation_history_payload(row) for row in rows], "limit": limit}

    @app.patch("/v1/risks/{risk_id}/mitigations/{mitigation_id}")
    def update_ai_risk_mitigation(
        risk_id: UUID,
        mitigation_id: UUID,
        payload: AIRiskMitigationUpdateRequest,
        request: Request,
        principal: Principal = Depends(current_principal),
    ) -> dict[str, Any]:
        require_governance_role(principal, write=True)
        try:
            row = store.update_ai_risk_mitigation(
                tenant_id=principal.tenant_id,
                actor_subject=principal.subject,
                request_id=request_id(request),
                risk_id=risk_id,
                mitigation_id=mitigation_id,
                expected_version=payload.expected_version,
                title=payload.title,
                description=payload.description,
                owner_subject=payload.owner_subject,
                due_at=payload.due_at,
                status=payload.status,
                rationale=payload.rationale,
            )
        except RiskVersionConflict as exc:
            raise HTTPException(status_code=409, detail={"code": "mitigation_version_conflict"}) from exc
        except RiskUpdateError as exc:
            raise HTTPException(status_code=422, detail={"code": "invalid_mitigation_update"}) from exc
        except Exception as exc:
            if getattr(exc, "sqlstate", None) == "23514":
                raise HTTPException(status_code=422, detail={"code": "directory_member_not_active"}) from exc
            if getattr(exc, "sqlstate", None) == "23503":
                raise HTTPException(status_code=404, detail={"code": "risk_or_mitigation_not_found"}) from exc
            logger.exception("AI risk mitigation update failed")
            raise HTTPException(status_code=503, detail={"code": "risk_mitigation_unavailable"}) from exc
        if row is None:
            raise HTTPException(status_code=404, detail={"code": "mitigation_not_found"})
        return _risk_mitigation_payload(row)

    @app.post("/v1/risks/{risk_id}/mitigations/{mitigation_id}/evidence", status_code=201)
    def submit_ai_risk_mitigation_evidence(
        risk_id: UUID,
        mitigation_id: UUID,
        payload: AIRiskMitigationEvidenceCreateRequest,
        request: Request,
        principal: Principal = Depends(current_principal),
    ) -> dict[str, Any]:
        require_governance_role(principal, write=True)
        try:
            row = store.submit_ai_risk_mitigation_evidence(
                tenant_id=principal.tenant_id,
                actor_subject=principal.subject,
                request_id=request_id(request),
                risk_id=risk_id,
                mitigation_id=mitigation_id,
                evidence_id=uuid4(),
                evidence_type=payload.evidence_type,
                evidence_reference=payload.evidence_reference,
                sha256=payload.sha256,
                description=payload.description,
            )
        except Exception as exc:
            if getattr(exc, "sqlstate", None) == "23503":
                raise HTTPException(status_code=404, detail={"code": "risk_or_mitigation_not_found"}) from exc
            if getattr(exc, "sqlstate", None) == "23505":
                raise HTTPException(status_code=409, detail={"code": "evidence_already_exists"}) from exc
            if getattr(exc, "sqlstate", None) == "22023":
                raise HTTPException(status_code=422, detail={"code": "invalid_evidence_submission"}) from exc
            logger.exception("AI risk mitigation evidence submission failed")
            raise HTTPException(status_code=503, detail={"code": "risk_evidence_unavailable"}) from exc
        if row is None:
            raise HTTPException(status_code=404, detail={"code": "mitigation_not_found"})
        return _risk_mitigation_evidence_payload(row)

    @app.get("/v1/risks/{risk_id}/mitigations/{mitigation_id}/evidence")
    def list_ai_risk_mitigation_evidence(
        risk_id: UUID,
        mitigation_id: UUID,
        limit: int = 100,
        principal: Principal = Depends(current_principal),
    ) -> dict[str, Any]:
        require_governance_role(principal)
        if not 1 <= limit <= 250:
            raise HTTPException(status_code=422, detail={"code": "invalid_evidence_list_limit"})
        try:
            mitigation = store.get_ai_risk_mitigation(
                principal.tenant_id, principal.subject, risk_id, mitigation_id
            )
            if mitigation is None:
                raise HTTPException(status_code=404, detail={"code": "mitigation_not_found"})
            rows = store.list_ai_risk_mitigation_evidence(
                principal.tenant_id, principal.subject, risk_id, mitigation_id, limit=limit
            )
        except HTTPException:
            raise
        except Exception as exc:
            logger.exception("AI risk mitigation evidence lookup failed")
            raise HTTPException(status_code=503, detail={"code": "risk_evidence_unavailable"}) from exc
        return {"items": [_risk_mitigation_evidence_payload(row) for row in rows], "limit": limit}

    @app.get("/v1/risks/{risk_id}/mitigations/{mitigation_id}/evidence/{evidence_id}/history")
    def list_ai_risk_mitigation_evidence_history(
        risk_id: UUID,
        mitigation_id: UUID,
        evidence_id: UUID,
        limit: int = 100,
        principal: Principal = Depends(current_principal),
    ) -> dict[str, Any]:
        require_governance_role(principal)
        if not 1 <= limit <= 250:
            raise HTTPException(status_code=422, detail={"code": "invalid_evidence_history_limit"})
        try:
            evidence = store.get_ai_risk_mitigation_evidence(
                principal.tenant_id, principal.subject, risk_id, mitigation_id, evidence_id
            )
            if evidence is None:
                raise HTTPException(status_code=404, detail={"code": "evidence_not_found"})
            rows = store.list_ai_risk_mitigation_evidence_history(
                principal.tenant_id, principal.subject, risk_id, mitigation_id, evidence_id, limit=limit
            )
        except HTTPException:
            raise
        except Exception as exc:
            logger.exception("AI risk mitigation evidence history lookup failed")
            raise HTTPException(status_code=503, detail={"code": "risk_evidence_unavailable"}) from exc
        return {"items": [_risk_mitigation_evidence_history_payload(row) for row in rows], "limit": limit}

    @app.post(
        "/v1/risks/{risk_id}/mitigations/{mitigation_id}/evidence/{evidence_id}/artifact",
        status_code=201,
    )
    def upload_ai_risk_mitigation_evidence_artifact(
        risk_id: UUID,
        mitigation_id: UUID,
        evidence_id: UUID,
        payload: AIRiskMitigationEvidenceArtifactUploadRequest,
        request: Request,
        principal: Principal = Depends(current_principal),
    ) -> dict[str, Any]:
        require_governance_role(principal, write=True)
        if not evidence_vault.enabled:
            raise HTTPException(
                status_code=503, detail={"code": "evidence_vault_not_configured"}
            )
        try:
            evidence = store.get_ai_risk_mitigation_evidence(
                principal.tenant_id, principal.subject, risk_id, mitigation_id, evidence_id
            )
            if evidence is None:
                raise HTTPException(status_code=404, detail={"code": "evidence_not_found"})
            if evidence["verification_status"] != "pending":
                raise HTTPException(status_code=409, detail={"code": "evidence_already_verified"})
            plaintext = base64.b64decode(payload.content_base64, validate=True)
            digest = evidence_vault.digest(plaintext)
            if digest != evidence["sha256"]:
                raise HTTPException(status_code=409, detail={"code": "evidence_artifact_digest_mismatch"})
            encrypted = evidence_vault.encrypt(
                tenant_id=principal.tenant_id,
                risk_id=str(risk_id),
                mitigation_id=str(mitigation_id),
                evidence_id=str(evidence_id),
                plaintext=plaintext,
                content_type=payload.content_type,
            )
            stored = store.store_ai_risk_mitigation_evidence_blob(
                tenant_id=principal.tenant_id,
                actor_subject=principal.subject,
                request_id=request_id(request),
                risk_id=risk_id,
                mitigation_id=mitigation_id,
                evidence_id=evidence_id,
                sha256=encrypted.sha256,
                content_type=encrypted.content_type,
                content_length=encrypted.content_length,
                encryption_key_id=encrypted.encryption_key_id,
                nonce=encrypted.nonce,
                ciphertext=encrypted.ciphertext,
            )
        except HTTPException:
            raise
        except EvidenceVaultValidationError as exc:
            raise HTTPException(status_code=422, detail={"code": "invalid_evidence_artifact"}) from exc
        except Exception as exc:
            if getattr(exc, "sqlstate", None) == "23505":
                raise HTTPException(status_code=409, detail={"code": "evidence_artifact_already_exists"}) from exc
            if getattr(exc, "sqlstate", None) == "22023":
                raise HTTPException(status_code=409, detail={"code": "evidence_artifact_upload_not_permitted"}) from exc
            logger.exception("encrypted evidence artifact upload failed")
            raise HTTPException(status_code=503, detail={"code": "evidence_artifact_store_unavailable"}) from exc
        if stored is None:
            raise HTTPException(status_code=404, detail={"code": "evidence_not_found"})
        return {
            "evidence_id": str(evidence_id),
            "sha256": encrypted.sha256,
            "content_type": encrypted.content_type,
            "content_length": encrypted.content_length,
            "encrypted": True,
            "uploaded_at": stored["uploaded_at"].isoformat(),
        }

    @app.get(
        "/v1/risks/{risk_id}/mitigations/{mitigation_id}/evidence/{evidence_id}/artifact"
    )
    def download_ai_risk_mitigation_evidence_artifact(
        risk_id: UUID,
        mitigation_id: UUID,
        evidence_id: UUID,
        principal: Principal = Depends(current_principal),
    ) -> Response:
        require_governance_role(principal)
        if not evidence_vault.enabled:
            raise HTTPException(
                status_code=503, detail={"code": "evidence_vault_not_configured"}
            )
        try:
            blob = store.get_ai_risk_mitigation_evidence_blob(
                principal.tenant_id, principal.subject, risk_id, mitigation_id, evidence_id
            )
            if blob is None:
                raise HTTPException(status_code=404, detail={"code": "evidence_artifact_not_found"})
            plaintext = evidence_vault.decrypt(
                tenant_id=principal.tenant_id,
                risk_id=str(risk_id),
                mitigation_id=str(mitigation_id),
                evidence_id=str(evidence_id),
                sha256=blob["sha256"],
                content_type=blob["content_type"],
                content_length=blob["content_length"],
                encryption_key_id=blob["encryption_key_id"],
                nonce=blob["nonce"],
                ciphertext=blob["ciphertext"],
            )
        except HTTPException:
            raise
        except EvidenceVaultUnavailable as exc:
            logger.error("evidence decryption key unavailable")
            raise HTTPException(status_code=503, detail={"code": "evidence_vault_key_unavailable"}) from exc
        except EvidenceVaultIntegrityError as exc:
            logger.error("stored evidence artifact failed authentication or digest verification")
            raise HTTPException(status_code=503, detail={"code": "evidence_artifact_integrity_failure"}) from exc
        except Exception as exc:
            logger.exception("encrypted evidence artifact retrieval failed")
            raise HTTPException(status_code=503, detail={"code": "evidence_artifact_store_unavailable"}) from exc
        return Response(
            content=plaintext,
            media_type="application/octet-stream",
            headers={
                "Cache-Control": "no-store",
                "X-Content-Type-Options": "nosniff",
                "Content-Disposition": f'attachment; filename="evidence-{evidence_id}.bin"',
            },
        )

    @app.post("/v1/risks/{risk_id}/mitigations/{mitigation_id}/evidence/{evidence_id}/verify")
    def verify_ai_risk_mitigation_evidence(
        risk_id: UUID,
        mitigation_id: UUID,
        evidence_id: UUID,
        payload: AIRiskMitigationEvidenceVerifyRequest,
        request: Request,
        principal: Principal = Depends(current_principal),
    ) -> dict[str, Any]:
        require_governance_role(principal, write=True)
        try:
            evidence = store.get_ai_risk_mitigation_evidence(
                principal.tenant_id, principal.subject, risk_id, mitigation_id, evidence_id
            )
            if evidence is None:
                raise HTTPException(status_code=404, detail={"code": "evidence_not_found"})
            if evidence["submitted_by"] == principal.subject:
                raise HTTPException(status_code=403, detail={"code": "evidence_submitter_cannot_verify"})
            row = store.verify_ai_risk_mitigation_evidence(
                tenant_id=principal.tenant_id,
                actor_subject=principal.subject,
                request_id=request_id(request),
                risk_id=risk_id,
                mitigation_id=mitigation_id,
                evidence_id=evidence_id,
                expected_version=payload.expected_version,
                decision=payload.decision,
                rationale=payload.rationale,
            )
        except HTTPException:
            raise
        except RiskVersionConflict as exc:
            raise HTTPException(status_code=409, detail={"code": "evidence_version_conflict"}) from exc
        except RiskUpdateError as exc:
            raise HTTPException(status_code=422, detail={"code": "invalid_evidence_verification"}) from exc
        except Exception as exc:
            logger.exception("AI risk mitigation evidence verification failed")
            raise HTTPException(status_code=503, detail={"code": "risk_evidence_unavailable"}) from exc
        if row is None:
            raise HTTPException(status_code=404, detail={"code": "evidence_not_found"})
        return _risk_mitigation_evidence_payload(row)

    @app.post("/v1/authorizations", status_code=201)
    def authorize_operation(
        operation: OperationRequest,
        request: Request,
        principal: Principal = Depends(current_principal),
    ) -> dict[str, Any]:
        rid = request_id(request)
        argument_hash = canonical_digest(operation.arguments)
        try:
            context = build_context_or_respond(principal, operation, rid)
        except HTTPException as exc:
            if exc.status_code == 404:
                record_audit_or_503(
                    event_type="authorization_denied", tenant_id=principal.tenant_id,
                    principal_id=principal.subject, request_id=rid, action=operation.action,
                    resource_id=operation.resource_id, reason_code="resource_not_found",
                    arguments_digest=argument_hash,
                )
            raise

        input_protection = inspect_policy_payload(
            context, operation, principal, rid, channel="input", value=operation.arguments
        )
        if input_protection is not None and input_protection.blocked:
            raise HTTPException(
                status_code=403,
                detail={"code": "data_protection_blocked", "reason": input_protection.reason},
            )
        context_hash = canonical_digest(context)
        opa_context = dict(context)
        opa_context["arguments"] = (
            input_protection.value if input_protection is not None else operation.arguments
        )
        decision = evaluate_or_503(opa_context)
        if not decision.allowed:
            record_audit_or_503(
                event_type="authorization_denied", tenant_id=principal.tenant_id,
                principal_id=principal.subject, request_id=rid, action=operation.action,
                resource_id=operation.resource_id, reason_code=decision.reason,
                policy_revision=decision.policy_revision, decision_id=decision.decision_id,
                arguments_digest=argument_hash, context_digest=context_hash,
            )
            raise HTTPException(status_code=403, detail={"code": "authorization_denied"})

        try:
            permit = store.issue_permit(
                tenant_id=principal.tenant_id,
                principal_id=principal.subject,
                action=operation.action,
                resource_id=operation.resource_id,
                arguments_digest=argument_hash,
                context_digest=context_hash,
                policy_revision=decision.policy_revision,
                decision_id=decision.decision_id,
                ttl_seconds=settings.permit_ttl_seconds,
                request_id=rid,
                workload_application_id=(context.get("workload") or {}).get("application_id"),
            )
        except WorkloadApprovalError as exc:
            record_audit_or_503(
                event_type="workload_authorization_denied",
                tenant_id=principal.tenant_id,
                principal_id=principal.subject,
                request_id=rid,
                action=operation.action,
                resource_id=operation.resource_id,
                reason_code=exc.reason_code,
                details={
                    "workload_subject": (
                        context.get("workload") or {}
                    ).get("subject"),
                },
            )
            raise HTTPException(
                status_code=403,
                detail={"code": "workload_not_approved", "reason": exc.reason_code},
            ) from exc
        except Exception as exc:
            logger.exception("permit issuance transaction failed")
            raise HTTPException(status_code=503, detail={"code": "permit_store_unavailable"}) from exc
        return {
            "permit_id": permit.permit_id,
            "status": permit.status,
            "expires_at": permit.expires_at.isoformat(),
            "policy_revision": permit.policy_revision,
            "enterprise_policy": (
                {
                    "policy_id": context["enterprise_policy"]["policy_id"],
                    "version_number": context["enterprise_policy"]["version_number"],
                    "definition_digest": context["enterprise_policy"]["definition_digest"],
                }
                if context.get("enterprise_policy") is not None else None
            ),
            "context_digest": permit.context_digest,
            "tenant_id": principal.tenant_id,
            "principal_id": principal.subject,
            "request_id": rid,
        }

    @app.post("/v1/executions")
    def execute_operation(
        operation: ExecuteRequest,
        request: Request,
        idempotency_key: str = Header(alias="Idempotency-Key"),
        principal: Principal = Depends(current_principal),
    ) -> Any:
        rid = request_id(request)
        if not _IDEMPOTENCY_RE.fullmatch(idempotency_key):
            raise HTTPException(status_code=400, detail={"code": "invalid_idempotency_key"})
        permit_id = operation.permit_id

        try:
            permit = store.get_permit(permit_id, principal.tenant_id, principal.subject)
        except Exception as exc:
            logger.exception("permit lookup failed")
            raise HTTPException(status_code=503, detail={"code": "permit_store_unavailable"}) from exc
        if permit is None:
            raise HTTPException(status_code=404, detail={"code": "permit_not_found"})

        argument_hash = canonical_digest(operation.arguments)
        if operation.action != permit.action or operation.resource_id != permit.resource_id:
            record_audit_or_503(
                event_type="execution_rejected", tenant_id=principal.tenant_id,
                principal_id=principal.subject, request_id=rid, action=operation.action,
                resource_id=operation.resource_id, permit_id=permit_id,
                reason_code="operation_mismatch", arguments_digest=argument_hash,
            )
            raise HTTPException(status_code=409, detail={"code": "operation_mismatch"})
        if argument_hash != permit.arguments_digest:
            record_audit_or_503(
                event_type="execution_rejected", tenant_id=principal.tenant_id,
                principal_id=principal.subject, request_id=rid, action=operation.action,
                resource_id=operation.resource_id, permit_id=permit_id,
                reason_code="arguments_mismatch", arguments_digest=argument_hash,
            )
            raise HTTPException(status_code=409, detail={"code": "arguments_mismatch"})

        try:
            context = context_provider.build(
                principal, operation.action, operation.resource_id, operation.arguments
            )
        except PolicyNotAssigned as exc:
            try:
                store.revoke_permit(
                    permit_id, principal.tenant_id, principal.subject, exc.reason_code, rid
                )
                store.record_audit(
                    event_type="execution_rejected", tenant_id=principal.tenant_id,
                    principal_id=principal.subject, request_id=rid, action=operation.action,
                    resource_id=operation.resource_id, permit_id=permit_id,
                    reason_code=exc.reason_code, arguments_digest=argument_hash,
                )
            except Exception as audit_exc:
                logger.exception("failed to revoke permit after enterprise policy was removed")
                raise HTTPException(
                    status_code=503, detail={"code": "audit_store_unavailable"}
                ) from audit_exc
            raise HTTPException(
                status_code=403,
                detail={"code": "enterprise_policy_not_assigned", "reason": exc.reason_code},
            ) from exc
        except WorkloadNotApproved as exc:
            try:
                store.revoke_permit(
                    permit_id, principal.tenant_id, principal.subject, exc.reason_code, rid
                )
                store.record_audit(
                    event_type="execution_rejected",
                    tenant_id=principal.tenant_id,
                    principal_id=principal.subject,
                    request_id=rid,
                    action=operation.action,
                    resource_id=operation.resource_id,
                    permit_id=permit_id,
                    reason_code=exc.reason_code,
                    arguments_digest=argument_hash,
                    details={
                        "workload_subject": principal.workload_id or principal.subject,
                    },
                )
            except Exception as audit_exc:
                logger.exception("failed to revoke permit after workload status changed")
                raise HTTPException(
                    status_code=503,
                    detail={"code": "audit_store_unavailable"},
                ) from audit_exc
            raise HTTPException(
                status_code=403,
                detail={"code": "workload_not_approved", "reason": exc.reason_code},
            ) from exc
        except ResourceNotFound as exc:
            try:
                store.revoke_permit(
                    permit_id, principal.tenant_id, principal.subject, "resource_not_found", rid
                )
            except Exception:
                logger.exception("failed to revoke permit after resource loss")
            raise HTTPException(status_code=404, detail={"code": "resource_not_found"}) from exc
        except Exception as exc:
            logger.exception("execution context retrieval failed")
            raise HTTPException(status_code=503, detail={"code": "authorization_context_unavailable"}) from exc

        input_protection = inspect_policy_payload(
            context, operation, principal, rid, channel="input", value=operation.arguments
        )
        if input_protection is not None and input_protection.blocked:
            try:
                store.revoke_permit(
                    permit_id, principal.tenant_id, principal.subject,
                    input_protection.reason, rid
                )
            except Exception as exc:
                logger.exception("blocked data-protection permit could not be revoked")
                raise HTTPException(
                    status_code=503, detail={"code": "permit_store_unavailable"}
                ) from exc
            raise HTTPException(
                status_code=403,
                detail={"code": "data_protection_blocked", "reason": input_protection.reason},
            )
        context_hash = canonical_digest(context)
        if context_hash != permit.context_digest:
            try:
                store.revoke_permit(
                    permit_id, principal.tenant_id, principal.subject, "context_changed", rid
                )
                store.record_audit(
                    event_type="execution_rejected", tenant_id=principal.tenant_id,
                    principal_id=principal.subject, request_id=rid, action=operation.action,
                    resource_id=operation.resource_id, permit_id=permit_id,
                    reason_code="context_changed", arguments_digest=argument_hash,
                    context_digest=context_hash, policy_revision=permit.policy_revision,
                )
            except Exception as exc:
                logger.exception("context-change audit/revocation failed")
                raise HTTPException(status_code=503, detail={"code": "audit_store_unavailable"}) from exc
            raise HTTPException(status_code=409, detail={"code": "context_changed_reauthorize"})

        opa_context = dict(context)
        opa_context["arguments"] = (
            input_protection.value if input_protection is not None else operation.arguments
        )
        decision = evaluate_or_503(opa_context)
        if not decision.allowed:
            try:
                store.revoke_permit(
                    permit_id, principal.tenant_id, principal.subject, decision.reason, rid
                )
                store.record_audit(
                    event_type="execution_rejected", tenant_id=principal.tenant_id,
                    principal_id=principal.subject, request_id=rid, action=operation.action,
                    resource_id=operation.resource_id, permit_id=permit_id,
                    reason_code=decision.reason, arguments_digest=argument_hash,
                    context_digest=context_hash, policy_revision=decision.policy_revision,
                    decision_id=decision.decision_id,
                )
            except Exception as exc:
                logger.exception("policy-denial audit/revocation failed")
                raise HTTPException(status_code=503, detail={"code": "audit_store_unavailable"}) from exc
            raise HTTPException(status_code=403, detail={"code": "authorization_denied_at_execution"})
        if decision.policy_revision != permit.policy_revision:
            try:
                store.revoke_permit(
                    permit_id, principal.tenant_id, principal.subject, "stale_policy", rid
                )
            except Exception:
                logger.exception("stale-policy permit revocation failed")
            raise HTTPException(status_code=409, detail={"code": "stale_policy_reauthorize"})

        effect_arguments = (
            input_protection.value
            if input_protection is not None else operation.arguments
        )
        # The permit and OPA decision remain bound to the original request
        # context. Never send original inputs to downstream adapters after
        # the active policy has required redaction.
        effect_context = dict(context)
        effect_context["arguments"] = effect_arguments
        try:
            adapter = adapter_router.choose(operation.action, effect_arguments, effect_context)
        except AdapterNotFound as exc:
            record_audit_or_503(
                event_type="execution_rejected", tenant_id=principal.tenant_id,
                principal_id=principal.subject, request_id=rid, action=operation.action,
                resource_id=operation.resource_id, permit_id=permit_id,
                reason_code="no_adapter_for_operation", arguments_digest=argument_hash,
                context_digest=context_hash, policy_revision=decision.policy_revision,
                decision_id=decision.decision_id,
            )
            raise HTTPException(status_code=422, detail={"code": "no_adapter_for_operation"}) from exc
        except Exception as exc:
            logger.exception("ambiguous adapter configuration")
            raise HTTPException(status_code=503, detail={"code": "adapter_configuration_error"}) from exc

        try:
            claim = store.claim_execution(
                permit_id=permit_id, tenant_id=principal.tenant_id, principal_id=principal.subject,
                action=operation.action, resource_id=operation.resource_id,
                arguments_digest=argument_hash, context_digest=context_hash,
                policy_revision=decision.policy_revision, idempotency_key=idempotency_key,
                context=context, request_id=rid,
            )
        except Exception as exc:
            logger.exception("atomic execution claim failed")
            raise HTTPException(status_code=503, detail={"code": "execution_store_unavailable"}) from exc

        if claim.disposition == "replayed_success":
            replay_result = claim.result or {}
            replay_protection = replay_result.get("data_protection")
            if isinstance(replay_protection, dict) and replay_protection.get("outcome") == "blocked":
                raise HTTPException(
                    status_code=403,
                    detail={
                        "code": "data_protection_blocked",
                        "reason": replay_protection.get("reason", "restricted_data_detected"),
                    },
                )
            return {
                "execution_id": claim.execution_id,
                "status": "succeeded",
                "result": replay_result,
                "idempotent_replay": True,
            }
        if claim.disposition == "in_progress":
            raise HTTPException(
                status_code=409,
                detail={"code": "execution_in_progress", "execution_id": claim.execution_id},
            )
        if claim.disposition == "outcome_unknown":
            return JSONResponse(
                status_code=202,
                content={
                    "execution_id": claim.execution_id,
                    "status": "unknown",
                    "code": "execution_outcome_unknown",
                    "retry_safe": False,
                },
            )
        if claim.disposition == "failed":
            raise HTTPException(
                status_code=502,
                detail={"code": "prior_execution_failed", "execution_id": claim.execution_id},
            )
        if claim.disposition == "conflict":
            raise HTTPException(status_code=409, detail={"code": claim.reason or "idempotency_conflict"})
        if claim.reason in {
            "workload_unregistered",
            "workload_pending",
            "workload_suspended",
            "workload_revoked",
            "workload_not_approved",
            "workload_identity_mismatch",
        }:
            raise HTTPException(
                status_code=403,
                detail={"code": "workload_not_approved", "reason": claim.reason},
            )
        if claim.disposition != "claimed" or not claim.execution_id:
            status_code = 404 if claim.reason == "invalid_permit" else 409
            raise HTTPException(status_code=status_code, detail={"code": claim.reason or "permit_rejected"})

        effect_request = EffectRequest(
            execution_id=claim.execution_id,
            principal=principal,
            action=operation.action,
            resource_id=operation.resource_id,
            arguments=effect_arguments,
            context=effect_context,
        )
        try:
            result = adapter.execute(effect_request)
        except EffectRejected as exc:
            try:
                store.finish_execution(
                    execution_id=claim.execution_id, tenant_id=principal.tenant_id,
                    principal_id=principal.subject, outcome="failed",
                    result={"status": "failed"}, error_code=exc.code, request_id=rid,
                )
            except Exception:
                logger.exception("failed effect outcome could not be persisted")
                return JSONResponse(
                    status_code=202,
                    content={
                        "execution_id": claim.execution_id,
                        "status": "unknown",
                        "code": "execution_finalization_pending",
                        "retry_safe": False,
                    },
                )
            raise HTTPException(
                status_code=502,
                detail={"code": "protected_operation_rejected", "execution_id": claim.execution_id},
            ) from exc
        except EffectOutcomeUnknown as exc:
            try:
                store.finish_execution(
                    execution_id=claim.execution_id, tenant_id=principal.tenant_id,
                    principal_id=principal.subject, outcome="unknown", result=None,
                    error_code=exc.code, request_id=rid,
                )
            except Exception:
                logger.exception("uncertain effect outcome could not be persisted")
            return JSONResponse(
                status_code=202,
                content={
                    "execution_id": claim.execution_id,
                    "status": "unknown",
                    "code": "execution_outcome_unknown",
                    "retry_safe": False,
                },
            )
        except Exception:
            # A handler may have completed an effect before raising. Never auto-retry it.
            logger.exception("adapter failed with an uncertain outcome")
            try:
                store.finish_execution(
                    execution_id=claim.execution_id, tenant_id=principal.tenant_id,
                    principal_id=principal.subject, outcome="unknown", result=None,
                    error_code="adapter_unexpected_error", request_id=rid,
                )
            except Exception:
                logger.exception("uncertain adapter outcome could not be persisted")
            return JSONResponse(
                status_code=202,
                content={
                    "execution_id": claim.execution_id,
                    "status": "unknown",
                    "code": "execution_outcome_unknown",
                    "retry_safe": False,
                },
            )

        if context.get("enterprise_policy") is not None:
            try:
                # The adapter effect may outlive the local execution-claim
                # transaction. Re-read the active policy before releasing
                # output so a policy activated during the adapter call governs
                # the returned data rather than a stale pre-dispatch snapshot.
                workload_context = context.get("workload") or {}
                latest_policy = store.fetch_active_ai_application_policy(
                    principal.tenant_id,
                    principal.subject,
                    str(workload_context.get("application_id", "")),
                )
                if latest_policy is None:
                    raise HTTPException(
                        status_code=503, detail={"code": "data_protection_unavailable"}
                    )
                context["enterprise_policy"] = latest_policy
                output_protection = inspect_policy_payload(
                    context, operation, principal, rid, channel="output", value=result
                )
            except HTTPException:
                # The effect has already been attempted. The raw result is never
                # returned or persisted; require reconciliation before any retry.
                try:
                    store.finish_execution(
                        execution_id=claim.execution_id, tenant_id=principal.tenant_id,
                        principal_id=principal.subject, outcome="unknown", result=None,
                        error_code="data_protection_unavailable", request_id=rid,
                    )
                except Exception:
                    logger.exception("failed to persist unknown data-protection outcome")
                return JSONResponse(
                    status_code=202,
                    content={
                        "execution_id": claim.execution_id,
                        "status": "unknown",
                        "code": "data_protection_unavailable",
                        "retry_safe": False,
                    },
                )
            if output_protection is not None and output_protection.blocked:
                policy_record = context.get("enterprise_policy") or {}
                safe_result = {
                    "data_protection": {
                        "outcome": "blocked",
                        "reason": output_protection.reason,
                        "policy_id": policy_record.get("policy_id"),
                        "version_number": policy_record.get("version_number"),
                    }
                }
                try:
                    store.finish_execution(
                        execution_id=claim.execution_id, tenant_id=principal.tenant_id,
                        principal_id=principal.subject, outcome="succeeded",
                        result=safe_result, error_code=None, request_id=rid,
                    )
                except Exception:
                    logger.exception("blocked output result could not be durably finalized")
                    return JSONResponse(
                        status_code=202,
                        content={
                            "execution_id": claim.execution_id,
                            "status": "unknown",
                            "code": "execution_finalization_pending",
                            "retry_safe": False,
                        },
                    )
                raise HTTPException(
                    status_code=403,
                    detail={"code": "data_protection_blocked", "reason": output_protection.reason},
                )
            if output_protection is not None:
                result = output_protection.value

        try:
            store.finish_execution(
                execution_id=claim.execution_id, tenant_id=principal.tenant_id,
                principal_id=principal.subject, outcome="succeeded",
                result=result, error_code=None, request_id=rid,
            )
        except Exception:
            # External work already returned success, but durable completion failed.
            # Recovery will classify the stale execution as unknown; do not call again.
            logger.exception("successful effect result could not be persisted")
            return JSONResponse(
                status_code=202,
                content={
                    "execution_id": claim.execution_id,
                    "status": "unknown",
                    "code": "execution_finalization_pending",
                    "retry_safe": False,
                },
            )
        return {
            "execution_id": claim.execution_id,
            "status": "succeeded",
            "result": result,
            "idempotent_replay": False,
        }

    @app.get("/v1/executions/{execution_id}")
    def execution_status(
        execution_id: UUID,
        request: Request,
        principal: Principal = Depends(current_principal),
    ) -> dict[str, Any]:
        status_workload_subject = None
        if settings.enforce_ai_application_registry:
            workload_subject = principal.workload_id or principal.subject
            try:
                application = store.fetch_ai_application_for_workload(
                    principal.tenant_id, principal.subject, workload_subject
                )
            except Exception as exc:
                logger.exception("AI workload registry lookup failed during execution status read")
                raise HTTPException(
                    status_code=503,
                    detail={"code": "application_registry_unavailable"},
                ) from exc
            if application is None:
                reason_code = "workload_unregistered"
            else:
                reason_code = {
                    "pending": "workload_pending",
                    "suspended": "workload_suspended",
                    "revoked": "workload_revoked",
                }.get(application.get("status"), None)
                if application.get("status") != "approved" and reason_code is None:
                    reason_code = "workload_not_approved"
            if reason_code is not None:
                record_audit_or_503(
                    event_type="workload_execution_status_denied",
                    tenant_id=principal.tenant_id,
                    principal_id=principal.subject,
                    request_id=request_id(request),
                    action="execution.status.read",
                    resource_id=str(execution_id),
                    reason_code=reason_code,
                    details={"workload_subject": workload_subject},
                )
                raise HTTPException(
                    status_code=403,
                    detail={"code": "workload_not_approved", "reason": reason_code},
                )
            status_workload_subject = workload_subject
        try:
            status = store.get_execution_status(
                execution_id,
                principal.tenant_id,
                principal.subject,
                workload_subject=status_workload_subject,
            )
        except Exception as exc:
            logger.exception("execution status lookup failed")
            raise HTTPException(status_code=503, detail={"code": "execution_store_unavailable"}) from exc
        if status is None:
            raise HTTPException(status_code=404, detail={"code": "execution_not_found"})
        return {"request_id": request_id(request), **status}

    return app
