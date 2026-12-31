"""Pydantic request schemas for the PACA++ production API.

This module owns request validation only. It does not construct application
services, database clients, policy clients, or execution adapters.
"""

from __future__ import annotations

import base64
import binascii
import re
from datetime import datetime
from typing import Any, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from .data_protection import PolicyDefinitionError, policy_definition_document
from .evidence_vault import MAX_EVIDENCE_BYTES
from .security import InvalidCanonicalValue, canonical_digest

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
    # A replay-only request can disclose an existing execution, never create one.
    replay_execution_id: UUID | None = None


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


__all__ = [
    "AIApplicationPolicyCreateRequest",
    "AIApplicationPolicyVersionCreateRequest",
    "AIApplicationRegistrationRequest",
    "AIApplicationReviewRequest",
    "AIPolicyScopeAssignmentRequest",
    "AIRiskCreateRequest",
    "AIRiskFields",
    "AIRiskMitigationCreateRequest",
    "AIRiskMitigationEvidenceArtifactUploadRequest",
    "AIRiskMitigationEvidenceCreateRequest",
    "AIRiskMitigationEvidenceVerifyRequest",
    "AIRiskMitigationFields",
    "AIRiskMitigationUpdateRequest",
    "AIRiskUpdateRequest",
    "AlertEvaluationRequest",
    "EnterprisePolicyActionRequest",
    "EnterprisePolicyReviewRequest",
    "EnterprisePolicyTestCase",
    "EnterprisePolicyTestRequest",
    "ExecuteRequest",
    "OperationRequest",
    "SecurityAlertUpdateRequest",
    "SecurityIncidentContainRequest",
    "SecurityIncidentCreateRequest",
    "SecurityIncidentUpdateRequest",
    "TenantDirectoryEnforcementRequest",
    "TenantDirectoryMemberRequest",
]
