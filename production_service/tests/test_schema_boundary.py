from __future__ import annotations

import paca_service.app as app_module
import paca_service.schemas as schemas


def test_request_schemas_remain_available_from_legacy_app_module():
    """Preserve the existing import surface while separating schema ownership."""
    names = (
        "OperationRequest",
        "ExecuteRequest",
        "AIApplicationRegistrationRequest",
        "AIApplicationReviewRequest",
        "AIApplicationPolicyCreateRequest",
        "TenantDirectoryMemberRequest",
        "TenantDirectoryEnforcementRequest",
        "AIPolicyScopeAssignmentRequest",
        "AIApplicationPolicyVersionCreateRequest",
        "EnterprisePolicyTestCase",
        "EnterprisePolicyTestRequest",
        "EnterprisePolicyReviewRequest",
        "EnterprisePolicyActionRequest",
        "SecurityIncidentCreateRequest",
        "SecurityIncidentUpdateRequest",
        "SecurityIncidentContainRequest",
        "AlertEvaluationRequest",
        "SecurityAlertUpdateRequest",
        "AIRiskFields",
        "AIRiskCreateRequest",
        "AIRiskUpdateRequest",
        "AIRiskMitigationFields",
        "AIRiskMitigationCreateRequest",
        "AIRiskMitigationUpdateRequest",
        "AIRiskMitigationEvidenceCreateRequest",
        "AIRiskMitigationEvidenceArtifactUploadRequest",
        "AIRiskMitigationEvidenceVerifyRequest",
    )
    for name in names:
        assert getattr(app_module, name) is getattr(schemas, name)
