from __future__ import annotations

import ast
from pathlib import Path

import paca_service.app as app_module
from paca_service import schemas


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
    assert app_module._ACTION_RE is schemas._ACTION_RE
    assert app_module._IDEMPOTENCY_RE is schemas._IDEMPOTENCY_RE


def test_request_schema_module_does_not_import_runtime_orchestration():
    """Keep request validation independent of application and enforcement clients."""
    source = Path(schemas.__file__).read_text(encoding="utf-8")
    tree = ast.parse(source)
    imported_modules = set()

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported_modules.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            prefix = "." * node.level
            imported_modules.add(prefix + (node.module or ""))

    forbidden = {
        ".app",
        ".auth",
        ".opa",
        ".store",
        ".adapters",
        "fastapi",
        "httpx",
        "psycopg",
        "psycopg_pool",
    }
    assert not (imported_modules & forbidden)
