"""Security incident HTTP routes for the PACA++ production service.

Identity, governance authorization, request correlation and persistence are
injected by the application composition root. The router does not create
privileged clients or database connections.
"""
from __future__ import annotations

import logging
from collections.abc import Callable
from typing import Any, Literal
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, HTTPException, Request

from .auth import Principal
from .schemas import (
    SecurityIncidentContainRequest,
    SecurityIncidentCreateRequest,
    SecurityIncidentUpdateRequest,
)
from .serializers import (\n    _security_incident_history_payload,\n    _security_incident_payload,\n)
from .store import (\n    IncidentContainmentBlocked,\n    IncidentUpdateError,\n    IncidentVersionConflict,\n)

logger = logging.getLogger("paca_service")


def create_security_incident_router(
    *,
    store: Any,
    current_principal: Callable[..., Principal],
    require_governance_role: Callable[..., None],
    request_id: Callable[[Request], str],
) -> APIRouter:
    """Build incident routes using the application's existing trusted dependencies."""
    router = APIRouter()

    @router.post("/v1/incidents", status_code=201)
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
                raise HTTPException(\n                    status_code=422, detail={"code": "directory_member_not_active"}\n                ) from exc
            if getattr(exc, "sqlstate", None) == "23503":
                raise HTTPException(\n                    status_code=404, detail={"code": "incident_reference_not_found"}\n                ) from exc
            if getattr(exc, "sqlstate", None) == "23505":
                raise HTTPException(\n                    status_code=409, detail={"code": "incident_already_exists"}\n                ) from exc
            logger.exception("security incident registration failed")
            raise HTTPException(\n                status_code=503, detail={"code": "incident_store_unavailable"}\n            ) from exc
        return _security_incident_payload(row)

    @router.get("/v1/incidents")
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
            raise HTTPException(\n                status_code=503, detail={"code": "incident_store_unavailable"}\n            ) from exc
        return {"items": [_security_incident_payload(row) for row in rows], "limit": limit}

    @router.get("/v1/incidents/{incident_id}/history")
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
            raise HTTPException(\n                status_code=503, detail={"code": "incident_store_unavailable"}\n            ) from exc
        return {"items": [_security_incident_history_payload(row) for row in rows], "limit": limit}

    @router.get("/v1/incidents/{incident_id}")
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
            raise HTTPException(\n                status_code=503, detail={"code": "incident_store_unavailable"}\n            ) from exc
        if row is None:
            raise HTTPException(status_code=404, detail={"code": "incident_not_found"})
        return _security_incident_payload(row)

    @router.patch("/v1/incidents/{incident_id}")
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
            raise HTTPException(\n                status_code=409, detail={"code": "incident_version_conflict"}\n            ) from exc
        except IncidentUpdateError as exc:
            raise HTTPException(\n                status_code=422, detail={"code": "invalid_incident_update"}\n            ) from exc
        except HTTPException:
            raise
        except Exception as exc:
            if getattr(exc, "sqlstate", None) == "23514":
                raise HTTPException(\n                    status_code=422, detail={"code": "directory_member_not_active"}\n                ) from exc
            logger.exception("security incident update failed")
            raise HTTPException(\n                status_code=503, detail={"code": "incident_store_unavailable"}\n            ) from exc
        if row is None:
            raise HTTPException(status_code=404, detail={"code": "incident_not_found"})
        return _security_incident_payload(row)

    @router.post("/v1/incidents/{incident_id}/contain")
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
            raise HTTPException(\n                status_code=409, detail={"code": "incident_version_conflict"}\n            ) from exc
        except IncidentUpdateError as exc:
            raise HTTPException(\n                status_code=409, detail={"code": "incident_not_eligible_for_containment"}\n            ) from exc
        except Exception as exc:
            logger.exception("security incident containment failed")
            raise HTTPException(\n                status_code=503, detail={"code": "incident_containment_unavailable"}\n            ) from exc
        if row is None:
            raise HTTPException(status_code=404, detail={"code": "incident_not_found"})
        return _security_incident_payload(row)

    return router
