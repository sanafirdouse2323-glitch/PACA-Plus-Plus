"""Tenant-directory API routes for the PACA++ production service.

The router owns HTTP request/response behavior for the tenant directory only.
Identity verification, governance authorization, request correlation and
persistence are injected by the application composition root.
"""

from __future__ import annotations

import logging
from collections.abc import Callable
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.encoders import jsonable_encoder

from .auth import Principal
from .schemas import TenantDirectoryEnforcementRequest, TenantDirectoryMemberRequest

logger = logging.getLogger("paca_service")


def create_tenant_directory_router(
    *,
    store: Any,
    current_principal: Callable[..., Principal],
    require_governance_role: Callable[..., None],
    request_id: Callable[[Request], str],
) -> APIRouter:
    """Build tenant-directory routes using the app's existing trusted dependencies."""
    router = APIRouter()
    # Keep service construction in bootstrap.py; this router only adapts HTTP to injected ports.

    @router.get("/v1/directory")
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

    @router.put("/v1/directory/members/{subject}")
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

    @router.put("/v1/directory/enforcement")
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


    return router
