"""Bounded process-local admission; no identity is trusted before JWT verification."""
from __future__ import annotations

from threading import Lock

from starlette.responses import JSONResponse

from .metrics import observe_admission_rejection


class AdmissionController:
    def __init__(self, *, execution_limit=24, control_limit=8, tenant_limit=8):
        if (any(type(value) is not int or not 1 <= value <= 256
                for value in (execution_limit, control_limit, tenant_limit))
                or tenant_limit > execution_limit):
            raise ValueError("invalid_admission_limits")
        self.limits = {"execution": execution_limit, "control": control_limit,
                       "readiness": 2, "liveness": 2}
        self.tenant_limit = tenant_limit
        self.active = dict.fromkeys(self.limits, 0)
        self.tenants = {}
        self.lock = Lock()

    @staticmethod
    def classify(path):
        if path == "/healthz":
            return "liveness"
        if path in ("/readyz", "/readyz/enforcement"):
            return "readiness"
        if path == "/v1/authorizations" or path == "/v1/executions" or path.startswith("/v1/executions/"):
            return "execution"
        return "control"

    def enter(self, scope):
        lane = self.classify(scope.get("path", ""))
        with self.lock:
            if self.active[lane] >= self.limits[lane]:
                return False
            self.active[lane] += 1
            scope["paca.admission.lane"] = lane
            return True

    def admit_tenant(self, scope, tenant_id):
        # The caller passes only the verified token's tenant. No user header,
        # IP address, or unverified token claim can consume a tenant quota.
        with self.lock:
            lane = scope.get("paca.admission.lane")
            if lane not in ("execution", "control"):
                return False
            key = (lane, tenant_id)
            if "paca.admission.tenant" in scope:
                return scope["paca.admission.tenant"] == key
            if self.tenants.get(key, 0) >= min(self.tenant_limit, self.limits[lane]):
                return False
            self.tenants[key] = self.tenants.get(key, 0) + 1
            scope["paca.admission.tenant"] = key
            return True

    def leave(self, scope):
        with self.lock:
            lane = scope.pop("paca.admission.lane")
            self.active[lane] -= 1
            key = scope.pop("paca.admission.tenant", None)
            if key is not None:
                self.tenants[key] -= 1
                if not self.tenants[key]:
                    del self.tenants[key]


class AdmissionMiddleware:
    def __init__(self, app, controller):
        self.app = app
        self.controller = controller

    async def __call__(self, scope, receive, send):
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return
        if not self.controller.enter(scope):
            observe_admission_rejection(self.controller.classify(scope.get("path", "")), "global")
            await JSONResponse(
                status_code=503, content={"detail": {"code": "gateway_overloaded"}},
                headers={"Retry-After": "1", "Cache-Control": "no-store"},
            )(scope, receive, send)
            return
        try:
            await self.app(scope, receive, send)
        finally:
            self.controller.leave(scope)
