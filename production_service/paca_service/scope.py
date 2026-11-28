from __future__ import annotations

from typing import Any

from .adapters import AdapterNotFound, AdapterRouter
from .auth import Principal
from .context import AuthorizationContextProvider, ResourceNotFound


class ProtectedScopeViolation(RuntimeError):
    """The operation does not map to exactly one configured effect adapter."""


class AdapterBoundContextProvider:
    """Resolve trusted context only for operations with one configured adapter.

    This is an application-level scope gate for the production bootstrap path. It
    prevents the API from issuing permits for unsupported or ambiguously mapped
    operations. It does not sandbox agent processes or replace the downstream
    resource's own authorization.
    """

    def __init__(self, store: Any, adapter_router: AdapterRouter) -> None:
        self._context = AuthorizationContextProvider(store)
        self._adapter_router = adapter_router

    def build(
        self,
        principal: Principal,
        action: str,
        resource_id: str,
        arguments: dict[str, Any],
    ) -> dict[str, Any]:
        context = self._context.build(principal, action, resource_id, arguments)
        try:
            self._adapter_router.choose(action, arguments, context)
        except (AdapterNotFound, RuntimeError) as exc:
            raise ProtectedScopeViolation(
                "operation is outside the configured protected scope"
            ) from exc
        return context


__all__ = ["AdapterBoundContextProvider", "ProtectedScopeViolation"]
