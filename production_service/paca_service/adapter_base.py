from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from .auth import Principal


class AdapterNotFound(LookupError):
    """No explicitly configured enforcement adapter supports this operation."""


class EffectRejected(RuntimeError):
    """The adapter can prove the operation was rejected without a successful effect."""

    def __init__(self, code: str, status_code: int | None = None) -> None:
        super().__init__(code)
        self.code = code
        self.status_code = status_code


class EffectOutcomeUnknown(RuntimeError):
    """The external effect may have happened; automatic retry would be unsafe."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


@dataclass(frozen=True)
class EffectRequest:
    execution_id: str
    principal: Principal
    action: str
    resource_id: str
    arguments: dict[str, Any]
    context: dict[str, Any]


class ExecutionAdapter:
    def supports(
        self, action: str, arguments: dict[str, Any], context: dict[str, Any]
    ) -> bool:
        raise NotImplementedError

    def execute(self, request: EffectRequest) -> dict[str, Any]:
        raise NotImplementedError
