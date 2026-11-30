from __future__ import annotations

from typing import Any

from .adapter_base import AdapterNotFound, ExecutionAdapter


class AdapterRouter:
    def __init__(self, adapters: list[ExecutionAdapter]) -> None:
        self.adapters = adapters

    def choose(
        self, action: str, arguments: dict[str, Any], context: dict[str, Any]
    ) -> ExecutionAdapter:
        supported = [
            adapter for adapter in self.adapters if adapter.supports(action, arguments, context)
        ]
        if not supported:
            raise AdapterNotFound("no_adapter_for_operation")
        if len(supported) > 1:
            raise RuntimeError("ambiguous_enforcement_adapter_configuration")
        return supported[0]

    def close(self) -> None:
        for adapter in self.adapters:
            close = getattr(adapter, "close", None)
            if callable(close):
                close()
