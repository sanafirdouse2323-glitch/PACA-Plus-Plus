from __future__ import annotations

import json
import re
from collections.abc import Callable
from typing import Any

from .adapter_base import EffectOutcomeUnknown, EffectRejected, EffectRequest, ExecutionAdapter


class ToolRegistryAdapter(ExecutionAdapter):
    """Dispatch only explicitly registered in-process tool handlers."""

    def __init__(self) -> None:
        self._handlers: dict[str, Callable[[dict[str, Any], EffectRequest], dict[str, Any]]] = {}

    def register(
        self,
        name: str,
        handler: Callable[[dict[str, Any], EffectRequest], dict[str, Any]],
    ) -> None:
        if not re.fullmatch(r"[A-Za-z][A-Za-z0-9_.:-]{0,127}", name):
            raise ValueError("invalid_tool_name")
        if name in self._handlers:
            raise ValueError("duplicate_tool_registration")
        if not callable(handler):
            raise TypeError("tool_handler_must_be_callable")
        self._handlers[name] = handler

    def supports(
        self, action: str, arguments: dict[str, Any], context: dict[str, Any]
    ) -> bool:
        return (
            action == "tool.invoke"
            and isinstance(arguments.get("name"), str)
            and arguments["name"] in self._handlers
        )

    def execute(self, request: EffectRequest) -> dict[str, Any]:
        name = request.arguments.get("name")
        tool_input = request.arguments.get("input", {})
        handler = self._handlers.get(name) if isinstance(name, str) else None
        if handler is None:
            raise EffectRejected("tool_not_registered")
        if not isinstance(tool_input, dict):
            raise EffectRejected("tool_input_must_be_object")
        result = handler(tool_input, request)
        if not isinstance(result, dict):
            raise EffectOutcomeUnknown("tool_returned_non_object_result")
        try:
            json.dumps(result, allow_nan=False)
        except (TypeError, ValueError) as exc:
            raise EffectOutcomeUnknown("tool_returned_non_json_result") from exc
        return result
