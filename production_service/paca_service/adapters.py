"""Compatibility exports for the production-service effect adapters.

Concrete implementations live in focused modules. Existing imports from
`paca_service.adapters` remain supported.
"""

from .adapter_base import (
    AdapterNotFound,
    EffectOutcomeUnknown,
    EffectRejected,
    EffectRequest,
    ExecutionAdapter,
)
from .adapter_router import AdapterRouter
from .http_api_adapter import HttpAPIAdapter
from .sandboxed_file_adapter import SandboxedFileAdapter
from .tool_registry_adapter import ToolRegistryAdapter

__all__ = [
    "AdapterNotFound",
    "AdapterRouter",
    "EffectOutcomeUnknown",
    "EffectRejected",
    "EffectRequest",
    "ExecutionAdapter",
    "HttpAPIAdapter",
    "SandboxedFileAdapter",
    "ToolRegistryAdapter",
]
