from __future__ import annotations

import hashlib
import json
from typing import Any


class InvalidCanonicalValue(ValueError):
    """Raised when a value cannot be represented as finite canonical JSON."""


def canonical_json(value: Any) -> str:
    try:
        return json.dumps(
            value,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        )
    except (TypeError, ValueError, UnicodeError) as exc:
        raise InvalidCanonicalValue("value_must_be_finite_json") from exc


def canonical_digest(value: Any) -> str:
    return hashlib.sha256(canonical_json(value).encode("utf-8")).hexdigest()



def tool_resource_matches(resource: Any, arguments: Any) -> bool:
    """Return whether the trusted resource explicitly names the proposed tool."""
    if not isinstance(resource, dict) or not isinstance(arguments, dict):
        return False
    attributes = resource.get("attributes")
    name = arguments.get("name")
    return (
        resource.get("kind") == "tool"
        and resource.get("status") == "active"
        and isinstance(attributes, dict)
        and isinstance(name, str)
        and bool(name)
        and attributes.get("tool_name") == name
    )
