"""Deployment-owned, tenant-bound component declarations. Never accept these from a request."""
from __future__ import annotations

import json
import os
from datetime import UTC, datetime
from functools import lru_cache
from typing import Annotated, Literal
from uuid import UUID

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, model_validator

Handle = Annotated[str, Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9._-]{0,95}$")]
Label = Literal["public", "internal", "confidential", "restricted", "regulated"]


class Component(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    ref: Handle
    kind: Literal["model", "dataset", "retrieval", "connector", "prompt", "tool", "framework"]
    source: Handle
    version: Handle
    sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    depends_on: tuple[Handle, ...] = Field(default=(), max_length=32)


class Declaration(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    application_id: UUID
    provider: Handle
    model: Handle
    environment: Handle
    classes: tuple[Label, ...] = Field(max_length=5)
    expires: AwareDatetime
    components: tuple[Component, ...] = Field(max_length=64)

    @model_validator(mode="after")
    def validate_graph(self):
        if len(set(self.classes)) != len(self.classes):
            raise ValueError("duplicate classification")
        seen = set()
        for node in self.components:
            if len(set(node.depends_on)) != len(node.depends_on):
                raise ValueError("duplicate dependency")
            if node.ref in seen or not set(node.depends_on) <= seen:
                raise ValueError("components must be unique and dependencies must precede consumers")
            seen.add(node.ref)
        if self.classes and not any(
            node.kind == "model" and node.ref == self.model for node in self.components
        ):
            raise ValueError("a processing rule requires a declared model")
        return self


class Inventory(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    tenant: Handle
    entries: tuple[Declaration, ...] = Field(min_length=1, max_length=100)

    @model_validator(mode="after")
    def unique(self):
        if len({entry.application_id for entry in self.entries}) != len(self.entries):
            raise ValueError("duplicate application")
        return self


def _unique_fields(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate inventory field")
        result[key] = value
    return result


@lru_cache(maxsize=1)
def configured_inventory() -> Inventory | None:
    raw = os.getenv("PACA_COMPONENT_INVENTORY")
    if raw is None:
        return None
    try:
        # Reject ambiguous JSON before validation, including in nested components.
        json.loads(raw, object_pairs_hook=_unique_fields)
        return Inventory.model_validate_json(raw)
    except (ValueError, RecursionError):
        raise RuntimeError("invalid component inventory") from None


def declaration(tenant, application):
    inventory = configured_inventory()
    if inventory is None or inventory.tenant != tenant:
        return None
    return next((entry for entry in inventory.entries
                 if str(entry.application_id) == str(application["application_id"])), None)


def restriction(tenant, application, attributes):
    inventory = configured_inventory()
    if inventory is None or inventory.tenant != tenant:
        return None
    entry = declaration(tenant, application)
    if entry is None:
        return "inventory_missing"
    if entry.expires <= datetime.now(UTC):
        return "inventory_review_expired"
    if any(application.get(k) != getattr(entry, k) for k in ("provider", "model", "environment")):
        return "provider_binding_mismatch"
    if attributes.get("classification") not in entry.classes:
        return "resource_classification_denied"
    return None
