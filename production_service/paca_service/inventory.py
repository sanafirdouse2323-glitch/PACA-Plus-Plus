"""Deployment-owned, tenant-bound component declarations. Never accept these from a request."""
from __future__ import annotations

import base64
import json
import os
from datetime import UTC, datetime
from functools import lru_cache
from typing import Annotated, Literal
from uuid import UUID

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, PrivateAttr, model_validator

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
    daily_execution_limit: int | None = Field(default=None, strict=True, ge=1, le=1000000)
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
    _signed: bool = PrivateAttr(default=False)
    tenant: Handle
    entries: tuple[Declaration, ...] = Field(min_length=1, max_length=100)

    @model_validator(mode="after")
    def unique(self):
        if len({entry.application_id for entry in self.entries}) != len(self.entries):
            raise ValueError("duplicate application")
        return self


class InventoryBundle(BaseModel):
    """One deployment-signed collection of independently tenant-bound inventories."""

    model_config = ConfigDict(extra="forbid", frozen=True)
    inventories: tuple[Inventory, ...] = Field(min_length=2, max_length=16)

    @model_validator(mode="after")
    def unique_tenants(self):
        if len({inventory.tenant for inventory in self.inventories}) != len(self.inventories):
            raise ValueError("duplicate inventory tenant")
        return self


def _unique_fields(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate inventory field")
        result[key] = value
    return result


@lru_cache(maxsize=1)
def configured_inventory() -> Inventory | InventoryBundle | None:
    raw = os.getenv("PACA_COMPONENT_INVENTORY")
    key = os.getenv("PACA_INVENTORY_PUBLIC_KEY_B64")
    signature = os.getenv("PACA_INVENTORY_SIGNATURE_B64")
    if raw is None and key is None and signature is None:
        return None
    try:
        if raw is None:
            raise ValueError("missing inventory")
        if key is not None or signature is not None:
            if not key or not signature:
                raise ValueError("incomplete signature configuration")
            verifier = Ed25519PublicKey.from_public_bytes(base64.b64decode(key, validate=True))
            verifier.verify(
                base64.b64decode(signature, validate=True),
                b"PACA++/inventory/v1\0" + raw.encode("utf-8"),
            )
        # Reject ambiguous JSON before validation, including in nested components.
        if len(raw.encode("utf-8")) > 2_000_000:
            raise ValueError("inventory byte limit")
        document = json.loads(raw, object_pairs_hook=_unique_fields)
        if isinstance(document, dict) and "inventories" in document:
            if key is None:
                raise ValueError("multi-tenant inventory requires a signature")
            bundle = InventoryBundle.model_validate_json(raw)
            for inventory in bundle.inventories:
                inventory._signed = True
            return bundle
        inventory = Inventory.model_validate_json(raw)
        if key is None and any(e.daily_execution_limit is not None for e in inventory.entries):
            raise ValueError("execution limits require signed inventory")
        inventory._signed = key is not None
        return inventory
    except (InvalidSignature, ValueError, RecursionError):
        raise RuntimeError("invalid component inventory") from None


def inventories() -> tuple[Inventory, ...]:
    config = configured_inventory()
    if config is None:
        return ()
    return config.inventories if isinstance(config, InventoryBundle) else (config,)


def inventory_for_tenant(tenant: str) -> Inventory | None:
    return next((item for item in inventories() if item.tenant == tenant), None)


def declaration(tenant, application):
    inventory = inventory_for_tenant(tenant)
    if inventory is None:
        return None
    return next((entry for entry in inventory.entries
                 if str(entry.application_id) == str(application["application_id"])), None)


def restriction(tenant, application, attributes):
    configured = inventories()
    if not configured:
        return None
    inventory = inventory_for_tenant(tenant)
    if inventory is None:
        return "inventory_missing" if any(item._signed for item in configured) else None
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
