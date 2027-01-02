"""Release signed, bounded documents to an in-process retrieval adapter."""
from __future__ import annotations

import hashlib
import json
import os
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from uuid import UUID

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field

from .data_protection import EnterprisePolicyDefinition, inspect_and_transform
from .inventory import (
    Component,
    Declaration,
    Handle,
    Label,
    _unique_fields,
    inventories,
    inventory_for_tenant,
)
from .invoice_binding import INFERENCE_POLICY, invoice_binding, validate_feature_text


class Document(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    tenant: Handle
    application_id: UUID
    ref: Handle
    classification: Label
    expires: AwareDatetime
    text: str = Field(min_length=1, max_length=16384)


def _verified_document(raw: bytes, tenant: str, entry: Declaration, item: Component) -> Document:
    denied = "retrieval_denied"
    if not 0 < len(raw) <= 65536:
        raise PermissionError(denied)
    if hashlib.sha256(raw).hexdigest() != item.sha256:
        raise PermissionError(denied)
    try:
        json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_fields)
        doc = Document.model_validate_json(raw)
    except (ValueError, RecursionError):
        raise PermissionError(denied) from None
    if (
        (doc.tenant, doc.application_id, doc.ref) != (tenant, entry.application_id, item.ref)
        or doc.classification not in entry.classes
        or min(entry.expires, doc.expires) <= datetime.now(UTC)
    ):
        raise PermissionError(denied)
    return doc


def validate_document_root(root: Path, file_root: str | None = None, *,
                           release_deadline: datetime | None = None) -> int:
    """Check every declared dataset before the gateway starts serving requests."""
    declared = inventories()
    if not declared or not all(item._signed for item in declared):
        raise ValueError("signed_inventory_required")
    if (
        not root.is_absolute() or root.resolve(strict=True) != root
        or not root.is_dir() or os.access(root, os.W_OK)
    ):
        raise ValueError("immutable_document_root_required")
    if file_root:
        writable = Path(file_root).resolve()
        if root.is_relative_to(writable) or writable.is_relative_to(root):
            raise ValueError("overlapping_document_root")
    invoice_binding()
    inference = os.getenv("PACA_INVOICE_POLICY_SHA256") == INFERENCE_POLICY
    count = 0
    expected = set()
    for inventory in declared:
        for entry in inventory.entries:
            if release_deadline is not None and entry.expires <= release_deadline:
                raise ValueError("inventory_review_due")
            for item in entry.components:
                if item.kind != "dataset":
                    continue
                path = root / item.sha256
                if path.is_symlink() or not path.is_file() or os.access(path, os.W_OK):
                    raise ValueError("immutable_document_required")
                with path.open("rb") as stream:
                    doc = _verified_document(stream.read(65537), inventory.tenant, entry, item)
                if inference:
                    validate_feature_text(doc.text)
                if release_deadline is not None and doc.expires <= release_deadline:
                    raise ValueError("document_review_due")
                expected.add(item.sha256)
                count += 1
    if not count:
        raise ValueError("empty_document_inventory")
    if (inference or release_deadline is not None) and any(path.name not in expected for path in root.iterdir()):
        raise ValueError("unexpected_bundle_file")
    return count


def release_document(
    raw: bytes, *, tenant: str, application_id: UUID, subject: str, ref: str,
    provider: str, model: str, environment: str, policy: EnterprisePolicyDefinition,
    action: str = "document.read",
    authorize: Callable[[str, UUID, str, str, Label, str], bool],
) -> dict[str, str]:
    """Use server-resolved identity, deployment target, policy and a fresh ACL lookup."""
    denied = "retrieval_denied"
    if not subject.strip() or not isinstance(raw, bytes) or not 0 < len(raw) <= 65536:
        raise PermissionError(denied)
    if action not in ("document.read", "invoice.classify"):
        raise PermissionError(denied)
    inventory = inventory_for_tenant(tenant)
    if inventory is None or not inventory._signed:
        raise PermissionError(denied)
    entry = next((e for e in inventory.entries if e.application_id == application_id), None)
    if entry is None or (entry.provider, entry.model, entry.environment) != (
        provider, model, environment
    ):
        raise PermissionError(denied)
    item = next((c for c in entry.components if c.kind == "dataset" and c.ref == ref), None)
    if item is None:
        raise PermissionError(denied)
    doc = _verified_document(raw, tenant, entry, item)
    if action == "invoice.classify":
        # A trusted publisher cannot turn structured inference into a prompt.
        try:
            validate_feature_text(doc.text)
        except ValueError:
            raise PermissionError(denied) from None
    result = inspect_and_transform(policy, doc.text, channel="input", action=action)
    if result.blocked or not isinstance(result.value, str):
        raise PermissionError(denied)
    if action == "document.read":
        result = inspect_and_transform(policy, result.value, channel="output", action=action)
        if result.blocked or not isinstance(result.value, str):
            raise PermissionError(denied)
    if authorize(tenant, application_id, subject, ref, doc.classification, item.sha256) is not True:
        raise PermissionError(denied)
    # Reject a removed or replaced signed declaration across the ACL call.
    current = inventory_for_tenant(tenant)
    if current is None or not current._signed or current != inventory:
        raise PermissionError(denied)
    if min(entry.expires, doc.expires) <= datetime.now(UTC):
        raise PermissionError(denied)
    return {
        "kind": "untrusted_document", "ref": ref, "source": item.source,
        "version": item.version, "sha256": item.sha256,
        "classification": doc.classification, "text": result.value,
    }
