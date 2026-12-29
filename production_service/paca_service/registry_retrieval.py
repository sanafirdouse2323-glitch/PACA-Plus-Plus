"""Signed document adapter for the existing execution gateway."""
from __future__ import annotations

import re
from pathlib import Path
from typing import Any
from uuid import UUID

from .adapter_base import EffectRejected, EffectRequest, ExecutionAdapter
from .context import AuthorizationContextProvider, ResourceStore
from .data_protection import policy_definition_digest, validate_policy_definition
from .inventory import configured_inventory
from .invoice_binding import classify_invoice
from .retrieval import release_document


class RegistryRetrievalAdapter(ExecutionAdapter):
    def __init__(self, root: Path, store: ResourceStore, opa: Any) -> None:
        inventory = configured_inventory()
        if not root.is_absolute() or root.is_symlink() or not root.is_dir():
            raise ValueError("invalid_document_root")
        if inventory is None or not inventory._signed:
            raise ValueError("signed_inventory_required")
        self.root = root
        self.context = AuthorizationContextProvider(
            store, enforce_ai_application_registry=True, enforce_enterprise_policy=True,
        )
        self.opa = opa

    def supports(self, action: str, arguments: dict, context: dict) -> bool:
        return action in ("document.read", "invoice.classify") and not arguments

    def execute(self, request: EffectRequest) -> dict[str, Any]:
        try:
            return self._read(request)
        except (OSError, LookupError, ValueError, TypeError):
            # No external effect and no raw document or validation errors in logs.
            raise EffectRejected("retrieval_denied", 403) from None

    def _read(self, request: EffectRequest) -> dict[str, Any]:
        if not self.supports(request.action, request.arguments, request.context):
            raise PermissionError
        principal = request.principal
        original = request.context
        workload = original["workload"]
        policy = original["enterprise_policy"]
        digest = original["resource"]["attributes"]["document_sha256"]
        if not re.fullmatch("[0-9a-f]{64}", digest):
            raise PermissionError
        if policy_definition_digest(policy["definition"]) != policy["definition_digest"]:
            raise PermissionError
        path = self.root / digest
        if path.is_symlink() or not path.is_file():
            raise PermissionError
        with path.open("rb") as stream:
            raw = stream.read(65537)

        def authorize(tenant, app_id, subject, ref, label, sha):
            current = self.context.build(principal, request.action, request.resource_id, {})
            resource = current["resource"]
            attributes = resource["attributes"]
            if (
                any(current[k] != original[k] for k in ("resource", "workload", "enterprise_policy"))
                or resource["tenant_id"] != tenant or resource["id"] != ref
                or str(app_id) != str(current["workload"]["application_id"])
                or subject != principal.subject or attributes["classification"] != label
                or attributes["document_sha256"] != sha
            ):
                return False
            return self.opa.evaluate(current).allowed is True

        def verified_read():
            return release_document(
                raw, action=request.action, tenant=principal.tenant_id,
                application_id=UUID(str(workload["application_id"])),
                subject=principal.subject, ref=request.resource_id, provider=workload["provider"],
                model=workload["model"], environment=workload["environment"],
                policy=validate_policy_definition(policy["definition"]), authorize=authorize,
            )

        document = verified_read()
        if request.action == "invoice.classify":
            result = classify_invoice(principal.tenant_id, workload["application_id"], policy, document)
            # Re-evaluate expiry, the signed bytes, current resource ACL, workload
            # and OPA before releasing even a label. Never score a second time.
            if verified_read() != document:
                raise PermissionError
            return result
        return document
