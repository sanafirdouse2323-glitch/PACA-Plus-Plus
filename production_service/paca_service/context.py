from __future__ import annotations

from typing import Any, Protocol

from .auth import Principal
from .inventory import restriction
from .invoice_binding import INFERENCE_POLICY, invoice_binding, matches_invoice_policy
from .security import tool_resource_matches


class ResourceNotFound(LookupError):
    """The resource is not visible in the caller's verified tenant."""


class WorkloadNotApproved(PermissionError):
    """The authenticated workload is not currently approved for protected actions."""

    def __init__(self, reason_code: str) -> None:
        self.reason_code = reason_code
        super().__init__(reason_code)


class PolicyNotAssigned(PermissionError):
    """The approved workload has no active enterprise policy assignment."""

    def __init__(self, reason_code: str = "enterprise_policy_not_assigned") -> None:
        self.reason_code = reason_code
        super().__init__(reason_code)


class ResourceStore(Protocol):
    def fetch_resource(self, tenant_id: str, principal_id: str, resource_id: str) -> dict[str, Any] | None: ...
    def fetch_ai_application_for_workload(
        self, tenant_id: str, principal_id: str, workload_subject: str
    ) -> dict[str, Any] | None: ...
    def fetch_active_ai_application_policy(
        self, tenant_id: str, principal_id: str, application_id: str
    ) -> dict[str, Any] | None: ...


class AuthorizationContextProvider:
    """Construct OPA input using identity and resource facts from trusted sources."""

    def __init__(
        self,
        store: ResourceStore,
        *,
        enforce_ai_application_registry: bool = False,
        enforce_enterprise_policy: bool = False,
    ) -> None:
        if enforce_enterprise_policy and not enforce_ai_application_registry:
            raise ValueError("enterprise policy enforcement requires AI application registry enforcement")
        self.store = store
        self.enforce_ai_application_registry = enforce_ai_application_registry
        self.enforce_enterprise_policy = enforce_enterprise_policy

    def build(
        self,
        principal: Principal,
        action: str,
        resource_id: str,
        arguments: dict[str, Any],
    ) -> dict[str, Any]:
        workload_context = None
        enterprise_policy = None
        bundled = False
        row = None
        if self.enforce_ai_application_registry:
            # workload_id is accepted only from the verified OIDC access token.
            # Older deployments without that claim bind the workload to sub.
            workload_subject = principal.workload_id or principal.subject
            fetch_bundle = getattr(self.store, "fetch_authorization_context", None)
            if callable(fetch_bundle):
                application, enterprise_policy, row = fetch_bundle(
                    principal.tenant_id, principal.subject, workload_subject, resource_id,
                    require_policy=self.enforce_enterprise_policy,
                )
                bundled = True
            else:
                application = self.store.fetch_ai_application_for_workload(
                    principal.tenant_id, principal.subject, workload_subject
                )
            if application is None or (
                application.get("tenant_id") != principal.tenant_id
                or application.get("workload_subject") != workload_subject
            ):
                raise WorkloadNotApproved("workload_unregistered")
            # An Auth0 machine tuple was independently pinned by the JWT
            # verifier. Registry changes must not silently move that identity
            # to a different department while its old token remains valid.
            if principal.subject.endswith("@clients") and (
                not principal.department_id
                or application.get("department_id") != principal.department_id
            ):
                raise WorkloadNotApproved("workload_department_binding_mismatch")
            status = application.get("status")
            if status != "approved":
                reason = {
                    "pending": "workload_pending",
                    "suspended": "workload_suspended",
                    "revoked": "workload_revoked",
                }.get(status, "workload_not_approved")
                raise WorkloadNotApproved(reason)
            application_id = str(application["application_id"])
            workload_context = {
                "application_id": application_id,
                "subject": workload_subject,
                "name": application["name"],
                "owner_subject": application["owner_subject"],
                "department_id": application.get("department_id"),
                "provider": application["provider"],
                "model": application["model"],
                "purpose": application["purpose"],
                "environment": application["environment"],
                "data_scopes": application["data_scopes"],
                "status": "approved",
            }
            fetch_policy = getattr(self.store, "fetch_active_ai_application_policy", None)
            if not bundled:
                if fetch_policy is None:
                    if self.enforce_enterprise_policy:
                        raise PolicyNotAssigned("enterprise_policy_store_unavailable")
                else:
                    enterprise_policy = fetch_policy(
                        principal.tenant_id, principal.subject, application_id
                    )
            if self.enforce_enterprise_policy and enterprise_policy is None:
                raise PolicyNotAssigned()
            if not matches_invoice_policy(principal.tenant_id, application_id, enterprise_policy):
                raise PolicyNotAssigned("invoice_policy_mismatch")
        if action == "invoice.classify" and (
            not self.enforce_ai_application_registry or not self.enforce_enterprise_policy
            or invoice_binding() is None or not enterprise_policy
            or enterprise_policy.get("definition_digest") != INFERENCE_POLICY
        ):
            raise PolicyNotAssigned("invoice_policy_mismatch")
        # Do not disclose whether a protected resource exists to an unregistered
        # or non-approved workload. Establish workload eligibility first.
        if not bundled:
            row = self.store.fetch_resource(principal.tenant_id, principal.subject, resource_id)
        if row is None or (
            row.get("tenant_id") != principal.tenant_id or row.get("resource_id") != resource_id
        ):
            raise ResourceNotFound("resource_not_found")
        attributes = row.get("attributes") or {}
        if not isinstance(attributes, dict):
            raise TypeError("resource_attributes_invalid")
        if self.enforce_ai_application_registry:
            denied = restriction(principal.tenant_id, application, attributes)
            if denied:
                raise WorkloadNotApproved(denied)
        resource = {
            "id": row["resource_id"],
            "tenant_id": row["tenant_id"],
            "owner_id": row["owner_id"],
            "kind": row["kind"],
            "status": row["status"],
            "attributes": attributes,
        }
        # Tool permissions alone do not authorize substituting a different
        # resource record with weaker department or data-scope restrictions.
        if action == "tool.invoke" and not (
            resource["id"] == resource_id
            and resource["tenant_id"] == principal.tenant_id
            and tool_resource_matches(resource, arguments)
        ):
            raise ResourceNotFound("resource_not_found")
        return {
            "principal": {
                "id": principal.subject,
                "tenant_id": principal.tenant_id,
                "roles": list(principal.roles),
                "scopes": list(principal.scopes),
                "tools": list(principal.tools),
                **({"client_id": principal.client_id} if principal.client_id is not None else {}),
                **({"confirmation_jkt": principal.confirmation_jkt} if principal.confirmation_jkt is not None else {}),
                **({"workload_id": principal.workload_id} if principal.workload_id is not None else {}),
                **({"department_id": principal.department_id} if principal.department_id is not None else {}),
            },
            "action": action,
            "resource": resource,
            **({"workload": workload_context} if workload_context is not None else {}),
            **({"enterprise_policy": enterprise_policy} if enterprise_policy is not None else {}),
            "arguments": arguments,
        }
