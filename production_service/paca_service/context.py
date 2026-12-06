from __future__ import annotations

from typing import Any, Protocol

from .auth import Principal


class ResourceNotFound(LookupError):
    """The resource is not visible in the caller's verified tenant."""


class WorkloadNotApproved(PermissionError):
    """The authenticated workload is not currently approved for protected actions."""

    def __init__(self, reason_code: str) -> None:
        self.reason_code = reason_code
        super().__init__(reason_code)


class ResourceStore(Protocol):
    def fetch_resource(self, tenant_id: str, principal_id: str, resource_id: str) -> dict[str, Any] | None: ...
    def fetch_ai_application_for_workload(
        self, tenant_id: str, principal_id: str, workload_subject: str
    ) -> dict[str, Any] | None: ...
    def fetch_ai_application_policy(
        self, tenant_id: str, principal_id: str, application_id: str
    ) -> dict[str, Any] | None: ...


class AuthorizationContextProvider:
    """Construct OPA input using identity and resource facts from trusted sources."""

    def __init__(
        self, store: ResourceStore, *, enforce_ai_application_registry: bool = False,
        enforce_application_policies: bool = False,
    ) -> None:
        if enforce_application_policies and not enforce_ai_application_registry:
            raise ValueError("application policy enforcement requires the AI application registry")
        self.store = store
        self.enforce_ai_application_registry = enforce_ai_application_registry
        self.enforce_application_policies = enforce_application_policies

    def build(
        self,
        principal: Principal,
        action: str,
        resource_id: str,
        arguments: dict[str, Any],
    ) -> dict[str, Any]:
        workload_context = None
        if self.enforce_ai_application_registry:
            # workload_id is accepted only from the verified OIDC access token.
            # Older deployments without that claim bind the workload to sub.
            workload_subject = principal.workload_id or principal.subject
            application = self.store.fetch_ai_application_for_workload(
                principal.tenant_id, principal.subject, workload_subject
            )
            if application is None:
                raise WorkloadNotApproved("workload_unregistered")
            status = application.get("status")
            if status != "approved":
                reason = {
                    "pending": "workload_pending",
                    "suspended": "workload_suspended",
                    "revoked": "workload_revoked",
                }.get(status, "workload_not_approved")
                raise WorkloadNotApproved(reason)
            workload_context = {
                "application_id": str(application["application_id"]),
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
            if self.enforce_application_policies:
                policy = self.store.fetch_ai_application_policy(
                    principal.tenant_id, principal.subject, str(application["application_id"])
                )
                if policy is None:
                    raise WorkloadNotApproved("workload_policy_unassigned")
                if policy.get("status") != "approved":
                    raise WorkloadNotApproved("workload_policy_not_approved")
                rules = policy.get("rules")
                rules_sha256 = policy.get("rules_sha256")
                if (
                    not isinstance(rules, dict)
                    or not isinstance(rules_sha256, str)
                    or len(rules_sha256) != 64
                    or any(ch not in "0123456789abcdef" for ch in rules_sha256)
                ):
                    raise WorkloadNotApproved("workload_policy_invalid")
                workload_context["policy_enforced"] = True
                workload_context["application_policy"] = {
                    "policy_id": str(policy["policy_id"]),
                    "version": int(policy["policy_version"]),
                    "assignment_version": int(policy["assignment_version"]),
                    "rules_sha256": rules_sha256,
                    "rules": rules,
                }
        # Do not disclose whether a protected resource exists to an unregistered
        # or non-approved workload. Establish workload eligibility first.
        row = self.store.fetch_resource(principal.tenant_id, principal.subject, resource_id)
        if row is None:
            raise ResourceNotFound("resource_not_found")
        attributes = row.get("attributes") or {}
        if not isinstance(attributes, dict):
            raise TypeError("resource_attributes_invalid")
        return {
            "principal": {
                "id": principal.subject,
                "tenant_id": principal.tenant_id,
                "roles": list(principal.roles),
                "scopes": list(principal.scopes),
                "tools": list(principal.tools),
            },
            "action": action,
            "resource": {
                "id": row["resource_id"],
                "tenant_id": row["tenant_id"],
                "owner_id": row["owner_id"],
                "kind": row["kind"],
                "status": row["status"],
                "attributes": attributes,
            },
            **({"workload": workload_context} if workload_context is not None else {}),
            "arguments": arguments,
        }
