from __future__ import annotations

import json
import re
import time
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID, uuid4

import psycopg
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb
from psycopg_pool import ConnectionPool

from .security import canonical_digest
from .tenant_context import TenantContextError, sign_tenant_context

_IDEMPOTENCY_KEY = re.compile(r"^[A-Za-z0-9._~-]{1,128}$")


class StoreError(RuntimeError):
    """Database operation failed; callers must fail closed."""


class ApplicationTransitionError(ValueError):
    """The requested AI application lifecycle transition is not permitted."""

    def __init__(self, reason_code: str) -> None:
        self.reason_code = reason_code
        super().__init__(reason_code)


class RiskVersionConflict(ValueError):
    """The supplied risk version is stale; callers must reload before updating."""


class EnterprisePolicyTransitionError(ValueError):
    """The requested enterprise policy lifecycle transition is invalid."""

    def __init__(self, reason_code: str = "invalid_policy_transition") -> None:
        self.reason_code = reason_code
        super().__init__(reason_code)


class AlertVersionConflict(ValueError):
    """The supplied alert version is stale; callers must reload before updating."""


class IncidentVersionConflict(ValueError):
    """The supplied incident version is stale; callers must reload before updating."""


class IncidentUpdateError(ValueError):
    """An incident update violated the persisted lifecycle or validation rules."""


class IncidentContainmentBlocked(RuntimeError):
    """Application containment was blocked by an active protected execution."""


class AlertUpdateError(ValueError):
    """An alert update violated the persisted lifecycle or validation rules."""


class RiskUpdateError(ValueError):
    """A risk update violated the persisted lifecycle or validation rules."""


class WorkloadApprovalError(PermissionError):
    """A workload is not currently approved to receive a new execution permit."""

    def __init__(self, reason_code: str) -> None:
        self.reason_code = reason_code
        super().__init__(reason_code)


@dataclass(frozen=True)
class PermitRecord:
    permit_id: str
    tenant_id: str
    principal_id: str
    action: str
    resource_id: str
    arguments_digest: str
    context_digest: str
    policy_revision: str
    decision_id: str | None
    status: str
    expires_at: datetime


@dataclass(frozen=True)
class ClaimResult:
    disposition: str
    execution_id: str | None = None
    status: str | None = None
    result: dict[str, Any] | None = None
    reason: str | None = None


class PostgresStore:
    """PostgreSQL-backed permits, idempotency, execution state, resources and audit."""

    def __init__(
        self,
        database_url: str,
        tenant_context_hmac_key: bytes,
        tenant_context_key_id: str = "v1",
        pool: ConnectionPool | None = None,
    ) -> None:
        if (
            not isinstance(tenant_context_hmac_key, bytes)
            or len(tenant_context_hmac_key) != 32
        ):
            raise StoreError("a 32-byte tenant-context HMAC key is required")
        if not isinstance(tenant_context_key_id, str) or not tenant_context_key_id:
            raise StoreError("a tenant-context key ID is required")
        self.tenant_context_hmac_key = tenant_context_hmac_key
        self.tenant_context_key_id = tenant_context_key_id
        self.pool = pool or ConnectionPool(
            conninfo=database_url,
            min_size=1,
            max_size=12,
            timeout=5,
            kwargs={"row_factory": dict_row},
            open=False,
        )
        self._owns_pool = pool is None

    def open(self) -> None:
        self.pool.open(wait=True)

    def close(self) -> None:
        if self._owns_pool:
            self.pool.close()

    def ping(self) -> None:
        with self.pool.connection() as conn, conn.transaction():
            conn.execute("SELECT 1").fetchone()
            self._set_tenant_context(conn, "__paca_readiness__", "__paca_readiness__")
            row = conn.execute(
                "SELECT public.paca_current_tenant_id() AS tenant_id"
            ).fetchone()
            if not row or row["tenant_id"] != "__paca_readiness__":
                raise StoreError("signed tenant-context verification is unavailable")

    def _set_tenant_context(self, conn: Any, tenant_id: str, principal_id: str) -> None:
        """Install a short-lived context signed for this PostgreSQL transaction."""
        try:
            identity = conn.execute(
                "SELECT pg_backend_pid() AS backend_pid, pg_current_xact_id()::text AS transaction_id"
            ).fetchone()
            issued_at = int(time.time())
            expires_at = issued_at + 30
            signature = sign_tenant_context(
                self.tenant_context_hmac_key,
                tenant_id,
                principal_id,
                int(identity["backend_pid"]),
                str(identity["transaction_id"]),
                issued_at,
                expires_at,
                self.tenant_context_key_id,
            )
            conn.execute(
                """
                SELECT public.paca_set_tenant_context(
                    %s, %s, %s, %s, %s, %s, %s, %s
                )
                """,
                (
                    tenant_id, principal_id, identity["backend_pid"],
                    identity["transaction_id"], issued_at, expires_at,
                    self.tenant_context_key_id, signature,
                ),
            )
        except TenantContextError as exc:
            raise StoreError("could not sign tenant database context") from exc


    def fetch_resource(
        self, tenant_id: str, principal_id: str, resource_id: str
    ) -> dict[str, Any] | None:
        with self.pool.connection() as conn, conn.transaction():
            self._set_tenant_context(conn, tenant_id, principal_id)
            row = conn.execute(
                """
                SELECT tenant_id, resource_id, owner_id, kind, status, attributes
                FROM protected_resources
                WHERE tenant_id = %s AND resource_id = %s
                """,
                (tenant_id, resource_id),
            ).fetchone()
        return dict(row) if row else None

    def fetch_ai_application_for_workload(
        self, tenant_id: str, principal_id: str, workload_subject: str
    ) -> dict[str, Any] | None:
        """Resolve a token-bound workload within the caller's signed tenant context."""
        with self.pool.connection() as conn, conn.transaction():
            self._set_tenant_context(conn, tenant_id, principal_id)
            row = conn.execute(
                """
                SELECT application_id, tenant_id, workload_subject, name, owner_subject,
                       department_id, provider, model, purpose, environment, data_scopes,
                       status, conditions, created_by, created_at, updated_at
                FROM public.ai_applications
                WHERE tenant_id = %s AND workload_subject = %s
                """,
                (tenant_id, workload_subject),
            ).fetchone()
        return dict(row) if row else None

    def create_ai_application(
        self,
        *,
        tenant_id: str,
        actor_subject: str,
        request_id: str | None,
        workload_subject: str,
        name: str,
        owner_subject: str,
        department_id: str | None,
        provider: str,
        model: str,
        purpose: str,
        environment: str,
        data_scopes: list[str],
    ) -> dict[str, Any]:
        """Register a workload as pending and audit the insertion atomically."""
        application_id = uuid4()
        with self.pool.connection() as conn, conn.transaction():
            self._set_tenant_context(conn, tenant_id, actor_subject)
            row = conn.execute(
                """
                SELECT *
                FROM public.paca_register_ai_application(
                    %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s
                )
                """,
                (
                    tenant_id, actor_subject, application_id, workload_subject, name,
                    owner_subject, department_id, provider, model, purpose, environment,
                    Jsonb(data_scopes),
                ),
            ).fetchone()
            if row is None:
                raise StoreError("AI application registration returned no row")
            self._audit(
                conn,
                request_id=request_id,
                tenant_id=tenant_id,
                principal_id=actor_subject,
                event_type="ai_application_registered",
                reason_code="initial_status_pending",
                details={
                    "application_id": str(application_id),
                    "workload_subject": workload_subject,
                    "owner_subject": owner_subject,
                },
            )
        return dict(row)

    def get_ai_application(
        self, tenant_id: str, principal_id: str, application_id: UUID | str
    ) -> dict[str, Any] | None:
        with self.pool.connection() as conn, conn.transaction():
            self._set_tenant_context(conn, tenant_id, principal_id)
            row = conn.execute(
                """
                SELECT application_id, tenant_id, workload_subject, name, owner_subject,
                       department_id, provider, model, purpose, environment, data_scopes,
                       status, conditions, created_by, created_at, updated_at
                FROM public.ai_applications
                WHERE tenant_id = %s AND application_id = %s
                """,
                (tenant_id, UUID(str(application_id))),
            ).fetchone()
        return dict(row) if row else None

    def list_ai_applications(
        self, tenant_id: str, principal_id: str, *, limit: int = 100
    ) -> list[dict[str, Any]]:
        if not isinstance(limit, int) or isinstance(limit, bool) or not 1 <= limit <= 250:
            raise ValueError("application list limit must be between 1 and 250")
        with self.pool.connection() as conn, conn.transaction():
            self._set_tenant_context(conn, tenant_id, principal_id)
            rows = conn.execute(
                """
                SELECT application_id, tenant_id, workload_subject, name, owner_subject,
                       department_id, provider, model, purpose, environment, data_scopes,
                       status, conditions, created_by, created_at, updated_at
                FROM public.ai_applications
                WHERE tenant_id = %s
                ORDER BY created_at DESC, application_id
                LIMIT %s
                """,
                (tenant_id, limit),
            ).fetchall()
        return [dict(row) for row in rows]

    def list_ai_application_reviews(
        self,
        tenant_id: str,
        principal_id: str,
        application_id: UUID | str,
        *,
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        if not isinstance(limit, int) or isinstance(limit, bool) or not 1 <= limit <= 250:
            raise ValueError("application review limit must be between 1 and 250")
        with self.pool.connection() as conn, conn.transaction():
            self._set_tenant_context(conn, tenant_id, principal_id)
            rows = conn.execute(
                """
                SELECT review_id, tenant_id, application_id, reviewer_subject,
                       previous_status, new_status, rationale, conditions, occurred_at
                FROM public.ai_application_reviews
                WHERE tenant_id = %s AND application_id = %s
                ORDER BY occurred_at DESC, review_id DESC
                LIMIT %s
                """,
                (tenant_id, UUID(str(application_id)), limit),
            ).fetchall()
        return [dict(row) for row in rows]

    def review_ai_application(
        self,
        *,
        tenant_id: str,
        reviewer_subject: str,
        request_id: str | None,
        application_id: UUID | str,
        new_status: str,
        rationale: str,
        conditions: dict[str, Any],
    ) -> dict[str, Any] | None:
        """Change lifecycle state, append reviewer history and audit in one transaction."""
        allowed_statuses = {"approved", "suspended", "revoked"}
        if new_status not in allowed_statuses:
            raise ApplicationTransitionError("invalid_application_status")
        with self.pool.connection() as conn, conn.transaction():
            self._set_tenant_context(conn, tenant_id, reviewer_subject)
            try:
                updated = conn.execute(
                    """
                    SELECT *
                    FROM public.paca_review_ai_application(
                        %s, %s, %s, %s, %s, %s
                    )
                    """,
                    (
                        tenant_id,
                        reviewer_subject,
                        UUID(str(application_id)),
                        new_status,
                        rationale,
                        Jsonb(conditions),
                    ),
                ).fetchone()
            except psycopg.Error as exc:
                # Lifecycle validity is decided by the locked SECURITY DEFINER
                # function. Do not pre-read with SELECT FOR UPDATE: the runtime
                # deliberately has no direct UPDATE privilege on this table.
                if exc.sqlstate in {"22023", "55006"}:
                    raise ApplicationTransitionError(
                        "active_execution_in_progress"
                        if exc.sqlstate == "55006"
                        else "invalid_application_transition"
                    ) from exc
                raise
            if updated is None:
                return None
            review = conn.execute(
                """
                SELECT review_id, previous_status
                FROM public.ai_application_reviews
                WHERE tenant_id = %s AND application_id = %s
                ORDER BY review_id DESC
                LIMIT 1
                """,
                (tenant_id, UUID(str(application_id))),
            ).fetchone()
            if review is None:
                raise StoreError("AI application transition returned no reviewer history")
            self._audit(
                conn,
                request_id=request_id,
                tenant_id=tenant_id,
                principal_id=reviewer_subject,
                event_type="ai_application_status_changed",
                reason_code="reviewer_decision",
                details={
                    "application_id": str(application_id),
                    "workload_subject": updated["workload_subject"],
                    "previous_status": review["previous_status"],
                    "new_status": new_status,
                    "review_id": review["review_id"],
                },
            )
        return dict(updated)

    def upsert_tenant_directory_member(
        self, *, tenant_id: str, actor_subject: str, request_id: str | None,
        subject: str, display_name: str, department_id: str | None, status: str,
    ) -> dict[str, Any]:
        with self.pool.connection() as conn, conn.transaction():
            self._set_tenant_context(conn, tenant_id, actor_subject)
            try:
                row = conn.execute(
                    """
                    SELECT * FROM public.paca_upsert_ai_tenant_directory_member(
                        %s, %s, %s, %s, %s, %s, %s
                    )
                    """,
                    (
                        tenant_id, actor_subject, request_id, subject,
                        display_name, department_id, status,
                    ),
                ).fetchone()
            except psycopg.Error as exc:
                if exc.sqlstate == "22023":
                    raise ValueError("invalid_directory_member") from exc
                if exc.sqlstate == "23514":
                    raise ValueError("directory_member_has_active_assignments") from exc
                raise
        if row is None:
            raise StoreError("tenant directory member upsert returned no row")
        return dict(row)

    def list_tenant_directory_members(
        self, tenant_id: str, principal_id: str, *, limit: int = 250
    ) -> list[dict[str, Any]]:
        if not isinstance(limit, int) or isinstance(limit, bool) or not 1 <= limit <= 250:
            raise ValueError("tenant directory list limit must be between 1 and 250")
        with self.pool.connection() as conn, conn.transaction():
            self._set_tenant_context(conn, tenant_id, principal_id)
            rows = conn.execute(
                """
                SELECT tenant_id, subject, display_name, department_id, status,
                       created_by, updated_by, created_at, updated_at
                FROM public.ai_tenant_directory_members
                WHERE tenant_id = %s
                ORDER BY status, department_id NULLS LAST, subject
                LIMIT %s
                """,
                (tenant_id, limit),
            ).fetchall()
        return [dict(row) for row in rows]

    def get_tenant_directory_settings(
        self, tenant_id: str, principal_id: str
    ) -> dict[str, Any]:
        with self.pool.connection() as conn, conn.transaction():
            self._set_tenant_context(conn, tenant_id, principal_id)
            row = conn.execute(
                """
                SELECT tenant_id, enforcement_enabled, updated_by, updated_at
                FROM public.ai_tenant_directory_settings
                WHERE tenant_id = %s
                """,
                (tenant_id,),
            ).fetchone()
        if row is None:
            return {
                "tenant_id": tenant_id,
                "enforcement_enabled": False,
                "updated_by": None,
                "updated_at": None,
            }
        return dict(row)

    def set_tenant_directory_enforcement(
        self, *, tenant_id: str, actor_subject: str, request_id: str | None,
        enabled: bool,
    ) -> dict[str, Any]:
        with self.pool.connection() as conn, conn.transaction():
            self._set_tenant_context(conn, tenant_id, actor_subject)
            try:
                row = conn.execute(
                    """
                    SELECT * FROM public.paca_set_ai_tenant_directory_enforcement(
                        %s, %s, %s, %s
                    )
                    """,
                    (tenant_id, actor_subject, request_id, enabled),
                ).fetchone()
            except psycopg.Error as exc:
                if exc.sqlstate == "22023":
                    raise ValueError("directory_enforcement_requires_active_member") from exc
                if exc.sqlstate == "23514":
                    raise ValueError("directory_existing_assignments_not_covered") from exc
                raise
        if row is None:
            raise StoreError("tenant directory settings update returned no row")
        return dict(row)

    def create_ai_application_policy(self, *, tenant_id: str, actor_subject: str,
                                      request_id: str | None, application_id: UUID | str,
                                      name: str, definition: dict[str, Any]) -> dict[str, Any]:
        policy_id, version_id = uuid4(), uuid4()
        digest = canonical_digest(definition)
        with self.pool.connection() as conn, conn.transaction():
            self._set_tenant_context(conn, tenant_id, actor_subject)
            try:
                row = conn.execute(
                    """SELECT * FROM public.paca_create_ai_application_policy(
                       %s,%s,%s,%s,%s,%s,%s,%s,%s)""",
                    (tenant_id, actor_subject, request_id, policy_id, version_id,
                     UUID(str(application_id)), name, Jsonb(definition), digest),
                ).fetchone()
            except psycopg.Error as exc:
                if exc.sqlstate == "23505":
                    raise EnterprisePolicyTransitionError(
                        "application_policy_already_exists"
                    ) from exc
                if exc.sqlstate in {"22023", "P0002"}:
                    raise EnterprisePolicyTransitionError(
                        "application_not_found" if exc.sqlstate == "P0002"
                        else "invalid_policy_or_application"
                    ) from exc
                raise
            if row is None:
                raise StoreError("policy creation returned no version")
        return dict(row)

    def set_ai_policy_scope_assignment(
        self, *, tenant_id: str, actor_subject: str, request_id: str | None,
        scope_type: str, scope_value: str, policy_id: UUID | str,
    ) -> dict[str, Any]:
        assignment_id = uuid4()
        with self.pool.connection() as conn, conn.transaction():
            self._set_tenant_context(conn, tenant_id, actor_subject)
            try:
                row = conn.execute(
                    """
                    SELECT * FROM public.paca_set_ai_policy_scope_assignment(
                        %s, %s, %s, %s, %s, %s, %s
                    )
                    """,
                    (
                        tenant_id, actor_subject, request_id, assignment_id,
                        scope_type, scope_value, UUID(str(policy_id)),
                    ),
                ).fetchone()
            except psycopg.Error as exc:
                if exc.sqlstate == "P0002":
                    raise EnterprisePolicyTransitionError("policy_scope_not_found") from exc
                if exc.sqlstate == "22023":
                    raise EnterprisePolicyTransitionError("policy_scope_assignment_not_permitted") from exc
                raise
            if row is None:
                raise StoreError("policy scope assignment returned no row")
        result = dict(row)
        for field in ("assignment_id", "policy_id"):
            result[field] = str(result[field])
        return result

    def list_ai_policy_scope_assignments(
        self, tenant_id: str, principal_id: str
    ) -> list[dict[str, Any]]:
        with self.pool.connection() as conn, conn.transaction():
            self._set_tenant_context(conn, tenant_id, principal_id)
            rows = conn.execute(
                """
                SELECT assignment_id, tenant_id, scope_type, scope_value, policy_id,
                       created_by, updated_by, created_at, updated_at
                FROM public.ai_policy_scope_assignments
                WHERE tenant_id = %s
                ORDER BY CASE scope_type
                    WHEN 'department' THEN 1 WHEN 'environment' THEN 2 ELSE 3 END,
                    scope_value
                """,
                (tenant_id,),
            ).fetchall()
        result = []
        for row in rows:
            item = dict(row)
            item["assignment_id"] = str(item["assignment_id"])
            item["policy_id"] = str(item["policy_id"])
            result.append(item)
        return result

    def remove_ai_policy_scope_assignment(
        self, *, tenant_id: str, actor_subject: str, request_id: str | None,
        scope_type: str, scope_value: str,
    ) -> bool:
        with self.pool.connection() as conn, conn.transaction():
            self._set_tenant_context(conn, tenant_id, actor_subject)
            try:
                row = conn.execute(
                    """
                    SELECT public.paca_remove_ai_policy_scope_assignment(
                        %s, %s, %s, %s, %s
                    ) AS changed
                    """,
                    (tenant_id, actor_subject, request_id, scope_type, scope_value),
                ).fetchone()
            except psycopg.Error as exc:
                if exc.sqlstate == "22023":
                    raise EnterprisePolicyTransitionError("invalid_policy_scope") from exc
                raise
        return bool(row["changed"]) if row else False

    def create_ai_application_policy_version(self, *, tenant_id: str, actor_subject: str,
                                             request_id: str | None, policy_id: UUID | str,
                                             definition: dict[str, Any]) -> dict[str, Any] | None:
        version_id = uuid4()
        digest = canonical_digest(definition)
        with self.pool.connection() as conn, conn.transaction():
            self._set_tenant_context(conn, tenant_id, actor_subject)
            try:
                row = conn.execute(
                    """SELECT * FROM public.paca_create_ai_application_policy_version(
                       %s,%s,%s,%s,%s,%s,%s)""",
                    (tenant_id, actor_subject, request_id, UUID(str(policy_id)),
                     version_id, Jsonb(definition), digest),
                ).fetchone()
            except psycopg.Error as exc:
                if exc.sqlstate == "22023":
                    raise EnterprisePolicyTransitionError("invalid_policy_definition") from exc
                raise
        return dict(row) if row else None

    def get_ai_application_policy_version(
        self,
        tenant_id: str,
        principal_id: str,
        policy_id: UUID | str,
        version_number: int,
    ) -> dict[str, Any] | None:
        if (
            not isinstance(version_number, int)
            or isinstance(version_number, bool)
            or version_number < 1
        ):
            raise ValueError("policy version number must be a positive integer")
        with self.pool.connection() as conn, conn.transaction():
            self._set_tenant_context(conn, tenant_id, principal_id)
            row = conn.execute(
                """SELECT p.policy_id, p.application_id, p.name,
                          v.policy_version_id, v.version_number, v.definition,
                          v.definition_digest, v.status, v.created_by, v.created_at,
                          v.tested_by, v.tested_at, v.test_digest,
                          v.reviewed_by, v.reviewed_at, v.review_rationale,
                          v.last_activated_by, v.last_activated_at
                   FROM public.ai_application_policies p
                   JOIN public.ai_application_policy_versions v
                     ON v.tenant_id = p.tenant_id AND v.policy_id = p.policy_id
                   WHERE p.tenant_id = %s AND p.policy_id = %s
                     AND v.version_number = %s""",
                (tenant_id, UUID(str(policy_id)), version_number),
            ).fetchone()
        return dict(row) if row else None

    def list_ai_application_policy_versions(self, tenant_id: str, principal_id: str,
                                            policy_id: UUID | str, *,
                                            limit: int = 100) -> list[dict[str, Any]]:
        if not isinstance(limit, int) or isinstance(limit, bool) or not 1 <= limit <= 250:
            raise ValueError("policy version list limit must be between 1 and 250")
        with self.pool.connection() as conn, conn.transaction():
            self._set_tenant_context(conn, tenant_id, principal_id)
            rows = conn.execute(
                """SELECT p.policy_id, p.application_id, p.name,
                          v.policy_version_id, v.version_number, v.definition,
                          v.definition_digest, v.status, v.created_by, v.created_at,
                          v.tested_by, v.tested_at, v.test_digest,
                          v.reviewed_by, v.reviewed_at, v.review_rationale,
                          v.last_activated_by, v.last_activated_at
                   FROM public.ai_application_policies p
                   JOIN public.ai_application_policy_versions v
                     ON v.tenant_id=p.tenant_id AND v.policy_id=p.policy_id
                   WHERE p.tenant_id=%s AND p.policy_id=%s
                   ORDER BY v.version_number DESC LIMIT %s""",
                (tenant_id, UUID(str(policy_id)), limit),
            ).fetchall()
        return [dict(row) for row in rows]

    def list_ai_application_policy_history(
        self,
        tenant_id: str,
        principal_id: str,
        policy_id: UUID | str,
        *,
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        if not isinstance(limit, int) or isinstance(limit, bool) or not 1 <= limit <= 250:
            raise ValueError("policy history limit must be between 1 and 250")
        with self.pool.connection() as conn, conn.transaction():
            self._set_tenant_context(conn, tenant_id, principal_id)
            rows = conn.execute(
                """SELECT history_id, policy_id, policy_version_id, actor_subject,
                          event_type, rationale, details, occurred_at
                   FROM public.ai_application_policy_history
                   WHERE tenant_id = %s AND policy_id = %s
                   ORDER BY history_id DESC LIMIT %s""",
                (tenant_id, UUID(str(policy_id)), limit),
            ).fetchall()
        return [dict(row) for row in rows]

    def list_ai_application_policies(self, tenant_id: str, principal_id: str, *,
                                     limit: int = 100) -> list[dict[str, Any]]:
        if not isinstance(limit, int) or isinstance(limit, bool) or not 1 <= limit <= 250:
            raise ValueError("policy list limit must be between 1 and 250")
        with self.pool.connection() as conn, conn.transaction():
            self._set_tenant_context(conn, tenant_id, principal_id)
            rows = conn.execute(
                """SELECT p.policy_id, p.application_id, p.name, p.created_by,
                          p.created_at, p.updated_at, v.policy_version_id,
                          v.version_number, v.definition, v.definition_digest,
                          v.status, v.created_by AS version_created_by,
                          v.created_at AS version_created_at, v.tested_by, v.tested_at,
                          v.reviewed_by, v.reviewed_at, v.last_activated_by, v.last_activated_at
                   FROM public.ai_application_policies AS p
                   JOIN LATERAL (
                       SELECT policy_version_id, version_number, definition,
                              definition_digest, status, created_by, created_at,
                              tested_by, tested_at, reviewed_by, reviewed_at,
                              last_activated_by, last_activated_at
                       FROM public.ai_application_policy_versions AS version
                       WHERE version.tenant_id = p.tenant_id
                         AND version.policy_id = p.policy_id
                       ORDER BY (version.status = 'active') DESC,
                                version.version_number DESC
                       LIMIT 1
                   ) AS v ON TRUE
                   WHERE p.tenant_id=%s
                   ORDER BY p.updated_at DESC, p.policy_id
                   LIMIT %s""",
                (tenant_id, limit),
            ).fetchall()
        return [dict(row) for row in rows]

    def mark_ai_application_policy_tested(self, *, tenant_id: str, actor_subject: str,
                                          request_id: str | None, policy_id: UUID | str,
                                          version_number: int, test_digest: str,
                                          test_summary: dict[str, Any]) -> dict[str, Any] | None:
        with self.pool.connection() as conn, conn.transaction():
            self._set_tenant_context(conn, tenant_id, actor_subject)
            try:
                row = conn.execute(
                    """SELECT * FROM public.paca_mark_ai_application_policy_tested(
                       %s,%s,%s,%s,%s,%s,%s)""",
                    (tenant_id, actor_subject, request_id, UUID(str(policy_id)),
                     version_number, test_digest, Jsonb(test_summary)),
                ).fetchone()
            except psycopg.Error as exc:
                if exc.sqlstate == "22023":
                    raise EnterprisePolicyTransitionError(
                        "policy_tests_required_or_version_not_draft"
                    ) from exc
                raise
        return dict(row) if row else None

    def review_ai_application_policy_version(self, *, tenant_id: str,
                                             reviewer_subject: str, request_id: str | None,
                                             policy_id: UUID | str, version_number: int,
                                             decision: str, rationale: str) -> dict[str, Any] | None:
        with self.pool.connection() as conn, conn.transaction():
            self._set_tenant_context(conn, tenant_id, reviewer_subject)
            try:
                row = conn.execute(
                    """SELECT * FROM public.paca_review_ai_application_policy_version(
                       %s,%s,%s,%s,%s,%s,%s)""",
                    (tenant_id, reviewer_subject, request_id, UUID(str(policy_id)),
                     version_number, decision, rationale),
                ).fetchone()
            except psycopg.Error as exc:
                if exc.sqlstate == "22023":
                    raise EnterprisePolicyTransitionError("policy_review_not_permitted") from exc
                raise
        return dict(row) if row else None

    def activate_ai_application_policy_version(self, *, tenant_id: str,
                                               actor_subject: str, request_id: str | None,
                                               policy_id: UUID | str, version_number: int,
                                               rationale: str) -> dict[str, Any] | None:
        with self.pool.connection() as conn, conn.transaction():
            self._set_tenant_context(conn, tenant_id, actor_subject)
            try:
                row = conn.execute(
                    """SELECT * FROM public.paca_activate_ai_application_policy_version(
                       %s,%s,%s,%s,%s,%s)""",
                    (tenant_id, actor_subject, request_id, UUID(str(policy_id)),
                     version_number, rationale),
                ).fetchone()
            except psycopg.Error as exc:
                if exc.sqlstate == "55006":
                    raise EnterprisePolicyTransitionError("active_execution_in_progress") from exc
                if exc.sqlstate == "22023":
                    raise EnterprisePolicyTransitionError("policy_activation_not_permitted") from exc
                raise
        return dict(row) if row else None

    def deactivate_ai_application_policy(self, *, tenant_id: str, actor_subject: str,
                                         request_id: str | None, policy_id: UUID | str,
                                         rationale: str) -> bool:
        with self.pool.connection() as conn, conn.transaction():
            self._set_tenant_context(conn, tenant_id, actor_subject)
            try:
                row = conn.execute(
                    """SELECT public.paca_deactivate_ai_application_policy(
                       %s,%s,%s,%s,%s) AS changed""",
                    (tenant_id, actor_subject, request_id, UUID(str(policy_id)), rationale),
                ).fetchone()
            except psycopg.Error as exc:
                if exc.sqlstate == "55006":
                    raise EnterprisePolicyTransitionError("active_execution_in_progress") from exc
                if exc.sqlstate == "22023":
                    raise EnterprisePolicyTransitionError("policy_deactivation_not_permitted") from exc
                raise
        return bool(row["changed"]) if row else False

    def fetch_active_ai_application_policy(self, tenant_id: str, principal_id: str,
                                           application_id: str) -> dict[str, Any] | None:
        """Resolve the effective policy using application > department > environment > tenant."""
        with self.pool.connection() as conn, conn.transaction():
            self._set_tenant_context(conn, tenant_id, principal_id)
            row = conn.execute(
                """
                SELECT p.policy_id, p.application_id, p.name,
                       v.policy_version_id, v.version_number,
                       v.definition, v.definition_digest
                FROM public.paca_lock_active_ai_application_policy(%s, %s, %s) v
                JOIN public.ai_application_policies p
                  ON p.tenant_id = v.tenant_id AND p.policy_id = v.policy_id
                """,
                (tenant_id, principal_id, UUID(str(application_id))),
            ).fetchone()
        if row is None:
            return None
        result = dict(row)
        for key in ("policy_id", "application_id", "policy_version_id"):
            result[key] = str(result[key])
        return result

    def create_ai_risk(
        self, *, tenant_id: str, actor_subject: str, request_id: str | None,
        risk_id: UUID | str, application_id: UUID | str, category: str, title: str,
        description: str, likelihood: int, impact: int, mitigation_plan: str,
        owner_subject: str, review_due_at: datetime | None,
    ) -> dict[str, Any]:
        with self.pool.connection() as conn, conn.transaction():
            self._set_tenant_context(conn, tenant_id, actor_subject)
            row = conn.execute(
                """
                SELECT * FROM public.paca_create_ai_risk(
                    %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s
                )
                """,
                (
                    tenant_id, actor_subject, request_id, UUID(str(risk_id)),
                    UUID(str(application_id)), category, title, description,
                    likelihood, impact, mitigation_plan, owner_subject, review_due_at,
                ),
            ).fetchone()
            if row is None:
                raise StoreError("AI risk creation returned no row")
        return dict(row)

    def list_ai_risks(
        self, tenant_id: str, principal_id: str, *,
        application_id: UUID | str | None = None, status: str | None = None,
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        if not isinstance(limit, int) or isinstance(limit, bool) or not 1 <= limit <= 250:
            raise ValueError("risk list limit must be between 1 and 250")
        if status is not None and status not in {"open", "mitigating", "accepted", "closed"}:
            raise ValueError("invalid risk status filter")
        clauses = ["tenant_id = %s"]
        params: list[Any] = [tenant_id]
        if application_id is not None:
            clauses.append("application_id = %s")
            params.append(UUID(str(application_id)))
        if status is not None:
            clauses.append("status = %s")
            params.append(status)
        params.append(limit)
        with self.pool.connection() as conn, conn.transaction():
            self._set_tenant_context(conn, tenant_id, principal_id)
            rows = conn.execute(
                f"""
                SELECT tenant_id, risk_id, application_id, category, title, description,
                       likelihood, impact, mitigation_plan, owner_subject, review_due_at,
                       status, residual_likelihood, residual_impact, version, created_by,
                       created_at, updated_at
                FROM public.ai_risks
                WHERE {' AND '.join(clauses)}
                ORDER BY updated_at DESC, risk_id
                LIMIT %s
                """,
                params,
            ).fetchall()
        return [dict(row) for row in rows]

    def get_ai_risk(
        self, tenant_id: str, principal_id: str, risk_id: UUID | str
    ) -> dict[str, Any] | None:
        with self.pool.connection() as conn, conn.transaction():
            self._set_tenant_context(conn, tenant_id, principal_id)
            row = conn.execute(
                """
                SELECT tenant_id, risk_id, application_id, category, title, description,
                       likelihood, impact, mitigation_plan, owner_subject, review_due_at,
                       status, residual_likelihood, residual_impact, version, created_by,
                       created_at, updated_at
                FROM public.ai_risks
                WHERE tenant_id = %s AND risk_id = %s
                """,
                (tenant_id, UUID(str(risk_id))),
            ).fetchone()
        return dict(row) if row else None

    def list_ai_risk_history(
        self, tenant_id: str, principal_id: str, risk_id: UUID | str, *, limit: int = 100
    ) -> list[dict[str, Any]]:
        if not isinstance(limit, int) or isinstance(limit, bool) or not 1 <= limit <= 250:
            raise ValueError("risk history limit must be between 1 and 250")
        with self.pool.connection() as conn, conn.transaction():
            self._set_tenant_context(conn, tenant_id, principal_id)
            rows = conn.execute(
                """
                SELECT history_id, tenant_id, risk_id, actor_subject, event_type,
                       rationale, previous_state, new_state, occurred_at
                FROM public.ai_risk_history
                WHERE tenant_id = %s AND risk_id = %s
                ORDER BY occurred_at DESC, history_id DESC
                LIMIT %s
                """,
                (tenant_id, UUID(str(risk_id)), limit),
            ).fetchall()
        return [dict(row) for row in rows]

    def update_ai_risk(
        self, *, tenant_id: str, actor_subject: str, request_id: str | None,
        risk_id: UUID | str, expected_version: int, category: str, title: str,
        description: str, likelihood: int, impact: int, mitigation_plan: str,
        owner_subject: str, review_due_at: datetime | None, status: str,
        residual_likelihood: int | None, residual_impact: int | None, rationale: str,
    ) -> dict[str, Any] | None:
        try:
            with self.pool.connection() as conn, conn.transaction():
                self._set_tenant_context(conn, tenant_id, actor_subject)
                row = conn.execute(
                    """
                    SELECT * FROM public.paca_update_ai_risk(
                        %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s
                    )
                    """,
                    (
                        tenant_id, actor_subject, request_id, UUID(str(risk_id)),
                        expected_version, category, title, description, likelihood, impact,
                        mitigation_plan, owner_subject, review_due_at, status,
                        residual_likelihood, residual_impact, rationale,
                    ),
                ).fetchone()
        except psycopg.Error as exc:
            if exc.sqlstate == "40001":
                raise RiskVersionConflict("risk_version_conflict") from exc
            if exc.sqlstate == "22023":
                raise RiskUpdateError("invalid_risk_update") from exc
            raise
        return dict(row) if row else None

    def create_ai_risk_mitigation(
        self, *, tenant_id: str, actor_subject: str, request_id: str | None,
        risk_id: UUID | str, mitigation_id: UUID | str, title: str,
        description: str, owner_subject: str, due_at: datetime | None,
    ) -> dict[str, Any] | None:
        with self.pool.connection() as conn, conn.transaction():
            self._set_tenant_context(conn, tenant_id, actor_subject)
            row = conn.execute(
                """
                SELECT * FROM public.paca_create_ai_risk_mitigation(
                    %s, %s, %s, %s, %s, %s, %s, %s, %s
                )
                """,
                (
                    tenant_id, actor_subject, request_id, UUID(str(risk_id)),
                    UUID(str(mitigation_id)), title, description, owner_subject, due_at,
                ),
            ).fetchone()
        return dict(row) if row else None

    def list_ai_risk_mitigations(
        self, tenant_id: str, principal_id: str, risk_id: UUID | str, *, limit: int = 100
    ) -> list[dict[str, Any]]:
        if not isinstance(limit, int) or isinstance(limit, bool) or not 1 <= limit <= 250:
            raise ValueError("risk mitigation list limit must be between 1 and 250")
        with self.pool.connection() as conn, conn.transaction():
            self._set_tenant_context(conn, tenant_id, principal_id)
            rows = conn.execute(
                """
                SELECT tenant_id, risk_id, mitigation_id, title, description,
                       owner_subject, due_at, status, version, created_by,
                       created_at, updated_at
                FROM public.ai_risk_mitigations
                WHERE tenant_id = %s AND risk_id = %s
                ORDER BY updated_at DESC, mitigation_id
                LIMIT %s
                """,
                (tenant_id, UUID(str(risk_id)), limit),
            ).fetchall()
        return [dict(row) for row in rows]

    def get_ai_risk_mitigation(
        self, tenant_id: str, principal_id: str,
        risk_id: UUID | str, mitigation_id: UUID | str,
    ) -> dict[str, Any] | None:
        with self.pool.connection() as conn, conn.transaction():
            self._set_tenant_context(conn, tenant_id, principal_id)
            row = conn.execute(
                """
                SELECT tenant_id, risk_id, mitigation_id, title, description,
                       owner_subject, due_at, status, version, created_by,
                       created_at, updated_at
                FROM public.ai_risk_mitigations
                WHERE tenant_id = %s AND risk_id = %s AND mitigation_id = %s
                """,
                (tenant_id, UUID(str(risk_id)), UUID(str(mitigation_id))),
            ).fetchone()
        return dict(row) if row else None

    def list_ai_risk_mitigation_history(
        self, tenant_id: str, principal_id: str,
        risk_id: UUID | str, mitigation_id: UUID | str, *, limit: int = 100,
    ) -> list[dict[str, Any]]:
        if not isinstance(limit, int) or isinstance(limit, bool) or not 1 <= limit <= 250:
            raise ValueError("risk mitigation history limit must be between 1 and 250")
        with self.pool.connection() as conn, conn.transaction():
            self._set_tenant_context(conn, tenant_id, principal_id)
            rows = conn.execute(
                """
                SELECT history_id, tenant_id, risk_id, mitigation_id, actor_subject,
                       event_type, rationale, previous_state, new_state, occurred_at
                FROM public.ai_risk_mitigation_history
                WHERE tenant_id = %s AND risk_id = %s AND mitigation_id = %s
                ORDER BY occurred_at DESC, history_id DESC
                LIMIT %s
                """,
                (tenant_id, UUID(str(risk_id)), UUID(str(mitigation_id)), limit),
            ).fetchall()
        return [dict(row) for row in rows]

    def update_ai_risk_mitigation(
        self, *, tenant_id: str, actor_subject: str, request_id: str | None,
        risk_id: UUID | str, mitigation_id: UUID | str, expected_version: int,
        title: str, description: str, owner_subject: str, due_at: datetime | None,
        status: str, rationale: str,
    ) -> dict[str, Any] | None:
        try:
            with self.pool.connection() as conn, conn.transaction():
                self._set_tenant_context(conn, tenant_id, actor_subject)
                row = conn.execute(
                    """
                    SELECT * FROM public.paca_update_ai_risk_mitigation(
                        %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s
                    )
                    """,
                    (
                        tenant_id, actor_subject, request_id, UUID(str(risk_id)),
                        UUID(str(mitigation_id)), expected_version, title, description,
                        owner_subject, due_at, status, rationale,
                    ),
                ).fetchone()
        except psycopg.Error as exc:
            if exc.sqlstate == "40001":
                raise RiskVersionConflict("mitigation_version_conflict") from exc
            if exc.sqlstate == "22023":
                raise RiskUpdateError("invalid_mitigation_update") from exc
            raise
        return dict(row) if row else None

    def submit_ai_risk_mitigation_evidence(
        self, *, tenant_id: str, actor_subject: str, request_id: str | None,
        risk_id: UUID | str, mitigation_id: UUID | str, evidence_id: UUID | str,
        evidence_type: str, evidence_reference: str, sha256: str, description: str,
    ) -> dict[str, Any] | None:
        with self.pool.connection() as conn, conn.transaction():
            self._set_tenant_context(conn, tenant_id, actor_subject)
            row = conn.execute(
                """
                SELECT * FROM public.paca_submit_ai_risk_mitigation_evidence(
                    %s, %s, %s, %s, %s, %s, %s, %s, %s, %s
                )
                """,
                (
                    tenant_id, actor_subject, request_id, UUID(str(risk_id)),
                    UUID(str(mitigation_id)), UUID(str(evidence_id)), evidence_type,
                    evidence_reference, sha256, description,
                ),
            ).fetchone()
        return dict(row) if row else None

    def store_ai_risk_mitigation_evidence_blob(
        self, *, tenant_id: str, actor_subject: str, request_id: str | None,
        risk_id: UUID | str, mitigation_id: UUID | str, evidence_id: UUID | str,
        sha256: str, content_type: str, content_length: int, encryption_key_id: str,
        nonce: bytes, ciphertext: bytes,
    ) -> dict[str, Any] | None:
        with self.pool.connection() as conn, conn.transaction():
            self._set_tenant_context(conn, tenant_id, actor_subject)
            row = conn.execute(
                """
                SELECT * FROM public.paca_store_ai_risk_mitigation_evidence_blob(
                    %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s
                )
                """,
                (
                    tenant_id, actor_subject, request_id, UUID(str(risk_id)),
                    UUID(str(mitigation_id)), UUID(str(evidence_id)), sha256,
                    content_type, content_length, encryption_key_id, nonce, ciphertext,
                ),
            ).fetchone()
        return dict(row) if row else None

    def get_ai_risk_mitigation_evidence_blob(
        self, tenant_id: str, principal_id: str,
        risk_id: UUID | str, mitigation_id: UUID | str, evidence_id: UUID | str,
    ) -> dict[str, Any] | None:
        with self.pool.connection() as conn, conn.transaction():
            self._set_tenant_context(conn, tenant_id, principal_id)
            row = conn.execute(
                """
                SELECT tenant_id, risk_id, mitigation_id, evidence_id, sha256,
                       content_type, content_length, encryption_key_id, nonce,
                       ciphertext, uploaded_by, uploaded_at
                FROM public.ai_risk_mitigation_evidence_blobs
                WHERE tenant_id = %s AND risk_id = %s
                  AND mitigation_id = %s AND evidence_id = %s
                """,
                (
                    tenant_id, UUID(str(risk_id)), UUID(str(mitigation_id)),
                    UUID(str(evidence_id)),
                ),
            ).fetchone()
        return dict(row) if row else None

    def list_ai_risk_mitigation_evidence(
        self, tenant_id: str, principal_id: str, risk_id: UUID | str,
        mitigation_id: UUID | str, *, limit: int = 100,
    ) -> list[dict[str, Any]]:
        if not isinstance(limit, int) or isinstance(limit, bool) or not 1 <= limit <= 250:
            raise ValueError("risk evidence list limit must be between 1 and 250")
        with self.pool.connection() as conn, conn.transaction():
            self._set_tenant_context(conn, tenant_id, principal_id)
            rows = conn.execute(
                """
                SELECT tenant_id, risk_id, mitigation_id, evidence_id, evidence_type,
                       evidence_reference, sha256, description, submitted_by,
                       verification_status, version, verified_by,
                       verification_rationale, verified_at, created_at
                FROM public.ai_risk_mitigation_evidence
                WHERE tenant_id = %s AND risk_id = %s AND mitigation_id = %s
                ORDER BY created_at DESC, evidence_id
                LIMIT %s
                """,
                (tenant_id, UUID(str(risk_id)), UUID(str(mitigation_id)), limit),
            ).fetchall()
        return [dict(row) for row in rows]

    def get_ai_risk_mitigation_evidence(
        self, tenant_id: str, principal_id: str, risk_id: UUID | str,
        mitigation_id: UUID | str, evidence_id: UUID | str,
    ) -> dict[str, Any] | None:
        with self.pool.connection() as conn, conn.transaction():
            self._set_tenant_context(conn, tenant_id, principal_id)
            row = conn.execute(
                """
                SELECT tenant_id, risk_id, mitigation_id, evidence_id, evidence_type,
                       evidence_reference, sha256, description, submitted_by,
                       verification_status, version, verified_by,
                       verification_rationale, verified_at, created_at
                FROM public.ai_risk_mitigation_evidence
                WHERE tenant_id = %s AND risk_id = %s
                  AND mitigation_id = %s AND evidence_id = %s
                """,
                (
                    tenant_id, UUID(str(risk_id)), UUID(str(mitigation_id)),
                    UUID(str(evidence_id)),
                ),
            ).fetchone()
        return dict(row) if row else None

    def list_ai_risk_mitigation_evidence_history(
        self, tenant_id: str, principal_id: str, risk_id: UUID | str,
        mitigation_id: UUID | str, evidence_id: UUID | str, *, limit: int = 100,
    ) -> list[dict[str, Any]]:
        if not isinstance(limit, int) or isinstance(limit, bool) or not 1 <= limit <= 250:
            raise ValueError("risk evidence history limit must be between 1 and 250")
        with self.pool.connection() as conn, conn.transaction():
            self._set_tenant_context(conn, tenant_id, principal_id)
            rows = conn.execute(
                """
                SELECT history_id, tenant_id, risk_id, mitigation_id, evidence_id,
                       actor_subject, event_type, rationale, previous_state,
                       new_state, occurred_at
                FROM public.ai_risk_mitigation_evidence_history
                WHERE tenant_id = %s AND risk_id = %s
                  AND mitigation_id = %s AND evidence_id = %s
                ORDER BY occurred_at DESC, history_id DESC
                LIMIT %s
                """,
                (
                    tenant_id, UUID(str(risk_id)), UUID(str(mitigation_id)),
                    UUID(str(evidence_id)), limit,
                ),
            ).fetchall()
        return [dict(row) for row in rows]

    def verify_ai_risk_mitigation_evidence(
        self, *, tenant_id: str, actor_subject: str, request_id: str | None,
        risk_id: UUID | str, mitigation_id: UUID | str, evidence_id: UUID | str,
        expected_version: int, decision: str, rationale: str,
    ) -> dict[str, Any] | None:
        try:
            with self.pool.connection() as conn, conn.transaction():
                self._set_tenant_context(conn, tenant_id, actor_subject)
                row = conn.execute(
                    """
                    SELECT * FROM public.paca_verify_ai_risk_mitigation_evidence(
                        %s, %s, %s, %s, %s, %s, %s, %s, %s
                    )
                    """,
                    (
                        tenant_id, actor_subject, request_id, UUID(str(risk_id)),
                        UUID(str(mitigation_id)), UUID(str(evidence_id)), expected_version,
                        decision, rationale,
                    ),
                ).fetchone()
        except psycopg.Error as exc:
            if exc.sqlstate == "40001":
                raise RiskVersionConflict("evidence_version_conflict") from exc
            if exc.sqlstate == "22023":
                raise RiskUpdateError("invalid_evidence_verification") from exc
            raise
        return dict(row) if row else None

    def list_audit_events(
        self, tenant_id: str, principal_id: str, *,
        event_type: str | None = None, since: datetime | None = None,
        before_event_id: int | None = None, limit: int = 100,
    ) -> list[dict[str, Any]]:
        if not isinstance(limit, int) or isinstance(limit, bool) or not 1 <= limit <= 250:
            raise ValueError("audit event limit must be between 1 and 250")
        if event_type is not None and (
            not isinstance(event_type, str) or not event_type or len(event_type) > 128
        ):
            raise ValueError("invalid audit event type filter")
        if before_event_id is not None and (
            not isinstance(before_event_id, int) or isinstance(before_event_id, bool)
            or before_event_id < 1
        ):
            raise ValueError("before_event_id must be a positive integer")
        clauses = ["tenant_id = %s"]
        params: list[Any] = [tenant_id]
        if event_type is not None:
            clauses.append("event_type = %s")
            params.append(event_type)
        if since is not None:
            clauses.append("occurred_at >= %s")
            params.append(since)
        if before_event_id is not None:
            clauses.append("event_id < %s")
            params.append(before_event_id)
        params.append(limit)
        with self.pool.connection() as conn, conn.transaction():
            self._set_tenant_context(conn, tenant_id, principal_id)
            rows = conn.execute(
                f"""
                SELECT event_id, occurred_at, request_id, tenant_id, principal_id,
                       event_type, action, resource_id, permit_id, execution_id,
                       reason_code, policy_revision, decision_id, details
                FROM public.audit_events
                WHERE {' AND '.join(clauses)}
                ORDER BY event_id DESC
                LIMIT %s
                """,
                params,
            ).fetchall()
        return [dict(row) for row in rows]

    def get_audit_events_by_ids(
        self, tenant_id: str, principal_id: str, event_ids: list[int]
    ) -> list[dict[str, Any]]:
        if not isinstance(event_ids, list) or len(event_ids) > 100:
            raise ValueError("audit event evidence must contain at most 100 IDs")
        if any(
            not isinstance(event_id, int) or isinstance(event_id, bool) or event_id < 1
            for event_id in event_ids
        ):
            raise ValueError("audit event evidence IDs must be positive integers")
        ids = list(dict.fromkeys(event_ids))
        if not ids:
            return []
        with self.pool.connection() as conn, conn.transaction():
            self._set_tenant_context(conn, tenant_id, principal_id)
            rows = conn.execute(
                """SELECT event_id, occurred_at, event_type, action,
                          reason_code, policy_revision
                   FROM public.audit_events
                   WHERE tenant_id = %s AND event_id = ANY(%s::bigint[])
                   ORDER BY event_id DESC""",
                (tenant_id, ids),
            ).fetchall()
        return [dict(row) for row in rows]

    def evaluate_security_alerts(
        self, *, tenant_id: str, actor_subject: str, request_id: str | None,
        threshold: int = 5, window_seconds: int = 300,
    ) -> int:
        with self.pool.connection() as conn, conn.transaction():
            self._set_tenant_context(conn, tenant_id, actor_subject)
            row = conn.execute(
                """
                SELECT public.paca_evaluate_security_alerts(%s, %s, %s, %s, %s) AS changed_count
                """,
                (tenant_id, actor_subject, request_id, threshold, window_seconds),
            ).fetchone()
        return int(row["changed_count"])

    def list_security_alerts(
        self, tenant_id: str, principal_id: str, *,
        status: str | None = None, limit: int = 100,
    ) -> list[dict[str, Any]]:
        if not isinstance(limit, int) or isinstance(limit, bool) or not 1 <= limit <= 250:
            raise ValueError("security alert limit must be between 1 and 250")
        if status is not None and status not in {"open", "acknowledged", "resolved"}:
            raise ValueError("invalid security alert status filter")
        clauses = ["tenant_id = %s"]
        params: list[Any] = [tenant_id]
        if status is not None:
            clauses.append("status = %s")
            params.append(status)
        params.append(limit)
        with self.pool.connection() as conn, conn.transaction():
            self._set_tenant_context(conn, tenant_id, principal_id)
            rows = conn.execute(
                f"""
                SELECT tenant_id, alert_id, rule_id, fingerprint, severity, status,
                       title, description, principal_id, source_event_type,
                       first_seen_at, last_seen_at, event_count, evidence_event_ids,
                       acknowledged_by, resolved_by, version, created_at, updated_at
                FROM public.security_alerts
                WHERE {' AND '.join(clauses)}
                ORDER BY updated_at DESC, alert_id
                LIMIT %s
                """,
                params,
            ).fetchall()
        return [dict(row) for row in rows]

    def get_security_alert(
        self, tenant_id: str, principal_id: str, alert_id: UUID | str
    ) -> dict[str, Any] | None:
        with self.pool.connection() as conn, conn.transaction():
            self._set_tenant_context(conn, tenant_id, principal_id)
            row = conn.execute(
                """
                SELECT tenant_id, alert_id, rule_id, fingerprint, severity, status,
                       title, description, principal_id, source_event_type,
                       first_seen_at, last_seen_at, event_count, evidence_event_ids,
                       acknowledged_by, resolved_by, version, created_at, updated_at
                FROM public.security_alerts
                WHERE tenant_id = %s AND alert_id = %s
                """,
                (tenant_id, UUID(str(alert_id))),
            ).fetchone()
        return dict(row) if row else None

    def list_security_alert_history(
        self, tenant_id: str, principal_id: str, alert_id: UUID | str, *, limit: int = 100
    ) -> list[dict[str, Any]]:
        if not isinstance(limit, int) or isinstance(limit, bool) or not 1 <= limit <= 250:
            raise ValueError("security alert history limit must be between 1 and 250")
        with self.pool.connection() as conn, conn.transaction():
            self._set_tenant_context(conn, tenant_id, principal_id)
            rows = conn.execute(
                """
                SELECT history_id, tenant_id, alert_id, actor_subject, event_type,
                       rationale, snapshot, occurred_at
                FROM public.security_alert_history
                WHERE tenant_id = %s AND alert_id = %s
                ORDER BY occurred_at DESC, history_id DESC
                LIMIT %s
                """,
                (tenant_id, UUID(str(alert_id)), limit),
            ).fetchall()
        return [dict(row) for row in rows]

    def update_security_alert(
        self, *, tenant_id: str, actor_subject: str, request_id: str | None,
        alert_id: UUID | str, expected_version: int, new_status: str, rationale: str,
    ) -> dict[str, Any] | None:
        try:
            with self.pool.connection() as conn, conn.transaction():
                self._set_tenant_context(conn, tenant_id, actor_subject)
                row = conn.execute(
                    """
                    SELECT * FROM public.paca_update_security_alert(
                        %s, %s, %s, %s, %s, %s, %s
                    )
                    """,
                    (
                        tenant_id, actor_subject, request_id, UUID(str(alert_id)),
                        expected_version, new_status, rationale,
                    ),
                ).fetchone()
        except psycopg.Error as exc:
            if exc.sqlstate == "40001":
                raise AlertVersionConflict("alert_version_conflict") from exc
            if exc.sqlstate == "22023":
                raise AlertUpdateError("invalid_alert_update") from exc
            raise
        return dict(row) if row else None

    def create_security_incident(
        self, *, tenant_id: str, actor_subject: str, request_id: str | None,
        incident_id: UUID | str, application_id: UUID | str, alert_id: UUID | str | None,
        severity: str, title: str, description: str, assigned_to: str | None,
    ) -> dict[str, Any]:
        with self.pool.connection() as conn, conn.transaction():
            self._set_tenant_context(conn, tenant_id, actor_subject)
            row = conn.execute(
                """
                SELECT * FROM public.paca_create_security_incident(
                    %s, %s, %s, %s, %s, %s, %s, %s, %s, %s
                )
                """,
                (
                    tenant_id, actor_subject, request_id, UUID(str(incident_id)),
                    UUID(str(application_id)), UUID(str(alert_id)) if alert_id else None,
                    severity, title, description, assigned_to,
                ),
            ).fetchone()
            if row is None:
                raise StoreError("security incident creation returned no row")
        return dict(row)

    def list_security_incidents(
        self, tenant_id: str, principal_id: str, *,
        status: str | None = None, application_id: UUID | str | None = None,
        alert_id: UUID | str | None = None, limit: int = 100,
    ) -> list[dict[str, Any]]:
        if not isinstance(limit, int) or isinstance(limit, bool) or not 1 <= limit <= 250:
            raise ValueError("security incident limit must be between 1 and 250")
        if status is not None and status not in {
            "open", "investigating", "contained", "resolved", "closed"
        }:
            raise ValueError("invalid security incident status filter")
        clauses = ["tenant_id = %s"]
        params: list[Any] = [tenant_id]
        if status is not None:
            clauses.append("status = %s")
            params.append(status)
        if application_id is not None:
            clauses.append("application_id = %s")
            params.append(UUID(str(application_id)))
        if alert_id is not None:
            clauses.append("alert_id = %s")
            params.append(UUID(str(alert_id)))
        params.append(limit)
        with self.pool.connection() as conn, conn.transaction():
            self._set_tenant_context(conn, tenant_id, principal_id)
            rows = conn.execute(
                f"""
                SELECT tenant_id, incident_id, application_id, alert_id, severity, status,
                       title, description, assigned_to, containment_action, resolution_summary,
                       version, created_by, created_at, updated_at
                FROM public.security_incidents
                WHERE {' AND '.join(clauses)}
                ORDER BY updated_at DESC, incident_id
                LIMIT %s
                """,
                params,
            ).fetchall()
        return [dict(row) for row in rows]

    def get_security_incident(
        self, tenant_id: str, principal_id: str, incident_id: UUID | str
    ) -> dict[str, Any] | None:
        with self.pool.connection() as conn, conn.transaction():
            self._set_tenant_context(conn, tenant_id, principal_id)
            row = conn.execute(
                """
                SELECT tenant_id, incident_id, application_id, alert_id, severity, status,
                       title, description, assigned_to, containment_action, resolution_summary,
                       version, created_by, created_at, updated_at
                FROM public.security_incidents
                WHERE tenant_id = %s AND incident_id = %s
                """,
                (tenant_id, UUID(str(incident_id))),
            ).fetchone()
        return dict(row) if row else None

    def list_security_incident_history(
        self, tenant_id: str, principal_id: str, incident_id: UUID | str, *, limit: int = 100
    ) -> list[dict[str, Any]]:
        if not isinstance(limit, int) or isinstance(limit, bool) or not 1 <= limit <= 250:
            raise ValueError("security incident history limit must be between 1 and 250")
        with self.pool.connection() as conn, conn.transaction():
            self._set_tenant_context(conn, tenant_id, principal_id)
            rows = conn.execute(
                """
                SELECT history_id, tenant_id, incident_id, actor_subject, event_type,
                       rationale, previous_state, new_state, occurred_at
                FROM public.security_incident_history
                WHERE tenant_id = %s AND incident_id = %s
                ORDER BY occurred_at DESC, history_id DESC
                LIMIT %s
                """,
                (tenant_id, UUID(str(incident_id)), limit),
            ).fetchall()
        return [dict(row) for row in rows]

    def update_security_incident(
        self, *, tenant_id: str, actor_subject: str, request_id: str | None,
        incident_id: UUID | str, expected_version: int, new_status: str,
        assigned_to: str | None, resolution_summary: str | None, rationale: str,
    ) -> dict[str, Any] | None:
        try:
            with self.pool.connection() as conn, conn.transaction():
                self._set_tenant_context(conn, tenant_id, actor_subject)
                row = conn.execute(
                    """
                    SELECT * FROM public.paca_update_security_incident(
                        %s, %s, %s, %s, %s, %s, %s, %s, %s
                    )
                    """,
                    (
                        tenant_id, actor_subject, request_id, UUID(str(incident_id)),
                        expected_version, new_status, assigned_to, resolution_summary, rationale,
                    ),
                ).fetchone()
        except psycopg.Error as exc:
            if exc.sqlstate == "40001":
                raise IncidentVersionConflict("incident_version_conflict") from exc
            if exc.sqlstate == "22023":
                raise IncidentUpdateError("invalid_incident_update") from exc
            raise
        return dict(row) if row else None

    def contain_security_incident(
        self, *, tenant_id: str, actor_subject: str, request_id: str | None,
        incident_id: UUID | str, expected_version: int, rationale: str,
    ) -> dict[str, Any] | None:
        try:
            with self.pool.connection() as conn, conn.transaction():
                self._set_tenant_context(conn, tenant_id, actor_subject)
                row = conn.execute(
                    """
                    SELECT * FROM public.paca_contain_security_incident(
                        %s, %s, %s, %s, %s, %s
                    )
                    """,
                    (
                        tenant_id, actor_subject, request_id, UUID(str(incident_id)),
                        expected_version, rationale,
                    ),
                ).fetchone()
        except psycopg.Error as exc:
            if exc.sqlstate == "40001":
                raise IncidentVersionConflict("incident_version_conflict") from exc
            if exc.sqlstate == "55006":
                raise IncidentContainmentBlocked("active_execution_in_progress") from exc
            if exc.sqlstate == "22023":
                raise IncidentUpdateError("incident_not_eligible_for_containment") from exc
            raise
        return dict(row) if row else None

    def get_governance_snapshot(
        self, tenant_id: str, principal_id: str, *, limit: int = 100
    ) -> dict[str, Any]:
        """Read one tenant's governance overview from a single repeatable-read snapshot."""
        if not isinstance(limit, int) or isinstance(limit, bool) or not 1 <= limit <= 250:
            raise ValueError("governance snapshot limit must be between 1 and 250")

        application_statuses = ("pending", "approved", "suspended", "revoked")
        risk_statuses = ("open", "mitigating", "accepted", "closed")
        alert_statuses = ("open", "acknowledged", "resolved")
        incident_statuses = ("open", "investigating", "contained", "resolved", "closed")
        severities = ("low", "medium", "high", "critical")

        with self.pool.connection() as conn, conn.transaction():
            conn.execute(
                "SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY"
            )
            self._set_tenant_context(conn, tenant_id, principal_id)

            application_counts = conn.execute(
                """
                SELECT status, count(*)::INTEGER AS total
                FROM public.ai_applications
                WHERE tenant_id = %s
                GROUP BY status
                """,
                (tenant_id,),
            ).fetchall()

            risk_counts = conn.execute(
                """
                SELECT status, count(*)::INTEGER AS total
                FROM public.ai_risks
                WHERE tenant_id = %s
                GROUP BY status
                """,
                (tenant_id,),
            ).fetchall()
            risk_severity_counts = conn.execute(
                """
                SELECT
                    CASE
                        WHEN likelihood * impact >= 20 THEN 'critical'
                        WHEN likelihood * impact >= 12 THEN 'high'
                        WHEN likelihood * impact >= 6 THEN 'medium'
                        ELSE 'low'
                    END AS severity,
                    count(*)::INTEGER AS total
                FROM public.ai_risks
                WHERE tenant_id = %s
                GROUP BY 1
                """,
                (tenant_id,),
            ).fetchall()
            overdue_risks = conn.execute(
                """
                SELECT count(*)::INTEGER AS total
                FROM public.ai_risks
                WHERE tenant_id = %s
                  AND review_due_at IS NOT NULL
                  AND review_due_at <= now()
                  AND status NOT IN ('accepted', 'closed')
                """,
                (tenant_id,),
            ).fetchone()
            mitigation_counts = conn.execute(
                """
                SELECT status, count(*)::INTEGER AS total
                FROM public.ai_risk_mitigations
                WHERE tenant_id = %s
                GROUP BY status
                """,
                (tenant_id,),
            ).fetchall()
            overdue_mitigations = conn.execute(
                """
                SELECT count(*)::INTEGER AS total
                FROM public.ai_risk_mitigations
                WHERE tenant_id = %s
                  AND due_at IS NOT NULL
                  AND due_at <= now()
                  AND status IN ('open', 'in_progress')
                """,
                (tenant_id,),
            ).fetchone()
            mitigation_evidence_counts = conn.execute(
                """
                SELECT verification_status, count(*)::INTEGER AS total
                FROM public.ai_risk_mitigation_evidence
                WHERE tenant_id = %s
                GROUP BY verification_status
                """,
                (tenant_id,),
            ).fetchall()

            alert_counts = conn.execute(
                """
                SELECT status, count(*)::INTEGER AS total
                FROM public.security_alerts
                WHERE tenant_id = %s
                GROUP BY status
                """,
                (tenant_id,),
            ).fetchall()
            alert_severity_counts = conn.execute(
                """
                SELECT severity, count(*)::INTEGER AS total
                FROM public.security_alerts
                WHERE tenant_id = %s
                  AND status IN ('open', 'acknowledged')
                GROUP BY severity
                """,
                (tenant_id,),
            ).fetchall()

            incident_counts = conn.execute(
                """
                SELECT status, count(*)::INTEGER AS total
                FROM public.security_incidents
                WHERE tenant_id = %s
                GROUP BY status
                """,
                (tenant_id,),
            ).fetchall()
            incident_severity_counts = conn.execute(
                """
                SELECT severity, count(*)::INTEGER AS total
                FROM public.security_incidents
                WHERE tenant_id = %s
                  AND status NOT IN ('resolved', 'closed')
                GROUP BY severity
                """,
                (tenant_id,),
            ).fetchall()

            event_counts = conn.execute(
                """
                SELECT event_type, count(*)::INTEGER AS total
                FROM public.audit_events
                WHERE tenant_id = %s
                  AND occurred_at >= now() - interval '24 hours'
                GROUP BY event_type
                ORDER BY event_type
                """,
                (tenant_id,),
            ).fetchall()
            recent_event_count = conn.execute(
                """
                SELECT count(*)::INTEGER AS total
                FROM public.audit_events
                WHERE tenant_id = %s
                  AND occurred_at >= now() - interval '24 hours'
                """,
                (tenant_id,),
            ).fetchone()

            applications = conn.execute(
                """
                SELECT application_id, name, owner_subject, provider, model,
                       environment, status, created_at, updated_at
                FROM public.ai_applications
                WHERE tenant_id = %s
                ORDER BY updated_at DESC, application_id
                LIMIT %s
                """,
                (tenant_id, limit),
            ).fetchall()
            risks = conn.execute(
                """
                SELECT risk_id, application_id, category, title, owner_subject,
                       likelihood, impact,
                       CASE
                           WHEN likelihood * impact >= 20 THEN 'critical'
                           WHEN likelihood * impact >= 12 THEN 'high'
                           WHEN likelihood * impact >= 6 THEN 'medium'
                           ELSE 'low'
                       END AS severity,
                       status, review_due_at, version, updated_at
                FROM public.ai_risks
                WHERE tenant_id = %s
                ORDER BY updated_at DESC, risk_id
                LIMIT %s
                """,
                (tenant_id, limit),
            ).fetchall()
            mitigations = conn.execute(
                """
                SELECT mitigation_id, risk_id, title, owner_subject, due_at,
                       status, version, created_at, updated_at
                FROM public.ai_risk_mitigations
                WHERE tenant_id = %s
                ORDER BY updated_at DESC, mitigation_id
                LIMIT %s
                """,
                (tenant_id, limit),
            ).fetchall()
            mitigation_evidence = conn.execute(
                """
                SELECT evidence_id, risk_id, mitigation_id, evidence_type,
                       evidence_reference, sha256, submitted_by,
                       verification_status, version, verified_by, verified_at, created_at
                FROM public.ai_risk_mitigation_evidence
                WHERE tenant_id = %s
                ORDER BY created_at DESC, evidence_id
                LIMIT %s
                """,
                (tenant_id, limit),
            ).fetchall()
            alerts = conn.execute(
                """
                SELECT alert_id, rule_id, severity, status, title, principal_id,
                       source_event_type, event_count, first_seen_at, last_seen_at,
                       version, updated_at
                FROM public.security_alerts
                WHERE tenant_id = %s
                ORDER BY updated_at DESC, alert_id
                LIMIT %s
                """,
                (tenant_id, limit),
            ).fetchall()
            incidents = conn.execute(
                """
                SELECT incident_id, application_id, alert_id, severity, status,
                       title, assigned_to, containment_action, version,
                       created_at, updated_at
                FROM public.security_incidents
                WHERE tenant_id = %s
                ORDER BY updated_at DESC, incident_id
                LIMIT %s
                """,
                (tenant_id, limit),
            ).fetchall()
            events = conn.execute(
                """
                SELECT event_id, occurred_at, principal_id, event_type,
                       action, resource_id, reason_code,
                       CASE WHEN action = 'governance.report.export' OR (
                           event_type IN ('ai_application_registered', 'ai_application_reviewed',
                             'ai_risk_created', 'ai_risk_updated', 'ai_risk_mitigation_created',
                             'ai_risk_mitigation_updated', 'ai_risk_mitigation_evidence_submitted',
                             'ai_risk_mitigation_evidence_verified')
                           AND request_id ~ '^[0-9a-f]{32}
                       CASE WHEN action = 'governance.report.export' THEN policy_revision END AS policy_revision
                FROM public.audit_events
                WHERE tenant_id = %s
                  AND occurred_at >= now() - interval '24 hours'
                ORDER BY event_id DESC
                LIMIT %s
                """,
                (tenant_id, limit),
            ).fetchall()

        def counts(rows: list[dict[str, Any]], field: str, expected: tuple[str, ...]) -> dict[str, int]:
            result = {value: 0 for value in expected}
            for row in rows:
                value = row[field]
                if value in result:
                    result[value] = int(row["total"])
            return result

        app_by_status = counts(application_counts, "status", application_statuses)
        risk_by_status = counts(risk_counts, "status", risk_statuses)
        risk_by_severity = counts(risk_severity_counts, "severity", severities)
        alert_by_status = counts(alert_counts, "status", alert_statuses)
        alert_by_severity = counts(alert_severity_counts, "severity", severities)
        incident_by_status = counts(incident_counts, "status", incident_statuses)
        incident_by_severity = counts(incident_severity_counts, "severity", severities)
        mitigation_statuses = ("open", "in_progress", "completed", "cancelled")
        evidence_statuses = ("pending", "accepted", "rejected")
        mitigation_by_status = counts(mitigation_counts, "status", mitigation_statuses)
        evidence_by_status = counts(
            mitigation_evidence_counts, "verification_status", evidence_statuses
        )

        return {
            "generated_at": datetime.now(UTC),
            "window": {"audit_events": "last_24_hours"},
            "summary": {
                "applications": {
                    "total": sum(app_by_status.values()),
                    "by_status": app_by_status,
                },
                "risks": {
                    "total": sum(risk_by_status.values()),
                    "by_status": risk_by_status,
                    "by_severity": risk_by_severity,
                    "overdue_reviews": int(overdue_risks["total"]),
                },
                "mitigations": {
                    "total": sum(mitigation_by_status.values()),
                    "by_status": mitigation_by_status,
                    "overdue": int(overdue_mitigations["total"]),
                },
                "mitigation_evidence": {
                    "total": sum(evidence_by_status.values()),
                    "by_verification_status": evidence_by_status,
                },
                "alerts": {
                    "total": sum(alert_by_status.values()),
                    "by_status": alert_by_status,
                    "active_by_severity": alert_by_severity,
                },
                "incidents": {
                    "total": sum(incident_by_status.values()),
                    "by_status": incident_by_status,
                    "active_by_severity": incident_by_severity,
                },
                "events": {
                    "last_24_hours": int(recent_event_count["total"]),
                    "by_type": {
                        row["event_type"]: int(row["total"]) for row in event_counts
                    },
                },
            },
            "items": {
                "applications": [dict(row) for row in applications],
                "risks": [dict(row) for row in risks],
                "mitigations": [dict(row) for row in mitigations],
                "mitigation_evidence": [dict(row) for row in mitigation_evidence],
                "alerts": [dict(row) for row in alerts],
                "incidents": [dict(row) for row in incidents],
                "events": [dict(row) for row in events],
            },
            "limit_per_category": limit,
        }

    def issue_permit(
        self,
        *,
        tenant_id: str,
        principal_id: str,
        action: str,
        resource_id: str,
        arguments_digest: str,
        context_digest: str,
        policy_revision: str,
        decision_id: str | None,
        ttl_seconds: int,
        request_id: str | None,
        workload_application_id: UUID | str | None = None,
    ) -> PermitRecord:
        permit_id = uuid4()
        expires_at = datetime.now(UTC) + timedelta(seconds=ttl_seconds)
        with self.pool.connection() as conn, conn.transaction():
                self._set_tenant_context(conn, tenant_id, principal_id)
                if workload_application_id is not None:
                    application = conn.execute(
                        """
                        SELECT application_id, status
                        FROM public.paca_lock_ai_application_for_execution(%s, %s)
                        """,
                        (tenant_id, UUID(str(workload_application_id))),
                    ).fetchone()
                    if application is None:
                        raise WorkloadApprovalError("workload_unregistered")
                    if application["status"] != "approved":
                        reason = {
                            "pending": "workload_pending",
                            "suspended": "workload_suspended",
                            "revoked": "workload_revoked",
                        }.get(application["status"], "workload_not_approved")
                        raise WorkloadApprovalError(reason)
                conn.execute(
                    """
                    INSERT INTO authz_permits
                    (permit_id, tenant_id, principal_id, action, resource_id, arguments_digest,
                     context_digest, policy_revision, decision_id, status, expires_at,
                     workload_application_id)
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, 'issued', %s, %s)
                    """,
                    (
                        permit_id, tenant_id, principal_id, action, resource_id,
                        arguments_digest, context_digest, policy_revision, decision_id, expires_at,
                        UUID(str(workload_application_id)) if workload_application_id is not None else None,
                    ),
                )
                self._audit(
                    conn, request_id=request_id, tenant_id=tenant_id, principal_id=principal_id,
                    event_type="permit_issued", action=action, resource_id=resource_id,
                    permit_id=permit_id, policy_revision=policy_revision, decision_id=decision_id,
                    arguments_digest=arguments_digest, context_digest=context_digest,
                    details={"ttl_seconds": ttl_seconds},
                )
        return PermitRecord(
            permit_id=str(permit_id), tenant_id=tenant_id, principal_id=principal_id,
            action=action, resource_id=resource_id, arguments_digest=arguments_digest,
            context_digest=context_digest, policy_revision=policy_revision, decision_id=decision_id,
            status="issued", expires_at=expires_at,
        )

    def get_permit(
        self, permit_id: UUID | str, tenant_id: str, principal_id: str
    ) -> PermitRecord | None:
        with self.pool.connection() as conn, conn.transaction():
            self._set_tenant_context(conn, tenant_id, principal_id)
            row = conn.execute(
                """
                SELECT * FROM authz_permits
                WHERE permit_id = %s AND tenant_id = %s AND principal_id = %s
                """,
                (UUID(str(permit_id)), tenant_id, principal_id),
            ).fetchone()
        return self._permit(row) if row else None

    def revoke_permit(
        self, permit_id: UUID | str, tenant_id: str, principal_id: str, reason: str,
        request_id: str | None,
    ) -> None:
        with self.pool.connection() as conn, conn.transaction():
                self._set_tenant_context(conn, tenant_id, principal_id)
                row = conn.execute(
                    """
                    UPDATE authz_permits SET status = 'revoked', updated_at = now()
                    WHERE permit_id = %s AND tenant_id = %s AND principal_id = %s AND status = 'issued'
                    RETURNING action, resource_id, policy_revision, arguments_digest, context_digest
                    """,
                    (UUID(str(permit_id)), tenant_id, principal_id),
                ).fetchone()
                if row:
                    self._audit(
                        conn, request_id=request_id, tenant_id=tenant_id, principal_id=principal_id,
                        event_type="permit_revoked", action=row["action"], resource_id=row["resource_id"],
                        permit_id=UUID(str(permit_id)), reason_code=reason,
                        policy_revision=row["policy_revision"],
                        arguments_digest=row["arguments_digest"], context_digest=row["context_digest"],
                    )

    def record_audit(
        self, *, event_type: str, tenant_id: str | None, principal_id: str | None,
        request_id: str | None, action: str | None = None, resource_id: str | None = None,
        permit_id: UUID | str | None = None, execution_id: UUID | str | None = None,
        reason_code: str | None = None, policy_revision: str | None = None,
        decision_id: str | None = None, arguments_digest: str | None = None,
        context_digest: str | None = None, details: dict[str, Any] | None = None,
    ) -> None:
        if tenant_id is None or principal_id is None:
            raise StoreError("tenant-scoped audit events require tenant and principal IDs")
        with self.pool.connection() as conn, conn.transaction():
                self._set_tenant_context(conn, tenant_id, principal_id)
                self._audit(
                    conn, event_type=event_type, tenant_id=tenant_id, principal_id=principal_id,
                    request_id=request_id, action=action, resource_id=resource_id,
                    permit_id=UUID(str(permit_id)) if permit_id else None,
                    execution_id=UUID(str(execution_id)) if execution_id else None,
                    reason_code=reason_code, policy_revision=policy_revision,
                    decision_id=decision_id, arguments_digest=arguments_digest,
                    context_digest=context_digest, details=details,
                )

    def claim_execution(
        self, *, permit_id: UUID | str, tenant_id: str, principal_id: str,
        action: str, resource_id: str, arguments_digest: str, context_digest: str,
        policy_revision: str, idempotency_key: str, context: dict[str, Any],
        request_id: str | None,
    ) -> ClaimResult:
        if not _IDEMPOTENCY_KEY.fullmatch(idempotency_key):
            return ClaimResult("rejected", reason="invalid_idempotency_key")
        permit_uuid = UUID(str(permit_id))
        request_digest = canonical_digest({
            "permit_id": str(permit_uuid), "action": action, "resource_id": resource_id,
            "arguments_digest": arguments_digest, "context_digest": context_digest,
            "policy_revision": policy_revision,
        })
        with self.pool.connection() as conn, conn.transaction():
                self._set_tenant_context(conn, tenant_id, principal_id)
                workload_mismatch = None
                workload_application_id: UUID | None = None
                if "workload" in context:
                    workload = context.get("workload")
                    if not isinstance(workload, dict) or not workload.get("application_id"):
                        workload_mismatch = "workload_not_approved"
                    else:
                        application_id = UUID(str(workload["application_id"]))
                        workload_application_id = application_id
                        application = conn.execute(
                            """
                            SELECT application_id, status
                            FROM public.paca_lock_ai_application_for_execution(%s, %s)
                            """,
                            (tenant_id, application_id),
                        ).fetchone()
                        if application is None:
                            workload_mismatch = "workload_unregistered"
                        elif application["status"] != "approved":
                            workload_mismatch = {
                                "pending": "workload_pending",
                                "suspended": "workload_suspended",
                                "revoked": "workload_revoked",
                            }.get(application["status"], "workload_not_approved")

                        if workload_mismatch is None:
                            # Serialize an in-flight protected action against activation,
                            # rollback and deactivation. A policy transition locks these
                            # same parent/version rows FOR UPDATE; this shared lock stays
                            # held until the atomic execution claim commits.
                            active_policy = conn.execute(
                                """
                                SELECT *
                                FROM public.paca_lock_active_ai_application_policy(
                                    %s, %s, %s
                                )
                                """,
                                (tenant_id, principal_id, application_id),
                            ).fetchone()
                            request_policy = context.get("enterprise_policy")
                            if active_policy is None:
                                if request_policy is not None:
                                    workload_mismatch = "enterprise_policy_changed"
                            elif not isinstance(request_policy, dict) or any(
                                str(request_policy.get(key)) != str(active_policy[key])
                                for key in (
                                    "policy_id", "policy_version_id",
                                    "version_number", "definition_digest",
                                )
                            ):
                                workload_mismatch = "enterprise_policy_changed"

                existing = conn.execute(
                    """
                    SELECT execution_id, request_digest, status, result_json, error_code
                    FROM authz_executions
                    WHERE tenant_id = %s AND principal_id = %s AND idempotency_key = %s
                    FOR UPDATE
                    """,
                    (tenant_id, principal_id, idempotency_key),
                ).fetchone()
                if existing and not workload_mismatch:
                    return self._existing_claim(existing, request_digest)

                permit = conn.execute(
                    """
                    SELECT * FROM authz_permits
                    WHERE permit_id = %s AND tenant_id = %s AND principal_id = %s
                    FOR UPDATE
                    """,
                    (permit_uuid, tenant_id, principal_id),
                ).fetchone()
                if not permit:
                    self._audit(
                        conn, request_id=request_id, tenant_id=tenant_id, principal_id=principal_id,
                        event_type="execution_rejected", reason_code="invalid_permit",
                        action=action, resource_id=resource_id, permit_id=permit_uuid,
                    )
                    return ClaimResult("rejected", reason="invalid_permit")

                mismatch = workload_mismatch
                permit_application_id = permit.get("workload_application_id")
                if not mismatch and permit_application_id != workload_application_id:
                    mismatch = "workload_identity_mismatch"
                if not mismatch and permit["status"] != "issued":
                    prior_by_permit = conn.execute(
                        """
                        SELECT execution_id, idempotency_key, request_digest, status, result_json, error_code
                        FROM authz_executions WHERE permit_id = %s FOR UPDATE
                        """,
                        (permit_uuid,),
                    ).fetchone()
                    if prior_by_permit and prior_by_permit["idempotency_key"] == idempotency_key:
                        return self._existing_claim(prior_by_permit, request_digest)
                    mismatch = "permit_not_issued"
                elif not mismatch and permit["expires_at"] <= datetime.now(UTC):
                    conn.execute(
                        "UPDATE authz_permits SET status = 'expired', updated_at = now() WHERE permit_id = %s",
                        (permit_uuid,),
                    )
                    mismatch = "permit_expired"
                elif not mismatch and (
                    permit["action"] != action or permit["resource_id"] != resource_id
                ):
                    mismatch = "operation_mismatch"
                elif not mismatch and permit["arguments_digest"].strip() != arguments_digest:
                    mismatch = "arguments_mismatch"
                elif not mismatch and permit["policy_revision"] != policy_revision:
                    mismatch = "stale_policy"
                elif not mismatch and permit["context_digest"].strip() != context_digest:
                    mismatch = "context_changed"

                if not mismatch:
                    resource = conn.execute(
                        """
                        SELECT tenant_id, resource_id, owner_id, kind, status, attributes
                        FROM public.paca_lock_resource_for_execution(%s, %s)
                        """,
                        (tenant_id, resource_id),
                    ).fetchone()
                    if not resource:
                        mismatch = "resource_not_found"
                    else:
                        locked_context = {
                            "principal": context.get("principal"),
                            "action": action,
                            "resource": {
                                "id": resource["resource_id"],
                                "tenant_id": resource["tenant_id"],
                                "owner_id": resource["owner_id"],
                                "kind": resource["kind"],
                                "status": resource["status"],
                                "attributes": resource["attributes"] or {},
                            },
                            **(
                                {"workload": context["workload"]}
                                if "workload" in context
                                else {}
                            ),
                            **(
                                {"enterprise_policy": context["enterprise_policy"]}
                                if "enterprise_policy" in context
                                else {}
                            ),
                            **(
                                {"data_protection": context["data_protection"]}
                                if "data_protection" in context
                                else {}
                            ),
                            "arguments": context.get("arguments"),
                        }
                        if canonical_digest(locked_context) != context_digest:
                            mismatch = "context_changed"

                if mismatch:
                    if mismatch in {
                        "context_changed", "resource_not_found", "stale_policy",
                        "workload_unregistered", "workload_pending", "workload_suspended",
                        "workload_revoked", "workload_not_approved",
                        "workload_identity_mismatch", "enterprise_policy_changed",
                    }:
                        conn.execute(
                            """
                            UPDATE authz_permits SET status = 'revoked', updated_at = now()
                            WHERE permit_id = %s AND status = 'issued'
                            """,
                            (permit_uuid,),
                        )
                    self._audit(
                        conn, request_id=request_id, tenant_id=tenant_id, principal_id=principal_id,
                        event_type="execution_rejected", reason_code=mismatch, action=action,
                        resource_id=resource_id, permit_id=permit_uuid,
                        policy_revision=permit["policy_revision"],
                        arguments_digest=arguments_digest, context_digest=context_digest,
                    )
                    return ClaimResult("rejected", reason=mismatch)

                execution_id = uuid4()
                inserted = conn.execute(
                    """
                    INSERT INTO authz_executions
                    (execution_id, permit_id, tenant_id, principal_id, workload_subject,
                     workload_application_id, idempotency_key, request_digest, status)
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, 'executing')
                    ON CONFLICT DO NOTHING
                    RETURNING execution_id
                    """,
                    (
                        execution_id, permit_uuid, tenant_id, principal_id,
                        (context.get("workload") or {}).get("subject"),
                        workload_application_id, idempotency_key, request_digest,
                    ),
                ).fetchone()
                if not inserted:
                    conflict = conn.execute(
                        """
                        SELECT execution_id, request_digest, status, result_json, error_code
                        FROM authz_executions
                        WHERE permit_id = %s OR
                              (tenant_id = %s AND principal_id = %s AND idempotency_key = %s)
                        ORDER BY created_at DESC LIMIT 1 FOR UPDATE
                        """,
                        (permit_uuid, tenant_id, principal_id, idempotency_key),
                    ).fetchone()
                    if conflict:
                        return self._existing_claim(conflict, request_digest)
                    return ClaimResult("conflict", reason="idempotency_conflict")

                conn.execute(
                    "UPDATE authz_permits SET status = 'executing', updated_at = now() WHERE permit_id = %s",
                    (permit_uuid,),
                )
                self._audit(
                    conn, request_id=request_id, tenant_id=tenant_id, principal_id=principal_id,
                    event_type="execution_started", action=action, resource_id=resource_id,
                    permit_id=permit_uuid, execution_id=execution_id,
                    policy_revision=policy_revision, arguments_digest=arguments_digest,
                    context_digest=context_digest,
                )
                return ClaimResult("claimed", execution_id=str(execution_id), status="executing")

    def finish_execution(
        self, *, execution_id: UUID | str, tenant_id: str, principal_id: str,
        outcome: str, result: dict[str, Any] | None,
        error_code: str | None, request_id: str | None,
    ) -> None:
        if outcome not in {"succeeded", "failed", "unknown"}:
            raise ValueError("invalid_execution_outcome")
        if result is not None:
            json.dumps(result, allow_nan=False)
        execution_uuid = UUID(str(execution_id))
        with self.pool.connection() as conn, conn.transaction():
                self._set_tenant_context(conn, tenant_id, principal_id)
                row = conn.execute(
                    """
                    UPDATE authz_executions
                    SET status = %s, result_json = %s, error_code = %s, finished_at = now()
                    WHERE execution_id = %s
                      AND tenant_id = %s AND principal_id = %s AND status = 'executing'
                    RETURNING permit_id, tenant_id, principal_id
                    """,
                    (
                        outcome, Jsonb(result) if result is not None else None,
                        error_code, execution_uuid, tenant_id, principal_id,
                    ),
                ).fetchone()
                if not row:
                    raise StoreError("execution_state_changed_before_completion")
                conn.execute(
                    """UPDATE authz_permits SET status = %s, updated_at = now()
                       WHERE permit_id = %s AND tenant_id = %s AND principal_id = %s""",
                    (outcome, row["permit_id"], row["tenant_id"], row["principal_id"]),
                )
                self._audit(
                    conn, request_id=request_id, tenant_id=row["tenant_id"],
                    principal_id=row["principal_id"], event_type=f"execution_{outcome}",
                    permit_id=row["permit_id"], execution_id=execution_uuid,
                    reason_code=error_code,
                )


    def get_execution_status(
        self,
        execution_id: UUID | str,
        tenant_id: str,
        principal_id: str,
        *,
        workload_subject: str | None = None,
    ) -> dict[str, Any] | None:
        """Return status metadata only; result data is retrievable only via the authorized idempotent retry."""
        with self.pool.connection() as conn, conn.transaction():
            self._set_tenant_context(conn, tenant_id, principal_id)
            if workload_subject is not None:
                registered = conn.execute(
                    """
                    SELECT application_id
                    FROM public.ai_applications
                    WHERE tenant_id = %s AND workload_subject = %s
                    """,
                    (tenant_id, workload_subject),
                ).fetchone()
                if registered is None:
                    return None
                current_application = conn.execute(
                    """
                    SELECT application_id, status
                    FROM public.paca_lock_ai_application_for_execution(%s, %s)
                    """,
                    (tenant_id, registered["application_id"]),
                ).fetchone()
                if current_application is None or current_application["status"] != "approved":
                    return None
            row = conn.execute(
                """
                SELECT e.execution_id, e.status, e.error_code, e.created_at, e.started_at,
                       e.finished_at, p.action, p.resource_id, p.policy_revision
                FROM authz_executions e
                JOIN authz_permits p
                  ON p.permit_id = e.permit_id
                 AND p.tenant_id = e.tenant_id
                 AND p.principal_id = e.principal_id
                WHERE e.execution_id = %s
                  AND e.tenant_id = %s
                  AND e.principal_id = %s
                  AND (%s::text IS NULL OR e.workload_subject = %s::text)
                """,
                (
                    UUID(str(execution_id)), tenant_id, principal_id,
                    workload_subject, workload_subject,
                ),
            ).fetchone()
        if not row:
            return None
        return {
            "execution_id": str(row["execution_id"]),
            "status": row["status"],
            "error_code": row["error_code"],
            "action": row["action"],
            "resource_id": row["resource_id"],
            "policy_revision": row["policy_revision"],
            "created_at": row["created_at"].isoformat(),
            "started_at": row["started_at"].isoformat(),
            "finished_at": row["finished_at"].isoformat() if row["finished_at"] else None,
        }

    @staticmethod
    def _existing_claim(existing: dict[str, Any], request_digest: str) -> ClaimResult:
        if existing["request_digest"].strip() != request_digest:
            return ClaimResult("conflict", reason="idempotency_key_reused_for_different_request")
        status = existing["status"]
        result = existing.get("result_json")
        if status == "succeeded":
            return ClaimResult(
                "replayed_success", execution_id=str(existing["execution_id"]),
                status=status, result=result if isinstance(result, dict) else {},
            )
        if status == "executing":
            return ClaimResult("in_progress", execution_id=str(existing["execution_id"]), status=status)
        if status == "unknown":
            return ClaimResult(
                "outcome_unknown", execution_id=str(existing["execution_id"]),
                status=status, reason=existing.get("error_code") or "execution_outcome_unknown",
            )
        return ClaimResult(
            "failed", execution_id=str(existing["execution_id"]), status=status,
            reason=existing.get("error_code") or "execution_failed",
        )

    @staticmethod
    def _permit(row: dict[str, Any]) -> PermitRecord:
        return PermitRecord(
            permit_id=str(row["permit_id"]), tenant_id=row["tenant_id"], principal_id=row["principal_id"],
            action=row["action"], resource_id=row["resource_id"],
            arguments_digest=row["arguments_digest"].strip(), context_digest=row["context_digest"].strip(),
            policy_revision=row["policy_revision"], decision_id=row["decision_id"], status=row["status"],
            expires_at=row["expires_at"],
        )

    @staticmethod
    def _audit(
        conn: Any, *, event_type: str, tenant_id: str | None, principal_id: str | None,
        request_id: str | None = None, action: str | None = None, resource_id: str | None = None,
        permit_id: UUID | None = None, execution_id: UUID | None = None,
        reason_code: str | None = None, policy_revision: str | None = None,
        decision_id: str | None = None, arguments_digest: str | None = None,
        context_digest: str | None = None, details: dict[str, Any] | None = None,
    ) -> None:
        conn.execute(
            """
            INSERT INTO audit_events
            (request_id, tenant_id, principal_id, event_type, action, resource_id, permit_id,
             execution_id, reason_code, policy_revision, decision_id, arguments_digest,
             context_digest, details)
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
            """,
            (
                request_id, tenant_id, principal_id, event_type, action, resource_id, permit_id,
                execution_id, reason_code, policy_revision, decision_id, arguments_digest,
                context_digest, Jsonb(details or {}),
            ),
        )

                       ) THEN request_id END AS request_id,
                       CASE WHEN action = 'governance.report.export' THEN policy_revision END AS policy_revision
                FROM public.audit_events
                WHERE tenant_id = %s
                  AND occurred_at >= now() - interval '24 hours'
                ORDER BY event_id DESC
                LIMIT %s
                """,
                (tenant_id, limit),
            ).fetchall()

        def counts(rows: list[dict[str, Any]], field: str, expected: tuple[str, ...]) -> dict[str, int]:
            result = {value: 0 for value in expected}
            for row in rows:
                value = row[field]
                if value in result:
                    result[value] = int(row["total"])
            return result

        app_by_status = counts(application_counts, "status", application_statuses)
        risk_by_status = counts(risk_counts, "status", risk_statuses)
        risk_by_severity = counts(risk_severity_counts, "severity", severities)
        alert_by_status = counts(alert_counts, "status", alert_statuses)
        alert_by_severity = counts(alert_severity_counts, "severity", severities)
        incident_by_status = counts(incident_counts, "status", incident_statuses)
        incident_by_severity = counts(incident_severity_counts, "severity", severities)
        mitigation_statuses = ("open", "in_progress", "completed", "cancelled")
        evidence_statuses = ("pending", "accepted", "rejected")
        mitigation_by_status = counts(mitigation_counts, "status", mitigation_statuses)
        evidence_by_status = counts(
            mitigation_evidence_counts, "verification_status", evidence_statuses
        )

        return {
            "generated_at": datetime.now(UTC),
            "window": {"audit_events": "last_24_hours"},
            "summary": {
                "applications": {
                    "total": sum(app_by_status.values()),
                    "by_status": app_by_status,
                },
                "risks": {
                    "total": sum(risk_by_status.values()),
                    "by_status": risk_by_status,
                    "by_severity": risk_by_severity,
                    "overdue_reviews": int(overdue_risks["total"]),
                },
                "mitigations": {
                    "total": sum(mitigation_by_status.values()),
                    "by_status": mitigation_by_status,
                    "overdue": int(overdue_mitigations["total"]),
                },
                "mitigation_evidence": {
                    "total": sum(evidence_by_status.values()),
                    "by_verification_status": evidence_by_status,
                },
                "alerts": {
                    "total": sum(alert_by_status.values()),
                    "by_status": alert_by_status,
                    "active_by_severity": alert_by_severity,
                },
                "incidents": {
                    "total": sum(incident_by_status.values()),
                    "by_status": incident_by_status,
                    "active_by_severity": incident_by_severity,
                },
                "events": {
                    "last_24_hours": int(recent_event_count["total"]),
                    "by_type": {
                        row["event_type"]: int(row["total"]) for row in event_counts
                    },
                },
            },
            "items": {
                "applications": [dict(row) for row in applications],
                "risks": [dict(row) for row in risks],
                "mitigations": [dict(row) for row in mitigations],
                "mitigation_evidence": [dict(row) for row in mitigation_evidence],
                "alerts": [dict(row) for row in alerts],
                "incidents": [dict(row) for row in incidents],
                "events": [dict(row) for row in events],
            },
            "limit_per_category": limit,
        }

    def issue_permit(
        self,
        *,
        tenant_id: str,
        principal_id: str,
        action: str,
        resource_id: str,
        arguments_digest: str,
        context_digest: str,
        policy_revision: str,
        decision_id: str | None,
        ttl_seconds: int,
        request_id: str | None,
        workload_application_id: UUID | str | None = None,
    ) -> PermitRecord:
        permit_id = uuid4()
        expires_at = datetime.now(UTC) + timedelta(seconds=ttl_seconds)
        with self.pool.connection() as conn, conn.transaction():
                self._set_tenant_context(conn, tenant_id, principal_id)
                if workload_application_id is not None:
                    application = conn.execute(
                        """
                        SELECT application_id, status
                        FROM public.paca_lock_ai_application_for_execution(%s, %s)
                        """,
                        (tenant_id, UUID(str(workload_application_id))),
                    ).fetchone()
                    if application is None:
                        raise WorkloadApprovalError("workload_unregistered")
                    if application["status"] != "approved":
                        reason = {
                            "pending": "workload_pending",
                            "suspended": "workload_suspended",
                            "revoked": "workload_revoked",
                        }.get(application["status"], "workload_not_approved")
                        raise WorkloadApprovalError(reason)
                conn.execute(
                    """
                    INSERT INTO authz_permits
                    (permit_id, tenant_id, principal_id, action, resource_id, arguments_digest,
                     context_digest, policy_revision, decision_id, status, expires_at,
                     workload_application_id)
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, 'issued', %s, %s)
                    """,
                    (
                        permit_id, tenant_id, principal_id, action, resource_id,
                        arguments_digest, context_digest, policy_revision, decision_id, expires_at,
                        UUID(str(workload_application_id)) if workload_application_id is not None else None,
                    ),
                )
                self._audit(
                    conn, request_id=request_id, tenant_id=tenant_id, principal_id=principal_id,
                    event_type="permit_issued", action=action, resource_id=resource_id,
                    permit_id=permit_id, policy_revision=policy_revision, decision_id=decision_id,
                    arguments_digest=arguments_digest, context_digest=context_digest,
                    details={"ttl_seconds": ttl_seconds},
                )
        return PermitRecord(
            permit_id=str(permit_id), tenant_id=tenant_id, principal_id=principal_id,
            action=action, resource_id=resource_id, arguments_digest=arguments_digest,
            context_digest=context_digest, policy_revision=policy_revision, decision_id=decision_id,
            status="issued", expires_at=expires_at,
        )

    def get_permit(
        self, permit_id: UUID | str, tenant_id: str, principal_id: str
    ) -> PermitRecord | None:
        with self.pool.connection() as conn, conn.transaction():
            self._set_tenant_context(conn, tenant_id, principal_id)
            row = conn.execute(
                """
                SELECT * FROM authz_permits
                WHERE permit_id = %s AND tenant_id = %s AND principal_id = %s
                """,
                (UUID(str(permit_id)), tenant_id, principal_id),
            ).fetchone()
        return self._permit(row) if row else None

    def revoke_permit(
        self, permit_id: UUID | str, tenant_id: str, principal_id: str, reason: str,
        request_id: str | None,
    ) -> None:
        with self.pool.connection() as conn, conn.transaction():
                self._set_tenant_context(conn, tenant_id, principal_id)
                row = conn.execute(
                    """
                    UPDATE authz_permits SET status = 'revoked', updated_at = now()
                    WHERE permit_id = %s AND tenant_id = %s AND principal_id = %s AND status = 'issued'
                    RETURNING action, resource_id, policy_revision, arguments_digest, context_digest
                    """,
                    (UUID(str(permit_id)), tenant_id, principal_id),
                ).fetchone()
                if row:
                    self._audit(
                        conn, request_id=request_id, tenant_id=tenant_id, principal_id=principal_id,
                        event_type="permit_revoked", action=row["action"], resource_id=row["resource_id"],
                        permit_id=UUID(str(permit_id)), reason_code=reason,
                        policy_revision=row["policy_revision"],
                        arguments_digest=row["arguments_digest"], context_digest=row["context_digest"],
                    )

    def record_audit(
        self, *, event_type: str, tenant_id: str | None, principal_id: str | None,
        request_id: str | None, action: str | None = None, resource_id: str | None = None,
        permit_id: UUID | str | None = None, execution_id: UUID | str | None = None,
        reason_code: str | None = None, policy_revision: str | None = None,
        decision_id: str | None = None, arguments_digest: str | None = None,
        context_digest: str | None = None, details: dict[str, Any] | None = None,
    ) -> None:
        if tenant_id is None or principal_id is None:
            raise StoreError("tenant-scoped audit events require tenant and principal IDs")
        with self.pool.connection() as conn, conn.transaction():
                self._set_tenant_context(conn, tenant_id, principal_id)
                self._audit(
                    conn, event_type=event_type, tenant_id=tenant_id, principal_id=principal_id,
                    request_id=request_id, action=action, resource_id=resource_id,
                    permit_id=UUID(str(permit_id)) if permit_id else None,
                    execution_id=UUID(str(execution_id)) if execution_id else None,
                    reason_code=reason_code, policy_revision=policy_revision,
                    decision_id=decision_id, arguments_digest=arguments_digest,
                    context_digest=context_digest, details=details,
                )

    def claim_execution(
        self, *, permit_id: UUID | str, tenant_id: str, principal_id: str,
        action: str, resource_id: str, arguments_digest: str, context_digest: str,
        policy_revision: str, idempotency_key: str, context: dict[str, Any],
        request_id: str | None,
    ) -> ClaimResult:
        if not _IDEMPOTENCY_KEY.fullmatch(idempotency_key):
            return ClaimResult("rejected", reason="invalid_idempotency_key")
        permit_uuid = UUID(str(permit_id))
        request_digest = canonical_digest({
            "permit_id": str(permit_uuid), "action": action, "resource_id": resource_id,
            "arguments_digest": arguments_digest, "context_digest": context_digest,
            "policy_revision": policy_revision,
        })
        with self.pool.connection() as conn, conn.transaction():
                self._set_tenant_context(conn, tenant_id, principal_id)
                workload_mismatch = None
                workload_application_id: UUID | None = None
                if "workload" in context:
                    workload = context.get("workload")
                    if not isinstance(workload, dict) or not workload.get("application_id"):
                        workload_mismatch = "workload_not_approved"
                    else:
                        application_id = UUID(str(workload["application_id"]))
                        workload_application_id = application_id
                        application = conn.execute(
                            """
                            SELECT application_id, status
                            FROM public.paca_lock_ai_application_for_execution(%s, %s)
                            """,
                            (tenant_id, application_id),
                        ).fetchone()
                        if application is None:
                            workload_mismatch = "workload_unregistered"
                        elif application["status"] != "approved":
                            workload_mismatch = {
                                "pending": "workload_pending",
                                "suspended": "workload_suspended",
                                "revoked": "workload_revoked",
                            }.get(application["status"], "workload_not_approved")

                        if workload_mismatch is None:
                            # Serialize an in-flight protected action against activation,
                            # rollback and deactivation. A policy transition locks these
                            # same parent/version rows FOR UPDATE; this shared lock stays
                            # held until the atomic execution claim commits.
                            active_policy = conn.execute(
                                """
                                SELECT *
                                FROM public.paca_lock_active_ai_application_policy(
                                    %s, %s, %s
                                )
                                """,
                                (tenant_id, principal_id, application_id),
                            ).fetchone()
                            request_policy = context.get("enterprise_policy")
                            if active_policy is None:
                                if request_policy is not None:
                                    workload_mismatch = "enterprise_policy_changed"
                            elif not isinstance(request_policy, dict) or any(
                                str(request_policy.get(key)) != str(active_policy[key])
                                for key in (
                                    "policy_id", "policy_version_id",
                                    "version_number", "definition_digest",
                                )
                            ):
                                workload_mismatch = "enterprise_policy_changed"

                existing = conn.execute(
                    """
                    SELECT execution_id, request_digest, status, result_json, error_code
                    FROM authz_executions
                    WHERE tenant_id = %s AND principal_id = %s AND idempotency_key = %s
                    FOR UPDATE
                    """,
                    (tenant_id, principal_id, idempotency_key),
                ).fetchone()
                if existing and not workload_mismatch:
                    return self._existing_claim(existing, request_digest)

                permit = conn.execute(
                    """
                    SELECT * FROM authz_permits
                    WHERE permit_id = %s AND tenant_id = %s AND principal_id = %s
                    FOR UPDATE
                    """,
                    (permit_uuid, tenant_id, principal_id),
                ).fetchone()
                if not permit:
                    self._audit(
                        conn, request_id=request_id, tenant_id=tenant_id, principal_id=principal_id,
                        event_type="execution_rejected", reason_code="invalid_permit",
                        action=action, resource_id=resource_id, permit_id=permit_uuid,
                    )
                    return ClaimResult("rejected", reason="invalid_permit")

                mismatch = workload_mismatch
                permit_application_id = permit.get("workload_application_id")
                if not mismatch and permit_application_id != workload_application_id:
                    mismatch = "workload_identity_mismatch"
                if not mismatch and permit["status"] != "issued":
                    prior_by_permit = conn.execute(
                        """
                        SELECT execution_id, idempotency_key, request_digest, status, result_json, error_code
                        FROM authz_executions WHERE permit_id = %s FOR UPDATE
                        """,
                        (permit_uuid,),
                    ).fetchone()
                    if prior_by_permit and prior_by_permit["idempotency_key"] == idempotency_key:
                        return self._existing_claim(prior_by_permit, request_digest)
                    mismatch = "permit_not_issued"
                elif not mismatch and permit["expires_at"] <= datetime.now(UTC):
                    conn.execute(
                        "UPDATE authz_permits SET status = 'expired', updated_at = now() WHERE permit_id = %s",
                        (permit_uuid,),
                    )
                    mismatch = "permit_expired"
                elif not mismatch and (
                    permit["action"] != action or permit["resource_id"] != resource_id
                ):
                    mismatch = "operation_mismatch"
                elif not mismatch and permit["arguments_digest"].strip() != arguments_digest:
                    mismatch = "arguments_mismatch"
                elif not mismatch and permit["policy_revision"] != policy_revision:
                    mismatch = "stale_policy"
                elif not mismatch and permit["context_digest"].strip() != context_digest:
                    mismatch = "context_changed"

                if not mismatch:
                    resource = conn.execute(
                        """
                        SELECT tenant_id, resource_id, owner_id, kind, status, attributes
                        FROM public.paca_lock_resource_for_execution(%s, %s)
                        """,
                        (tenant_id, resource_id),
                    ).fetchone()
                    if not resource:
                        mismatch = "resource_not_found"
                    else:
                        locked_context = {
                            "principal": context.get("principal"),
                            "action": action,
                            "resource": {
                                "id": resource["resource_id"],
                                "tenant_id": resource["tenant_id"],
                                "owner_id": resource["owner_id"],
                                "kind": resource["kind"],
                                "status": resource["status"],
                                "attributes": resource["attributes"] or {},
                            },
                            **(
                                {"workload": context["workload"]}
                                if "workload" in context
                                else {}
                            ),
                            **(
                                {"enterprise_policy": context["enterprise_policy"]}
                                if "enterprise_policy" in context
                                else {}
                            ),
                            **(
                                {"data_protection": context["data_protection"]}
                                if "data_protection" in context
                                else {}
                            ),
                            "arguments": context.get("arguments"),
                        }
                        if canonical_digest(locked_context) != context_digest:
                            mismatch = "context_changed"

                if mismatch:
                    if mismatch in {
                        "context_changed", "resource_not_found", "stale_policy",
                        "workload_unregistered", "workload_pending", "workload_suspended",
                        "workload_revoked", "workload_not_approved",
                        "workload_identity_mismatch", "enterprise_policy_changed",
                    }:
                        conn.execute(
                            """
                            UPDATE authz_permits SET status = 'revoked', updated_at = now()
                            WHERE permit_id = %s AND status = 'issued'
                            """,
                            (permit_uuid,),
                        )
                    self._audit(
                        conn, request_id=request_id, tenant_id=tenant_id, principal_id=principal_id,
                        event_type="execution_rejected", reason_code=mismatch, action=action,
                        resource_id=resource_id, permit_id=permit_uuid,
                        policy_revision=permit["policy_revision"],
                        arguments_digest=arguments_digest, context_digest=context_digest,
                    )
                    return ClaimResult("rejected", reason=mismatch)

                execution_id = uuid4()
                inserted = conn.execute(
                    """
                    INSERT INTO authz_executions
                    (execution_id, permit_id, tenant_id, principal_id, workload_subject,
                     workload_application_id, idempotency_key, request_digest, status)
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, 'executing')
                    ON CONFLICT DO NOTHING
                    RETURNING execution_id
                    """,
                    (
                        execution_id, permit_uuid, tenant_id, principal_id,
                        (context.get("workload") or {}).get("subject"),
                        workload_application_id, idempotency_key, request_digest,
                    ),
                ).fetchone()
                if not inserted:
                    conflict = conn.execute(
                        """
                        SELECT execution_id, request_digest, status, result_json, error_code
                        FROM authz_executions
                        WHERE permit_id = %s OR
                              (tenant_id = %s AND principal_id = %s AND idempotency_key = %s)
                        ORDER BY created_at DESC LIMIT 1 FOR UPDATE
                        """,
                        (permit_uuid, tenant_id, principal_id, idempotency_key),
                    ).fetchone()
                    if conflict:
                        return self._existing_claim(conflict, request_digest)
                    return ClaimResult("conflict", reason="idempotency_conflict")

                conn.execute(
                    "UPDATE authz_permits SET status = 'executing', updated_at = now() WHERE permit_id = %s",
                    (permit_uuid,),
                )
                self._audit(
                    conn, request_id=request_id, tenant_id=tenant_id, principal_id=principal_id,
                    event_type="execution_started", action=action, resource_id=resource_id,
                    permit_id=permit_uuid, execution_id=execution_id,
                    policy_revision=policy_revision, arguments_digest=arguments_digest,
                    context_digest=context_digest,
                )
                return ClaimResult("claimed", execution_id=str(execution_id), status="executing")

    def finish_execution(
        self, *, execution_id: UUID | str, tenant_id: str, principal_id: str,
        outcome: str, result: dict[str, Any] | None,
        error_code: str | None, request_id: str | None,
    ) -> None:
        if outcome not in {"succeeded", "failed", "unknown"}:
            raise ValueError("invalid_execution_outcome")
        if result is not None:
            json.dumps(result, allow_nan=False)
        execution_uuid = UUID(str(execution_id))
        with self.pool.connection() as conn, conn.transaction():
                self._set_tenant_context(conn, tenant_id, principal_id)
                row = conn.execute(
                    """
                    UPDATE authz_executions
                    SET status = %s, result_json = %s, error_code = %s, finished_at = now()
                    WHERE execution_id = %s
                      AND tenant_id = %s AND principal_id = %s AND status = 'executing'
                    RETURNING permit_id, tenant_id, principal_id
                    """,
                    (
                        outcome, Jsonb(result) if result is not None else None,
                        error_code, execution_uuid, tenant_id, principal_id,
                    ),
                ).fetchone()
                if not row:
                    raise StoreError("execution_state_changed_before_completion")
                conn.execute(
                    """UPDATE authz_permits SET status = %s, updated_at = now()
                       WHERE permit_id = %s AND tenant_id = %s AND principal_id = %s""",
                    (outcome, row["permit_id"], row["tenant_id"], row["principal_id"]),
                )
                self._audit(
                    conn, request_id=request_id, tenant_id=row["tenant_id"],
                    principal_id=row["principal_id"], event_type=f"execution_{outcome}",
                    permit_id=row["permit_id"], execution_id=execution_uuid,
                    reason_code=error_code,
                )


    def get_execution_status(
        self,
        execution_id: UUID | str,
        tenant_id: str,
        principal_id: str,
        *,
        workload_subject: str | None = None,
    ) -> dict[str, Any] | None:
        """Return status metadata only; result data is retrievable only via the authorized idempotent retry."""
        with self.pool.connection() as conn, conn.transaction():
            self._set_tenant_context(conn, tenant_id, principal_id)
            if workload_subject is not None:
                registered = conn.execute(
                    """
                    SELECT application_id
                    FROM public.ai_applications
                    WHERE tenant_id = %s AND workload_subject = %s
                    """,
                    (tenant_id, workload_subject),
                ).fetchone()
                if registered is None:
                    return None
                current_application = conn.execute(
                    """
                    SELECT application_id, status
                    FROM public.paca_lock_ai_application_for_execution(%s, %s)
                    """,
                    (tenant_id, registered["application_id"]),
                ).fetchone()
                if current_application is None or current_application["status"] != "approved":
                    return None
            row = conn.execute(
                """
                SELECT e.execution_id, e.status, e.error_code, e.created_at, e.started_at,
                       e.finished_at, p.action, p.resource_id, p.policy_revision
                FROM authz_executions e
                JOIN authz_permits p
                  ON p.permit_id = e.permit_id
                 AND p.tenant_id = e.tenant_id
                 AND p.principal_id = e.principal_id
                WHERE e.execution_id = %s
                  AND e.tenant_id = %s
                  AND e.principal_id = %s
                  AND (%s::text IS NULL OR e.workload_subject = %s::text)
                """,
                (
                    UUID(str(execution_id)), tenant_id, principal_id,
                    workload_subject, workload_subject,
                ),
            ).fetchone()
        if not row:
            return None
        return {
            "execution_id": str(row["execution_id"]),
            "status": row["status"],
            "error_code": row["error_code"],
            "action": row["action"],
            "resource_id": row["resource_id"],
            "policy_revision": row["policy_revision"],
            "created_at": row["created_at"].isoformat(),
            "started_at": row["started_at"].isoformat(),
            "finished_at": row["finished_at"].isoformat() if row["finished_at"] else None,
        }

    @staticmethod
    def _existing_claim(existing: dict[str, Any], request_digest: str) -> ClaimResult:
        if existing["request_digest"].strip() != request_digest:
            return ClaimResult("conflict", reason="idempotency_key_reused_for_different_request")
        status = existing["status"]
        result = existing.get("result_json")
        if status == "succeeded":
            return ClaimResult(
                "replayed_success", execution_id=str(existing["execution_id"]),
                status=status, result=result if isinstance(result, dict) else {},
            )
        if status == "executing":
            return ClaimResult("in_progress", execution_id=str(existing["execution_id"]), status=status)
        if status == "unknown":
            return ClaimResult(
                "outcome_unknown", execution_id=str(existing["execution_id"]),
                status=status, reason=existing.get("error_code") or "execution_outcome_unknown",
            )
        return ClaimResult(
            "failed", execution_id=str(existing["execution_id"]), status=status,
            reason=existing.get("error_code") or "execution_failed",
        )

    @staticmethod
    def _permit(row: dict[str, Any]) -> PermitRecord:
        return PermitRecord(
            permit_id=str(row["permit_id"]), tenant_id=row["tenant_id"], principal_id=row["principal_id"],
            action=row["action"], resource_id=row["resource_id"],
            arguments_digest=row["arguments_digest"].strip(), context_digest=row["context_digest"].strip(),
            policy_revision=row["policy_revision"], decision_id=row["decision_id"], status=row["status"],
            expires_at=row["expires_at"],
        )

    @staticmethod
    def _audit(
        conn: Any, *, event_type: str, tenant_id: str | None, principal_id: str | None,
        request_id: str | None = None, action: str | None = None, resource_id: str | None = None,
        permit_id: UUID | None = None, execution_id: UUID | None = None,
        reason_code: str | None = None, policy_revision: str | None = None,
        decision_id: str | None = None, arguments_digest: str | None = None,
        context_digest: str | None = None, details: dict[str, Any] | None = None,
    ) -> None:
        conn.execute(
            """
            INSERT INTO audit_events
            (request_id, tenant_id, principal_id, event_type, action, resource_id, permit_id,
             execution_id, reason_code, policy_revision, decision_id, arguments_digest,
             context_digest, details)
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
            """,
            (
                request_id, tenant_id, principal_id, event_type, action, resource_id, permit_id,
                execution_id, reason_code, policy_revision, decision_id, arguments_digest,
                context_digest, Jsonb(details or {}),
            ),
        )
