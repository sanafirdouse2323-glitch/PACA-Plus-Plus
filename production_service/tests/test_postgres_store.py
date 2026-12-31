from __future__ import annotations

import hashlib
import os
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID, uuid4

import psycopg
import pytest
from fastapi.testclient import TestClient
from psycopg.errors import InsufficientPrivilege
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb

from paca_service.adapters import AdapterRouter
from paca_service.app import create_app
from paca_service.auth import Principal
from paca_service.config import Settings
from paca_service.evidence_vault import EvidenceVault
from paca_service.security import canonical_digest
from paca_service.store import (
    AlertVersionConflict,
    ApplicationTransitionError,
    EnterprisePolicyTransitionError,
    IncidentContainmentBlocked,
    IncidentUpdateError,
    PostgresStore,
    WorkloadApprovalError,
)

DATABASE_URL = os.getenv("PACA_TEST_DATABASE_URL")
ADMIN_DATABASE_URL = os.getenv("PACA_TEST_ADMIN_DATABASE_URL")
pytestmark = pytest.mark.skipif(
    not DATABASE_URL or not ADMIN_DATABASE_URL,
    reason="PACA_TEST_DATABASE_URL and PACA_TEST_ADMIN_DATABASE_URL are required",
)


class TestPostgresStoreIntegration:
    def setup_method(self):
        self.store = PostgresStore(
            DATABASE_URL,
            bytes.fromhex(os.environ["PACA_TENANT_CONTEXT_HMAC_KEY"]),
            os.getenv("PACA_TENANT_CONTEXT_KEY_ID", "v1"),
        )
        self.store.open()
        self.tenant_id = "test-" + uuid4().hex
        self.principal_id = "integration-user"
        self.resource_id = "file-" + uuid4().hex
        self.attributes = {"relative_path": "integration.txt"}

        # Trusted resource metadata is provisioned by an administrator, not
        # by the restricted API role under test.
        with psycopg.connect(ADMIN_DATABASE_URL, row_factory=dict_row) as admin:
            admin.execute(
                """
                INSERT INTO protected_resources
                    (tenant_id, resource_id, owner_id, kind, status, attributes)
                VALUES (%s, %s, %s, 'file', 'active', %s)
                """,
                (self.tenant_id, self.resource_id, self.principal_id, Jsonb(self.attributes)),
            )

        self.context = {
            "principal": {
                "id": self.principal_id, "tenant_id": self.tenant_id,
                "roles": [], "scopes": ["file:read"], "tools": [],
            },
            "action": "file.read",
            "resource": {
                "id": self.resource_id, "tenant_id": self.tenant_id,
                "owner_id": self.principal_id, "kind": "file", "status": "active",
                "attributes": self.attributes,
            },
            "arguments": {},
        }
        self.arguments_digest = canonical_digest({})
        self.context_digest = canonical_digest(self.context)
        self.permit = self.store.issue_permit(
            tenant_id=self.tenant_id, principal_id=self.principal_id,
            action="file.read", resource_id=self.resource_id,
            arguments_digest=self.arguments_digest, context_digest=self.context_digest,
            policy_revision="test-revision", decision_id="test-decision",
            ttl_seconds=60, request_id="test-request",
        )

    def teardown_method(self):
        self.store.close()

    def claim(self, key: str, *, replay_execution_id: UUID | None = None):
        return self.store.claim_execution(
            permit_id=self.permit.permit_id,
            tenant_id=self.tenant_id,
            principal_id=self.principal_id,
            action="file.read",
            resource_id=self.resource_id,
            arguments_digest=self.arguments_digest,
            context_digest=self.context_digest,
            policy_revision="test-revision",
            idempotency_key=key,
            context=self.context,
            request_id="test-request",
            replay_execution_id=replay_execution_id,
        )

    def test_shared_proof_replay_and_subject_cutoff(self):
        self.store.identity_controls_ready(dpop_enabled=True, revocation_enabled=True)
        now = int(datetime.now(UTC).timestamp())
        jkt, jti = "A" * 43, uuid4().hex

        def consume(_):
            return self.store.consume_dpop_proof(
                self.tenant_id, self.principal_id, jkt, jti, now + 60,
            )

        with ThreadPoolExecutor(max_workers=2) as workers:
            assert sorted(workers.map(consume, range(2))) == [False, True]
        assert not self.store.consume_dpop_proof(
            self.tenant_id + "-other", self.principal_id, jkt, jti, now + 60,
        )
        with psycopg.connect(ADMIN_DATABASE_URL) as admin:
            admin.execute(
                """INSERT INTO paca_private.subject_token_cutoffs
                       (tenant_id, subject_id, reject_issued_at_or_before)
                   VALUES (%s, %s, %s)""",
                (self.tenant_id, self.principal_id, now),
            )
        assert not self.store.token_is_active(self.tenant_id, self.principal_id, now)
        assert self.store.token_is_active(self.tenant_id, self.principal_id, now + 1)
        assert self.store.token_is_active(self.tenant_id + "-other", self.principal_id, now)
        with psycopg.connect(ADMIN_DATABASE_URL) as admin:
            admin.execute(
                """UPDATE paca_private.subject_token_cutoffs SET suspended = true
                   WHERE tenant_id = %s AND subject_id = %s""",
                (self.tenant_id, self.principal_id),
            )
        assert not self.store.token_is_active(self.tenant_id, self.principal_id, now + 1)
        with pytest.raises(InsufficientPrivilege), self.store.pool.connection() as conn:
            conn.execute("SELECT * FROM paca_private.subject_token_cutoffs")
        with self.store.pool.connection() as conn:
            row = conn.execute(
                "SELECT public.paca_token_is_active(%s, %s, %s) AS active",
                (self.tenant_id + "-other", self.principal_id, now),
            ).fetchone()
            assert row["active"] is False

    def test_database_connection_uses_least_privilege_runtime_role(self):
        with self.store.pool.connection() as conn:
            role = conn.execute(
                """
                SELECT rolsuper, rolcreatedb, rolcreaterole, rolbypassrls, rolreplication
                FROM pg_roles WHERE rolname = current_user
                """
            ).fetchone()
            privileges = conn.execute(
                """
                SELECT
                    has_table_privilege(current_user, 'protected_resources', 'SELECT') AS can_read_resources,
                    has_table_privilege(current_user, 'protected_resources', 'INSERT') AS can_insert_resources,
                    has_table_privilege(current_user, 'protected_resources', 'UPDATE') AS can_update_resources,
                    has_table_privilege(current_user, 'protected_resources', 'DELETE') AS can_delete_resources,
                    has_table_privilege(current_user, 'protected_resources', 'TRUNCATE') AS can_truncate_resources,
                    has_table_privilege(current_user, 'protected_resources', 'REFERENCES') AS can_reference_resources,
                    has_table_privilege(current_user, 'protected_resources', 'TRIGGER') AS can_trigger_resources,
                    has_table_privilege(current_user, 'authz_permits', 'DELETE') AS can_delete_permits,
                    has_table_privilege(current_user, 'authz_executions', 'DELETE') AS can_delete_executions,
                    has_table_privilege(current_user, 'audit_events', 'SELECT') AS can_read_audit,
                    has_table_privilege(current_user, 'ai_applications', 'SELECT') AS can_read_ai_applications,
                    has_table_privilege(current_user, 'ai_applications', 'INSERT') AS can_insert_ai_applications,
                    has_table_privilege(current_user, 'ai_applications', 'UPDATE') AS can_update_ai_applications,
                    has_table_privilege(current_user, 'ai_applications', 'DELETE') AS can_delete_ai_applications,
                    has_table_privilege(current_user, 'ai_application_reviews', 'SELECT') AS can_read_ai_application_reviews,
                    has_table_privilege(current_user, 'ai_application_reviews', 'INSERT') AS can_insert_ai_application_reviews,
                    has_table_privilege(current_user, 'ai_application_reviews', 'UPDATE') AS can_update_ai_application_reviews,
                    has_table_privilege(current_user, 'ai_application_reviews', 'DELETE') AS can_delete_ai_application_reviews,
                    has_table_privilege(current_user, 'audit_events', 'UPDATE') AS can_update_audit,
                    has_table_privilege(current_user, 'audit_events', 'DELETE') AS can_delete_audit,
                    has_table_privilege(current_user, 'audit_events', 'TRUNCATE') AS can_truncate_audit,
                    has_table_privilege(current_user, 'audit_events', 'REFERENCES') AS can_reference_audit,
                    has_table_privilege(current_user, 'audit_events', 'TRIGGER') AS can_trigger_audit,
                    has_sequence_privilege(current_user, 'public.audit_events_event_id_seq', 'USAGE') AS can_use_audit_sequence,
                    has_sequence_privilege(current_user, 'public.audit_events_event_id_seq', 'SELECT') AS can_select_audit_sequence,
                    has_sequence_privilege(current_user, 'public.audit_events_event_id_seq', 'UPDATE') AS can_update_audit_sequence,
                    has_sequence_privilege(current_user, 'public.ai_application_reviews_review_id_seq', 'USAGE') AS can_use_ai_application_review_sequence,
                    has_function_privilege(current_user, 'public.paca_lock_ai_application_for_execution(text, uuid)', 'EXECUTE') AS can_lock_ai_application_for_execution,
                    has_function_privilege(current_user, 'public.paca_review_ai_application(text, text, uuid, text, text, jsonb)', 'EXECUTE') AS can_review_ai_application,
                    has_function_privilege(current_user, 'public.paca_register_ai_application(text, text, uuid, text, text, text, text, text, text, text, text, jsonb)', 'EXECUTE') AS can_register_ai_application,
                    has_function_privilege(current_user, 'public.paca_guard_ai_application_update()', 'EXECUTE') AS can_call_ai_application_update_guard,
                    has_function_privilege(current_user, 'public.paca_guard_ai_application_insert()', 'EXECUTE') AS can_call_ai_application_insert_guard,
                    has_function_privilege(current_user, 'public.paca_constant_time_equal(bytea, bytea)', 'EXECUTE') AS can_call_constant_time_helper,
                    has_function_privilege(current_user, 'public.paca_reject_audit_mutation()', 'EXECUTE') AS can_call_audit_trigger_function,
                    has_function_privilege(current_user, 'public.paca_reject_ai_application_review_mutation()', 'EXECUTE') AS can_call_ai_application_review_trigger_function,
                    has_function_privilege(current_user, 'public.paca_reject_execution_workload_rebind()', 'EXECUTE') AS can_call_execution_workload_binding_trigger,
                    has_function_privilege(current_user, 'public.paca_reject_permit_workload_rebind()', 'EXECUTE') AS can_call_permit_workload_binding_trigger,
                    has_function_privilege(current_user, 'public.hmac(bytea,bytea,text)', 'EXECUTE') AS can_call_tenant_hmac_primitive
                """
            ).fetchone()
            rls_rows = conn.execute(
                """
                SELECT c.relname, c.relrowsecurity,
                       (c.relowner = r.oid) AS runtime_is_owner
                FROM pg_class AS c
                JOIN pg_namespace AS n ON n.oid = c.relnamespace
                CROSS JOIN pg_roles AS r
                WHERE n.nspname = 'public' AND r.rolname = current_user
                  AND c.relname IN (
                    'protected_resources', 'authz_permits',
                    'authz_executions', 'audit_events',
                    'ai_applications', 'ai_application_reviews'
                  )
                """
            ).fetchall()
            ownership = conn.execute(
                """
                SELECT (n.nspowner = r.oid) AS runtime_owns_public_schema,
                       (seq.relowner = r.oid) AS runtime_owns_audit_sequence,
                       (review_seq.relowner = r.oid) AS runtime_owns_ai_review_sequence
                FROM pg_roles AS r
                JOIN pg_namespace AS n ON n.nspname = 'public'
                JOIN pg_class AS seq ON seq.oid = 'public.audit_events_event_id_seq'::regclass
                 JOIN pg_class AS review_seq ON review_seq.oid = 'public.ai_application_reviews_review_id_seq'::regclass
                WHERE r.rolname = current_user
                """
            ).fetchone()
        assert role is not None
        assert role["rolsuper"] is False
        assert role["rolcreatedb"] is False
        assert role["rolcreaterole"] is False
        assert role["rolbypassrls"] is False
        assert role["rolreplication"] is False
        assert privileges["can_read_resources"] is True
        assert privileges["can_read_ai_applications"] is True
        assert privileges["can_insert_ai_applications"] is False
        assert privileges["can_update_ai_applications"] is False
        assert privileges["can_delete_ai_applications"] is False
        assert privileges["can_read_ai_application_reviews"] is True
        assert privileges["can_insert_ai_application_reviews"] is False
        assert privileges["can_update_ai_application_reviews"] is False
        assert privileges["can_delete_ai_application_reviews"] is False
        assert privileges["can_use_ai_application_review_sequence"] is False
        assert privileges["can_call_ai_application_review_trigger_function"] is False
        assert privileges["can_call_execution_workload_binding_trigger"] is False
        assert privileges["can_call_permit_workload_binding_trigger"] is False
        assert privileges["can_call_tenant_hmac_primitive"] is False
        assert privileges["can_lock_ai_application_for_execution"] is True
        assert privileges["can_review_ai_application"] is True
        assert privileges["can_register_ai_application"] is True
        assert privileges["can_call_ai_application_update_guard"] is False
        assert privileges["can_call_ai_application_insert_guard"] is False
        assert privileges["can_insert_resources"] is False
        assert privileges["can_update_resources"] is False
        assert privileges["can_delete_resources"] is False
        assert privileges["can_truncate_resources"] is False
        assert privileges["can_reference_resources"] is False
        assert privileges["can_trigger_resources"] is False
        assert privileges["can_delete_permits"] is False
        assert privileges["can_delete_executions"] is False
        assert privileges["can_read_audit"] is True
        assert privileges["can_update_audit"] is False
        assert privileges["can_delete_audit"] is False
        assert privileges["can_truncate_audit"] is False
        assert privileges["can_reference_audit"] is False
        assert privileges["can_trigger_audit"] is False
        assert privileges["can_use_audit_sequence"] is True
        assert privileges["can_select_audit_sequence"] is True
        assert privileges["can_update_audit_sequence"] is False
        assert privileges["can_call_constant_time_helper"] is False
        assert privileges["can_call_audit_trigger_function"] is False
        assert ownership is not None
        assert ownership["runtime_owns_public_schema"] is False
        assert ownership["runtime_owns_audit_sequence"] is False
        assert ownership["runtime_owns_ai_review_sequence"] is False
        rls = {row["relname"]: row for row in rls_rows}
        assert set(rls) == {
            "protected_resources", "authz_permits", "authz_executions", "audit_events",
            "ai_applications", "ai_application_reviews"
        }
        for table, details in rls.items():
            assert details["relrowsecurity"] is True, table
            assert details["runtime_is_owner"] is False, table


    def test_authorization_tables_have_only_canonical_rls_policies_and_triggers(self):
        expected_policies = {
            ("protected_resources", "protected_resources_tenant_isolation"),
            ("authz_permits", "authz_permits_tenant_isolation"),
            ("authz_executions", "authz_executions_tenant_isolation"),
            ("audit_events", "audit_events_tenant_isolation"),
            ("ai_applications", "ai_applications_tenant_isolation"),
            ("ai_application_reviews", "ai_application_reviews_tenant_isolation"),
        }
        expected_triggers = {
            ("audit_events", "audit_events_no_update"),
            ("ai_application_reviews", "ai_application_reviews_no_mutation"),
            ("ai_applications", "ai_applications_no_direct_update"),
            ("ai_applications", "ai_applications_pending_registration_only"),
            ("authz_executions", "authz_executions_workload_binding_immutable"),
            ("authz_executions", "authz_executions_state_guard"),
            ("authz_permits", "authz_permits_workload_binding_immutable"),
            ("authz_permits", "authz_permits_state_guard"),
        }
        with self.store.pool.connection() as conn:
            policies = conn.execute(
                """
                SELECT cls.relname, pol.polname
                FROM pg_policy AS pol
                JOIN pg_class AS cls ON cls.oid = pol.polrelid
                JOIN pg_namespace AS ns ON ns.oid = cls.relnamespace
                WHERE ns.nspname = 'public'
                  AND cls.relname IN (
                      'protected_resources', 'authz_permits',
                      'authz_executions', 'audit_events',
                      'ai_applications', 'ai_application_reviews'
                  )
                """
            ).fetchall()
            triggers = conn.execute(
                """
                SELECT cls.relname, trg.tgname
                FROM pg_trigger AS trg
                JOIN pg_class AS cls ON cls.oid = trg.tgrelid
                JOIN pg_namespace AS ns ON ns.oid = cls.relnamespace
                WHERE ns.nspname = 'public'
                  AND cls.relname IN (
                      'protected_resources', 'authz_permits',
                      'authz_executions', 'audit_events',
                       'ai_applications', 'ai_application_reviews'
                  )
                  AND NOT trg.tgisinternal
                """
            ).fetchall()
        assert {(row["relname"], row["polname"]) for row in policies} == expected_policies
        assert {(row["relname"], row["tgname"]) for row in triggers} == expected_triggers

    def test_rls_prevents_cross_tenant_direct_reads_updates_and_mismatched_execution_links(self):
        other_tenant = "other-" + uuid4().hex
        other_principal = "other-user-" + uuid4().hex
        other_resource = "file-" + uuid4().hex
        other_attributes = {"relative_path": "other.txt"}
        with psycopg.connect(ADMIN_DATABASE_URL, row_factory=dict_row) as admin:
            admin.execute(
                """
                INSERT INTO protected_resources
                    (tenant_id, resource_id, owner_id, kind, status, attributes)
                VALUES (%s, %s, %s, 'file', 'active', %s)
                """,
                (other_tenant, other_resource, other_principal, Jsonb(other_attributes)),
            )

        other_context = {
            "principal": {
                "id": other_principal, "tenant_id": other_tenant,
                "roles": [], "scopes": ["file:read"], "tools": [],
            },
            "action": "file.read",
            "resource": {
                "id": other_resource, "tenant_id": other_tenant,
                "owner_id": other_principal, "kind": "file", "status": "active",
                "attributes": other_attributes,
            },
            "arguments": {},
        }
        other_permit = self.store.issue_permit(
            tenant_id=other_tenant, principal_id=other_principal,
            action="file.read", resource_id=other_resource,
            arguments_digest=self.arguments_digest,
            context_digest=canonical_digest(other_context),
            policy_revision="test-revision", decision_id="other-decision",
            ttl_seconds=60, request_id="other-request",
        )
        other_claim = self.store.claim_execution(
            permit_id=other_permit.permit_id, tenant_id=other_tenant,
            principal_id=other_principal, action="file.read",
            resource_id=other_resource, arguments_digest=self.arguments_digest,
            context_digest=canonical_digest(other_context), policy_revision="test-revision",
            idempotency_key="other-" + uuid4().hex, context=other_context,
            request_id="other-request",
        )
        assert other_claim.disposition == "claimed"
        self.store.record_audit(
            event_type="tenant-b-private-audit", tenant_id=other_tenant,
            principal_id=other_principal, request_id="other-request",
            action="file.read", resource_id=other_resource,
        )

        # Deliberately use direct table queries, not PostgresStore's tenant-aware methods.
        # With tenant A in transaction context, omitted WHERE clauses and explicit
        # tenant-B lookups must both be constrained by PostgreSQL RLS.
        with self.store.pool.connection() as conn, conn.transaction():
            self.store._set_tenant_context(conn, self.tenant_id, self.principal_id)
            assert conn.execute(
                "SELECT count(*) AS n FROM authz_permits"
            ).fetchone()["n"] == 1
            assert conn.execute(
                "SELECT count(*) AS n FROM protected_resources"
            ).fetchone()["n"] == 1
            for table, key, value in (
                ("protected_resources", "resource_id", other_resource),
                ("authz_permits", "permit_id", other_permit.permit_id),
                ("authz_executions", "execution_id", other_claim.execution_id),
                ("audit_events", "tenant_id", other_tenant),
            ):
                row = conn.execute(
                    f"SELECT 1 FROM public.{table} WHERE {key} = %s LIMIT 1", (value,)
                ).fetchone()
                assert row is None, table

            # RLS WITH CHECK must reject tenant reassignment even when the target
            # tenant/resource pair itself exists and would satisfy ordinary FKs.
            with pytest.raises(InsufficientPrivilege), conn.transaction():
                conn.execute(
                        """
                        UPDATE authz_permits
                        SET tenant_id = %s, principal_id = %s, resource_id = %s
                        WHERE permit_id = %s
                        """,
                        (other_tenant, other_principal, other_resource, self.permit.permit_id),
                    )

        # A direct insert under tenant B cannot attach tenant A's permit to B's
        # execution row; this must fail even though B is the active RLS context.
        with self.store.pool.connection() as conn, conn.transaction():
            self.store._set_tenant_context(conn, other_tenant, other_principal)
            # The new execution-state trigger rejects the unmatched
            # tenant/principal/permit tuple before the foreign-key layer.
            with pytest.raises(
                psycopg.errors.CheckViolation,
                match="execution claim requires a matching issued permit",
            ), conn.transaction():
                conn.execute(
                        """
                        INSERT INTO authz_executions
                            (execution_id, permit_id, tenant_id, principal_id,
                             idempotency_key, request_digest, status)
                        VALUES (%s, %s, %s, %s, %s, %s, 'executing')
                        """,
                        (uuid4(), self.permit.permit_id, other_tenant, other_principal,
                         "bad-" + uuid4().hex, "a" * 64),
                    )

        # Missing tenant context is fail-closed for all tenant-scoped tables.
        with self.store.pool.connection() as conn, conn.transaction():
            for table in (
                "protected_resources", "authz_permits", "authz_executions",
                "audit_events", "ai_applications", "ai_application_reviews",
            ):
                assert conn.execute(f"SELECT count(*) AS n FROM public.{table}").fetchone()["n"] == 0

    def test_resource_lock_function_rejects_tenant_mismatch_with_transaction_context(self):
        other_tenant_id = "other-" + uuid4().hex
        other_resource_id = "file-" + uuid4().hex
        with psycopg.connect(ADMIN_DATABASE_URL, row_factory=dict_row) as admin:
            admin.execute(
                """
                INSERT INTO protected_resources
                    (tenant_id, resource_id, owner_id, kind, status, attributes)
                VALUES (%s, %s, %s, 'file', 'active', %s)
                """,
                (other_tenant_id, other_resource_id, self.principal_id, Jsonb(self.attributes)),
            )

        with self.store.pool.connection() as conn, conn.transaction():
            self.store._set_tenant_context(conn, self.tenant_id, self.principal_id)
            row = conn.execute(
                "SELECT * FROM public.paca_lock_resource_for_execution(%s, %s)",
                (other_tenant_id, other_resource_id),
            ).fetchone()
        assert row is None

    def test_concurrent_claim_consumes_permit_at_most_once_and_replays_durably(self):
        with ThreadPoolExecutor(max_workers=2) as executor:
            results = list(executor.map(lambda _: self.claim("same-key"), range(2)))
        dispositions = sorted(item.disposition for item in results)
        assert dispositions == ["claimed", "in_progress"]
        execution_id = next(item.execution_id for item in results if item.disposition == "claimed")
        self.store.finish_execution(
            execution_id=execution_id, tenant_id=self.tenant_id,
            principal_id=self.principal_id, outcome="succeeded", result={"ok": True},
            error_code=None, request_id="test-request",
        )
        replay = self.claim("same-key")
        assert replay.disposition == "replayed_success"
        assert replay.execution_id == execution_id
        assert replay.result == {"ok": True}
        completed_permit = self.store.get_permit(
            self.permit.permit_id, self.tenant_id, self.principal_id
        )
        assert completed_permit is not None
        assert completed_permit.status == "succeeded"

    def test_replay_only_claim_never_creates_a_new_execution(self):
        missing = self.claim("receipt-key", replay_execution_id=uuid4())
        assert missing.disposition == "rejected"
        assert missing.reason == "prior_execution_not_found"
        permit = self.store.get_permit(
            self.permit.permit_id, self.tenant_id, self.principal_id
        )
        assert permit is not None and permit.status == "issued"
        claim = self.claim("receipt-key")
        assert claim.disposition == "claimed"
        self.store.finish_execution(
            execution_id=claim.execution_id, tenant_id=self.tenant_id,
            principal_id=self.principal_id, outcome="succeeded", result={"ok": True},
            error_code=None, request_id="test-request",
        )
        wrong = self.claim("receipt-key", replay_execution_id=uuid4())
        assert wrong.reason == "prior_execution_not_found"
        assert claim.execution_id is not None
        replay = self.claim("receipt-key", replay_execution_id=UUID(claim.execution_id))
        assert replay.disposition == "replayed_success"
        assert replay.result == {"ok": True}

    def test_runtime_cannot_directly_mutate_permit_or_execution_state(self):
        claim = self.claim("direct-update-guard-" + uuid4().hex)
        assert claim.disposition == "claimed"

        with pytest.raises(InsufficientPrivilege), self.store.pool.connection() as conn:
            conn.execute(
                """
                UPDATE authz_executions
                SET status = 'succeeded', result_json = '{"forged": true}'::jsonb
                WHERE execution_id = %s
                """,
                (claim.execution_id,),
            )

        with pytest.raises(InsufficientPrivilege), self.store.pool.connection() as conn:
            conn.execute(
                "UPDATE authz_permits SET status = 'revoked' WHERE permit_id = %s",
                (self.permit.permit_id,),
            )

        # The supported finalisation entry point performs both state changes
        # atomically, and the permit must agree with the terminal execution.
        self.store.finish_execution(
            execution_id=claim.execution_id, tenant_id=self.tenant_id,
            principal_id=self.principal_id, outcome="succeeded",
            result={"ok": True}, error_code=None, request_id="test-request",
        )
        completed = self.store.get_execution_status(
            claim.execution_id, self.tenant_id, self.principal_id
        )
        permit = self.store.get_permit(self.permit.permit_id, self.tenant_id, self.principal_id)
        assert completed is not None and completed["status"] == "succeeded"
        assert permit is not None and permit.status == "succeeded"

    def test_signed_permit_lock_serializes_competing_claim_or_revocation(self):
        with self.store.pool.connection() as locker, locker.transaction():
            self.store._set_tenant_context(locker, self.tenant_id, self.principal_id)
            locked = locker.execute(
                """
                SELECT permit_id
                FROM public.paca_lock_authz_permit_for_execution(%s, %s, %s)
                """,
                (self.permit.permit_id, self.tenant_id, self.principal_id),
            ).fetchone()
            assert locked is not None
            assert str(locked["permit_id"]) == self.permit.permit_id

            with self.store.pool.connection() as contender, contender.transaction():
                self.store._set_tenant_context(contender, self.tenant_id, self.principal_id)
                contender.execute("SET LOCAL lock_timeout = '100ms'")
                with pytest.raises(psycopg.errors.LockNotAvailable):
                    contender.execute(
                        """
                        SELECT permit_id
                        FROM public.paca_lock_authz_permit_for_execution(%s, %s, %s)
                        """,
                        (self.permit.permit_id, self.tenant_id, self.principal_id),
                    )

        still_issued = self.store.get_permit(
            self.permit.permit_id, self.tenant_id, self.principal_id
        )
        assert still_issued is not None and still_issued.status == "issued"

    def test_execution_insert_must_match_signed_principal_and_issued_permit(self):
        other_principal = "other-principal-" + uuid4().hex
        other_context = {
            **self.context,
            "principal": {**self.context["principal"], "id": other_principal},
        }
        other_context_digest = canonical_digest(other_context)
        other_permit = self.store.issue_permit(
            tenant_id=self.tenant_id,
            principal_id=other_principal,
            action="file.read",
            resource_id=self.resource_id,
            arguments_digest=self.arguments_digest,
            context_digest=other_context_digest,
            policy_revision="test-revision",
            decision_id="other-principal-decision",
            ttl_seconds=60,
            request_id="other-principal-permit",
        )

        # The FK is valid for this other-principal permit. The database trigger
        # must still reject using it from a transaction signed for this principal.
        with (
            pytest.raises(InsufficientPrivilege),
            self.store.pool.connection() as conn,
            conn.transaction(),
        ):
            self.store._set_tenant_context(conn, self.tenant_id, self.principal_id)
            conn.execute(
                """
                INSERT INTO authz_executions
                    (execution_id, permit_id, tenant_id, principal_id,
                     idempotency_key, request_digest, status)
                VALUES (%s, %s, %s, %s, %s, %s, 'executing')
                """,
                (
                    uuid4(), other_permit.permit_id, self.tenant_id,
                    other_principal, "wrong-principal-" + uuid4().hex,
                    "d" * 64,
                ),
            )

        # A revoked permit cannot be paired with a newly inserted execution
        # even when tenant and principal context are otherwise correct.
        self.store.revoke_permit(
            self.permit.permit_id, self.tenant_id, self.principal_id,
            "test_permit_revoked_before_execution", "test-request",
        )
        with (
            pytest.raises(psycopg.errors.CheckViolation),
            self.store.pool.connection() as conn,
            conn.transaction(),
        ):
            self.store._set_tenant_context(conn, self.tenant_id, self.principal_id)
            conn.execute(
                """
                INSERT INTO authz_executions
                    (execution_id, permit_id, tenant_id, principal_id,
                     idempotency_key, request_digest, status)
                VALUES (%s, %s, %s, %s, %s, %s, 'executing')
                """,
                (
                    uuid4(), self.permit.permit_id, self.tenant_id,
                    self.principal_id, "revoked-permit-" + uuid4().hex,
                    "e" * 64,
                ),
            )

        stored = self.store.get_permit(
            self.permit.permit_id, self.tenant_id, self.principal_id
        )
        assert stored is not None and stored.status == "revoked"

    def test_database_finalisation_rejects_inconsistent_terminal_payload(self):
        claim = self.claim("invalid-final-payload-" + uuid4().hex)
        assert claim.disposition == "claimed"

        with pytest.raises(psycopg.errors.InvalidParameterValue), self.store.pool.connection() as conn:
            self.store._set_tenant_context(conn, self.tenant_id, self.principal_id)
            conn.execute(
                """
                SELECT public.paca_finish_authz_execution(
                    %s, %s, %s, 'succeeded', NULL, NULL, %s
                )
                """,
                (claim.execution_id, self.tenant_id, self.principal_id, "test-request"),
            )

        still_executing = self.store.get_execution_status(
            claim.execution_id, self.tenant_id, self.principal_id
        )
        assert still_executing is not None
        assert still_executing["status"] == "executing"

        self.store.finish_execution(
            execution_id=claim.execution_id, tenant_id=self.tenant_id,
            principal_id=self.principal_id, outcome="unknown",
            result=None, error_code="test_uncertain_outcome", request_id="test-request",
        )
        terminal = self.store.get_execution_status(
            claim.execution_id, self.tenant_id, self.principal_id
        )
        permit = self.store.get_permit(self.permit.permit_id, self.tenant_id, self.principal_id)
        assert terminal is not None and terminal["status"] == "unknown"
        assert permit is not None and permit.status == "unknown"

    def test_execution_finalisation_rolls_back_when_audit_insert_fails(self):
        claim = self.claim("audit-failure-atomicity-" + uuid4().hex)
        assert claim.disposition == "claimed"

        suffix = uuid4().hex
        function_name = "paca_test_reject_execution_audit_" + suffix
        trigger_name = "paca_test_reject_execution_audit_" + suffix
        function_identifier = psycopg.sql.Identifier(function_name)
        trigger_identifier = psycopg.sql.Identifier(trigger_name)

        with psycopg.connect(ADMIN_DATABASE_URL) as admin:
            admin.execute(
                psycopg.sql.SQL(
                    """
                    CREATE FUNCTION public.{}()
                    RETURNS trigger
                    LANGUAGE plpgsql
                    AS $test_audit_failure$
                    BEGIN
                        IF NEW.event_type = 'execution_succeeded' THEN
                            RAISE EXCEPTION 'test_audit_sink_unavailable';
                        END IF;
                        RETURN NEW;
                    END;
                    $test_audit_failure$
                    """
                ).format(function_identifier)
            )
            admin.execute(
                psycopg.sql.SQL(
                    """
                    CREATE TRIGGER {}
                    BEFORE INSERT ON public.audit_events
                    FOR EACH ROW EXECUTE FUNCTION public.{}()
                    """
                ).format(trigger_identifier, function_identifier)
            )

        try:
            with pytest.raises(psycopg.Error, match="test_audit_sink_unavailable"):
                self.store.finish_execution(
                    execution_id=claim.execution_id, tenant_id=self.tenant_id,
                    principal_id=self.principal_id, outcome="succeeded",
                    result={"effect": "completed"}, error_code=None,
                    request_id="test-audit-failure",
                )
        finally:
            with psycopg.connect(ADMIN_DATABASE_URL) as admin:
                admin.execute(
                    psycopg.sql.SQL("DROP TRIGGER IF EXISTS {} ON public.audit_events")
                    .format(trigger_identifier)
                )
                admin.execute(
                    psycopg.sql.SQL("DROP FUNCTION IF EXISTS public.{}()")
                    .format(function_identifier)
                )

        execution = self.store.get_execution_status(
            claim.execution_id, self.tenant_id, self.principal_id
        )
        permit = self.store.get_permit(
            self.permit.permit_id, self.tenant_id, self.principal_id
        )
        assert execution is not None and execution["status"] == "executing"
        assert permit is not None and permit.status == "executing"

        # Restore a terminal, conservative state after proving rollback.
        self.store.finish_execution(
            execution_id=claim.execution_id, tenant_id=self.tenant_id,
            principal_id=self.principal_id, outcome="unknown",
            result=None, error_code="audit_finalisation_failed",
            request_id="test-audit-failure-recovery",
        )

    def test_stale_execution_is_classified_unknown_not_automatically_retried(self):
        claim = self.claim("stale-key")
        assert claim.disposition == "claimed"
        # Global recovery is an explicit table-owner operation, never a
        # call made with the application's restricted runtime connection or
        # an unrelated administrator login. The same owner login performs the
        # test-fixture age change and the recovery transaction.
        with psycopg.connect(ADMIN_DATABASE_URL) as admin:
            owner_session = admin.execute(
                """
                SELECT current_user = pg_get_userbyid(relation.relowner)
                FROM pg_class AS relation
                WHERE relation.oid = 'public.authz_permits'::regclass
                """
            ).fetchone()[0]
            assert owner_session is True
            admin.execute(
                """UPDATE authz_executions
                   SET started_at = now() - interval '10 minutes'
                   WHERE execution_id = %s AND tenant_id = %s AND principal_id = %s""",
                (claim.execution_id, self.tenant_id, self.principal_id),
            )
            changed = admin.execute(
                "SELECT public.paca_mark_stale_executions_unknown(%s)",
                (120,),
            ).fetchone()[0]
        assert changed == 1
        status = self.store.get_execution_status(
            claim.execution_id, self.tenant_id, self.principal_id
        )
        assert status is not None and status["status"] == "unknown"
        retry = self.claim("stale-key")
        assert retry.disposition == "outcome_unknown"

    def test_audit_rows_reject_update_and_delete(self):
        self.store.record_audit(
            event_type="integration-test", tenant_id=self.tenant_id,
            principal_id=self.principal_id, request_id="test-request",
        )
        with self.store.pool.connection() as conn, conn.transaction():
            self.store._set_tenant_context(conn, self.tenant_id, self.principal_id)
            row = conn.execute(
                "SELECT event_id FROM audit_events WHERE event_type = 'integration-test' AND tenant_id = %s LIMIT 1",
                (self.tenant_id,),
            ).fetchone()
        assert row is not None
        with pytest.raises(InsufficientPrivilege), self.store.pool.connection() as conn:
            conn.execute(
                "UPDATE audit_events SET event_type = 'tampered' WHERE event_id = %s",
                (row["event_id"],),
            )
        with pytest.raises(InsufficientPrivilege), self.store.pool.connection() as conn:
            conn.execute("DELETE FROM audit_events WHERE event_id = %s", (row["event_id"],))

    def test_runtime_role_cannot_escalate_or_mutate_privileged_objects(self):
        """Exercise database grants, separately from row-level tenant policies."""
        with self.store.pool.connection() as conn:
            grants = conn.execute(
                """
                SELECT
                    has_schema_privilege(current_user, 'public', 'CREATE') AS can_create_in_public,
                    (SELECT has_schema_privilege(current_user, n.oid, 'USAGE')
                     FROM pg_namespace AS n WHERE n.nspname = 'paca_private') AS can_use_private_schema,
                    (SELECT has_table_privilege(current_user, c.oid, 'SELECT')
                     FROM pg_class AS c
                     JOIN pg_namespace AS n ON n.oid = c.relnamespace
                     WHERE n.nspname = 'paca_private'
                       AND c.relname = 'tenant_context_keys') AS can_read_context_keys,
                    has_table_privilege(current_user, 'protected_resources', 'DELETE') AS can_delete_resources,
                    has_table_privilege(current_user, 'authz_permits', 'DELETE') AS can_delete_permits,
                    has_table_privilege(current_user, 'authz_executions', 'DELETE') AS can_delete_executions,
                    has_table_privilege(current_user, 'authz_permits', 'UPDATE') AS can_update_permits,
                    has_table_privilege(current_user, 'authz_executions', 'UPDATE') AS can_update_executions,
                    has_any_column_privilege(current_user, 'authz_permits', 'UPDATE') AS can_update_permit_columns,
                    has_any_column_privilege(current_user, 'authz_executions', 'UPDATE') AS can_update_execution_columns,
                    has_table_privilege(current_user, 'audit_events', 'UPDATE') AS can_update_audit,
                    has_table_privilege(current_user, 'audit_events', 'DELETE') AS can_delete_audit,
                    has_function_privilege(
                        current_user, 'public.paca_reject_audit_mutation()', 'EXECUTE'
                    ) AS can_call_audit_trigger_function
                """
            ).fetchone()
        assert grants["can_create_in_public"] is False
        assert grants["can_use_private_schema"] is False
        assert grants["can_read_context_keys"] is False
        assert grants["can_delete_resources"] is False
        assert grants["can_delete_permits"] is False
        assert grants["can_delete_executions"] is False
        assert grants["can_update_permits"] is False
        assert grants["can_update_executions"] is False
        assert grants["can_update_permit_columns"] is False
        assert grants["can_update_execution_columns"] is False
        assert grants["can_update_audit"] is False
        assert grants["can_delete_audit"] is False
        assert grants["can_call_audit_trigger_function"] is False

        table_name = "runtime_escalation_probe_" + uuid4().hex
        with pytest.raises(InsufficientPrivilege), self.store.pool.connection() as conn:
            conn.execute(f"CREATE TABLE public.{table_name} (id integer)")

        # Discover an actual privileged role rather than assuming deployment-specific
        # names (the CI database admin is not necessarily called "paca").
        with self.store.pool.connection() as conn:
            privileged_role = conn.execute(
                """
                SELECT rolname
                FROM pg_roles
                WHERE rolname <> current_user
                  AND (rolsuper OR rolcreatedb OR rolcreaterole OR rolbypassrls)
                ORDER BY rolsuper DESC, rolcreaterole DESC, rolcreatedb DESC
                LIMIT 1
                """
            ).fetchone()
        assert privileged_role is not None
        with pytest.raises(
            (InsufficientPrivilege, psycopg.errors.InvalidAuthorizationSpecification)
        ), self.store.pool.connection() as conn:
            conn.execute(
                psycopg.sql.SQL("SET ROLE {}").format(
                    psycopg.sql.Identifier(privileged_role["rolname"])
                )
            )

    def test_security_definer_functions_are_pinned_and_recovery_threshold_is_bounded(self):
        with self.store.pool.connection() as conn:
            functions = conn.execute(
                """
                SELECT p.proname, p.prosecdef, p.proconfig,
                       pg_get_userbyid(p.proowner) AS function_owner,
                       has_function_privilege(current_user, p.oid, 'EXECUTE') AS runtime_can_execute
                FROM pg_proc AS p
                JOIN pg_namespace AS n ON n.oid = p.pronamespace
                WHERE n.nspname = 'public'
                  AND p.proname IN (
                    'paca_lock_resource_for_execution',
                    'paca_lock_ai_application_for_execution',
                    'paca_mark_stale_executions_unknown',
                    'paca_transition_authz_permit',
                    'paca_finish_authz_execution',
                    'paca_lock_authz_permit_for_execution',
                    'paca_context_is_valid',
                    'paca_current_tenant_id',
                    'paca_set_tenant_context',
                    'paca_register_ai_application',
                    'paca_review_ai_application'
                  )
                """
            ).fetchall()
        by_name = {row["proname"]: row for row in functions}
        assert set(by_name) == {
            "paca_lock_resource_for_execution",
            "paca_lock_ai_application_for_execution",
            "paca_mark_stale_executions_unknown",
            "paca_transition_authz_permit",
            "paca_finish_authz_execution",
            "paca_lock_authz_permit_for_execution",
            "paca_context_is_valid",
            "paca_current_tenant_id",
            "paca_set_tenant_context",
            "paca_register_ai_application",
            "paca_review_ai_application",
        }
        for name, row in by_name.items():
            assert row["prosecdef"] is True
            assert row["function_owner"] != "paca_runtime"
            assert any(
                setting.replace(" ", "") == "search_path=pg_catalog,public"
                for setting in (row["proconfig"] or [])
            )
            # The application role must never have global recovery authority.
            assert row["runtime_can_execute"] is (name != "paca_mark_stale_executions_unknown")

        with pytest.raises(InsufficientPrivilege), self.store.pool.connection() as runtime:
            runtime.execute("SELECT public.paca_mark_stale_executions_unknown(120)")

        # The database owner retains the controlled operator recovery path and
        # the database-side threshold validation is still enforced.
        for threshold in (0, 86401):
            with pytest.raises(psycopg.errors.InvalidParameterValue), psycopg.connect(
                ADMIN_DATABASE_URL
            ) as admin:
                admin.execute(
                    "SELECT public.paca_mark_stale_executions_unknown(%s)",
                    (threshold,),
                )

    def test_runtime_cannot_call_pgcrypto_hmac_directly(self):
        with pytest.raises(InsufficientPrivilege), self.store.pool.connection() as conn:
            conn.execute(
                """
                SELECT public.hmac(
                    convert_to('runtime-probe', 'UTF8'),
                    decode(repeat('00', 32), 'hex'),
                    'sha256'
                )
                """
            )

    def test_compromised_runtime_credential_cannot_forge_tenant_context(self):
        """A runtime DB credential cannot replace the app-held HMAC signature."""
        other_tenant = "compromised-" + uuid4().hex
        other_principal = "other-user-" + uuid4().hex
        other_resource = "file-" + uuid4().hex
        with psycopg.connect(ADMIN_DATABASE_URL, row_factory=dict_row) as admin:
            admin.execute(
                """
                INSERT INTO protected_resources
                    (tenant_id, resource_id, owner_id, kind, status, attributes)
                VALUES (%s, %s, %s, 'file', 'active', %s)
                """,
                (other_tenant, other_resource, other_principal, Jsonb({"relative_path": "private.txt"})),
            )

        with self.store.pool.connection() as conn, conn.transaction():
            self.store._set_tenant_context(conn, self.tenant_id, self.principal_id)
            assert conn.execute(
                "SELECT 1 FROM protected_resources WHERE tenant_id = %s AND resource_id = %s",
                (other_tenant, other_resource),
            ).fetchone() is None

            # A stolen DB credential can set arbitrary custom GUCs, but cannot
            # produce a valid HMAC for the altered tenant/principal tuple.
            conn.execute("SELECT set_config('paca.ctx_tenant_id', %s, true)", (other_tenant,))
            conn.execute("SELECT set_config('paca.ctx_principal_id', %s, true)", (other_principal,))
            conn.execute("SELECT set_config('paca.ctx_signature', %s, true)", ("0" * 64,))
            assert conn.execute(
                "SELECT public.paca_current_tenant_id() AS tenant_id"
            ).fetchone()["tenant_id"] is None
            assert conn.execute(
                "SELECT 1 FROM protected_resources WHERE resource_id = %s",
                (other_resource,),
            ).fetchone() is None

            with pytest.raises(InsufficientPrivilege):
                conn.execute("SELECT key_material FROM paca_private.tenant_context_keys")

    def test_signed_tenant_context_cannot_be_replayed_in_a_new_transaction(self):
        with self.store.pool.connection() as conn:
            with conn.transaction():
                self.store._set_tenant_context(conn, self.tenant_id, self.principal_id)
                names = (
                    "tenant_id", "principal_id", "backend_pid", "transaction_id",
                    "issued_at", "expires_at", "key_id", "signature",
                )
                captured = {
                    name: conn.execute(
                        "SELECT current_setting(%s, true) AS value",
                        ("paca.ctx_" + name,),
                    ).fetchone()["value"]
                    for name in names
                }
                assert conn.execute(
                    "SELECT public.paca_current_tenant_id() AS tenant_id"
                ).fetchone()["tenant_id"] == self.tenant_id

            with conn.transaction():
                for name, value in captured.items():
                    conn.execute(
                        "SELECT set_config(%s, %s, true)",
                        ("paca.ctx_" + name, value),
                    )
                assert conn.execute(
                    "SELECT public.paca_current_tenant_id() AS tenant_id"
                ).fetchone()["tenant_id"] is None
                assert conn.execute(
                    "SELECT count(*) AS n FROM protected_resources"
                ).fetchone()["n"] == 0


    def test_expired_permit_is_marked_expired_and_never_claimed(self):
        with psycopg.connect(ADMIN_DATABASE_URL) as admin:
            admin.execute(
                """
                UPDATE authz_permits
                SET expires_at = now() - interval '1 second'
                WHERE permit_id = %s AND tenant_id = %s AND principal_id = %s
                """,
                (self.permit.permit_id, self.tenant_id, self.principal_id),
            )

        result = self.claim("expired-" + uuid4().hex)
        assert result.disposition == "rejected"
        assert result.reason == "permit_expired"
        stored = self.store.get_permit(
            self.permit.permit_id, self.tenant_id, self.principal_id
        )
        assert stored is not None
        assert stored.status == "expired"




    def test_registry_security_definer_functions_reject_forged_actor_and_reviewer(self):
        workload_subject = "signed-identity-" + uuid4().hex
        application = self.store.create_ai_application(
            tenant_id=self.tenant_id,
            actor_subject=self.principal_id,
            request_id="signed-identity-create",
            workload_subject=workload_subject,
            name="Signed Identity AI",
            owner_subject="registered-owner",
            department_id=None,
            provider="test-provider",
            model="test-model",
            purpose="Validate signed actor and reviewer identity binding.",
            environment="test",
            data_scopes=["synthetic"],
        )

        with self.store.pool.connection() as conn, pytest.raises(InsufficientPrivilege), conn.transaction():
            self.store._set_tenant_context(conn, self.tenant_id, self.principal_id)
            conn.execute(
                """
                SELECT * FROM public.paca_register_ai_application(
                    %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s
                )
                """,
                (
                    self.tenant_id,
                    "forged-registrant",
                    uuid4(),
                    "forged-workload-" + uuid4().hex,
                    "Forged Registration",
                    "forged-owner",
                    None,
                    "test-provider",
                    "test-model",
                    "This registration must not be accepted.",
                    "test",
                    Jsonb([]),
                ),
            ).fetchone()

        with self.store.pool.connection() as conn, pytest.raises(InsufficientPrivilege), conn.transaction():
            self.store._set_tenant_context(conn, self.tenant_id, self.principal_id)
            conn.execute(
                """
                SELECT * FROM public.paca_review_ai_application(
                    %s, %s, %s, %s, %s, %s
                )
                """,
                (
                    self.tenant_id,
                    "forged-reviewer",
                    application["application_id"],
                    "approved",
                    "This forged reviewer must not approve the workload.",
                    Jsonb({}),
                ),
            ).fetchone()

        current = self.store.get_ai_application(
            self.tenant_id, self.principal_id, application["application_id"]
        )
        history = self.store.list_ai_application_reviews(
            self.tenant_id, self.principal_id, application["application_id"]
        )
        assert current is not None and current["status"] == "pending"
        assert history == []

    def test_ai_application_registry_lifecycle_is_persisted_and_reviewed_atomically(self):
        workload_subject = "workload-" + uuid4().hex
        application = self.store.create_ai_application(
            tenant_id=self.tenant_id,
            actor_subject=self.principal_id,
            request_id="registry-create-" + uuid4().hex,
            workload_subject=workload_subject,
            name="Integration Test AI",
            owner_subject=self.principal_id,
            department_id="test-department",
            provider="test-provider",
            model="test-model",
            purpose="Validate registry persistence and reviewer lifecycle.",
            environment="test",
            data_scopes=["synthetic-test-data"],
        )
        application_id = application["application_id"]
        assert application["status"] == "pending"
        assert application["created_by"] == self.principal_id

        pending = self.store.fetch_ai_application_for_workload(
            self.tenant_id, self.principal_id, workload_subject
        )
        assert pending is not None
        assert pending["status"] == "pending"

        with pytest.raises(ApplicationTransitionError):
            self.store.review_ai_application(
                tenant_id=self.tenant_id,
                reviewer_subject=self.principal_id,
                request_id="registry-self-approve-" + uuid4().hex,
                application_id=application_id,
                new_status="approved",
                rationale="Registrants cannot approve their own applications.",
                conditions={},
            )

        reviewer_subject = "reviewer-" + uuid4().hex
        approved = self.store.review_ai_application(
            tenant_id=self.tenant_id,
            reviewer_subject=reviewer_subject,
            request_id="registry-approve-" + uuid4().hex,
            application_id=application_id,
            new_status="approved",
            rationale="Approved after independent integration-test review.",
            conditions={"ticket": "TEST-APPROVE"},
        )
        assert approved is not None and approved["status"] == "approved"

        suspended = self.store.review_ai_application(
            tenant_id=self.tenant_id,
            reviewer_subject=reviewer_subject,
            request_id="registry-suspend-" + uuid4().hex,
            application_id=application_id,
            new_status="suspended",
            rationale="Suspended for integration-test validation.",
            conditions={"reason": "test"},
        )
        assert suspended is not None and suspended["status"] == "suspended"

        revoked = self.store.review_ai_application(
            tenant_id=self.tenant_id,
            reviewer_subject=reviewer_subject,
            request_id="registry-revoke-" + uuid4().hex,
            application_id=application_id,
            new_status="revoked",
            rationale="Revoked after integration-test lifecycle checks.",
            conditions={},
        )
        assert revoked is not None and revoked["status"] == "revoked"

        with pytest.raises(ApplicationTransitionError):
            self.store.review_ai_application(
                tenant_id=self.tenant_id,
                reviewer_subject=reviewer_subject,
                request_id="registry-reapprove-" + uuid4().hex,
                application_id=application_id,
                new_status="approved",
                rationale="This transition must not reopen a revoked workload.",
                conditions={},
            )

        history = self.store.list_ai_application_reviews(
            self.tenant_id, self.principal_id, application_id
        )
        assert [item["new_status"] for item in reversed(history)] == [
            "approved", "suspended", "revoked"
        ]
        assert history[0]["reviewer_subject"] == reviewer_subject
        assert history[0]["rationale"]

        with self.store.pool.connection() as conn, conn.transaction():
            self.store._set_tenant_context(conn, self.tenant_id, self.principal_id)
            events = conn.execute(
                """
                SELECT event_type FROM public.audit_events
                WHERE tenant_id = %s AND details->>'application_id' = %s
                ORDER BY event_id
                """,
                (self.tenant_id, str(application_id)),
            ).fetchall()
        event_types = [item["event_type"] for item in events]
        assert event_types.count("ai_application_registered") == 1
        assert event_types.count("ai_application_status_changed") == 3

    def test_ai_application_registry_rls_prevents_cross_tenant_reads_and_reassignment(self):
        other_tenant = "registry-other-" + uuid4().hex
        other_principal = "registry-admin-" + uuid4().hex
        current_workload = "current-workload-" + uuid4().hex
        other_workload = "other-workload-" + uuid4().hex

        current_application = self.store.create_ai_application(
            tenant_id=self.tenant_id,
            actor_subject=self.principal_id,
            request_id="current-registry-create",
            workload_subject=current_workload,
            name="Current Tenant AI",
            owner_subject=self.principal_id,
            department_id=None,
            provider="test-provider",
            model="test-model",
            purpose="Validate current tenant registry isolation.",
            environment="test",
            data_scopes=[],
        )
        other_application = self.store.create_ai_application(
            tenant_id=other_tenant,
            actor_subject=other_principal,
            request_id="other-registry-create",
            workload_subject=other_workload,
            name="Other Tenant AI",
            owner_subject=other_principal,
            department_id=None,
            provider="test-provider",
            model="test-model",
            purpose="Validate cross-tenant registry isolation.",
            environment="test",
            data_scopes=[],
        )
        self.store.review_ai_application(
            tenant_id=other_tenant,
            reviewer_subject=other_principal + "-reviewer",
            request_id="other-registry-review",
            application_id=other_application["application_id"],
            new_status="approved",
            rationale="Approved only inside the other tenant test context.",
            conditions={},
        )

        with self.store.pool.connection() as conn, conn.transaction():
            self.store._set_tenant_context(conn, self.tenant_id, self.principal_id)
            assert conn.execute(
                "SELECT count(*) AS n FROM public.ai_applications"
            ).fetchone()["n"] == 1
            assert conn.execute(
                "SELECT count(*) AS n FROM public.ai_application_reviews"
            ).fetchone()["n"] == 0
            assert conn.execute(
                """
                SELECT 1 FROM public.ai_applications
                WHERE application_id = %s
                """,
                (other_application["application_id"],),
            ).fetchone() is None
            assert conn.execute(
                """
                SELECT 1 FROM public.ai_application_reviews
                WHERE application_id = %s
                """,
                (other_application["application_id"],),
            ).fetchone() is None
            with pytest.raises(InsufficientPrivilege), conn.transaction():
                conn.execute(
                    """
                    UPDATE public.ai_applications
                    SET tenant_id = %s
                    WHERE application_id = %s
                    """,
                    (other_tenant, current_application["application_id"]),
                )

        with self.store.pool.connection() as conn, conn.transaction():
            assert conn.execute(
                "SELECT count(*) AS n FROM public.ai_applications"
            ).fetchone()["n"] == 0
            assert conn.execute(
                "SELECT count(*) AS n FROM public.ai_application_reviews"
            ).fetchone()["n"] == 0

    def test_ai_application_review_history_is_append_only_for_runtime_and_owner(self):
        application = self.store.create_ai_application(
            tenant_id=self.tenant_id,
            actor_subject=self.principal_id,
            request_id="append-only-registry-create",
            workload_subject="append-only-" + uuid4().hex,
            name="Append-only Review AI",
            owner_subject=self.principal_id,
            department_id=None,
            provider="test-provider",
            model="test-model",
            purpose="Validate immutable reviewer history.",
            environment="test",
            data_scopes=[],
        )
        self.store.review_ai_application(
            tenant_id=self.tenant_id,
            reviewer_subject=self.principal_id + "-reviewer",
            request_id="append-only-registry-review",
            application_id=application["application_id"],
            new_status="approved",
            rationale="Approved for append-only review history test.",
            conditions={},
        )
        with self.store.pool.connection() as conn, conn.transaction():
            self.store._set_tenant_context(conn, self.tenant_id, self.principal_id)
            review = conn.execute(
                """
                SELECT review_id FROM public.ai_application_reviews
                WHERE tenant_id = %s AND application_id = %s
                """,
                (self.tenant_id, application["application_id"]),
            ).fetchone()
        assert review is not None

        with self.store.pool.connection() as runtime, pytest.raises(InsufficientPrivilege), runtime.transaction():
            runtime.execute(
                "UPDATE public.ai_application_reviews SET rationale = 'tampered' WHERE review_id = %s",
                (review["review_id"],),
            )
        with pytest.raises(InsufficientPrivilege), self.store.pool.connection() as runtime:
            runtime.execute(
                "DELETE FROM public.ai_application_reviews WHERE review_id = %s",
                (review["review_id"],),
            )

        with pytest.raises(psycopg.errors.RaiseException), psycopg.connect(
            ADMIN_DATABASE_URL
        ) as admin:
            admin.execute(
                "UPDATE public.ai_application_reviews SET rationale = 'tampered owner' WHERE review_id = %s",
                (review["review_id"],),
            )
        with pytest.raises(psycopg.errors.RaiseException), psycopg.connect(
            ADMIN_DATABASE_URL
        ) as admin:
            admin.execute(
                "DELETE FROM public.ai_application_reviews WHERE review_id = %s",
                (review["review_id"],),
            )

    def test_ai_application_registration_and_review_bind_to_signed_runtime_principal(self):
        application_id = uuid4()
        workload_subject = "spoof-check-" + uuid4().hex

        # The registration function is executable by paca_runtime, but a caller
        # cannot attribute a registration to a different actor than the signed context.
        with self.store.pool.connection() as conn, conn.transaction():
            self.store._set_tenant_context(conn, self.tenant_id, self.principal_id)
            with pytest.raises(InsufficientPrivilege), conn.transaction():
                conn.execute(
                    """
                    SELECT * FROM public.paca_register_ai_application(
                        %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s
                    )
                    """,
                    (
                        self.tenant_id,
                        "forged-actor",
                        application_id,
                        workload_subject,
                        "Spoof Test AI",
                        self.principal_id,
                        None,
                        "test-provider",
                        "test-model",
                        "Validate signed actor binding.",
                        "test",
                        Jsonb(["synthetic"]),
                    ),
                )

        application = self.store.create_ai_application(
            tenant_id=self.tenant_id,
            actor_subject=self.principal_id,
            request_id="signed-registration-" + uuid4().hex,
            workload_subject=workload_subject,
            name="Signed Context AI",
            owner_subject=self.principal_id,
            department_id=None,
            provider="test-provider",
            model="test-model",
            purpose="Validate signed registration and reviewer context.",
            environment="test",
            data_scopes=["synthetic"],
        )
        with self.store.pool.connection() as conn, conn.transaction():
            self.store._set_tenant_context(conn, self.tenant_id, self.principal_id)
            with pytest.raises(InsufficientPrivilege), conn.transaction():
                conn.execute(
                    """
                    SELECT * FROM public.paca_review_ai_application(
                        %s, %s, %s, 'approved', %s, '{}'::jsonb
                    )
                    """,
                    (
                        self.tenant_id,
                        "forged-reviewer",
                        application["application_id"],
                        "Attempted reviewer impersonation must fail.",
                    ),
                )
            with pytest.raises(InsufficientPrivilege), conn.transaction():
                conn.execute(
                    """
                    INSERT INTO public.ai_applications (
                        tenant_id, application_id, workload_subject, name,
                        owner_subject, provider, model, purpose, environment,
                        data_scopes, status, conditions, created_by
                    ) VALUES (
                        %s, %s, %s, 'Direct Insert AI', %s, 'provider',
                        'model', 'purpose', 'test', '[]'::jsonb,
                        'pending', '{}'::jsonb, %s
                    )
                    """,
                    (
                        self.tenant_id,
                        uuid4(),
                        "direct-" + uuid4().hex,
                        self.principal_id,
                        self.principal_id,
                    ),
                )

        stored = self.store.get_ai_application(
            self.tenant_id, self.principal_id, application["application_id"]
        )
        reviews = self.store.list_ai_application_reviews(
            self.tenant_id, self.principal_id, application["application_id"]
        )
        assert stored is not None and stored["status"] == "pending"
        assert reviews == []

    def test_execution_claim_rechecks_and_locks_registry_status_before_dispatch(self):
        workload_subject = "claim-workload-" + uuid4().hex
        application = self.store.create_ai_application(
            tenant_id=self.tenant_id,
            actor_subject=self.principal_id,
            request_id="claim-registry-create-" + uuid4().hex,
            workload_subject=workload_subject,
            name="Execution Claim AI",
            owner_subject=self.principal_id,
            department_id=None,
            provider="test-provider",
            model="test-model",
            purpose="Validate approval status at atomic execution claim.",
            environment="test",
            data_scopes=["synthetic"],
        )
        reviewer = "claim-reviewer-" + uuid4().hex
        approved = self.store.review_ai_application(
            tenant_id=self.tenant_id,
            reviewer_subject=reviewer,
            request_id="claim-registry-approve-" + uuid4().hex,
            application_id=application["application_id"],
            new_status="approved",
            rationale="Approved for execution-claim serialization test.",
            conditions={},
        )
        assert approved is not None and approved["status"] == "approved"

        workload_context = {
            "application_id": str(application["application_id"]),
            "subject": workload_subject,
            "name": application["name"],
            "owner_subject": application["owner_subject"],
            "department_id": None,
            "provider": application["provider"],
            "model": application["model"],
            "purpose": application["purpose"],
            "environment": application["environment"],
            "data_scopes": ["synthetic"],
            "status": "approved",
        }
        context = {**self.context, "workload": workload_context}
        context_digest = canonical_digest(context)
        permit = self.store.issue_permit(
            tenant_id=self.tenant_id,
            principal_id=self.principal_id,
            action="file.read",
            resource_id=self.resource_id,
            arguments_digest=self.arguments_digest,
            context_digest=context_digest,
            policy_revision="test-revision",
            decision_id="test-workload-decision",
            ttl_seconds=60,
            request_id="claim-workload-permit-" + uuid4().hex,
            workload_application_id=application["application_id"],
        )

        suspended = self.store.review_ai_application(
            tenant_id=self.tenant_id,
            reviewer_subject=reviewer,
            request_id="claim-registry-suspend-" + uuid4().hex,
            application_id=application["application_id"],
            new_status="suspended",
            rationale="Suspended before the atomic execution claim begins.",
            conditions={"reason": "test-race-boundary"},
        )
        assert suspended is not None and suspended["status"] == "suspended"

        claim = self.store.claim_execution(
            permit_id=permit.permit_id,
            tenant_id=self.tenant_id,
            principal_id=self.principal_id,
            action="file.read",
            resource_id=self.resource_id,
            arguments_digest=self.arguments_digest,
            context_digest=context_digest,
            policy_revision="test-revision",
            idempotency_key="workload-claim-" + uuid4().hex,
            context=context,
            request_id="claim-workload-execute-" + uuid4().hex,
        )
        assert claim.disposition == "rejected"
        assert claim.reason == "workload_suspended"
        stored_permit = self.store.get_permit(
            permit.permit_id, self.tenant_id, self.principal_id
        )
        assert stored_permit is not None and stored_permit.status == "revoked"
        with self.store.pool.connection() as conn, conn.transaction():
            self.store._set_tenant_context(conn, self.tenant_id, self.principal_id)
            rejected = conn.execute(
                """
                SELECT event_type, reason_code
                FROM public.audit_events
                WHERE tenant_id = %s AND permit_id = %s
                  AND event_type = 'execution_rejected'
                ORDER BY event_id DESC
                LIMIT 1
                """,
                (self.tenant_id, permit.permit_id),
            ).fetchone()
        assert rejected is not None
        assert rejected["reason_code"] == "workload_suspended"

    def test_suspension_and_revocation_atomically_revoke_outstanding_permits(self):
        workload_subject = "permit-revoke-" + uuid4().hex
        application = self.store.create_ai_application(
            tenant_id=self.tenant_id,
            actor_subject=self.principal_id,
            request_id="permit-revoke-create-" + uuid4().hex,
            workload_subject=workload_subject,
            name="Permit Revocation AI",
            owner_subject=self.principal_id,
            department_id=None,
            provider="test-provider",
            model="test-model",
            purpose="Verify issued permits are revoked with workload lifecycle changes.",
            environment="test",
            data_scopes=["synthetic"],
        )
        reviewer = "permit-revoke-reviewer-" + uuid4().hex
        approved = self.store.review_ai_application(
            tenant_id=self.tenant_id,
            reviewer_subject=reviewer,
            request_id="permit-revoke-approve-" + uuid4().hex,
            application_id=application["application_id"],
            new_status="approved",
            rationale="Approved for permit revocation integration test.",
            conditions={},
        )
        assert approved is not None and approved["status"] == "approved"

        workload = {
            "application_id": str(application["application_id"]),
            "subject": workload_subject,
            "name": application["name"],
            "owner_subject": application["owner_subject"],
            "department_id": None,
            "provider": application["provider"],
            "model": application["model"],
            "purpose": application["purpose"],
            "environment": application["environment"],
            "data_scopes": ["synthetic"],
            "status": "approved",
        }
        context = {**self.context, "workload": workload}
        context_digest = canonical_digest(context)

        first = self.store.issue_permit(
            tenant_id=self.tenant_id,
            principal_id=self.principal_id,
            action="file.read",
            resource_id=self.resource_id,
            arguments_digest=self.arguments_digest,
            context_digest=context_digest,
            policy_revision="test-revision",
            decision_id="permit-revoke-first",
            ttl_seconds=60,
            request_id="permit-revoke-first-" + uuid4().hex,
            workload_application_id=application["application_id"],
        )
        second = self.store.issue_permit(
            tenant_id=self.tenant_id,
            principal_id=self.principal_id,
            action="file.read",
            resource_id=self.resource_id,
            arguments_digest=self.arguments_digest,
            context_digest=context_digest,
            policy_revision="test-revision",
            decision_id="permit-revoke-second",
            ttl_seconds=60,
            request_id="permit-revoke-second-" + uuid4().hex,
            workload_application_id=application["application_id"],
        )
        assert self.store.get_permit(
            first.permit_id, self.tenant_id, self.principal_id
        ).status == "issued"
        assert self.store.get_permit(
            second.permit_id, self.tenant_id, self.principal_id
        ).status == "issued"

        suspended = self.store.review_ai_application(
            tenant_id=self.tenant_id,
            reviewer_subject=reviewer,
            request_id="permit-revoke-suspend-" + uuid4().hex,
            application_id=application["application_id"],
            new_status="suspended",
            rationale="Suspend and invalidate every outstanding workload permit.",
            conditions={"reason": "permit-revocation-test"},
        )
        assert suspended is not None and suspended["status"] == "suspended"
        assert self.store.get_permit(
            first.permit_id, self.tenant_id, self.principal_id
        ).status == "revoked"
        assert self.store.get_permit(
            second.permit_id, self.tenant_id, self.principal_id
        ).status == "revoked"

        reapproved = self.store.review_ai_application(
            tenant_id=self.tenant_id,
            reviewer_subject=reviewer,
            request_id="permit-revoke-reapprove-" + uuid4().hex,
            application_id=application["application_id"],
            new_status="approved",
            rationale="Re-approve after verifying suspension permit revocation.",
            conditions={},
        )
        assert reapproved is not None and reapproved["status"] == "approved"
        third = self.store.issue_permit(
            tenant_id=self.tenant_id,
            principal_id=self.principal_id,
            action="file.read",
            resource_id=self.resource_id,
            arguments_digest=self.arguments_digest,
            context_digest=context_digest,
            policy_revision="test-revision",
            decision_id="permit-revoke-third",
            ttl_seconds=60,
            request_id="permit-revoke-third-" + uuid4().hex,
            workload_application_id=application["application_id"],
        )
        revoked = self.store.review_ai_application(
            tenant_id=self.tenant_id,
            reviewer_subject=reviewer,
            request_id="permit-revoke-final-" + uuid4().hex,
            application_id=application["application_id"],
            new_status="revoked",
            rationale="Terminal revocation must invalidate issued permits immediately.",
            conditions={"reason": "terminal-permit-revocation-test"},
        )
        assert revoked is not None and revoked["status"] == "revoked"
        assert self.store.get_permit(
            third.permit_id, self.tenant_id, self.principal_id
        ).status == "revoked"

    def test_active_execution_serializes_with_registry_suspension_and_revocation(self):
        workload_subject = "active-workload-" + uuid4().hex
        application = self.store.create_ai_application(
            tenant_id=self.tenant_id,
            actor_subject=self.principal_id,
            request_id="active-registry-create-" + uuid4().hex,
            workload_subject=workload_subject,
            name="Active Execution AI",
            owner_subject=self.principal_id,
            department_id=None,
            provider="test-provider",
            model="test-model",
            purpose="Validate that active effects fence workload suspension and revocation.",
            environment="test",
            data_scopes=["synthetic"],
        )
        reviewer = "active-reviewer-" + uuid4().hex
        approved = self.store.review_ai_application(
            tenant_id=self.tenant_id,
            reviewer_subject=reviewer,
            request_id="active-registry-approve-" + uuid4().hex,
            application_id=application["application_id"],
            new_status="approved",
            rationale="Approved for active execution lifecycle test.",
            conditions={},
        )
        assert approved is not None and approved["status"] == "approved"

        workload_context = {
            "application_id": str(application["application_id"]),
            "subject": workload_subject,
            "name": application["name"],
            "owner_subject": application["owner_subject"],
            "department_id": None,
            "provider": application["provider"],
            "model": application["model"],
            "purpose": application["purpose"],
            "environment": application["environment"],
            "data_scopes": ["synthetic"],
            "status": "approved",
        }
        context = {**self.context, "workload": workload_context}
        context_digest = canonical_digest(context)
        permit = self.store.issue_permit(
            tenant_id=self.tenant_id,
            principal_id=self.principal_id,
            action="file.read",
            resource_id=self.resource_id,
            arguments_digest=self.arguments_digest,
            context_digest=context_digest,
            policy_revision="test-revision",
            decision_id="active-execution-decision",
            ttl_seconds=60,
            request_id="active-execution-permit-" + uuid4().hex,
            workload_application_id=application["application_id"],
        )
        claim = self.store.claim_execution(
            permit_id=permit.permit_id,
            tenant_id=self.tenant_id,
            principal_id=self.principal_id,
            action="file.read",
            resource_id=self.resource_id,
            arguments_digest=self.arguments_digest,
            context_digest=context_digest,
            policy_revision="test-revision",
            idempotency_key="active-execution-" + uuid4().hex,
            context=context,
            request_id="active-execution-claim-" + uuid4().hex,
        )
        assert claim.disposition == "claimed"
        assert claim.execution_id is not None

        # Exercise the actual reviewer HTTP route against a second PostgresStore
        # connected to the same CI database while the linked execution is active.
        review_api_store = PostgresStore(
            DATABASE_URL,
            bytes.fromhex(os.environ["PACA_TENANT_CONTEXT_HMAC_KEY"]),
            os.getenv("PACA_TENANT_CONTEXT_KEY_ID", "v1"),
        )
        review_settings = Settings(
            database_url=DATABASE_URL,
            tenant_context_hmac_key=bytes.fromhex(os.environ["PACA_TENANT_CONTEXT_HMAC_KEY"]),
            tenant_context_key_id=os.getenv("PACA_TENANT_CONTEXT_KEY_ID", "v1"),
            opa_url="http://127.0.0.1:8181",
            opa_decision_path="/v1/data/paca/authz/decision",
            opa_timeout_seconds=1.0,
            expected_policy_revision="test-revision",
            jwt_issuer="https://identity.example.org/",
            jwt_audience="https://paca.example.org/",
            jwt_jwks_url="https://identity.example.org/.well-known/jwks.json",
            jwt_timeout_seconds=1.0,
            permit_ttl_seconds=60,
            execution_timeout_seconds=10.0,
            api_base_url=None,
            api_routes={},
            api_bearer_token=None,
            file_root=None,
        )
        reviewer_principal = Principal(
            subject=reviewer,
            tenant_id=self.tenant_id,
            roles=("security",),
            scopes=(),
            tools=(),
            token_id="active-execution-reviewer-token",
        )

        class StaticReviewAuthenticator:
            def authenticate(self, token):
                assert token == "integration-reviewer-token"
                return reviewer_principal

        class NoopOPA:
            def close(self):
                pass

        review_app = create_app(
            review_settings,
            review_api_store,
            NoopOPA(),
            StaticReviewAuthenticator(),
            AdapterRouter([]),
        )
        review_headers = {"Authorization": "Bearer integration-reviewer-token"}

        with TestClient(review_app) as review_client:
            def review_status(status: str):
                return review_client.post(
                    f"/v1/applications/{application['application_id']}/reviews",
                    headers=review_headers,
                    json={
                        "new_status": status,
                        "rationale": f"Integration reviewer requests {status} after execution boundary check.",
                        "conditions": {"test": "active-execution-lifecycle"},
                    },
                )

            http_suspend_conflict = review_status("suspended")
            http_revoke_conflict = review_status("revoked")
            assert http_suspend_conflict.status_code == 409
            assert http_suspend_conflict.json()["detail"] == {
                "code": "invalid_application_transition",
                "reason": "active_execution_in_progress",
            }
            assert http_revoke_conflict.status_code == 409
            assert http_revoke_conflict.json()["detail"] == {
                "code": "invalid_application_transition",
                "reason": "active_execution_in_progress",
            }


        with (
            pytest.raises(InsufficientPrivilege),
            self.store.pool.connection() as conn,
            conn.transaction(),
        ):
            self.store._set_tenant_context(conn, self.tenant_id, self.principal_id)
            conn.execute(
                    """
                    UPDATE public.authz_permits
                    SET workload_application_id = %s
                    WHERE permit_id = %s
                    """,
                    (uuid4(), permit.permit_id),
                )

        with (
            pytest.raises(InsufficientPrivilege),
            self.store.pool.connection() as conn,
            conn.transaction(),
        ):
            self.store._set_tenant_context(conn, self.tenant_id, self.principal_id)
            conn.execute(
                    """
                    UPDATE public.authz_executions
                    SET workload_subject = %s
                    WHERE execution_id = %s
                    """,
                    ("forged-workload-subject", claim.execution_id),
                )

        with pytest.raises(ApplicationTransitionError) as suspension_error:
            self.store.review_ai_application(
                tenant_id=self.tenant_id,
                reviewer_subject=reviewer,
                request_id="active-execution-suspend-" + uuid4().hex,
                application_id=application["application_id"],
                new_status="suspended",
                rationale="Suspension must wait for active effect finalization.",
                conditions={"reason": "active-effect"},
            )
        assert suspension_error.value.reason_code == "active_execution_in_progress"
        assert getattr(suspension_error.value.__cause__, "sqlstate", None) == "55006"

        with pytest.raises(ApplicationTransitionError) as revocation_error:
            self.store.review_ai_application(
                tenant_id=self.tenant_id,
                reviewer_subject=reviewer,
                request_id="active-execution-revoke-" + uuid4().hex,
                application_id=application["application_id"],
                new_status="revoked",
                rationale="Revocation must wait for active effect finalization.",
                conditions={"reason": "active-effect"},
            )
        assert revocation_error.value.reason_code == "active_execution_in_progress"
        assert getattr(revocation_error.value.__cause__, "sqlstate", None) == "55006"

        still_approved = self.store.fetch_ai_application_for_workload(
            self.tenant_id, self.principal_id, workload_subject
        )
        assert still_approved is not None and still_approved["status"] == "approved"

        self.store.finish_execution(
            execution_id=claim.execution_id,
            tenant_id=self.tenant_id,
            principal_id=self.principal_id,
            outcome="succeeded",
            result={"synthetic": True},
            error_code=None,
            request_id="active-execution-finish-" + uuid4().hex,
        )
        review_api_store_after = PostgresStore(
            DATABASE_URL,
            bytes.fromhex(os.environ["PACA_TENANT_CONTEXT_HMAC_KEY"]),
            os.getenv("PACA_TENANT_CONTEXT_KEY_ID", "v1"),
        )
        review_app_after = create_app(
            review_settings,
            review_api_store_after,
            NoopOPA(),
            StaticReviewAuthenticator(),
            AdapterRouter([]),
        )
        with TestClient(review_app_after) as review_client:
            def review_status_after_finish(status: str):
                return review_client.post(
                    f"/v1/applications/{application['application_id']}/reviews",
                    headers=review_headers,
                    json={
                        "new_status": status,
                        "rationale": f"Integration reviewer requests {status} after execution finalization.",
                        "conditions": {"test": "post-terminal-lifecycle"},
                    },
                )

            suspended_response = review_status_after_finish("suspended")
            assert suspended_response.status_code == 200, suspended_response.text
            assert suspended_response.json()["status"] == "suspended"
            reapproved_response = review_status_after_finish("approved")
            assert reapproved_response.status_code == 200, reapproved_response.text
            assert reapproved_response.json()["status"] == "approved"
            revoked_response = review_status_after_finish("revoked")
            assert revoked_response.status_code == 200, revoked_response.text
            assert revoked_response.json()["status"] == "revoked"

    def test_permit_cannot_be_rebound_to_a_different_approved_workload(self):
        reviewer = "binding-reviewer-" + uuid4().hex

        def create_approved_workload(label: str):
            subject = f"{label}-" + uuid4().hex
            application = self.store.create_ai_application(
                tenant_id=self.tenant_id,
                actor_subject=self.principal_id,
                request_id=f"{label}-create-" + uuid4().hex,
                workload_subject=subject,
                name=f"{label} AI",
                owner_subject=self.principal_id,
                department_id=None,
                provider="test-provider",
                model="test-model",
                purpose="Validate permit binding to one exact approved workload.",
                environment="test",
                data_scopes=["synthetic"],
            )
            approved = self.store.review_ai_application(
                tenant_id=self.tenant_id,
                reviewer_subject=reviewer,
                request_id=f"{label}-approve-" + uuid4().hex,
                application_id=application["application_id"],
                new_status="approved",
                rationale=f"Approved {label} for permit binding integration test.",
                conditions={},
            )
            assert approved is not None and approved["status"] == "approved"
            return application, subject

        application_a, _subject_a = create_approved_workload("binding-a")
        application_b, subject_b = create_approved_workload("binding-b")
        workload_b = {
            "application_id": str(application_b["application_id"]),
            "subject": subject_b,
            "name": application_b["name"],
            "owner_subject": application_b["owner_subject"],
            "department_id": None,
            "provider": application_b["provider"],
            "model": application_b["model"],
            "purpose": application_b["purpose"],
            "environment": application_b["environment"],
            "data_scopes": ["synthetic"],
            "status": "approved",
        }
        context_b = {**self.context, "workload": workload_b}
        context_b_digest = canonical_digest(context_b)

        permit_a = self.store.issue_permit(
            tenant_id=self.tenant_id,
            principal_id=self.principal_id,
            action="file.read",
            resource_id=self.resource_id,
            arguments_digest=self.arguments_digest,
            context_digest=context_b_digest,
            policy_revision="test-revision",
            decision_id="binding-a-permit",
            ttl_seconds=60,
            request_id="binding-a-permit-" + uuid4().hex,
            workload_application_id=application_a["application_id"],
        )
        claim = self.store.claim_execution(
            permit_id=permit_a.permit_id,
            tenant_id=self.tenant_id,
            principal_id=self.principal_id,
            action="file.read",
            resource_id=self.resource_id,
            arguments_digest=self.arguments_digest,
            context_digest=context_b_digest,
            policy_revision="test-revision",
            idempotency_key="binding-cross-app-" + uuid4().hex,
            context=context_b,
            request_id="binding-cross-app-" + uuid4().hex,
        )
        assert claim.disposition == "rejected"
        assert claim.reason == "workload_identity_mismatch"
        stored = self.store.get_permit(
            permit_a.permit_id, self.tenant_id, self.principal_id
        )
        assert stored is not None and stored.status == "revoked"

    def test_suspension_blocks_post_completion_idempotent_result_replay(self):
        workload_subject = "replay-workload-" + uuid4().hex
        application = self.store.create_ai_application(
            tenant_id=self.tenant_id,
            actor_subject=self.principal_id,
            request_id="replay-registry-create-" + uuid4().hex,
            workload_subject=workload_subject,
            name="Replay Control AI",
            owner_subject=self.principal_id,
            department_id=None,
            provider="test-provider",
            model="test-model",
            purpose="Verify suspension is checked before stored result replay.",
            environment="test",
            data_scopes=["synthetic"],
        )
        reviewer = "replay-reviewer-" + uuid4().hex
        approved = self.store.review_ai_application(
            tenant_id=self.tenant_id,
            reviewer_subject=reviewer,
            request_id="replay-registry-approve-" + uuid4().hex,
            application_id=application["application_id"],
            new_status="approved",
            rationale="Approved for post-completion replay integration test.",
            conditions={},
        )
        assert approved is not None and approved["status"] == "approved"

        context = {
            **self.context,
            "workload": {
                "application_id": str(application["application_id"]),
                "subject": workload_subject,
                "name": application["name"],
                "owner_subject": application["owner_subject"],
                "department_id": None,
                "provider": application["provider"],
                "model": application["model"],
                "purpose": application["purpose"],
                "environment": application["environment"],
                "data_scopes": ["synthetic"],
                "status": "approved",
            },
        }
        context_digest = canonical_digest(context)
        permit = self.store.issue_permit(
            tenant_id=self.tenant_id,
            principal_id=self.principal_id,
            action="file.read",
            resource_id=self.resource_id,
            arguments_digest=self.arguments_digest,
            context_digest=context_digest,
            policy_revision="test-revision",
            decision_id="test-replay-workload-decision",
            ttl_seconds=60,
            request_id="replay-workload-permit-" + uuid4().hex,
            workload_application_id=application["application_id"],
        )
        idempotency_key = "replay-workload-" + uuid4().hex
        first = self.store.claim_execution(
            permit_id=permit.permit_id,
            tenant_id=self.tenant_id,
            principal_id=self.principal_id,
            action="file.read",
            resource_id=self.resource_id,
            arguments_digest=self.arguments_digest,
            context_digest=context_digest,
            policy_revision="test-revision",
            idempotency_key=idempotency_key,
            context=context,
            request_id="replay-workload-first-" + uuid4().hex,
        )
        assert first.disposition == "claimed"
        matching_workload_status = self.store.get_execution_status(
            first.execution_id,
            self.tenant_id,
            self.principal_id,
            workload_subject=workload_subject,
        )
        other_workload_status = self.store.get_execution_status(
            first.execution_id,
            self.tenant_id,
            self.principal_id,
            workload_subject="different-workload-" + uuid4().hex,
        )
        assert matching_workload_status is not None
        assert other_workload_status is None
        self.store.finish_execution(
            execution_id=first.execution_id,
            tenant_id=self.tenant_id,
            principal_id=self.principal_id,
            outcome="succeeded",
            result={"synthetic": True},
            error_code=None,
            request_id="replay-workload-finish-" + uuid4().hex,
        )

        suspended = self.store.review_ai_application(
            tenant_id=self.tenant_id,
            reviewer_subject=reviewer,
            request_id="replay-registry-suspend-" + uuid4().hex,
            application_id=application["application_id"],
            new_status="suspended",
            rationale="Suspended before any subsequent result replay.",
            conditions={"reason": "replay-test"},
        )
        assert suspended is not None and suspended["status"] == "suspended"

        replay = self.store.claim_execution(
            permit_id=permit.permit_id,
            tenant_id=self.tenant_id,
            principal_id=self.principal_id,
            action="file.read",
            resource_id=self.resource_id,
            arguments_digest=self.arguments_digest,
            context_digest=context_digest,
            policy_revision="test-revision",
            idempotency_key=idempotency_key,
            context=context,
            request_id="replay-workload-after-suspension-" + uuid4().hex,
        )
        assert replay.disposition == "rejected"
        assert replay.reason == "workload_suspended"
        denied_status_read = self.store.get_execution_status(
            first.execution_id,
            self.tenant_id,
            self.principal_id,
            workload_subject=workload_subject,
        )
        prior = self.store.get_execution_status(
            first.execution_id, self.tenant_id, self.principal_id
        )
        assert denied_status_read is None
        assert prior is not None and prior["status"] == "succeeded"

    def test_suspension_between_policy_and_permit_issue_prevents_new_permit(self):
        workload_subject = "permit-workload-" + uuid4().hex
        application = self.store.create_ai_application(
            tenant_id=self.tenant_id,
            actor_subject=self.principal_id,
            request_id="permit-registry-create-" + uuid4().hex,
            workload_subject=workload_subject,
            name="Permit Issue Race AI",
            owner_subject=self.principal_id,
            department_id=None,
            provider="test-provider",
            model="test-model",
            purpose="Verify approval is rechecked before a new permit is committed.",
            environment="test",
            data_scopes=["synthetic"],
        )
        reviewer = "permit-reviewer-" + uuid4().hex
        approved = self.store.review_ai_application(
            tenant_id=self.tenant_id,
            reviewer_subject=reviewer,
            request_id="permit-registry-approve-" + uuid4().hex,
            application_id=application["application_id"],
            new_status="approved",
            rationale="Approved for permit-issuance serialization test.",
            conditions={},
        )
        assert approved is not None and approved["status"] == "approved"
        suspended = self.store.review_ai_application(
            tenant_id=self.tenant_id,
            reviewer_subject=reviewer,
            request_id="permit-registry-suspend-" + uuid4().hex,
            application_id=application["application_id"],
            new_status="suspended",
            rationale="Suspended before a new permit could be inserted.",
            conditions={"reason": "permit-issue-race"},
        )
        assert suspended is not None and suspended["status"] == "suspended"

        with pytest.raises(WorkloadApprovalError) as error:
            self.store.issue_permit(
                tenant_id=self.tenant_id,
                principal_id=self.principal_id,
                action="file.read",
                resource_id=self.resource_id,
                arguments_digest=self.arguments_digest,
                context_digest=canonical_digest({**self.context, "workload": {
                    "application_id": str(application["application_id"]),
                    "subject": workload_subject,
                }}),
                policy_revision="test-revision",
                decision_id="permit-workload-race",
                ttl_seconds=60,
                request_id="permit-workload-race-" + uuid4().hex,
                workload_application_id=application["application_id"],
            )
        assert error.value.reason_code == "workload_suspended"

        with self.store.pool.connection() as conn, conn.transaction():
            self.store._set_tenant_context(conn, self.tenant_id, self.principal_id)
            issued = conn.execute(
                """
                SELECT count(*) AS n FROM public.authz_permits
                WHERE tenant_id = %s AND principal_id = %s
                  AND decision_id = 'permit-workload-race'
                """,
                (self.tenant_id, self.principal_id),
            ).fetchone()
        assert issued["n"] == 0



    def test_ai_risk_register_lifecycle_is_atomic_versioned_and_audited(self):
        application = self.store.create_ai_application(
            tenant_id=self.tenant_id,
            actor_subject=self.principal_id,
            request_id="risk-app-create-" + uuid4().hex,
            workload_subject="risk-workload-" + uuid4().hex,
            name="Risk Register Integration AI",
            owner_subject=self.principal_id,
            department_id="test-department",
            provider="test-provider",
            model="test-model",
            purpose="Exercise persisted tenant-scoped risk management.",
            environment="test",
            data_scopes=["synthetic"],
        )
        create_request_id = "risk-create-" + uuid4().hex
        update_request_id = "risk-update-" + uuid4().hex
        accept_request_id = "risk-accept-" + uuid4().hex
        risk = self.store.create_ai_risk(
            tenant_id=self.tenant_id,
            actor_subject=self.principal_id,
            request_id=create_request_id,
            risk_id=uuid4(),
            application_id=application["application_id"],
            category="prompt_injection",
            title="Untrusted content may trigger tools",
            description="Retrieved content may attempt to manipulate protected tool execution.",
            likelihood=4,
            impact=5,
            mitigation_plan="Enforce trusted tool allow-lists and validate each action server-side.",
            owner_subject="risk-owner",
            review_due_at=None,
        )
        assert risk["status"] == "open"
        assert risk["version"] == 1

        history = self.store.list_ai_risk_history(
            self.tenant_id, self.principal_id, risk["risk_id"]
        )
        assert len(history) == 1
        assert history[0]["event_type"] == "created"
        assert history[0]["previous_state"] is None

        updated = self.store.update_ai_risk(
            tenant_id=self.tenant_id,
            actor_subject=self.principal_id,
            request_id=update_request_id,
            risk_id=risk["risk_id"],
            expected_version=1,
            category="prompt_injection",
            title="Untrusted content may trigger tools",
            description="Retrieved content may attempt to manipulate protected tool execution.",
            likelihood=3,
            impact=4,
            mitigation_plan="Enforce trusted tool allow-lists and validate each action server-side.",
            owner_subject="risk-owner",
            review_due_at=None,
            status="mitigating",
            residual_likelihood=None,
            residual_impact=None,
            rationale="Mitigation controls are assigned and under validation.",
        )
        assert updated is not None
        assert updated["version"] == 2
        assert updated["status"] == "mitigating"

        with pytest.raises(ValueError, match="risk_version_conflict"):
            self.store.update_ai_risk(
                tenant_id=self.tenant_id,
                actor_subject=self.principal_id,
                request_id="risk-stale-" + uuid4().hex,
                risk_id=risk["risk_id"],
                expected_version=1,
                category="prompt_injection",
                title="Untrusted content may trigger tools",
                description="Retrieved content may attempt to manipulate protected tool execution.",
                likelihood=3,
                impact=4,
                mitigation_plan="Enforce trusted tool allow-lists and validate each action server-side.",
                owner_subject="risk-owner",
                review_due_at=None,
                status="mitigating",
                residual_likelihood=None,
                residual_impact=None,
                rationale="A stale update must not overwrite a newer assessment.",
            )

        accepted = self.store.update_ai_risk(
            tenant_id=self.tenant_id,
            actor_subject=self.principal_id,
            request_id=accept_request_id,
            risk_id=risk["risk_id"],
            expected_version=2,
            category="prompt_injection",
            title="Untrusted content may trigger tools",
            description="Retrieved content may attempt to manipulate protected tool execution.",
            likelihood=3,
            impact=4,
            mitigation_plan="Enforce trusted tool allow-lists and validate each action server-side.",
            owner_subject="risk-owner",
            review_due_at=None,
            status="accepted",
            residual_likelihood=1,
            residual_impact=2,
            rationale="Residual risk is accepted after controls and test evidence.",
        )
        assert accepted is not None and accepted["version"] == 3
        history = self.store.list_ai_risk_history(
            self.tenant_id, self.principal_id, risk["risk_id"]
        )
        assert [row["event_type"] for row in reversed(history)] == [
            "created", "status_changed", "status_changed"
        ]

        with self.store.pool.connection() as conn, conn.transaction():
            self.store._set_tenant_context(conn, self.tenant_id, self.principal_id)
            events = conn.execute(
                """
                SELECT event_type FROM public.audit_events
                WHERE tenant_id = %s AND request_id IN (%s, %s, %s)
                ORDER BY occurred_at, event_id
                """,
                (self.tenant_id, create_request_id, update_request_id, accept_request_id),
            ).fetchall()
        assert [row["event_type"] for row in events] == [
            "ai_risk_created", "ai_risk_updated", "ai_risk_updated"
        ]

    def test_ai_risk_rls_and_runtime_write_privileges_are_restricted(self):
        application = self.store.create_ai_application(
            tenant_id=self.tenant_id,
            actor_subject=self.principal_id,
            request_id="risk-rls-app-" + uuid4().hex,
            workload_subject="risk-rls-workload-" + uuid4().hex,
            name="Tenant Risk Isolation AI",
            owner_subject=self.principal_id,
            department_id=None,
            provider="test-provider",
            model="test-model",
            purpose="Verify tenant isolation of risk data.",
            environment="test",
            data_scopes=[],
        )
        risk = self.store.create_ai_risk(
            tenant_id=self.tenant_id,
            actor_subject=self.principal_id,
            request_id="risk-rls-create-" + uuid4().hex,
            risk_id=uuid4(),
            application_id=application["application_id"],
            category="data_exposure",
            title="Tenant-scoped risk",
            description="Synthetic risk record for row-level isolation.",
            likelihood=2,
            impact=3,
            mitigation_plan="Use tenant-scoped records and verify RLS.",
            owner_subject="risk-owner",
            review_due_at=None,
        )

        with self.store.pool.connection() as conn, conn.transaction():
            self.store._set_tenant_context(conn, self.tenant_id, self.principal_id)
            visible = conn.execute(
                "SELECT count(*) AS n FROM public.ai_risks WHERE risk_id = %s",
                (risk["risk_id"],),
            ).fetchone()["n"]
            privileges = conn.execute(
                """
                SELECT
                    has_table_privilege(current_user, 'public.ai_risks', 'SELECT') AS can_select_risks,
                    has_table_privilege(current_user, 'public.ai_risks', 'INSERT') AS can_insert_risks,
                    has_table_privilege(current_user, 'public.ai_risks', 'UPDATE') AS can_update_risks,
                    has_table_privilege(current_user, 'public.ai_risks', 'DELETE') AS can_delete_risks,
                    has_table_privilege(current_user, 'public.ai_risk_history', 'SELECT') AS can_select_history,
                    has_table_privilege(current_user, 'public.ai_risk_history', 'INSERT') AS can_insert_history,
                    has_function_privilege(current_user, 'public.paca_create_ai_risk(text,text,text,uuid,uuid,text,text,text,integer,integer,text,text,timestamptz)', 'EXECUTE') AS can_create_risk,
                    has_function_privilege(current_user, 'public.paca_update_ai_risk(text,text,text,uuid,integer,text,text,text,integer,integer,text,text,timestamptz,text,integer,integer,text)', 'EXECUTE') AS can_update_risk
                """
            ).fetchone()
        other_tenant = self.tenant_id + "-other"
        other_principal = self.principal_id + "-other"
        other_application = self.store.create_ai_application(
            tenant_id=other_tenant,
            actor_subject=other_principal,
            request_id="risk-other-app-" + uuid4().hex,
            workload_subject="risk-other-workload-" + uuid4().hex,
            name="Other Tenant Risk AI",
            owner_subject=other_principal,
            department_id=None,
            provider="test-provider",
            model="test-model",
            purpose="Create an isolated risk record for cross-tenant checks.",
            environment="test",
            data_scopes=[],
        )
        other_risk = self.store.create_ai_risk(
            tenant_id=other_tenant,
            actor_subject=other_principal,
            request_id="risk-other-create-" + uuid4().hex,
            risk_id=uuid4(),
            application_id=other_application["application_id"],
            category="data_exposure",
            title="Other tenant private risk",
            description="This record must not be visible in the current tenant.",
            likelihood=2,
            impact=2,
            mitigation_plan="Keep tenant-scoped records isolated.",
            owner_subject=other_principal,
            review_due_at=None,
        )
        with self.store.pool.connection() as conn, conn.transaction():
            self.store._set_tenant_context(conn, self.tenant_id, self.principal_id)
            other_visible = conn.execute(
                "SELECT count(*) AS n FROM public.ai_risks WHERE risk_id = %s",
                (other_risk["risk_id"],),
            ).fetchone()["n"]
        assert other_visible == 0

        assert visible == 1
        assert privileges["can_select_risks"] is True
        assert privileges["can_insert_risks"] is False
        assert privileges["can_update_risks"] is False
        assert privileges["can_delete_risks"] is False
        assert privileges["can_select_history"] is True
        assert privileges["can_insert_history"] is False
        assert privileges["can_create_risk"] is True
        assert privileges["can_update_risk"] is True

        with pytest.raises(InsufficientPrivilege), self.store.pool.connection() as conn:
            conn.execute(
                "UPDATE public.ai_risks SET title = 'runtime bypass' WHERE risk_id = %s",
                (risk["risk_id"],),
            )


    def test_risk_mitigation_evidence_is_versioned_reviewed_tenant_scoped_and_write_fenced(self):
        application = self.store.create_ai_application(
            tenant_id=self.tenant_id,
            actor_subject=self.principal_id,
            request_id="mitigation-app-" + uuid4().hex,
            workload_subject="mitigation-workload-" + uuid4().hex,
            name="Risk Mitigation Integration AI",
            owner_subject=self.principal_id,
            department_id="test-department",
            provider="test-provider",
            model="test-model",
            purpose="Exercise persisted risk mitigation and evidence controls.",
            environment="test",
            data_scopes=["synthetic"],
        )
        risk = self.store.create_ai_risk(
            tenant_id=self.tenant_id,
            actor_subject=self.principal_id,
            request_id="mitigation-risk-" + uuid4().hex,
            risk_id=uuid4(),
            application_id=application["application_id"],
            category="data_exposure",
            title="Workload may exceed its approved data scope",
            description="A workload could attempt access to records outside its reviewed scope.",
            likelihood=4,
            impact=5,
            mitigation_plan="Enforce resource-side scope tags and retain independent verification.",
            owner_subject="risk-owner",
            review_due_at=None,
        )
        mitigation_id = uuid4()
        mitigation = self.store.create_ai_risk_mitigation(
            tenant_id=self.tenant_id,
            actor_subject=self.principal_id,
            request_id="mitigation-create-" + uuid4().hex,
            risk_id=risk["risk_id"],
            mitigation_id=mitigation_id,
            title="Enforce tenant and department data-scope checks",
            description="Add explicit negative regression cases and inspect deny decisions.",
            owner_subject="risk-owner",
            due_at=None,
        )
        assert mitigation is not None
        assert mitigation["status"] == "open"
        assert mitigation["version"] == 1

        evidence_id = uuid4()
        evidence = self.store.submit_ai_risk_mitigation_evidence(
            tenant_id=self.tenant_id,
            actor_subject=self.principal_id,
            request_id="mitigation-evidence-" + uuid4().hex,
            risk_id=risk["risk_id"],
            mitigation_id=mitigation_id,
            evidence_id=evidence_id,
            evidence_type="test_run",
            evidence_reference="ci-run-" + uuid4().hex,
            sha256="c" * 64,
            description="Synthetic regression evidence reference for independent review.",
        )
        assert evidence is not None
        assert evidence["verification_status"] == "pending"
        assert evidence["version"] == 1

        with pytest.raises(ValueError, match="invalid_mitigation_update"):
            self.store.update_ai_risk_mitigation(
                tenant_id=self.tenant_id,
                actor_subject=self.principal_id,
                request_id="mitigation-premature-complete-" + uuid4().hex,
                risk_id=risk["risk_id"],
                mitigation_id=mitigation_id,
                expected_version=1,
                title=mitigation["title"],
                description=mitigation["description"],
                owner_subject=mitigation["owner_subject"],
                due_at=None,
                status="completed",
                rationale="Completion must be blocked until evidence is accepted.",
            )

        with pytest.raises(ValueError, match="invalid_risk_update"):
            self.store.update_ai_risk(
                tenant_id=self.tenant_id,
                actor_subject=self.principal_id,
                request_id="mitigation-premature-close-" + uuid4().hex,
                risk_id=risk["risk_id"],
                expected_version=1,
                category="data_exposure",
                title="Workload may exceed its approved data scope",
                description="A workload could attempt access to records outside its reviewed scope.",
                likelihood=4,
                impact=5,
                mitigation_plan="Enforce resource-side scope tags and retain independent verification.",
                owner_subject="risk-owner",
                review_due_at=None,
                status="closed",
                residual_likelihood=1,
                residual_impact=2,
                rationale="Risk closure waits for task completion and independent evidence review.",
            )

        with pytest.raises(InsufficientPrivilege):
            self.store.verify_ai_risk_mitigation_evidence(
                tenant_id=self.tenant_id,
                actor_subject=self.principal_id,
                request_id="mitigation-self-review-" + uuid4().hex,
                risk_id=risk["risk_id"],
                mitigation_id=mitigation_id,
                evidence_id=evidence_id,
                expected_version=1,
                decision="accepted",
                rationale="A submitter cannot verify evidence they submitted themselves.",
            )

        reviewer = "independent-reviewer-" + uuid4().hex
        verified = self.store.verify_ai_risk_mitigation_evidence(
            tenant_id=self.tenant_id,
            actor_subject=reviewer,
            request_id="mitigation-independent-review-" + uuid4().hex,
            risk_id=risk["risk_id"],
            mitigation_id=mitigation_id,
            evidence_id=evidence_id,
            expected_version=1,
            decision="accepted",
            rationale="Independent reviewer inspected the referenced synthetic test result.",
        )
        assert verified is not None
        assert verified["verification_status"] == "accepted"
        assert verified["submitted_by"] == self.principal_id
        assert verified["verified_by"] == reviewer
        assert verified["version"] == 2

        completed = self.store.update_ai_risk_mitigation(
            tenant_id=self.tenant_id,
            actor_subject=self.principal_id,
            request_id="mitigation-complete-" + uuid4().hex,
            risk_id=risk["risk_id"],
            mitigation_id=mitigation_id,
            expected_version=1,
            title=mitigation["title"],
            description=mitigation["description"],
            owner_subject=mitigation["owner_subject"],
            due_at=None,
            status="completed",
            rationale="Independent evidence accepted and the control is implemented.",
        )
        assert completed is not None and completed["status"] == "completed"
        assert completed["version"] == 2

        closed = self.store.update_ai_risk(
            tenant_id=self.tenant_id,
            actor_subject=self.principal_id,
            request_id="mitigation-risk-close-" + uuid4().hex,
            risk_id=risk["risk_id"],
            expected_version=1,
            category="data_exposure",
            title="Workload may exceed its approved data scope",
            description="A workload could attempt access to records outside its reviewed scope.",
            likelihood=4,
            impact=5,
            mitigation_plan="Enforce resource-side scope tags and retain independent verification.",
            owner_subject="risk-owner",
            review_due_at=None,
            status="closed",
            residual_likelihood=1,
            residual_impact=2,
            rationale="Mitigation complete and evidence independently accepted.",
        )
        assert closed is not None and closed["status"] == "closed"

        task_history = self.store.list_ai_risk_mitigation_history(
            self.tenant_id, self.principal_id, risk["risk_id"], mitigation_id
        )
        evidence_history = self.store.list_ai_risk_mitigation_evidence_history(
            self.tenant_id, self.principal_id, risk["risk_id"], mitigation_id, evidence_id
        )
        assert [row["event_type"] for row in reversed(task_history)] == ["created", "status_changed"]
        assert [row["event_type"] for row in reversed(evidence_history)] == ["submitted", "verified"]

        other_tenant = self.tenant_id + "-other"
        other_principal = self.principal_id + "-other"
        other_application = self.store.create_ai_application(
            tenant_id=other_tenant,
            actor_subject=other_principal,
            request_id="mitigation-other-app-" + uuid4().hex,
            workload_subject="mitigation-other-workload-" + uuid4().hex,
            name="Other Tenant Mitigation AI",
            owner_subject=other_principal,
            department_id=None,
            provider="test-provider",
            model="test-model",
            purpose="Prove mitigation task row-level tenant isolation.",
            environment="test",
            data_scopes=[],
        )
        other_risk = self.store.create_ai_risk(
            tenant_id=other_tenant,
            actor_subject=other_principal,
            request_id="mitigation-other-risk-" + uuid4().hex,
            risk_id=uuid4(),
            application_id=other_application["application_id"],
            category="data_exposure",
            title="Other tenant mitigation risk",
            description="This risk and its mitigation are invisible to the current tenant.",
            likelihood=2,
            impact=2,
            mitigation_plan="Keep all related records tenant-scoped.",
            owner_subject=other_principal,
            review_due_at=None,
        )
        self.store.create_ai_risk_mitigation(
            tenant_id=other_tenant,
            actor_subject=other_principal,
            request_id="mitigation-other-task-" + uuid4().hex,
            risk_id=other_risk["risk_id"],
            mitigation_id=uuid4(),
            title="Other tenant-only task",
            description="This row must not be visible under the first tenant context.",
            owner_subject=other_principal,
            due_at=None,
        )
        assert self.store.list_ai_risk_mitigations(
            self.tenant_id, self.principal_id, other_risk["risk_id"]
        ) == []

        with self.store.pool.connection() as conn, conn.transaction():
            self.store._set_tenant_context(conn, self.tenant_id, self.principal_id)
            privileges = conn.execute(
                """
                SELECT
                    has_table_privilege(current_user, 'public.ai_risk_mitigations', 'SELECT') AS can_read_tasks,
                    has_table_privilege(current_user, 'public.ai_risk_mitigations', 'INSERT') AS can_insert_tasks,
                    has_table_privilege(current_user, 'public.ai_risk_mitigations', 'UPDATE') AS can_update_tasks,
                    has_table_privilege(current_user, 'public.ai_risk_mitigation_history', 'SELECT') AS can_read_task_history,
                    has_table_privilege(current_user, 'public.ai_risk_mitigation_evidence', 'SELECT') AS can_read_evidence,
                    has_table_privilege(current_user, 'public.ai_risk_mitigation_evidence', 'UPDATE') AS can_update_evidence,
                    has_table_privilege(current_user, 'public.ai_risk_mitigation_evidence_history', 'SELECT') AS can_read_evidence_history,
                    has_function_privilege(current_user, 'public.paca_create_ai_risk_mitigation(text,text,text,uuid,uuid,text,text,text,timestamptz)', 'EXECUTE') AS can_create_task,
                    has_function_privilege(current_user, 'public.paca_update_ai_risk_mitigation(text,text,text,uuid,uuid,integer,text,text,text,timestamptz,text,text)', 'EXECUTE') AS can_update_task,
                    has_function_privilege(current_user, 'public.paca_submit_ai_risk_mitigation_evidence(text,text,text,uuid,uuid,uuid,text,text,text,text)', 'EXECUTE') AS can_submit_evidence,
                    has_function_privilege(current_user, 'public.paca_verify_ai_risk_mitigation_evidence(text,text,text,uuid,uuid,uuid,integer,text,text)', 'EXECUTE') AS can_verify_evidence
                """
            ).fetchone()
            hidden_other_tenant = conn.execute(
                "SELECT count(*) AS n FROM public.ai_risk_mitigations WHERE tenant_id = %s",
                (other_tenant,),
            ).fetchone()["n"]
        assert hidden_other_tenant == 0
        assert privileges["can_read_tasks"] is True
        assert privileges["can_insert_tasks"] is False
        assert privileges["can_update_tasks"] is False
        assert privileges["can_read_task_history"] is True
        assert privileges["can_read_evidence"] is True
        assert privileges["can_update_evidence"] is False
        assert privileges["can_read_evidence_history"] is True
        assert privileges["can_create_task"] is True
        assert privileges["can_update_task"] is True
        assert privileges["can_submit_evidence"] is True
        assert privileges["can_verify_evidence"] is True

        with pytest.raises(InsufficientPrivilege), self.store.pool.connection() as conn:
            conn.execute(
                "UPDATE public.ai_risk_mitigation_evidence SET description = 'runtime bypass' "
                "WHERE tenant_id = %s AND evidence_id = %s",
                (self.tenant_id, evidence_id),
            )

        with pytest.raises(InsufficientPrivilege), self.store.pool.connection() as conn:
            conn.execute(
                "INSERT INTO public.ai_risk_mitigation_history "
                "(tenant_id, risk_id, mitigation_id, actor_subject, event_type, rationale, new_state) "
                "VALUES (%s, %s, %s, %s, 'updated', 'forged history', '{}'::jsonb)",
                (self.tenant_id, risk["risk_id"], mitigation_id, self.principal_id),
            )


    def test_ai_risk_database_function_binds_actor_to_signed_context(self):
        application = self.store.create_ai_application(
            tenant_id=self.tenant_id,
            actor_subject=self.principal_id,
            request_id="risk-forged-app-" + uuid4().hex,
            workload_subject="risk-forged-workload-" + uuid4().hex,
            name="Signed Actor Risk AI",
            owner_subject=self.principal_id,
            department_id=None,
            provider="test-provider",
            model="test-model",
            purpose="Verify risk writes bind to the signed actor identity.",
            environment="test",
            data_scopes=[],
        )
        with pytest.raises(InsufficientPrivilege), self.store.pool.connection() as conn, conn.transaction():
            self.store._set_tenant_context(conn, self.tenant_id, self.principal_id)
            conn.execute(
                """
                SELECT * FROM public.paca_create_ai_risk(
                    %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s
                )
                """,
                (
                    self.tenant_id, "forged-actor", "forged-risk-request",
                    uuid4(), application["application_id"], "prompt_injection",
                    "Forged actor risk", "The database must reject a mismatched actor.",
                    2, 3, "Reject forged database actor identities.",
                    "risk-owner", None,
                ),
            )


    def test_tenant_directory_enforces_active_risk_mitigation_and_incident_owners(self):
        application = self.store.create_ai_application(
            tenant_id=self.tenant_id,
            actor_subject=self.principal_id,
            request_id="directory-app-create-" + uuid4().hex,
            workload_subject="directory-workload-" + uuid4().hex,
            name="Directory validation workload",
            owner_subject="application-owner",
            department_id="security",
            provider="synthetic",
            model="synthetic-v1",
            purpose="Exercise tenant directory assignment validation.",
            environment="test",
            data_scopes=[],
        )
        approved = self.store.review_ai_application(
            tenant_id=self.tenant_id,
            reviewer_subject="directory-app-reviewer",
            request_id="directory-app-review-" + uuid4().hex,
            application_id=application["application_id"],
            new_status="approved",
            rationale="Approve the synthetic workload for directory validation.",
            conditions={},
        )
        assert approved is not None and approved["status"] == "approved"

        for subject in ("risk-owner", "mitigation-owner", "incident-responder"):
            self.store.upsert_tenant_directory_member(
                tenant_id=self.tenant_id,
                actor_subject=self.principal_id,
                request_id="directory-member-" + uuid4().hex,
                subject=subject,
                display_name=subject.replace("-", " ").title(),
                department_id="security",
                status="active",
            )
        self.store.upsert_tenant_directory_member(
            tenant_id=self.tenant_id,
            actor_subject=self.principal_id,
            request_id="directory-inactive-member-" + uuid4().hex,
            subject="inactive-member",
            display_name="Inactive Member",
            department_id="security",
            status="inactive",
        )

        legacy_risk = self.store.create_ai_risk(
            tenant_id=self.tenant_id,
            actor_subject=self.principal_id,
            request_id="directory-legacy-risk-" + uuid4().hex,
            risk_id=uuid4(),
            application_id=application["application_id"],
            category="data_protection",
            title="Legacy owner validation risk",
            description="This pre-existing assignment must be reconciled before enforcement.",
            likelihood=2,
            impact=3,
            mitigation_plan="Register the accountable owner before enabling validation.",
            owner_subject="legacy-risk-owner",
            review_due_at=None,
        )
        assert legacy_risk is not None
        with pytest.raises(
            ValueError, match="directory_existing_assignments_not_covered"
        ):
            self.store.set_tenant_directory_enforcement(
                tenant_id=self.tenant_id,
                actor_subject=self.principal_id,
                request_id="directory-enable-denied-" + uuid4().hex,
                enabled=True,
            )
        self.store.upsert_tenant_directory_member(
            tenant_id=self.tenant_id,
            actor_subject=self.principal_id,
            request_id="directory-legacy-owner-" + uuid4().hex,
            subject="legacy-risk-owner",
            display_name="Legacy Risk Owner",
            department_id="security",
            status="active",
        )

        settings = self.store.set_tenant_directory_enforcement(
            tenant_id=self.tenant_id,
            actor_subject=self.principal_id,
            request_id="directory-enable-" + uuid4().hex,
            enabled=True,
        )
        assert settings["enforcement_enabled"] is True

        def create_risk(owner: str):
            return self.store.create_ai_risk(
                tenant_id=self.tenant_id,
                actor_subject=self.principal_id,
                request_id="directory-risk-" + uuid4().hex,
                risk_id=uuid4(),
                application_id=application["application_id"],
                category="data_protection",
                title="Directory validation risk",
                description="Synthetic risk for testing directory owner checks.",
                likelihood=2,
                impact=3,
                mitigation_plan="Assign the accountable risk owner from the tenant roster.",
                owner_subject=owner,
                review_due_at=None,
            )

        with pytest.raises(psycopg.Error) as missing_owner:
            create_risk("not-in-directory")
        assert missing_owner.value.sqlstate == "23514"

        risk = create_risk("risk-owner")
        risk_id = risk["risk_id"]

        with pytest.raises(psycopg.Error) as inactive_mitigation_owner:
            self.store.create_ai_risk_mitigation(
                tenant_id=self.tenant_id,
                actor_subject=self.principal_id,
                request_id="directory-mitigation-denied-" + uuid4().hex,
                risk_id=risk_id,
                mitigation_id=uuid4(),
                title="Inactive owner rejected",
                description="An inactive directory member cannot be assigned a new task.",
                owner_subject="inactive-member",
                due_at=None,
            )
        assert inactive_mitigation_owner.value.sqlstate == "23514"

        mitigation = self.store.create_ai_risk_mitigation(
            tenant_id=self.tenant_id,
            actor_subject=self.principal_id,
            request_id="directory-mitigation-" + uuid4().hex,
            risk_id=risk_id,
            mitigation_id=uuid4(),
            title="Valid mitigation owner",
            description="This task is assigned to an active directory member.",
            owner_subject="mitigation-owner",
            due_at=None,
        )
        assert mitigation is not None

        with pytest.raises(psycopg.Error) as missing_assignee:
            self.store.create_security_incident(
                tenant_id=self.tenant_id,
                actor_subject=self.principal_id,
                request_id="directory-incident-denied-" + uuid4().hex,
                incident_id=uuid4(),
                application_id=application["application_id"],
                alert_id=None,
                severity="medium",
                title="Unknown assignee rejected",
                description="An incident cannot be assigned outside the active tenant roster.",
                assigned_to="unknown-responder",
            )
        assert missing_assignee.value.sqlstate == "23514"

        incident = self.store.create_security_incident(
            tenant_id=self.tenant_id,
            actor_subject=self.principal_id,
            request_id="directory-incident-" + uuid4().hex,
            incident_id=uuid4(),
            application_id=application["application_id"],
            alert_id=None,
            severity="medium",
            title="Valid directory assignee",
            description="This incident is assigned to an active tenant directory member.",
            assigned_to="incident-responder",
        )
        assert incident["assigned_to"] == "incident-responder"

        # Deactivation is refused while any active governance assignment depends
        # on the member. The same tenant lock serializes these checks with writes.
        for subject in (
            "legacy-risk-owner",
            "risk-owner",
            "mitigation-owner",
            "incident-responder",
        ):
            with pytest.raises(ValueError, match="directory_member_has_active_assignments"):
                self.store.upsert_tenant_directory_member(
                    tenant_id=self.tenant_id,
                    actor_subject=self.principal_id,
                    request_id="directory-deactivate-" + uuid4().hex,
                    subject=subject,
                    display_name=subject.replace("-", " ").title(),
                    department_id="security",
                    status="inactive",
                )
        with self.store.pool.connection() as conn, conn.transaction():
            self.store._set_tenant_context(conn, self.tenant_id, self.principal_id)
            visible = conn.execute(
                "SELECT count(*) AS n FROM public.ai_tenant_directory_members WHERE tenant_id = %s",
                (self.tenant_id,),
            ).fetchone()["n"]
            cross_tenant = conn.execute(
                "SELECT count(*) AS n FROM public.ai_tenant_directory_members WHERE tenant_id = %s",
                (self.tenant_id + "-other",),
            ).fetchone()["n"]
        # Three initial active members, one inactive member, and the legacy
        # risk owner added before enforcement was enabled.
        assert visible == 5
        assert cross_tenant == 0

        with pytest.raises(InsufficientPrivilege), self.store.pool.connection() as conn:
            conn.execute(
                "UPDATE public.ai_tenant_directory_history SET rationale='tampered'"
            )

    def test_directory_assignment_trigger_holds_tenant_lock_until_assignment_commit(self):
        application = self.store.create_ai_application(
            tenant_id=self.tenant_id,
            actor_subject=self.principal_id,
            request_id="directory-lock-app-" + uuid4().hex,
            workload_subject="directory-lock-workload-" + uuid4().hex,
            name="Directory lock validation workload",
            owner_subject="application-owner",
            department_id="security",
            provider="synthetic",
            model="synthetic-v1",
            purpose="Verify tenant-directory lock serialization.",
            environment="test",
            data_scopes=[],
        )
        approved = self.store.review_ai_application(
            tenant_id=self.tenant_id,
            reviewer_subject="directory-lock-reviewer",
            request_id="directory-lock-review-" + uuid4().hex,
            application_id=application["application_id"],
            new_status="approved",
            rationale="Approve the synthetic workload for directory lock testing.",
            conditions={},
        )
        assert approved is not None and approved["status"] == "approved"

        owner_subject = "directory-lock-owner"
        self.store.upsert_tenant_directory_member(
            tenant_id=self.tenant_id,
            actor_subject=self.principal_id,
            request_id="directory-lock-member-" + uuid4().hex,
            subject=owner_subject,
            display_name="Directory Lock Owner",
            department_id="security",
            status="active",
        )
        enabled = self.store.set_tenant_directory_enforcement(
            tenant_id=self.tenant_id,
            actor_subject=self.principal_id,
            request_id="directory-lock-enable-" + uuid4().hex,
            enabled=True,
        )
        assert enabled["enforcement_enabled"] is True

        risk_id = uuid4()
        with self.store.pool.connection() as assignment_conn, assignment_conn.transaction():
            self.store._set_tenant_context(
                assignment_conn, self.tenant_id, self.principal_id
            )
            created = assignment_conn.execute(
                """
                SELECT * FROM public.paca_create_ai_risk(
                    %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s
                )
                """,
                (
                    self.tenant_id,
                    self.principal_id,
                    "directory-lock-risk-" + uuid4().hex,
                    risk_id,
                    application["application_id"],
                    "data_protection",
                    "Directory owner lock serialization",
                    "Verify the assignment trigger holds the tenant directory lock.",
                    2,
                    3,
                    "Preserve active directory ownership during concurrent updates.",
                    owner_subject,
                    None,
                ),
            ).fetchone()
            assert created is not None

            # The row trigger and the roster administrator must use the same
            # transaction-scoped tenant lock; a second connection cannot acquire it
            # until the risk assignment transaction commits.
            with self.store.pool.connection() as contender, contender.transaction():
                acquired = contender.execute(
                    """
                    SELECT pg_try_advisory_xact_lock(
                        hashtextextended('paca-tenant-directory:' || %s, 0)
                    ) AS acquired
                    """,
                    (self.tenant_id,),
                ).fetchone()["acquired"]
                assert acquired is False

        with self.store.pool.connection() as contender, contender.transaction():
            acquired_after_commit = contender.execute(
                """
                SELECT pg_try_advisory_xact_lock(
                    hashtextextended('paca-tenant-directory:' || %s, 0)
                ) AS acquired
                """,
                (self.tenant_id,),
            ).fetchone()["acquired"]
            assert acquired_after_commit is True

        with pytest.raises(ValueError, match="directory_member_has_active_assignments"):
            self.store.upsert_tenant_directory_member(
                tenant_id=self.tenant_id,
                actor_subject=self.principal_id,
                request_id="directory-lock-deactivate-" + uuid4().hex,
                subject=owner_subject,
                display_name="Directory Lock Owner",
                department_id="security",
                status="inactive",
            )

    def test_evidence_blob_table_is_tenant_rls_and_runtime_write_fenced(self):
        with self.store.pool.connection() as conn:
            row = conn.execute(
                """
                SELECT c.relrowsecurity, c.relforcerowsecurity,
                       pg_get_userbyid(c.relowner) <> current_user AS not_runtime_owned,
                       has_table_privilege(current_user, 'public.ai_risk_mitigation_evidence_blobs', 'SELECT') AS can_read,
                       has_table_privilege(current_user, 'public.ai_risk_mitigation_evidence_blobs', 'INSERT') AS can_insert,
                       has_table_privilege(current_user, 'public.ai_risk_mitigation_evidence_blobs', 'UPDATE') AS can_update,
                       has_table_privilege(current_user, 'public.ai_risk_mitigation_evidence_blobs', 'DELETE') AS can_delete,
                       has_function_privilege(current_user,
                         'public.paca_store_ai_risk_mitigation_evidence_blob(text,text,text,uuid,uuid,uuid,text,text,integer,text,bytea,bytea)',
                         'EXECUTE') AS can_store,
                       has_function_privilege(current_user,
                         'public.paca_reject_ai_risk_mitigation_evidence_blob_mutation()',
                         'EXECUTE') AS can_call_guard
                FROM pg_class c
                WHERE c.oid = 'public.ai_risk_mitigation_evidence_blobs'::regclass
                """
            ).fetchone()
            policies = conn.execute(
                """
                SELECT count(*) AS n FROM pg_policies
                WHERE schemaname='public' AND tablename='ai_risk_mitigation_evidence_blobs'
                  AND policyname='ai_risk_mitigation_evidence_blobs_tenant_isolation'
                """
            ).fetchone()["n"]
        assert row["relrowsecurity"] is True
        assert row["relforcerowsecurity"] is True
        assert row["not_runtime_owned"] is True
        assert row["can_read"] is True
        assert row["can_insert"] is False
        assert row["can_update"] is False
        assert row["can_delete"] is False
        assert row["can_store"] is True
        assert row["can_call_guard"] is False
        assert policies == 1

    def test_tenant_directory_tables_are_rls_scoped_and_runtime_write_fenced(self):
        with self.store.pool.connection() as conn:
            tables = conn.execute(
                """
                SELECT c.relname, c.relrowsecurity, c.relforcerowsecurity,
                       (c.relowner <> r.oid) AS not_runtime_owned
                FROM pg_class c
                JOIN pg_namespace n ON n.oid = c.relnamespace
                CROSS JOIN pg_roles r
                WHERE n.nspname = 'public'
                  AND r.rolname = current_user
                  AND c.relname IN (
                    'ai_tenant_directory_members',
                    'ai_tenant_directory_settings',
                    'ai_tenant_directory_history'
                  )
                """
            ).fetchall()
            privileges = conn.execute(
                """
                SELECT
                    has_table_privilege(current_user, 'public.ai_tenant_directory_members', 'SELECT') AS can_read_members,
                    has_table_privilege(current_user, 'public.ai_tenant_directory_members', 'INSERT') AS can_write_members,
                    has_table_privilege(current_user, 'public.ai_tenant_directory_settings', 'SELECT') AS can_read_settings,
                    has_table_privilege(current_user, 'public.ai_tenant_directory_settings', 'UPDATE') AS can_update_settings_table,
                    has_table_privilege(current_user, 'public.ai_tenant_directory_history', 'SELECT') AS can_read_history,
                    has_table_privilege(current_user, 'public.ai_tenant_directory_history', 'UPDATE') AS can_update_history,
                    has_sequence_privilege(current_user, 'public.ai_tenant_directory_history_history_id_seq', 'USAGE') AS can_use_history_sequence,
                    has_function_privilege(current_user, 'public.paca_upsert_ai_tenant_directory_member(text,text,text,text,text,text,text)', 'EXECUTE') AS can_upsert_member,
                    has_function_privilege(current_user, 'public.paca_set_ai_tenant_directory_enforcement(text,text,text,boolean)', 'EXECUTE') AS can_set_enforcement,
                    has_function_privilege(current_user, 'public.paca_require_active_directory_member()', 'EXECUTE') AS can_call_assignment_trigger,
                    has_function_privilege(current_user, 'public.paca_reject_ai_tenant_directory_history_mutation()', 'EXECUTE') AS can_call_history_trigger
                """
            ).fetchone()
            policies = conn.execute(
                """
                SELECT count(*) AS n
                FROM pg_policies
                WHERE schemaname = 'public'
                  AND policyname IN (
                    'ai_tenant_directory_members_tenant_isolation',
                    'ai_tenant_directory_settings_tenant_isolation',
                    'ai_tenant_directory_history_tenant_isolation'
                  )
                """
            ).fetchone()["n"]
        assert {row["relname"] for row in tables} == {
            "ai_tenant_directory_members",
            "ai_tenant_directory_settings",
            "ai_tenant_directory_history",
        }
        assert all(row["relrowsecurity"] and row["relforcerowsecurity"] for row in tables)
        assert all(row["not_runtime_owned"] for row in tables)
        assert policies == 3
        assert privileges["can_read_members"] is True
        assert privileges["can_write_members"] is False
        assert privileges["can_read_settings"] is True
        assert privileges["can_update_settings_table"] is False
        assert privileges["can_read_history"] is True
        assert privileges["can_update_history"] is False
        assert privileges["can_use_history_sequence"] is False
        assert privileges["can_upsert_member"] is True
        assert privileges["can_set_enforcement"] is True
        assert privileges["can_call_assignment_trigger"] is False
        assert privileges["can_call_history_trigger"] is False

    def test_encrypted_evidence_artifact_blob_is_tenant_scoped_immutable_and_digest_bound(self):
        application = self.store.create_ai_application(
            tenant_id=self.tenant_id,
            actor_subject=self.principal_id,
            request_id="blob-app-create-" + uuid4().hex,
            workload_subject="blob-workload-" + uuid4().hex,
            name="Encrypted evidence workload",
            owner_subject="application-owner",
            department_id="security",
            provider="synthetic",
            model="synthetic-v1",
            purpose="Exercise immutable encrypted evidence storage.",
            environment="test",
            data_scopes=[],
        )
        approved = self.store.review_ai_application(
            tenant_id=self.tenant_id,
            reviewer_subject="blob-app-reviewer",
            request_id="blob-app-review-" + uuid4().hex,
            application_id=application["application_id"],
            new_status="approved",
            rationale="Approve the evidence storage test workload.",
            conditions={},
        )
        assert approved is not None and approved["status"] == "approved"
        risk = self.store.create_ai_risk(
            tenant_id=self.tenant_id,
            actor_subject=self.principal_id,
            request_id="blob-risk-" + uuid4().hex,
            risk_id=uuid4(),
            application_id=application["application_id"],
            category="data_protection",
            title="Encrypted evidence test risk",
            description="A synthetic risk associated with an uploaded evidence artifact.",
            likelihood=2,
            impact=3,
            mitigation_plan="Store an authenticated encrypted artifact.",
            owner_subject="risk-owner",
            review_due_at=None,
        )
        mitigation = self.store.create_ai_risk_mitigation(
            tenant_id=self.tenant_id,
            actor_subject=self.principal_id,
            request_id="blob-mitigation-" + uuid4().hex,
            risk_id=risk["risk_id"],
            mitigation_id=uuid4(),
            title="Store evidence artifact",
            description="Attach an encrypted artifact to the mitigation.",
            owner_subject="mitigation-owner",
            due_at=None,
        )
        assert mitigation is not None

        plaintext = b"synthetic evidence artifact for PostgreSQL integration"
        vault = EvidenceVault(bytes.fromhex("33" * 32), "integration-key-v1")
        evidence_id = uuid4()
        encrypted = vault.encrypt(
            tenant_id=self.tenant_id,
            risk_id=str(risk["risk_id"]),
            mitigation_id=str(mitigation["mitigation_id"]),
            evidence_id=str(evidence_id),
            plaintext=plaintext,
            content_type="text/plain",
        )
        evidence = self.store.submit_ai_risk_mitigation_evidence(
            tenant_id=self.tenant_id,
            actor_subject=self.principal_id,
            request_id="blob-evidence-" + uuid4().hex,
            risk_id=risk["risk_id"],
            mitigation_id=mitigation["mitigation_id"],
            evidence_id=evidence_id,
            evidence_type="test_run",
            evidence_reference="synthetic-test-run-001",
            sha256=encrypted.sha256,
            description="Synthetic encrypted evidence artifact.",
        )
        assert evidence is not None

        stored = self.store.store_ai_risk_mitigation_evidence_blob(
            tenant_id=self.tenant_id,
            actor_subject=self.principal_id,
            request_id="blob-store-" + uuid4().hex,
            risk_id=risk["risk_id"],
            mitigation_id=mitigation["mitigation_id"],
            evidence_id=evidence_id,
            sha256=encrypted.sha256,
            content_type=encrypted.content_type,
            content_length=encrypted.content_length,
            encryption_key_id=encrypted.encryption_key_id,
            nonce=encrypted.nonce,
            ciphertext=encrypted.ciphertext,
        )
        assert stored is not None
        assert plaintext not in stored["ciphertext"]
        restored = self.store.get_ai_risk_mitigation_evidence_blob(
            self.tenant_id, self.principal_id, risk["risk_id"], mitigation["mitigation_id"], evidence_id
        )
        assert restored is not None
        assert vault.decrypt(
            tenant_id=self.tenant_id,
            risk_id=str(risk["risk_id"]),
            mitigation_id=str(mitigation["mitigation_id"]),
            evidence_id=str(evidence_id),
            sha256=restored["sha256"],
            content_type=restored["content_type"],
            content_length=restored["content_length"],
            encryption_key_id=restored["encryption_key_id"],
            nonce=restored["nonce"],
            ciphertext=restored["ciphertext"],
        ) == plaintext

        assert self.store.get_ai_risk_mitigation_evidence_blob(
            self.tenant_id + "-other", self.principal_id,
            risk["risk_id"], mitigation["mitigation_id"], evidence_id
        ) is None

        with pytest.raises(psycopg.Error) as digest_mismatch:
            self.store.store_ai_risk_mitigation_evidence_blob(
                tenant_id=self.tenant_id,
                actor_subject=self.principal_id,
                request_id="blob-bad-digest-" + uuid4().hex,
                risk_id=risk["risk_id"],
                mitigation_id=mitigation["mitigation_id"],
                evidence_id=evidence_id,
                sha256=hashlib.sha256(b"different plaintext").hexdigest(),
                content_type=encrypted.content_type,
                content_length=encrypted.content_length,
                encryption_key_id=encrypted.encryption_key_id,
                nonce=encrypted.nonce,
                ciphertext=encrypted.ciphertext,
            )
        assert digest_mismatch.value.sqlstate == "22023"

        with pytest.raises(psycopg.Error) as duplicate:
            self.store.store_ai_risk_mitigation_evidence_blob(
                tenant_id=self.tenant_id,
                actor_subject=self.principal_id,
                request_id="blob-duplicate-" + uuid4().hex,
                risk_id=risk["risk_id"],
                mitigation_id=mitigation["mitigation_id"],
                evidence_id=evidence_id,
                sha256=encrypted.sha256,
                content_type=encrypted.content_type,
                content_length=encrypted.content_length,
                encryption_key_id=encrypted.encryption_key_id,
                nonce=encrypted.nonce,
                ciphertext=encrypted.ciphertext,
            )
        assert duplicate.value.sqlstate == "23505"

    def test_internal_monitor_lock_is_shared_and_released_by_transaction(self):
        key = "paca:internal-monitor:" + self.tenant_id
        args = {
            "tenant_id": self.tenant_id,
            "actor_subject": "service:internal-alert-monitor",
            "request_id": "test-monitor",
        }
        # A different connection represents another worker/replica.
        with self.store.pool.connection() as conn, conn.transaction():
            conn.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s, 0))", (key,))
            assert self.store.evaluate_internal_security_alerts(**args) is None
            assert self.store.evaluate_internal_security_alerts(
                **{**args, "tenant_id": self.tenant_id + "-other"}
            ) == 0
        assert self.store.evaluate_internal_security_alerts(**args) == 0
        with self.store.pool.connection() as conn, conn.transaction():
            self.store._set_tenant_context(conn, self.tenant_id, self.principal_id)
            receipt = conn.execute(
                "SELECT public.paca_monitor_receipt(%s) AS last_success",
                (self.tenant_id,),
            ).fetchone()
            assert receipt["last_success"] is not None
            assert conn.execute(
                "SELECT public.paca_monitor_receipt(%s) AS last_success",
                (self.tenant_id + "-other",),
            ).fetchone()["last_success"] is None
            assert conn.execute(
                "SELECT public.paca_record_monitor_success(%s) AS recorded",
                (self.tenant_id,),
            ).fetchone()["recorded"] is False
        with pytest.raises(InsufficientPrivilege), self.store.pool.connection() as conn:
            conn.execute("SELECT * FROM paca_private.monitor_receipts")

    def test_security_monitoring_detects_repeated_denials_and_tracks_alert_lifecycle(self):
        request_ids = ["monitor-denial-" + uuid4().hex for _ in range(3)]
        for request_id in request_ids:
            self.store.record_audit(
                event_type="authorization_denied",
                tenant_id=self.tenant_id,
                principal_id=self.principal_id,
                request_id=request_id,
                action="file.read",
                resource_id=self.resource_id,
                reason_code="policy_denied",
                details={"synthetic_test": True},
            )

        events = self.store.list_audit_events(
            self.tenant_id, self.principal_id,
            event_type="authorization_denied", limit=10,
        )
        assert len(events) == 3
        assert all(event["tenant_id"] == self.tenant_id for event in events)

        changed = self.store.evaluate_security_alerts(
            tenant_id=self.tenant_id,
            actor_subject=self.principal_id,
            request_id="monitor-evaluate-" + uuid4().hex,
            threshold=3,
            window_seconds=300,
        )
        assert changed == 1
        alerts = self.store.list_security_alerts(
            self.tenant_id, self.principal_id, status="open"
        )
        assert len(alerts) == 1
        alert = alerts[0]
        assert alert["severity"] == "medium"
        assert alert["event_count"] == 3
        assert len(alert["evidence_event_ids"]) == 3
        assert alert["status"] == "open"
        assert self.store.evaluate_security_alerts(
            tenant_id=self.tenant_id,
            actor_subject=self.principal_id,
            request_id="monitor-repeat-" + uuid4().hex,
            threshold=3,
            window_seconds=300,
        ) == 0

        # Reuse the subject and a known UUID. Tenant scope must still protect
        # reads, history and the state transition, including the version counter.
        foreign = "other-" + uuid4().hex
        assert self.store.get_security_alert(
            foreign, self.principal_id, alert["alert_id"]
        ) is None
        assert not self.store.list_security_alert_history(
            foreign, self.principal_id, alert["alert_id"]
        )
        assert self.store.update_security_alert(
            tenant_id=foreign,
            actor_subject=self.principal_id,
            request_id="monitor-foreign-" + uuid4().hex,
            alert_id=alert["alert_id"],
            expected_version=1,
            new_status="acknowledged",
            rationale="Synthetic foreign tenant update must be rejected.",
        ) is None

        acknowledged = self.store.update_security_alert(
            tenant_id=self.tenant_id,
            actor_subject=self.principal_id,
            request_id="monitor-ack-" + uuid4().hex,
            alert_id=alert["alert_id"],
            expected_version=1,
            new_status="acknowledged",
            rationale="Security team has accepted ownership of this alert.",
        )
        assert acknowledged is not None
        assert acknowledged["version"] == 2
        assert acknowledged["status"] == "acknowledged"

        with pytest.raises(AlertVersionConflict):
            self.store.update_security_alert(
                tenant_id=self.tenant_id,
                actor_subject=self.principal_id,
                request_id="monitor-stale-" + uuid4().hex,
                alert_id=alert["alert_id"],
                expected_version=1,
                new_status="resolved",
                rationale="A stale update must not resolve a newer alert.",
            )

        resolved = self.store.update_security_alert(
            tenant_id=self.tenant_id,
            actor_subject=self.principal_id,
            request_id="monitor-resolve-" + uuid4().hex,
            alert_id=alert["alert_id"],
            expected_version=2,
            new_status="resolved",
            rationale="The repeated denial pattern was investigated and resolved.",
        )
        assert resolved is not None and resolved["status"] == "resolved"
        history = self.store.list_security_alert_history(
            self.tenant_id, self.principal_id, alert["alert_id"]
        )
        assert [row["event_type"] for row in reversed(history)] == [
            "created", "acknowledged", "resolved"
        ]

    def test_security_alert_tables_are_tenant_scoped_and_runtime_write_fenced(self):
        for index in range(3):
            self.store.record_audit(
                event_type="workload_authorization_denied",
                tenant_id=self.tenant_id,
                principal_id=self.principal_id,
                request_id="monitor-rls-" + uuid4().hex,
                reason_code="workload_not_approved",
                details={"synthetic_test": True, "attempt": index},
            )
        self.store.evaluate_security_alerts(
            tenant_id=self.tenant_id,
            actor_subject=self.principal_id,
            request_id="monitor-rls-evaluate-" + uuid4().hex,
            threshold=3,
            window_seconds=300,
        )
        alerts = self.store.list_security_alerts(self.tenant_id, self.principal_id)
        assert len(alerts) == 1
        alert_id = alerts[0]["alert_id"]

        other_tenant = self.tenant_id + "-other"
        other_principal = self.principal_id + "-other"
        for index in range(3):
            self.store.record_audit(
                event_type="workload_authorization_denied",
                tenant_id=other_tenant,
                principal_id=other_principal,
                request_id="monitor-other-" + uuid4().hex,
                reason_code="workload_not_approved",
                details={"synthetic_test": True, "attempt": index},
            )
        self.store.evaluate_security_alerts(
            tenant_id=other_tenant,
            actor_subject=other_principal,
            request_id="monitor-other-evaluate-" + uuid4().hex,
            threshold=3,
            window_seconds=300,
        )

        with self.store.pool.connection() as conn, conn.transaction():
            self.store._set_tenant_context(conn, self.tenant_id, self.principal_id)
            other_visible = conn.execute(
                "SELECT count(*) AS n FROM public.security_alerts WHERE tenant_id = %s",
                (other_tenant,),
            ).fetchone()["n"]
            privileges = conn.execute(
                """
                SELECT
                    has_table_privilege(current_user, 'public.security_alerts', 'SELECT') AS can_select_alerts,
                    has_table_privilege(current_user, 'public.security_alerts', 'INSERT') AS can_insert_alerts,
                    has_table_privilege(current_user, 'public.security_alerts', 'UPDATE') AS can_update_alerts_table,
                    has_table_privilege(current_user, 'public.security_alerts', 'DELETE') AS can_delete_alerts,
                    has_table_privilege(current_user, 'public.security_alert_history', 'SELECT') AS can_select_history,
                    has_table_privilege(current_user, 'public.security_alert_history', 'INSERT') AS can_insert_history,
                    has_function_privilege(current_user, 'public.paca_evaluate_security_alerts(text,text,text,integer,integer)', 'EXECUTE') AS can_evaluate_alerts,
                    has_function_privilege(current_user, 'public.paca_update_security_alert(text,text,text,uuid,integer,text,text)', 'EXECUTE') AS can_execute_update_alerts
                """
            ).fetchone()
            visible = conn.execute(
                "SELECT count(*) AS n FROM public.security_alerts WHERE alert_id = %s",
                (alert_id,),
            ).fetchone()["n"]
        assert other_visible == 0
        assert visible == 1
        assert privileges["can_select_alerts"] is True
        assert privileges["can_insert_alerts"] is False
        assert privileges["can_update_alerts_table"] is False
        assert privileges["can_delete_alerts"] is False
        assert privileges["can_select_history"] is True
        assert privileges["can_insert_history"] is False
        assert privileges["can_evaluate_alerts"] is True
        assert privileges["can_execute_update_alerts"] is True

        with pytest.raises(InsufficientPrivilege), self.store.pool.connection() as conn:
            conn.execute(
                "UPDATE public.security_alerts SET status = 'resolved' WHERE alert_id = %s",
                (alert_id,),
            )
        with pytest.raises(InsufficientPrivilege), self.store.pool.connection() as conn:
            conn.execute(
                "UPDATE public.security_alert_history SET rationale = 'tampered' WHERE alert_id = %s",
                (alert_id,),
            )


    def test_enterprise_policy_versioning_review_activation_rollback_and_deactivation(self):
        workload_subject = "policy-workload-" + uuid4().hex
        application = self.store.create_ai_application(
            tenant_id=self.tenant_id,
            actor_subject=self.principal_id,
            request_id="policy-app-create-" + uuid4().hex,
            workload_subject=workload_subject,
            name="Synthetic Policy Application",
            owner_subject="policy-owner",
            department_id="support",
            provider="synthetic",
            model="synthetic-v1",
            purpose="Synthetic enterprise policy lifecycle integration test.",
            environment="test",
            data_scopes=["support-records"],
        )
        application_id = str(application["application_id"])
        approved = self.store.review_ai_application(
            tenant_id=self.tenant_id,
            reviewer_subject="independent-app-reviewer",
            request_id="policy-app-approve-" + uuid4().hex,
            application_id=application_id,
            new_status="approved",
            rationale="Independent approval for the policy integration test.",
            conditions={},
        )
        assert approved is not None and approved["status"] == "approved"

        definition_v1 = {
            "schema_version": 1,
            "allowed_actions": ["file.read"],
            "data_protection": [
                {"detector": "email", "input_action": "redact", "output_action": "redact"},
                {"detector": "phone", "input_action": "redact", "output_action": "redact"},
                {"detector": "payment_card", "input_action": "block", "output_action": "block"},
                {"detector": "credential", "input_action": "block", "output_action": "block"},
                {"detector": "pan", "input_action": "block", "output_action": "block"},
            ],
        }
        version1 = self.store.create_ai_application_policy(
            tenant_id=self.tenant_id,
            actor_subject=self.principal_id,
            request_id="policy-create-" + uuid4().hex,
            application_id=application_id,
            name="Synthetic workload policy",
            definition=definition_v1,
        )
        policy_id = str(version1["policy_id"])
        assert version1["version_number"] == 1
        assert version1["status"] == "draft"

        test_summary = {
            "case_count": 3,
            "outcomes": {"allow": 1, "redact": 1, "block": 1},
            "detector_counts": {"email": 1, "payment_card": 1},
            "failed_cases": 0,
        }
        self.store.mark_ai_application_policy_tested(
            tenant_id=self.tenant_id,
            actor_subject=self.principal_id,
            request_id="policy-v1-tested-" + uuid4().hex,
            policy_id=policy_id,
            version_number=1,
            test_digest=canonical_digest({"fixture": "policy-v1-tests-passed"}),
            test_summary=test_summary,
        )
        with pytest.raises(EnterprisePolicyTransitionError):
            self.store.review_ai_application_policy_version(
                tenant_id=self.tenant_id,
                reviewer_subject=self.principal_id,
                request_id="policy-self-review-" + uuid4().hex,
                policy_id=policy_id,
                version_number=1,
                decision="approved",
                rationale="The policy author must not approve their own policy.",
            )
        approved_v1 = self.store.review_ai_application_policy_version(
            tenant_id=self.tenant_id,
            reviewer_subject="independent-policy-reviewer",
            request_id="policy-v1-review-" + uuid4().hex,
            policy_id=policy_id,
            version_number=1,
            decision="approved",
            rationale="Independent approval after all policy tests passed.",
        )
        assert approved_v1 is not None and approved_v1["status"] == "approved"

        active_v1 = self.store.activate_ai_application_policy_version(
            tenant_id=self.tenant_id,
            actor_subject="policy-operator",
            request_id="policy-v1-activate-" + uuid4().hex,
            policy_id=policy_id,
            version_number=1,
            rationale="Activate the independently approved version one policy.",
        )
        assert active_v1 is not None and active_v1["status"] == "active"
        active = self.store.fetch_active_ai_application_policy(
            self.tenant_id, self.principal_id, application_id
        )
        assert active is not None
        assert active["version_number"] == 1
        assert active["definition_digest"] == canonical_digest(definition_v1)

        definition_v2 = {
            **definition_v1,
            "allowed_actions": ["file.read", "document.read"],
        }
        version2 = self.store.create_ai_application_policy_version(
            tenant_id=self.tenant_id,
            actor_subject=self.principal_id,
            request_id="policy-v2-create-" + uuid4().hex,
            policy_id=policy_id,
            definition=definition_v2,
        )
        assert version2 is not None and version2["version_number"] == 2
        self.store.mark_ai_application_policy_tested(
            tenant_id=self.tenant_id,
            actor_subject=self.principal_id,
            request_id="policy-v2-tested-" + uuid4().hex,
            policy_id=policy_id,
            version_number=2,
            test_digest=canonical_digest({"fixture": "policy-v2-tests-passed"}),
            test_summary=test_summary,
        )
        approved_v2 = self.store.review_ai_application_policy_version(
            tenant_id=self.tenant_id,
            reviewer_subject="independent-policy-reviewer",
            request_id="policy-v2-review-" + uuid4().hex,
            policy_id=policy_id,
            version_number=2,
            decision="approved",
            rationale="Independent approval of the second tested policy version.",
        )
        assert approved_v2 is not None and approved_v2["status"] == "approved"
        active_v2 = self.store.activate_ai_application_policy_version(
            tenant_id=self.tenant_id,
            actor_subject="policy-operator",
            request_id="policy-v2-activate-" + uuid4().hex,
            policy_id=policy_id,
            version_number=2,
            rationale="Activate the approved second policy version.",
        )
        assert active_v2 is not None and active_v2["status"] == "active"
        current = self.store.fetch_active_ai_application_policy(
            self.tenant_id, self.principal_id, application_id
        )
        assert current is not None and current["version_number"] == 2

        rolled_back = self.store.activate_ai_application_policy_version(
            tenant_id=self.tenant_id,
            actor_subject="policy-operator",
            request_id="policy-rollback-" + uuid4().hex,
            policy_id=policy_id,
            version_number=1,
            rationale="Roll back to the prior independently approved policy version.",
        )
        assert rolled_back is not None and rolled_back["status"] == "active"
        versions = self.store.list_ai_application_policy_versions(
            self.tenant_id, self.principal_id, policy_id
        )
        assert {row["version_number"]: row["status"] for row in versions} == {
            1: "active", 2: "approved"
        }

        # A tenant-scoped query in a different signed tenant context cannot
        # resolve this policy even when it knows the UUID.
        assert self.store.fetch_active_ai_application_policy(
            "different-tenant", "other-principal", application_id
        ) is None
        assert self.store.deactivate_ai_application_policy(
            tenant_id=self.tenant_id,
            actor_subject="policy-operator",
            request_id="policy-deactivate-" + uuid4().hex,
            policy_id=policy_id,
            rationale="Deactivate the policy after the lifecycle regression test.",
        )
        assert self.store.fetch_active_ai_application_policy(
            self.tenant_id, self.principal_id, application_id
        ) is None
        history = self.store.list_ai_application_policy_history(
            self.tenant_id, self.principal_id, policy_id
        )
        assert [row["event_type"] for row in history[:3]] == [
            "deactivated", "rolled_back", "activated"
        ]
        assert any(row["event_type"] == "approved" for row in history)
        assert any(row["event_type"] == "tested" for row in history)
        assert any(row["event_type"] == "version_created" for row in history)
        assert all("definition" not in row for row in history)

    def test_enterprise_policy_change_is_serialized_with_atomic_execution_claim(self):
        workload_subject = "policy-claim-workload-" + uuid4().hex
        application = self.store.create_ai_application(
            tenant_id=self.tenant_id,
            actor_subject=self.principal_id,
            request_id="policy-claim-app-create-" + uuid4().hex,
            workload_subject=workload_subject,
            name="Policy Claim Application",
            owner_subject="policy-owner",
            department_id="support",
            provider="synthetic",
            model="synthetic-v1",
            purpose="Test policy binding to database execution claims.",
            environment="test",
            data_scopes=["support-records"],
        )
        application_id = str(application["application_id"])
        self.store.review_ai_application(
            tenant_id=self.tenant_id,
            reviewer_subject="app-reviewer",
            request_id="policy-claim-app-approve-" + uuid4().hex,
            application_id=application_id,
            new_status="approved",
            rationale="Approve workload for database policy claim test.",
            conditions={},
        )
        definition = {
            "schema_version": 1,
            "allowed_actions": ["file.read"],
            "data_protection": [
                {"detector": "email", "input_action": "redact", "output_action": "redact"},
                {"detector": "phone", "input_action": "redact", "output_action": "redact"},
                {"detector": "payment_card", "input_action": "block", "output_action": "block"},
                {"detector": "credential", "input_action": "block", "output_action": "block"},
                {"detector": "pan", "input_action": "block", "output_action": "block"},
            ],
        }
        first = self.store.create_ai_application_policy(
            tenant_id=self.tenant_id,
            actor_subject=self.principal_id,
            request_id="policy-claim-create-" + uuid4().hex,
            application_id=application_id,
            name="Policy Claim Test",
            definition=definition,
        )
        policy_id = str(first["policy_id"])
        test_summary = {
            "case_count": 3,
            "outcomes": {"allow": 1, "redact": 1, "block": 1},
            "failed_cases": 0,
        }
        self.store.mark_ai_application_policy_tested(
            tenant_id=self.tenant_id,
            actor_subject=self.principal_id,
            request_id="policy-claim-tested-" + uuid4().hex,
            policy_id=policy_id,
            version_number=1,
            test_digest=canonical_digest({"tests": "passed"}),
            test_summary=test_summary,
        )
        self.store.review_ai_application_policy_version(
            tenant_id=self.tenant_id,
            reviewer_subject="independent-policy-reviewer",
            request_id="policy-claim-reviewed-" + uuid4().hex,
            policy_id=policy_id,
            version_number=1,
            decision="approved",
            rationale="Independent policy review for database claim test.",
        )
        self.store.activate_ai_application_policy_version(
            tenant_id=self.tenant_id,
            actor_subject="policy-operator",
            request_id="policy-claim-activated-" + uuid4().hex,
            policy_id=policy_id,
            version_number=1,
            rationale="Activate approved policy for atomic execution claim test.",
        )
        active = self.store.fetch_active_ai_application_policy(
            self.tenant_id, self.principal_id, application_id
        )
        assert active is not None

        version2 = self.store.create_ai_application_policy_version(
            tenant_id=self.tenant_id,
            actor_subject=self.principal_id,
            request_id="policy-claim-v2-" + uuid4().hex,
            policy_id=policy_id,
            definition={**definition, "allowed_actions": ["file.read"]},
        )
        assert version2 is not None and version2["version_number"] == 2
        self.store.mark_ai_application_policy_tested(
            tenant_id=self.tenant_id,
            actor_subject=self.principal_id,
            request_id="policy-claim-v2-test-" + uuid4().hex,
            policy_id=policy_id,
            version_number=2,
            test_digest=canonical_digest({"tests": "v2-passed"}),
            test_summary=test_summary,
        )
        self.store.review_ai_application_policy_version(
            tenant_id=self.tenant_id,
            reviewer_subject="independent-policy-reviewer",
            request_id="policy-claim-v2-review-" + uuid4().hex,
            policy_id=policy_id,
            version_number=2,
            decision="approved",
            rationale="Independently approve the revised policy version.",
        )

        # The policy and DLP decision are included in the context digest rebuilt
        # by the PostgreSQL claim function. A matching active policy may claim.
        context = {
            **self.context,
            "workload": {
                "application_id": application_id,
                "subject": workload_subject,
                "name": application["name"],
                "owner_subject": application["owner_subject"],
                "department_id": application["department_id"],
                "provider": application["provider"],
                "model": application["model"],
                "purpose": application["purpose"],
                "environment": application["environment"],
                "data_scopes": application["data_scopes"],
                "status": "approved",
            },
            "enterprise_policy": active,
            "data_protection": {
                "channel": "input", "outcome": "allow",
                "policy_id": active["policy_id"],
                "version_number": active["version_number"],
                "definition_digest": active["definition_digest"],
                "findings": [], "changed_values": 0,
                "reason": "no_blocking_data_detected",
            },
        }
        context_digest = canonical_digest(context)
        arguments_digest = canonical_digest({})
        permit = self.store.issue_permit(
            tenant_id=self.tenant_id,
            principal_id=self.principal_id,
            action="file.read",
            resource_id=self.resource_id,
            arguments_digest=arguments_digest,
            context_digest=context_digest,
            policy_revision="test-revision",
            decision_id="policy-claim",
            ttl_seconds=60,
            request_id="policy-claim-permit-" + uuid4().hex,
            workload_application_id=application_id,
        )
        claim = self.store.claim_execution(
            permit_id=permit.permit_id,
            tenant_id=self.tenant_id,
            principal_id=self.principal_id,
            action="file.read",
            resource_id=self.resource_id,
            arguments_digest=arguments_digest,
            context_digest=context_digest,
            policy_revision="test-revision",
            idempotency_key="policy-claim-" + uuid4().hex,
            context=context,
            request_id="policy-claim-execute-" + uuid4().hex,
        )
        assert claim.disposition == "claimed"

        # Policy transitions must fail while the adapter effect remains active.
        # This keeps the policy stable through output inspection/finalization.
        with pytest.raises(
            EnterprisePolicyTransitionError, match="active_execution_in_progress"
        ):
            self.store.activate_ai_application_policy_version(
                tenant_id=self.tenant_id,
                actor_subject="policy-operator",
                request_id="policy-claim-v2-activate-blocked-" + uuid4().hex,
                policy_id=policy_id,
                version_number=2,
                rationale="Attempt policy transition during an active effect.",
            )
        with pytest.raises(
            EnterprisePolicyTransitionError, match="active_execution_in_progress"
        ):
            self.store.deactivate_ai_application_policy(
                tenant_id=self.tenant_id,
                actor_subject="policy-operator",
                request_id="policy-claim-deactivate-blocked-" + uuid4().hex,
                policy_id=policy_id,
                rationale="Attempt policy deactivation during an active effect.",
            )

        self.store.finish_execution(
            execution_id=claim.execution_id,
            tenant_id=self.tenant_id,
            principal_id=self.principal_id,
            outcome="succeeded",
            result={"ok": True},
            error_code=None,
            request_id=None,
        )
        self.store.activate_ai_application_policy_version(
            tenant_id=self.tenant_id,
            actor_subject="policy-operator",
            request_id="policy-claim-v2-activate-" + uuid4().hex,
            policy_id=policy_id,
            version_number=2,
            rationale="Activate revised policy after active execution has finished.",
        )
        old_policy_permit = self.store.issue_permit(
            tenant_id=self.tenant_id,
            principal_id=self.principal_id,
            action="file.read",
            resource_id=self.resource_id,
            arguments_digest=arguments_digest,
            context_digest=context_digest,
            policy_revision="test-revision",
            decision_id="policy-claim-stale",
            ttl_seconds=60,
            request_id="policy-claim-stale-permit-" + uuid4().hex,
            workload_application_id=application_id,
        )
        stale_claim = self.store.claim_execution(
            permit_id=old_policy_permit.permit_id,
            tenant_id=self.tenant_id,
            principal_id=self.principal_id,
            action="file.read",
            resource_id=self.resource_id,
            arguments_digest=arguments_digest,
            context_digest=context_digest,
            policy_revision="test-revision",
            idempotency_key="policy-claim-stale-" + uuid4().hex,
            context=context,
            request_id="policy-claim-stale-execute-" + uuid4().hex,
        )
        assert stale_claim.disposition == "rejected"
        assert stale_claim.reason == "enterprise_policy_changed"
        assert self.store.get_permit(
            old_policy_permit.permit_id, self.tenant_id, self.principal_id
        ).status == "revoked"

    def test_policy_inheritance_precedence_fallback_and_fail_closed_behavior(self):
        definition = {
            "schema_version": 1,
            "allowed_actions": ["file.read"],
            "data_protection": [
                {"detector": "email", "input_action": "redact", "output_action": "redact"},
                {"detector": "phone", "input_action": "redact", "output_action": "redact"},
                {"detector": "payment_card", "input_action": "block", "output_action": "block"},
                {"detector": "credential", "input_action": "block", "output_action": "block"},
                {"detector": "pan", "input_action": "block", "output_action": "block"},
            ],
        }
        test_summary = {
            "case_count": 3,
            "outcomes": {"allow": 1, "redact": 1, "block": 1},
            "detector_counts": {"email": 1, "payment_card": 1},
            "failed_cases": 0,
        }

        def create_application(name: str, department: str, environment: str) -> dict[str, Any]:
            app = self.store.create_ai_application(
                tenant_id=self.tenant_id,
                actor_subject=self.principal_id,
                request_id="inherit-app-create-" + uuid4().hex,
                workload_subject="inherit-workload-" + uuid4().hex,
                name=name,
                owner_subject="inherit-owner",
                department_id=department,
                provider="synthetic",
                model="synthetic-v1",
                purpose="Policy inheritance integration fixture.",
                environment=environment,
                data_scopes=["test-scope"],
            )
            reviewed = self.store.review_ai_application(
                tenant_id=self.tenant_id,
                reviewer_subject="inherit-app-reviewer",
                request_id="inherit-app-review-" + uuid4().hex,
                application_id=str(app["application_id"]),
                new_status="approved",
                rationale="Approve the synthetic workload used by inheritance tests.",
                conditions={},
            )
            assert reviewed is not None and reviewed["status"] == "approved"
            return app

        def activate_policy(application_id: str) -> str:
            version = self.store.create_ai_application_policy(
                tenant_id=self.tenant_id,
                actor_subject=self.principal_id,
                request_id="inherit-policy-create-" + uuid4().hex,
                application_id=application_id,
                name="Inherited test policy",
                definition=definition,
            )
            policy_id = str(version["policy_id"])
            self.store.mark_ai_application_policy_tested(
                tenant_id=self.tenant_id,
                actor_subject=self.principal_id,
                request_id="inherit-policy-test-" + uuid4().hex,
                policy_id=policy_id,
                version_number=1,
                test_digest=canonical_digest({"inheritance": policy_id}),
                test_summary=test_summary,
            )
            approved = self.store.review_ai_application_policy_version(
                tenant_id=self.tenant_id,
                reviewer_subject="inherit-policy-reviewer",
                request_id="inherit-policy-review-" + uuid4().hex,
                policy_id=policy_id,
                version_number=1,
                decision="approved",
                rationale="Independently approve the tested inherited policy.",
            )
            assert approved is not None and approved["status"] == "approved"
            active = self.store.activate_ai_application_policy_version(
                tenant_id=self.tenant_id,
                actor_subject="inherit-policy-operator",
                request_id="inherit-policy-activate-" + uuid4().hex,
                policy_id=policy_id,
                version_number=1,
                rationale="Activate the independently approved inherited policy.",
            )
            assert active is not None and active["status"] == "active"
            return policy_id

        department_source = create_application("Department source", "engineering", "dev")
        environment_source = create_application("Environment source", "finance", "production")
        tenant_source = create_application("Tenant source", "finance", "staging")
        direct_target = create_application("Direct target", "engineering", "production")
        department_target = create_application("Department target", "engineering", "production")
        environment_target = create_application("Environment target", "support", "production")
        tenant_target = create_application("Tenant target", "support", "staging")
        no_fallback_target = create_application("Fail-closed target", "engineering", "production")

        department_policy = activate_policy(str(department_source["application_id"]))
        environment_policy = activate_policy(str(environment_source["application_id"]))
        tenant_policy = activate_policy(str(tenant_source["application_id"]))
        direct_policy = activate_policy(str(direct_target["application_id"]))

        self.store.set_ai_policy_scope_assignment(
            tenant_id=self.tenant_id, actor_subject=self.principal_id,
            request_id="inherit-tenant-" + uuid4().hex,
            scope_type="tenant", scope_value="*", policy_id=tenant_policy,
        )
        self.store.set_ai_policy_scope_assignment(
            tenant_id=self.tenant_id, actor_subject=self.principal_id,
            request_id="inherit-environment-" + uuid4().hex,
            scope_type="environment", scope_value="production", policy_id=environment_policy,
        )
        self.store.set_ai_policy_scope_assignment(
            tenant_id=self.tenant_id, actor_subject=self.principal_id,
            request_id="inherit-department-" + uuid4().hex,
            scope_type="department", scope_value="engineering", policy_id=department_policy,
        )

        # The resolver's shared scope lock must block changes to inherited
        # assignments until the caller's transaction commits. Otherwise, an
        # execution claim could validate a broader policy after a narrower
        # assignment has committed.
        with self.store.pool.connection() as contender, contender.transaction():
            with self.store.pool.connection() as resolver_conn, resolver_conn.transaction():
                self.store._set_tenant_context(
                    resolver_conn, self.tenant_id, self.principal_id
                )
                resolved = resolver_conn.execute(
                    """
                    SELECT * FROM public.paca_lock_active_ai_application_policy(
                        %s, %s, %s
                    )
                    """,
                    (
                        self.tenant_id, self.principal_id,
                        UUID(str(department_target["application_id"])),
                    ),
                ).fetchone()
                assert resolved is not None
                scope_lock = contender.execute(
                    """
                    SELECT pg_try_advisory_xact_lock(
                        hashtextextended('paca-policy-scope:' || %s, 0)
                    ) AS acquired
                    """,
                    (self.tenant_id,),
                ).fetchone()["acquired"]
                assert scope_lock is False
            scope_lock_after_resolver = contender.execute(
                """
                SELECT pg_try_advisory_xact_lock(
                    hashtextextended('paca-policy-scope:' || %s, 0)
                ) AS acquired
                """,
                (self.tenant_id,),
            ).fetchone()["acquired"]
            assert scope_lock_after_resolver is True

        effective = self.store.fetch_active_ai_application_policy(
            self.tenant_id, self.principal_id, str(department_target["application_id"])
        )
        assert effective is not None and effective["policy_id"] == department_policy
        effective = self.store.fetch_active_ai_application_policy(
            self.tenant_id, self.principal_id, str(environment_target["application_id"])
        )
        assert effective is not None and effective["policy_id"] == environment_policy
        effective = self.store.fetch_active_ai_application_policy(
            self.tenant_id, self.principal_id, str(tenant_target["application_id"])
        )
        assert effective is not None and effective["policy_id"] == tenant_policy

        # A direct policy overrides every inherited scope.
        effective = self.store.fetch_active_ai_application_policy(
            self.tenant_id, self.principal_id, str(direct_target["application_id"])
        )
        assert effective is not None and effective["policy_id"] == direct_policy

        assignments = self.store.list_ai_policy_scope_assignments(
            self.tenant_id, self.principal_id
        )
        assert {(row["scope_type"], row["scope_value"]) for row in assignments} == {
            ("tenant", "*"), ("environment", "production"), ("department", "engineering")
        }

        snapshot = self.store.get_governance_snapshot(self.tenant_id, self.principal_id, limit=25)
        assert len(snapshot["items"]["policies"]) == 4
        assert len(snapshot["items"]["policy_assignments"]) == 3
        assert all("definition" not in row for row in snapshot["items"]["policies"])
        other_snapshot = self.store.get_governance_snapshot(
            self.tenant_id + "-unrelated", self.principal_id, limit=25
        )
        assert other_snapshot["items"]["policies"] == []
        assert other_snapshot["items"]["policy_assignments"] == []
        limited = self.store.get_governance_snapshot(self.tenant_id, self.principal_id, limit=1)
        assert len(limited["items"]["policies"]) == 1
        assert len(limited["items"]["policy_assignments"]) == 1

        # An inherited policy may remain active at its source, but a suspended
        # target must not resolve it for protected output.
        suspended = self.store.review_ai_application(
            tenant_id=self.tenant_id, reviewer_subject="inherit-app-reviewer",
            request_id="inherit-suspend-target-" + uuid4().hex,
            application_id=str(department_target["application_id"]),
            new_status="suspended", rationale="Suspend the inherited workload for this regression.",
            conditions={},
        )
        assert suspended is not None and suspended["status"] == "suspended"
        assert self.store.fetch_active_ai_application_policy(
            self.tenant_id, self.principal_id, str(department_target["application_id"])
        ) is None

        # Removing a specific assignment reveals the next broader scope.
        assert self.store.remove_ai_policy_scope_assignment(
            tenant_id=self.tenant_id, actor_subject=self.principal_id,
            request_id="inherit-remove-department-" + uuid4().hex,
            scope_type="department", scope_value="engineering",
        )
        effective = self.store.fetch_active_ai_application_policy(
            self.tenant_id, self.principal_id, str(no_fallback_target["application_id"])
        )
        assert effective is not None and effective["policy_id"] == environment_policy

        # Reinstall it, then deactivate its policy. The resolver must fail closed,
        # not silently use the still-active environment or tenant policy.
        self.store.set_ai_policy_scope_assignment(
            tenant_id=self.tenant_id, actor_subject=self.principal_id,
            request_id="inherit-restore-department-" + uuid4().hex,
            scope_type="department", scope_value="engineering", policy_id=department_policy,
        )
        assert self.store.deactivate_ai_application_policy(
            tenant_id=self.tenant_id, actor_subject=self.principal_id,
            request_id="inherit-deactivate-department-policy-" + uuid4().hex,
            policy_id=department_policy,
            rationale="Deactivate the department policy to test fail-closed resolution.",
        )
        assert self.store.fetch_active_ai_application_policy(
            self.tenant_id, self.principal_id, str(no_fallback_target["application_id"])
        ) is None
        # The direct application policy remains effective despite the inactive
        # department policy because direct scope has the highest precedence.
        effective = self.store.fetch_active_ai_application_policy(
            self.tenant_id, self.principal_id, str(direct_target["application_id"])
        )
        assert effective is not None and effective["policy_id"] == direct_policy

    def test_enterprise_policy_tables_are_tenant_rls_and_runtime_write_fenced(self):
        with self.store.pool.connection() as conn:
            rows = conn.execute(
                """
                SELECT c.relname, c.relrowsecurity, c.relforcerowsecurity,
                       (c.relowner <> r.oid) AS not_runtime_owned
                FROM pg_class AS c
                JOIN pg_namespace AS n ON n.oid = c.relnamespace
                CROSS JOIN pg_roles AS r
                WHERE n.nspname = 'public'
                  AND r.rolname = current_user
                  AND c.relname IN (
                      'ai_application_policies',
                      'ai_application_policy_versions',
                      'ai_application_policy_history',
                      'ai_policy_scope_assignments'
                  )
                """
            ).fetchall()
            privileges = conn.execute(
                """
                SELECT
                    has_table_privilege(current_user, 'public.ai_application_policies', 'SELECT') AS can_read_policies,
                    has_table_privilege(current_user, 'public.ai_application_policies', 'INSERT') AS can_insert_policies,
                    has_table_privilege(current_user, 'public.ai_application_policies', 'UPDATE') AS can_update_policies,
                    has_table_privilege(current_user, 'public.ai_application_policy_versions', 'INSERT') AS can_insert_versions,
                    has_table_privilege(current_user, 'public.ai_application_policy_versions', 'UPDATE') AS can_update_versions,
                    has_table_privilege(current_user, 'public.ai_application_policy_history', 'INSERT') AS can_insert_history,
                    has_table_privilege(current_user, 'public.ai_policy_scope_assignments', 'SELECT') AS can_read_scope_assignments,
                    has_table_privilege(current_user, 'public.ai_policy_scope_assignments', 'INSERT') AS can_insert_scope_assignments,
                    has_table_privilege(current_user, 'public.ai_policy_scope_assignments', 'UPDATE') AS can_update_scope_assignments,
                    has_table_privilege(current_user, 'public.ai_policy_scope_assignments', 'DELETE') AS can_delete_scope_assignments,
                    has_function_privilege(current_user, 'public.paca_set_ai_policy_scope_assignment(text,text,text,uuid,text,text,uuid)', 'EXECUTE') AS can_set_scope_assignment,
                    has_function_privilege(current_user, 'public.paca_remove_ai_policy_scope_assignment(text,text,text,text,text)', 'EXECUTE') AS can_remove_scope_assignment,
                    has_sequence_privilege(current_user, 'public.ai_application_policy_history_history_id_seq', 'USAGE') AS can_use_history_sequence,
                    has_function_privilege(current_user, 'public.paca_create_ai_application_policy(text,text,text,uuid,uuid,uuid,text,jsonb,text)', 'EXECUTE') AS can_create_policy,
                    has_function_privilege(current_user, 'public.paca_lock_active_ai_application_policy(text,text,uuid)', 'EXECUTE') AS can_lock_active_policy,
                    has_function_privilege(current_user, 'public.paca_reject_ai_application_policy_history_mutation()', 'EXECUTE') AS can_call_history_trigger
                """
            ).fetchone()
        assert {row["relname"] for row in rows} == {
            "ai_application_policies",
            "ai_application_policy_versions",
            "ai_application_policy_history",
            "ai_policy_scope_assignments",
        }
        assert all(row["relrowsecurity"] and row["relforcerowsecurity"] for row in rows)
        assert all(row["not_runtime_owned"] for row in rows)
        assert privileges["can_read_policies"] is True
        assert privileges["can_insert_policies"] is False
        assert privileges["can_update_policies"] is False
        assert privileges["can_insert_versions"] is False
        assert privileges["can_update_versions"] is False
        assert privileges["can_insert_history"] is False
        assert privileges["can_read_scope_assignments"] is True
        assert privileges["can_insert_scope_assignments"] is False
        assert privileges["can_update_scope_assignments"] is False
        assert privileges["can_delete_scope_assignments"] is False
        assert privileges["can_set_scope_assignment"] is True
        assert privileges["can_remove_scope_assignment"] is True
        assert privileges["can_use_history_sequence"] is False
        assert privileges["can_create_policy"] is True
        assert privileges["can_lock_active_policy"] is True
        assert privileges["can_call_history_trigger"] is False

    def _create_approved_incident_workload(self):
        application = self.store.create_ai_application(
            tenant_id=self.tenant_id,
            actor_subject=self.principal_id,
            request_id="incident-app-create-" + uuid4().hex,
            workload_subject="incident-workload-" + uuid4().hex,
            name="Incident containment integration workload",
            owner_subject="application-owner",
            department_id=None,
            provider="test-provider",
            model="test-model",
            purpose="Exercise atomic security incident containment",
            environment="test",
            data_scopes=[],
        )
        approved = self.store.review_ai_application(
            tenant_id=self.tenant_id,
            reviewer_subject=self.principal_id + "-security-reviewer",
            request_id="incident-app-approve-" + uuid4().hex,
            application_id=application["application_id"],
            new_status="approved",
            rationale="Approve this isolated workload for containment integration testing.",
            conditions={},
        )
        assert approved is not None and approved["status"] == "approved"
        return application

    def test_incident_containment_suspends_application_and_revokes_permits_atomically(self):
        application = self._create_approved_incident_workload()
        app_id = application["application_id"]
        workload_context = dict(self.context)
        workload_context["workload"] = {
            "application_id": str(app_id),
            "subject": application["workload_subject"],
        }
        workload_context_digest = canonical_digest(workload_context)
        permit = self.store.issue_permit(
            tenant_id=self.tenant_id,
            principal_id=self.principal_id,
            action="file.read",
            resource_id=self.resource_id,
            arguments_digest=self.arguments_digest,
            context_digest=workload_context_digest,
            policy_revision="test-revision",
            decision_id="incident-containment-permit",
            ttl_seconds=120,
            request_id="incident-permit-" + uuid4().hex,
            workload_application_id=app_id,
        )
        incident = self.store.create_security_incident(
            tenant_id=self.tenant_id,
            actor_subject=self.principal_id,
            request_id="incident-create-" + uuid4().hex,
            incident_id=uuid4(),
            application_id=app_id,
            alert_id=None,
            severity="high",
            title="Suspicious workload authorization activity",
            description="Containment must suspend the workload and revoke outstanding permits.",
            assigned_to="incident-responder",
        )
        contained = self.store.contain_security_incident(
            tenant_id=self.tenant_id,
            actor_subject=self.principal_id,
            request_id="incident-contain-" + uuid4().hex,
            incident_id=incident["incident_id"],
            expected_version=1,
            rationale="Suspend the approved workload and revoke its outstanding permits.",
        )
        assert contained is not None
        assert contained["status"] == "contained"
        assert contained["containment_action"] == "application_suspended"
        assert contained["version"] == 2

        app_after = self.store.get_ai_application(
            self.tenant_id, self.principal_id, app_id
        )
        permit_after = self.store.get_permit(
            permit.permit_id, self.tenant_id, self.principal_id
        )
        assert app_after is not None and app_after["status"] == "suspended"
        assert permit_after is not None and permit_after.status == "revoked"
        reviews = self.store.list_ai_application_reviews(
            self.tenant_id, self.principal_id, app_id
        )
        assert reviews[0]["new_status"] == "suspended"

        resolved = self.store.update_security_incident(
            tenant_id=self.tenant_id,
            actor_subject=self.principal_id,
            request_id="incident-resolve-" + uuid4().hex,
            incident_id=incident["incident_id"],
            expected_version=2,
            new_status="resolved",
            assigned_to="incident-responder",
            resolution_summary="The application was suspended and outstanding permits were revoked.",
            rationale="Containment was verified and the incident can be resolved.",
        )
        assert resolved is not None and resolved["status"] == "resolved"
        closed = self.store.update_security_incident(
            tenant_id=self.tenant_id,
            actor_subject=self.principal_id,
            request_id="incident-close-" + uuid4().hex,
            incident_id=incident["incident_id"],
            expected_version=3,
            new_status="closed",
            assigned_to="incident-responder",
            resolution_summary="Follow-up review completed and incident closure approved.",
            rationale="All incident follow-up actions are complete.",
        )
        assert closed is not None and closed["status"] == "closed"
        with pytest.raises(IncidentUpdateError):
            self.store.update_security_incident(
                tenant_id=self.tenant_id,
                actor_subject=self.principal_id,
                request_id="incident-closed-reassign-" + uuid4().hex,
                incident_id=incident["incident_id"],
                expected_version=4,
                new_status="closed",
                assigned_to="replacement-responder",
                resolution_summary="The incident remains closed after closure approval.",
                rationale="A closed incident must remain immutable.",
            )
        unchanged = self.store.get_security_incident(
            self.tenant_id, self.principal_id, incident["incident_id"]
        )
        assert unchanged is not None
        assert unchanged["version"] == 4
        assert unchanged["assigned_to"] == "incident-responder"
        history = self.store.list_security_incident_history(
            self.tenant_id, self.principal_id, incident["incident_id"]
        )
        assert [row["event_type"] for row in reversed(history)] == [
            "created", "contained", "resolved", "closed"
        ]

    def test_incident_containment_is_blocked_while_workload_execution_is_active(self):
        application = self._create_approved_incident_workload()
        app_id = application["application_id"]
        workload_context = dict(self.context)
        workload_context["workload"] = {
            "application_id": str(app_id),
            "subject": application["workload_subject"],
        }
        workload_context_digest = canonical_digest(workload_context)
        permit = self.store.issue_permit(
            tenant_id=self.tenant_id,
            principal_id=self.principal_id,
            action="file.read",
            resource_id=self.resource_id,
            arguments_digest=self.arguments_digest,
            context_digest=workload_context_digest,
            policy_revision="test-revision",
            decision_id="active-incident-permit",
            ttl_seconds=120,
            request_id="active-incident-permit-" + uuid4().hex,
            workload_application_id=app_id,
        )
        claim = self.store.claim_execution(
            permit_id=permit.permit_id,
            tenant_id=self.tenant_id,
            principal_id=self.principal_id,
            action="file.read",
            resource_id=self.resource_id,
            arguments_digest=self.arguments_digest,
            context_digest=workload_context_digest,
            policy_revision="test-revision",
            idempotency_key="incident-active-" + uuid4().hex,
            context=workload_context,
            request_id="incident-active-claim-" + uuid4().hex,
        )
        assert claim.status == "executing"

        incident = self.store.create_security_incident(
            tenant_id=self.tenant_id,
            actor_subject=self.principal_id,
            request_id="incident-active-create-" + uuid4().hex,
            incident_id=uuid4(),
            application_id=app_id,
            alert_id=None,
            severity="critical",
            title="Active workload containment test",
            description="The active execution must block the incident containment transaction.",
            assigned_to=None,
        )
        investigating = self.store.update_security_incident(
            tenant_id=self.tenant_id,
            actor_subject=self.principal_id,
            request_id="incident-active-investigate-" + uuid4().hex,
            incident_id=incident["incident_id"],
            expected_version=1,
            new_status="investigating",
            assigned_to=None,
            resolution_summary=None,
            rationale="Investigation began while the workload still has an active execution.",
        )
        assert investigating is not None and investigating["version"] == 2

        with pytest.raises(IncidentContainmentBlocked):
            self.store.contain_security_incident(
                tenant_id=self.tenant_id,
                actor_subject=self.principal_id,
                request_id="incident-active-contain-" + uuid4().hex,
                incident_id=incident["incident_id"],
                expected_version=2,
                rationale="Attempt containment while the protected adapter effect is active.",
            )
        incident_after = self.store.get_security_incident(
            self.tenant_id, self.principal_id, incident["incident_id"]
        )
        app_after = self.store.get_ai_application(self.tenant_id, self.principal_id, app_id)
        assert incident_after is not None and incident_after["status"] == "investigating"
        assert app_after is not None and app_after["status"] == "approved"

    def test_incident_tables_are_tenant_scoped_and_runtime_write_fenced(self):
        application = self._create_approved_incident_workload()
        incident = self.store.create_security_incident(
            tenant_id=self.tenant_id,
            actor_subject=self.principal_id,
            request_id="incident-privilege-create-" + uuid4().hex,
            incident_id=uuid4(),
            application_id=application["application_id"],
            alert_id=None,
            severity="medium",
            title="Incident privilege test",
            description="Verify incident tables cannot be modified directly by the runtime role.",
            assigned_to=None,
        )
        with self.store.pool.connection() as conn, conn.transaction():
            self.store._set_tenant_context(conn, self.tenant_id, self.principal_id)
            privileges = conn.execute(
                """
                SELECT
                    has_table_privilege(current_user, 'public.security_incidents', 'SELECT') AS can_select_incidents,
                    has_table_privilege(current_user, 'public.security_incidents', 'INSERT') AS can_insert_incidents,
                    has_table_privilege(current_user, 'public.security_incidents', 'UPDATE') AS can_update_incidents,
                    has_table_privilege(current_user, 'public.security_incidents', 'DELETE') AS can_delete_incidents,
                    has_table_privilege(current_user, 'public.security_incident_history', 'SELECT') AS can_select_history,
                    has_table_privilege(current_user, 'public.security_incident_history', 'INSERT') AS can_insert_history,
                    has_function_privilege(current_user, 'public.paca_create_security_incident(text,text,text,uuid,uuid,uuid,text,text,text,text)', 'EXECUTE') AS can_create_incident,
                    has_function_privilege(current_user, 'public.paca_contain_security_incident(text,text,text,uuid,integer,text)', 'EXECUTE') AS can_contain_incident
                """
            ).fetchone()
            other_tenant = conn.execute(
                "SELECT count(*) AS n FROM public.security_incidents WHERE tenant_id = %s",
                (self.tenant_id + "-other",),
            ).fetchone()["n"]
        assert privileges["can_select_incidents"] is True
        assert privileges["can_insert_incidents"] is False
        assert privileges["can_update_incidents"] is False
        assert privileges["can_delete_incidents"] is False
        assert privileges["can_select_history"] is True
        assert privileges["can_insert_history"] is False
        assert privileges["can_create_incident"] is True
        assert privileges["can_contain_incident"] is True
        assert other_tenant == 0

        with pytest.raises(InsufficientPrivilege), self.store.pool.connection() as conn:
            conn.execute(
                "UPDATE public.security_incidents SET status = 'resolved' WHERE incident_id = %s",
                (incident["incident_id"],),
            )
        with pytest.raises(InsufficientPrivilege), self.store.pool.connection() as conn:
            conn.execute(
                "UPDATE public.security_incident_history SET rationale = 'tampered' WHERE incident_id = %s",
                (incident["incident_id"],),
            )


    def test_governance_snapshot_is_repeatable_read_tenant_scoped_and_minimizes_data(self):
        application = self.store.create_ai_application(
            tenant_id=self.tenant_id,
            actor_subject=self.principal_id,
            request_id="dashboard-app-" + uuid4().hex,
            workload_subject="dashboard-workload-" + uuid4().hex,
            name="Dashboard Integration AI",
            owner_subject="dashboard-owner",
            department_id=None,
            provider="test-provider",
            model="test-model",
            purpose="Exercise the tenant-scoped governance snapshot.",
            environment="test",
            data_scopes=["synthetic"],
        )
        risk = self.store.create_ai_risk(
            tenant_id=self.tenant_id,
            actor_subject=self.principal_id,
            request_id="dashboard-risk-" + uuid4().hex,
            risk_id=uuid4(),
            application_id=application["application_id"],
            category="data_exposure",
            title="Synthetic critical data-exposure risk",
            description="This sensitive risk description must not be in dashboard output.",
            likelihood=5,
            impact=4,
            mitigation_plan="This sensitive mitigation text must not be in dashboard output.",
            owner_subject="risk-owner",
            review_due_at=datetime.now(UTC) - timedelta(days=1),
        )
        mitigation = self.store.create_ai_risk_mitigation(
            tenant_id=self.tenant_id,
            actor_subject=self.principal_id,
            request_id="dashboard-mitigation-" + uuid4().hex,
            risk_id=risk["risk_id"],
            mitigation_id=uuid4(),
            title="Restrict access to approved support data",
            description="Private mitigation task text must not be exposed by the dashboard.",
            owner_subject="mitigation-owner",
            due_at=datetime.now(UTC) - timedelta(days=1),
        )
        mitigation = self.store.update_ai_risk_mitigation(
            tenant_id=self.tenant_id,
            actor_subject=self.principal_id,
            request_id="dashboard-mitigation-start-" + uuid4().hex,
            risk_id=risk["risk_id"],
            mitigation_id=mitigation["mitigation_id"],
            expected_version=1,
            title=mitigation["title"],
            description=mitigation["description"],
            owner_subject=mitigation["owner_subject"],
            due_at=mitigation["due_at"],
            status="in_progress",
            rationale="Work started and should appear in governance summary.",
        )
        evidence = self.store.submit_ai_risk_mitigation_evidence(
            tenant_id=self.tenant_id,
            actor_subject=self.principal_id,
            request_id="dashboard-evidence-" + uuid4().hex,
            risk_id=risk["risk_id"],
            mitigation_id=mitigation["mitigation_id"],
            evidence_id=uuid4(),
            evidence_type="test_run",
            evidence_reference="ci-run-snapshot-" + uuid4().hex[:12],
            sha256="e" * 64,
            description="Private evidence description must not appear in the snapshot.",
        )
        self.store.verify_ai_risk_mitigation_evidence(
            tenant_id=self.tenant_id,
            actor_subject=self.principal_id + "-independent-reviewer",
            request_id="dashboard-evidence-review-" + uuid4().hex,
            risk_id=risk["risk_id"],
            mitigation_id=mitigation["mitigation_id"],
            evidence_id=evidence["evidence_id"],
            expected_version=1,
            decision="accepted",
            rationale="Independent reviewer checked the referenced synthetic test run.",
        )
        self.store.record_audit(
            event_type="dashboard_fixture_event",
            tenant_id=self.tenant_id,
            principal_id=self.principal_id,
            request_id="dashboard-audit-" + uuid4().hex,
            action="file.read",
            resource_id=self.resource_id,
            reason_code="synthetic_test",
            details={"private_payload": "must_not_be_exported"},
        )

        other_tenant = self.tenant_id + "-other"
        other_principal = self.principal_id + "-other"
        other_application = self.store.create_ai_application(
            tenant_id=other_tenant,
            actor_subject=other_principal,
            request_id="dashboard-other-app-" + uuid4().hex,
            workload_subject="dashboard-other-workload-" + uuid4().hex,
            name="Other Tenant Dashboard AI",
            owner_subject="other-owner",
            department_id=None,
            provider="test-provider",
            model="test-model",
            purpose="Verify governance snapshots never mix tenants.",
            environment="test",
            data_scopes=["synthetic"],
        )
        other_risk = self.store.create_ai_risk(
            tenant_id=other_tenant,
            actor_subject=other_principal,
            request_id="dashboard-other-risk-" + uuid4().hex,
            risk_id=uuid4(),
            application_id=other_application["application_id"],
            category="data_exposure",
            title="Other tenant risk must not appear",
            description="Other tenant private description.",
            likelihood=5,
            impact=5,
            mitigation_plan="Other tenant private mitigation.",
            owner_subject="other-risk-owner",
            review_due_at=None,
        )
        other_mitigation = self.store.create_ai_risk_mitigation(
            tenant_id=other_tenant,
            actor_subject=other_principal,
            request_id="dashboard-other-mitigation-" + uuid4().hex,
            risk_id=other_risk["risk_id"],
            mitigation_id=uuid4(),
            title="Other tenant mitigation must not appear",
            description="Other tenant private task text.",
            owner_subject=other_principal,
            due_at=None,
        )
        self.store.submit_ai_risk_mitigation_evidence(
            tenant_id=other_tenant,
            actor_subject=other_principal,
            request_id="dashboard-other-evidence-" + uuid4().hex,
            risk_id=other_risk["risk_id"],
            mitigation_id=other_mitigation["mitigation_id"],
            evidence_id=uuid4(),
            evidence_type="document_reference",
            evidence_reference="other-tenant-evidence",
            sha256="f" * 64,
            description="Other tenant evidence must not appear.",
        )
        self.store.record_audit(
            event_type="dashboard_other_tenant_event",
            tenant_id=other_tenant,
            principal_id=other_principal,
            request_id="dashboard-other-event-" + uuid4().hex,
            action="file.read",
            resource_id="other-tenant-resource",
            reason_code="synthetic_test",
            details={},
        )

        snapshot = self.store.get_governance_snapshot(
            self.tenant_id, self.principal_id, limit=25
        )
        assert snapshot["summary"]["applications"]["total"] == 1
        assert snapshot["summary"]["risks"]["total"] == 1
        assert snapshot["summary"]["risks"]["by_severity"]["critical"] == 1
        assert snapshot["summary"]["risks"]["overdue_reviews"] == 1
        assert snapshot["summary"]["mitigations"]["total"] == 1
        assert snapshot["summary"]["mitigations"]["by_status"]["in_progress"] == 1
        assert snapshot["summary"]["mitigations"]["overdue"] == 1
        assert snapshot["summary"]["mitigation_evidence"]["total"] == 1
        assert snapshot["summary"]["mitigation_evidence"]["by_verification_status"]["accepted"] == 1
        assert snapshot["summary"]["events"]["by_type"]["dashboard_fixture_event"] == 1
        assert "dashboard_other_tenant_event" not in snapshot["summary"]["events"]["by_type"]
        assert len(snapshot["items"]["applications"]) == 1
        assert str(snapshot["items"]["applications"][0]["application_id"]) == str(
            application["application_id"]
        )
        assert len(snapshot["items"]["risks"]) == 1
        risk_item = snapshot["items"]["risks"][0]
        assert str(risk_item["risk_id"]) == str(risk["risk_id"])
        assert "description" not in risk_item
        assert "mitigation_plan" not in risk_item
        assert len(snapshot["items"]["mitigations"]) == 1
        assert str(snapshot["items"]["mitigations"][0]["mitigation_id"]) == str(
            mitigation["mitigation_id"]
        )
        assert snapshot["items"]["mitigations"][0]["status"] == "in_progress"
        assert "description" not in snapshot["items"]["mitigations"][0]
        assert len(snapshot["items"]["mitigation_evidence"]) == 1
        evidence_item = snapshot["items"]["mitigation_evidence"][0]
        assert str(evidence_item["evidence_id"]) == str(evidence["evidence_id"])
        assert evidence_item["verification_status"] == "accepted"
        assert evidence_item["evidence_reference"] == evidence["evidence_reference"]
        assert evidence_item["sha256"] == "e" * 64
        assert "description" not in evidence_item
        assert all(
            "details" not in event and event.get("tenant_id") is None
            for event in snapshot["items"]["events"]
        )
        assert snapshot["limit_per_category"] == 25

        with pytest.raises(ValueError, match="governance snapshot limit"):
            self.store.get_governance_snapshot(self.tenant_id, self.principal_id, limit=0)
