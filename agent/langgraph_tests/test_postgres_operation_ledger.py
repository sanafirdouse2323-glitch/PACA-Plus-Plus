from __future__ import annotations

import hashlib
import os
from pathlib import Path
from uuid import uuid4

import psycopg
import pytest
from langchain_core.messages import AIMessage, HumanMessage
from pydantic import Field

from agent.checkpoint_crypto import PACACheckpointSerializer
from agent.host_anchor import HostAnchor
from agent.secure_store import SecureFrameworkStore
from agent.langgraph_adapter import (
    PACAArgsModel,
    PACAOperation,
    build_paca_langgraph_agent,
)
from agent.operation_ledger import (
    OperationInProgress,
    OperationLedgerError,
    PostgresOperationLedger,
    _identity,
)
from agent.paca_client import PACARequestError

DATABASE_URL = os.environ.get("PACA_AGENT_TEST_DATABASE_URL")
LEDGER_DATABASE_URL = os.environ.get("PACA_AGENT_LEDGER_DATABASE_URL")


class ReadArgs(PACAArgsModel):
    resource_id: str = Field(min_length=1, max_length=256)
    format: str = Field(default="text", pattern="^(text|json)$")


class FakeModel:
    def __init__(self, turns):
        self.turns = list(turns)

    def bind_tools(self, tools):
        self.tools = list(tools)
        return self

    def invoke(self, messages, config=None):
        if not self.turns:
            raise AssertionError("unexpected model invocation")
        return self.turns.pop(0)


def operation() -> PACAOperation:
    return PACAOperation(
        name="read_document",
        description="Read an authorized document through PACA++.",
        action="file.read",
        resource_id_field="resource_id",
        args_schema=ReadArgs,
    )


def tool_call(call_id: str) -> AIMessage:
    return AIMessage(
        content="",
        tool_calls=[
            {
                "name": "read_document",
                "args": {"resource_id": "report-persistent", "format": "text"},
                "id": call_id,
                "type": "tool_call",
            }
        ],
    )


@pytest.fixture(scope="module")
def ledger_anchor():
    if not LEDGER_DATABASE_URL:
        pytest.skip("PACA_AGENT_LEDGER_DATABASE_URL is not configured")
    anchor = HostAnchor.from_env()
    ledger = PostgresOperationLedger(LEDGER_DATABASE_URL, anchor=anchor)
    ledger.open()
    try:
        ledger.initialize_empty()
    finally:
        ledger.close()
    return anchor


@pytest.fixture
def postgres_ledgers(ledger_anchor):
    if not LEDGER_DATABASE_URL:
        pytest.skip("PACA_AGENT_LEDGER_DATABASE_URL is not configured")
    first = PostgresOperationLedger(LEDGER_DATABASE_URL, claim_ttl_seconds=60, anchor=ledger_anchor)
    second = PostgresOperationLedger(LEDGER_DATABASE_URL, claim_ttl_seconds=60, anchor=ledger_anchor)
    first.open()
    second.open()
    first.ping()
    yield first, second
    first.close()
    second.close()


def test_postgres_ledger_deduplicates_authorization_and_serializes_workers(postgres_ledgers):
    first, second = postgres_ledgers
    thread_id = f"parallel-{uuid4()}"
    call_id = f"call-{uuid4()}"
    fingerprint = "a" * 64
    idem = "lg-" + "b" * 64

    first_record = first.save_authorization(
        tenant_id="tenant-ledger-test",
        principal_id="principal-ledger-test",
        thread_id=thread_id,
        tool_call_id=call_id,
        tool_name="read_document",
        action="file.read",
        request_fingerprint=fingerprint,
        permit_id="00000000-0000-0000-0000-000000000123",
        idempotency_key=idem,
    )
    # Simulate a second worker whose authorize request raced and returned a
    # different permit. The unique transaction key makes it reuse the winner.
    second_record = second.save_authorization(
        tenant_id="tenant-ledger-test",
        principal_id="principal-ledger-test",
        thread_id=thread_id,
        tool_call_id=call_id,
        tool_name="read_document",
        action="file.read",
        request_fingerprint=fingerprint,
        permit_id="00000000-0000-0000-0000-000000000999",
        idempotency_key=idem,
    )
    assert second_record.permit_id == first_record.permit_id

    claim = first.claim_execution(
        tenant_id="tenant-ledger-test",
        principal_id="principal-ledger-test",
        thread_id=thread_id,
        tool_call_id=call_id,
        tool_name="read_document",
        action="file.read",
        request_fingerprint=fingerprint,
        idempotency_key=idem,
    )
    with pytest.raises(OperationInProgress, match="paca_operation_in_progress"):
        second.claim_execution(
            tenant_id="tenant-ledger-test",
            principal_id="principal-ledger-test",
            thread_id=thread_id,
            tool_call_id=call_id,
            tool_name="read_document",
            action="file.read",
            request_fingerprint=fingerprint,
            idempotency_key=idem,
        )

    first.complete_execution(
        tenant_id="tenant-ledger-test",
        principal_id="principal-ledger-test",
        thread_id=thread_id,
        tool_call_id=call_id,
        claim_token=claim.token,
        status="succeeded",
        result={"execution_id": "persistent-execution", "status": "succeeded"},
        execution_id="persistent-execution",
    )
    replay = second.claim_execution(
        tenant_id="tenant-ledger-test",
        principal_id="principal-ledger-test",
        thread_id=thread_id,
        tool_call_id=call_id,
        tool_name="read_document",
        action="file.read",
        request_fingerprint=fingerprint,
        idempotency_key=idem,
    )
    assert replay.token is None
    assert replay.record.status == "succeeded"
    assert replay.record.permit_id == first_record.permit_id


def test_postgres_ledger_rejects_rebinding_of_a_tool_call(postgres_ledgers):
    first, _second = postgres_ledgers
    thread_id = f"rebind-{uuid4()}"
    call_id = f"call-{uuid4()}"
    first.save_authorization(
        tenant_id="tenant-ledger-test",
        principal_id="principal-ledger-test",
        thread_id=thread_id,
        tool_call_id=call_id,
        tool_name="read_document",
        action="file.read",
        request_fingerprint="c" * 64,
        permit_id="00000000-0000-0000-0000-000000000123",
        idempotency_key="lg-" + "d" * 64,
    )
    from agent.operation_ledger import OperationLedgerError

    with pytest.raises(OperationLedgerError, match="paca_execution_journal_conflict"):
        first.save_authorization(
            tenant_id="tenant-ledger-test",
            principal_id="principal-ledger-test",
            thread_id=thread_id,
            tool_call_id=call_id,
            tool_name="read_document",
            action="file.read",
            request_fingerprint="e" * 64,
            permit_id="00000000-0000-0000-0000-000000000456",
            idempotency_key="lg-" + "d" * 64,
        )


def test_postgres_checkpointer_and_operation_ledger_survive_process_reconstruction(ledger_anchor):
    if not DATABASE_URL or not LEDGER_DATABASE_URL:
        pytest.skip("PACA_AGENT_TEST_DATABASE_URL and PACA_AGENT_LEDGER_DATABASE_URL are required")

    # LangGraph checkpoint payloads must use the strict serializer in deployment.
    os.environ["LANGGRAPH_STRICT_MSGPACK"] = "true"
    from agent.secure_checkpoint import SecurePostgresSaver

    thread_id = f"restart-{uuid4()}"
    call_id = f"call-{uuid4()}"
    config = {"configurable": {"thread_id": thread_id}}
    executions: list[tuple[str, str, str]] = []
    authorizations: list[str] = []

    class FirstProcessClient:
        def authorize(self, *, action, resource_id, arguments):
            authorizations.append("first")
            return {
                "permit_id": "00000000-0000-0000-0000-000000000123",
                "tenant_id": "tenant-ledger-test",
                "principal_id": "principal-ledger-test",
                "context_digest": "a" * 64,
                "policy_revision": "paca-test-policy-v1",
            }

        def execute(self, *, action, resource_id, arguments, permit_id, idempotency_key):
            executions.append((permit_id, idempotency_key, "first"))
            raise PACARequestError(None, "transport_outcome_unknown; reconcile before retry")

    class RestartedProcessClient:
        def authorize(self, *, action, resource_id, arguments):
            authorizations.append("unexpected-second-authorization")
            return {
                "permit_id": "00000000-0000-0000-0000-000000000999",
                "tenant_id": "tenant-ledger-test",
                "principal_id": "principal-ledger-test",
                "context_digest": "a" * 64,
                "policy_revision": "paca-test-policy-v1",
            }

        def execute(self, *, action, resource_id, arguments, permit_id, idempotency_key):
            executions.append((permit_id, idempotency_key, "restarted"))
            return {
                "execution_id": "00000000-0000-0000-0000-000000000456",
                "status": "succeeded",
                "result": {"content": "recovered"},
            }

    first_ledger = PostgresOperationLedger(LEDGER_DATABASE_URL, claim_ttl_seconds=60, anchor=ledger_anchor)
    first_ledger.open()
    try:
        with SecurePostgresSaver(DATABASE_URL, ledger_anchor, PACACheckpointSerializer("test-v1", {"test-v1": b"c" * 32})) as checkpointer:
            with SecureFrameworkStore(checkpointer, "tenant-ledger-test", "principal-ledger-test") as store:
                graph = build_paca_langgraph_agent(
                    model=FakeModel([tool_call(call_id)]),
                    paca_client=FirstProcessClient(),
                    operations=[operation()],
                    checkpointer=checkpointer,
                    store=store,
                    operation_ledger=first_ledger,
                    thread_identity_resolver=lambda _config: (
                        "tenant-ledger-test", "principal-ledger-test", thread_id
                    ),
                )
                with pytest.raises(PACARequestError):
                    graph.invoke(
                        {"messages": [HumanMessage(content="Read the permitted report.")]},
                        config,
                    )
    finally:
        first_ledger.close()

    # A fresh process constructs new checkpoint/store/ledger/client objects. The
    # persisted checkpoint resumes the unfinished ToolNode. The adapter re-authorizes
    # the current identity/context but retains the original permit and idempotency key.
    restarted_anchor = HostAnchor.from_env()
    restarted_ledger = PostgresOperationLedger(LEDGER_DATABASE_URL, claim_ttl_seconds=60, anchor=restarted_anchor)
    restarted_ledger.open()
    try:
        with (
            SecurePostgresSaver(DATABASE_URL, restarted_anchor, PACACheckpointSerializer("test-v1", {"test-v1": b"c" * 32})) as checkpointer,
            SecureFrameworkStore(checkpointer, "tenant-ledger-test", "principal-ledger-test") as store,
        ):
            graph = build_paca_langgraph_agent(
                model=FakeModel([AIMessage(content="Recovered after restart.")]),
                paca_client=RestartedProcessClient(),
                operations=[operation()],
                checkpointer=checkpointer,
                store=store,
                operation_ledger=restarted_ledger,
                thread_identity_resolver=lambda _config: (
                    "tenant-ledger-test", "principal-ledger-test", thread_id
                ),
            )
            result = graph.invoke(None, config)
    finally:
        restarted_ledger.close()

    assert result["messages"][-1].content == "Recovered after restart."
    assert authorizations == ["first", "unexpected-second-authorization"]
    assert len(executions) == 2
    assert executions[0][0] == executions[1][0] == "00000000-0000-0000-0000-000000000123"
    assert executions[0][1] == executions[1][1]
    assert executions[0][2] == "first"
    assert executions[1][2] == "restarted"



def test_operation_ledger_runtime_database_role_has_only_required_privileges():
    if not LEDGER_DATABASE_URL:
        pytest.skip("PACA_AGENT_LEDGER_DATABASE_URL is not configured")
    with psycopg.connect(LEDGER_DATABASE_URL) as conn:
        row = conn.execute(
            """
            SELECT
                has_schema_privilege(current_user, 'paca_langgraph', 'USAGE') AS can_use_schema,
                has_schema_privilege(current_user, 'paca_langgraph', 'CREATE') AS can_create_in_schema,
                has_table_privilege(current_user, 'paca_langgraph.execution_journal', 'SELECT') AS can_select,
                has_table_privilege(current_user, 'paca_langgraph.execution_journal', 'INSERT') AS can_insert,
                has_table_privilege(current_user, 'paca_langgraph.execution_journal', 'UPDATE') AS can_update,
                has_table_privilege(current_user, 'paca_langgraph.execution_journal', 'DELETE') AS can_delete
            """
        ).fetchone()
    assert row == (True, False, True, True, True, False)


def test_postgres_journal_scopes_same_thread_and_tool_call_to_identity(postgres_ledgers):
    first, _second = postgres_ledgers
    thread_id = f"shared-{uuid4()}"
    call_id = f"call-{uuid4()}"
    common = {
        "thread_id": thread_id,
        "tool_call_id": call_id,
        "tool_name": "read_document",
        "action": "file.read",
        "request_fingerprint": "f" * 64,
    }
    alice = first.save_authorization(
        tenant_id="tenant-shared",
        principal_id="alice",
        permit_id="00000000-0000-0000-0000-000000000123",
        idempotency_key="lg-" + "e" * 64,
        **common,
    )
    bob = first.save_authorization(
        tenant_id="tenant-shared",
        principal_id="bob",
        permit_id="00000000-0000-0000-0000-000000000456",
        idempotency_key="lg-" + "f" * 64,
        **common,
    )
    other_tenant = first.save_authorization(
        tenant_id="tenant-other",
        principal_id="alice",
        permit_id="00000000-0000-0000-0000-000000000789",
        idempotency_key="lg-" + "g" * 64,
        **common,
    )
    assert first.get("tenant-shared", "alice", thread_id, call_id).permit_id == alice.permit_id
    assert first.get("tenant-shared", "bob", thread_id, call_id).permit_id == bob.permit_id
    assert first.get("tenant-other", "alice", thread_id, call_id).permit_id == other_tenant.permit_id


def test_postgres_journal_fails_closed_on_pre_scope_legacy_rows(postgres_ledgers):
    first, _second = postgres_ledgers
    thread_id = f"legacy-{uuid4()}"
    call_id = f"call-{uuid4()}"
    legacy_thread_hash = hashlib.sha256(thread_id.encode("utf-8")).hexdigest()
    legacy_call_hash = hashlib.sha256(call_id.encode("utf-8")).hexdigest()
    with psycopg.connect(LEDGER_DATABASE_URL) as conn:
        conn.execute(
            """
            INSERT INTO paca_langgraph.execution_journal
                (thread_hash, tool_call_hash, tool_name, action,
                 request_fingerprint, permit_id, idempotency_key, status,
                 result_json, execution_id)
            VALUES (%s, %s, 'read_document', 'file.read', %s, %s, %s,
                    'succeeded', %s::jsonb, 'legacy-execution')
            """,
            (
                legacy_thread_hash, legacy_call_hash, "a" * 64,
                "00000000-0000-0000-0000-000000000123",
                "lg-" + "b" * 64, '{"status":"succeeded"}',
            ),
        )
    from agent.operation_ledger import OperationLedgerError
    with pytest.raises(
        OperationLedgerError,
        match="paca_legacy_execution_journal_requires_reconciliation",
    ):
        first.get("tenant-ledger-test", "principal-ledger-test", thread_id, call_id)


def test_postgres_permit_refresh_stops_once_dispatch_may_have_started(postgres_ledgers):
    first, _second = postgres_ledgers
    thread_id = f"permit-refresh-{uuid4()}"
    call_id = f"call-{uuid4()}"
    identity = {
        "tenant_id": "tenant-refresh-test",
        "principal_id": "principal-refresh-test",
        "thread_id": thread_id,
        "tool_call_id": call_id,
    }
    first.save_authorization(
        **identity,
        tool_name="read_document",
        action="file.read",
        request_fingerprint="a" * 64,
        permit_id="00000000-0000-0000-0000-000000000123",
        idempotency_key="lg-" + "c" * 64,
    )

    renewed = first.refresh_authorization(
        **identity, permit_id="00000000-0000-0000-0000-000000000456"
    )
    assert renewed.permit_id == "00000000-0000-0000-0000-000000000456"
    assert renewed.dispatch_started is False

    claim = first.claim_execution(
        **identity,
        tool_name="read_document",
        action="file.read",
        request_fingerprint="a" * 64,
        idempotency_key="lg-" + "c" * 64,
    )
    started = first.mark_dispatch_started(
        **identity, claim_token=claim.token
    )
    assert started.dispatch_started is True

    after_dispatch = first.refresh_authorization(
        **identity, permit_id="00000000-0000-0000-0000-000000000789"
    )
    assert after_dispatch.permit_id == renewed.permit_id
    assert after_dispatch.dispatch_started is True


def test_dispatch_marker_migration_preserves_ambiguity_for_existing_rows():
    migration = (
        Path(__file__).resolve().parents[1]
        / "migrations"
        / "0001-operation-ledger.sql"
    )
    sql = migration.read_text(encoding="utf-8")
    # Existing rows receive TRUE when the column is first added; new rows use
    # FALSE only after that backfill has occurred.
    assert (
        "ADD COLUMN IF NOT EXISTS dispatch_started BOOLEAN NOT NULL DEFAULT TRUE"
        in sql
    )
    assert "ALTER COLUMN dispatch_started SET DEFAULT FALSE" in sql


def test_atomic_prepare_and_dispatch_preserve_original_dispatched_permit(postgres_ledgers):
    first, second = postgres_ledgers
    identity = dict(tenant_id="tenant-ha-contract", principal_id="principal-ha-contract",
                    thread_id=f"thread-{uuid4()}", tool_call_id=f"call-{uuid4()}")
    request = dict(tool_name="read_document", action="file.read", request_fingerprint="a" * 64,
                   idempotency_key="lg-" + "b" * 64)
    permit_a, permit_b, permit_c = (str(uuid4()) for _ in range(3))
    first.prepare_authorization(**identity, **request, permit_id=permit_a)
    prepared = second.prepare_authorization(**identity, **request, permit_id=permit_b)
    assert prepared.permit_id == permit_b and not prepared.dispatch_started
    claim = first.claim_execution(**identity, **request, mark_dispatch=True)
    assert claim.token and claim.record.dispatch_started and claim.record.permit_id == permit_b
    first.release_execution(**identity, claim_token=claim.token)
    repeated = second.prepare_authorization(**identity, **request, permit_id=permit_c)
    assert repeated.permit_id == permit_b and repeated.dispatch_started
    next_claim = second.claim_execution(**identity, **request, mark_dispatch=True)
    assert next_claim.record.permit_id == permit_b and next_claim.record.idempotency_key == request["idempotency_key"]
    second.release_execution(**identity, claim_token=next_claim.token)


def test_independent_ledger_rejects_rolled_back_dispatch_marker(postgres_ledgers):
    first, second = postgres_ledgers
    identity = dict(tenant_id="tenant-rollback", principal_id="principal-rollback",
                    thread_id=f"thread-{uuid4()}", tool_call_id=f"call-{uuid4()}")
    request = dict(tool_name="read_document", action="file.read", request_fingerprint="a" * 64,
                   idempotency_key="lg-" + "b" * 64)
    first.prepare_authorization(**identity, **request, permit_id=str(uuid4()))
    claim = first.claim_execution(**identity, **request, mark_dispatch=True)
    first.release_execution(**identity, claim_token=claim.token)
    key = _identity(**identity)
    # Simulate a logically stale row using only the isolated test runtime DML.
    with psycopg.connect(LEDGER_DATABASE_URL) as conn:
        conn.execute("UPDATE paca_langgraph.execution_journal SET dispatch_started=FALSE "
                     "WHERE thread_hash=%s AND tool_call_hash=%s", key)
    with pytest.raises(OperationLedgerError, match="paca_ledger_anchor_mismatch"):
        second.get(**identity)


def test_independent_ledger_rejects_missing_anchored_row(postgres_ledgers):
    first, _ = postgres_ledgers
    from agent import ledger_integrity as integrity
    identity = dict(tenant_id="tenant-missing", principal_id="principal-missing",
                    thread_id=f"thread-{uuid4()}", tool_call_id=f"call-{uuid4()}")
    key = _identity(**identity)
    scope = integrity.scope(first._ledger_database, key)
    # Fixture models a previously committed row that was lost in a restore.
    with first.anchor.session(scope) as witness:
        witness.create(scope, "a" * 64)
    with pytest.raises(OperationLedgerError, match="paca_ledger_anchor_mismatch"):
        first.get(**identity)
