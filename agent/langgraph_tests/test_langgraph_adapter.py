from __future__ import annotations

import hashlib
from uuid import UUID

import pytest
from langchain_core.messages import AIMessage, HumanMessage
from langchain_core.runnables import Runnable
from langgraph.checkpoint.memory import InMemorySaver
from langgraph.prebuilt.tool_node import ToolInvocationError
from langgraph.store.memory import InMemoryStore
from pydantic import Field

from agent.langgraph_adapter import (
    PACAArgsModel,
    PACAExecutionOutcomeUnknown,
    PACAFrameworkError,
    PACAOperation,
    build_paca_langgraph_agent,
)
from agent.operation_ledger import (
    InMemoryOperationLedger,
    OperationInProgress,
    OperationLedgerError,
)
from agent.paca_client import PACARequestError

PERMIT_ID = "00000000-0000-0000-0000-000000000123"


class ReadDocumentArgs(PACAArgsModel):
    resource_id: str = Field(min_length=1, max_length=256)
    format: str = Field(default="text", pattern="^(text|json)$")


class FakePACAClient:
    def __init__(
        self, execute_results=None, *, tenant_id="tenant-1", principal_id="alice",
        context_digest="a" * 64, policy_revision="paca-test-policy-v1",
        permit_ids=None,
    ):
        self.authorizations = []
        self.executions = []
        self.tenant_id = tenant_id
        self.principal_id = principal_id
        self.context_digest = context_digest
        self.policy_revision = policy_revision
        self.permit_ids = list(permit_ids or [])
        self.execute_results = list(execute_results or [{"execution_id": "00000000-0000-0000-0000-000000000456",
                                                        "status": "succeeded", "result": {"content": "safe"}}])

    def authorize(self, *, action, resource_id, arguments):
        self.authorizations.append((action, resource_id, dict(arguments)))
        return {
            "permit_id": self.permit_ids.pop(0) if self.permit_ids else PERMIT_ID,
            "status": "issued",
            "tenant_id": self.tenant_id,
            "principal_id": self.principal_id,
            "context_digest": self.context_digest,
            "policy_revision": self.policy_revision,
        }

    def execute(self, *, action, resource_id, arguments, permit_id, idempotency_key):
        self.executions.append((action, resource_id, dict(arguments), permit_id, idempotency_key))
        result = self.execute_results.pop(0)
        if isinstance(result, Exception):
            raise result
        return result


class FakeModel:
    def __init__(self, turns):
        self.turns = list(turns)
        self.bound_tools = None
        self.messages_seen = []

    def bind_tools(self, tools):
        self.bound_tools = list(tools)
        return self

    def invoke(self, messages, config=None):
        self.messages_seen.append(list(messages))
        if not self.turns:
            raise AssertionError("unexpected model invocation")
        return self.turns.pop(0)


def operation():
    return PACAOperation(
        name="read_document",
        description="Read an authorized document through the PACA++ gateway.",
        action="file.read",
        resource_id_field="resource_id",
        args_schema=ReadDocumentArgs,
    )


def scoped_checkpoint_thread_id(tenant_id, principal_id, server_thread_id):
    material = f"paca-langgraph-checkpoint-v1\0{tenant_id}\0{principal_id}\0{server_thread_id}"
    return "paca-lg-" + hashlib.sha256(material.encode("utf-8")).hexdigest()


def build_graph(
    model, client, *, checkpointer=None, store=None, operation_ledger=None,
    thread_identity_resolver=None, operations=None,
):
    resolver = thread_identity_resolver or (
        lambda config: (client.tenant_id, client.principal_id, config["configurable"]["thread_id"])
    )
    return build_paca_langgraph_agent(
        model=model,
        paca_client=client,
        operations=operations if operations is not None else [operation()],
        checkpointer=checkpointer or InMemorySaver(),
        store=store or InMemoryStore(),
        operation_ledger=operation_ledger or InMemoryOperationLedger(),
        thread_identity_resolver=resolver,
    )


def tool_call(name="read_document", args=None, call_id="call-001"):
    return AIMessage(
        content="",
        tool_calls=[
            {
                "name": name,
                "args": args if args is not None else {"resource_id": "report-1", "format": "text"},
                "id": call_id,
                "type": "tool_call",
            }
        ],
    )


def test_real_langgraph_tool_execution_routes_only_through_paca_gateway():
    client = FakePACAClient()
    model = FakeModel([tool_call(), AIMessage(content="The approved document was read.")])
    graph = build_graph(model, client)
    config = {"configurable": {"thread_id": "integration-test-thread"}}

    result = graph.invoke({"messages": [HumanMessage(content="Read report-1.")]}, config)

    assert result["messages"][-1].content == "The approved document was read."
    assert len(model.bound_tools) == 1
    assert model.bound_tools[0].name == "read_document"
    assert set(model.bound_tools[0].tool_call_schema.model_fields) == {"resource_id", "format"}
    assert "runtime" not in model.bound_tools[0].tool_call_schema.model_fields
    assert client.authorizations == [("file.read", "report-1", {"format": "text"})]
    assert len(client.executions) == 1
    action, resource_id, arguments, permit_id, idempotency_key = client.executions[0]
    assert (action, resource_id, arguments, permit_id) == (
        "file.read", "report-1", {"format": "text"}, PERMIT_ID
    )
    UUID(permit_id)
    assert idempotency_key.startswith("lg-")
    assert len(idempotency_key) == 67


def test_unregistered_model_tool_call_is_rejected_before_any_gateway_request():
    client = FakePACAClient()
    model = FakeModel([tool_call(name="direct_database_delete", args={"table": "records"})])
    graph = build_graph(model, client)
    config = {"configurable": {"thread_id": "unregistered-tool-thread"}}

    with pytest.raises(PACAFrameworkError, match="unregistered_tool_call_forbidden"):
        graph.invoke({"messages": [HumanMessage(content="Delete a record.")]}, config)

    assert client.authorizations == []
    assert client.executions == []


def test_model_cannot_override_the_host_configured_paca_action():
    client = FakePACAClient()
    model = FakeModel([
        tool_call(args={"resource_id": "report-1", "format": "text", "action": "admin.delete"})
    ])
    graph = build_graph(model, client)
    config = {"configurable": {"thread_id": "extra-argument-thread"}}

    with pytest.raises(ToolInvocationError, match="Extra inputs are not permitted"):
        graph.invoke({"messages": [HumanMessage(content="Read a report.")]}, config)

    assert client.authorizations == []
    assert client.executions == []


def test_tool_call_id_and_thread_id_produce_stable_idempotency_key_on_resume():
    client = FakePACAClient([
        PACARequestError(None, "transport_outcome_unknown; reconcile before retry"),
        {"execution_id": "00000000-0000-0000-0000-000000000456",
         "status": "succeeded", "result": {"content": "safe"}, "idempotent_replay": True},
    ], permit_ids=[
        PERMIT_ID, "00000000-0000-0000-0000-000000000987"
    ])
    model = FakeModel([tool_call(), AIMessage(content="Recovered safely.")])
    checkpointer = InMemorySaver()
    store = InMemoryStore()
    ledger = InMemoryOperationLedger()
    graph = build_graph(
        model, client, checkpointer=checkpointer, store=store, operation_ledger=ledger
    )
    config = {"configurable": {"thread_id": "resume-after-network-error"}}

    with pytest.raises(PACARequestError):
        graph.invoke({"messages": [HumanMessage(content="Read report-1.")]}, config)
    pending = ledger.get(
        "tenant-1", "alice",
        scoped_checkpoint_thread_id("tenant-1", "alice", "resume-after-network-error"),
        "call-001",
    )
    assert pending is not None and pending.dispatch_started is True

    # Re-authorize the current identity/context, but reuse the original permit and
    # idempotency key for the pending protected effect.
    result = graph.invoke(None, config)

    assert result["messages"][-1].content == "Recovered safely."
    assert len(client.authorizations) == 2
    assert len(client.executions) == 2
    first, second = client.executions
    assert first[3] == second[3] == PERMIT_ID
    assert first[4] == second[4]
    assert first[4].startswith("lg-")
    assert len(model.turns) == 0


def test_restart_refreshes_permit_only_before_any_dispatch():
    ledger = InMemoryOperationLedger()
    thread_id = "crash-before-dispatch-thread"
    config = {"configurable": {"thread_id": thread_id}}
    first_client = FakePACAClient(permit_ids=[PERMIT_ID])

    class CrashBeforeDispatchLedger:
        def __getattr__(self, name):
            return getattr(ledger, name)

        def claim_execution(self, **_kwargs):
            raise RuntimeError("simulated_process_crash_before_dispatch")

    first_graph = build_graph(
        FakeModel([tool_call()]),
        first_client,
        operation_ledger=CrashBeforeDispatchLedger(),
    )
    with pytest.raises(RuntimeError, match="simulated_process_crash_before_dispatch"):
        first_graph.invoke(
            {"messages": [HumanMessage(content="Read report-1.")]}, config
        )
    assert first_client.executions == []
    pending = ledger.get(
        "tenant-1", "alice", scoped_checkpoint_thread_id("tenant-1", "alice", thread_id),
        "call-001",
    )
    assert pending is not None
    assert pending.dispatch_started is False

    renewed_permit = "00000000-0000-0000-0000-000000000987"
    second_client = FakePACAClient(permit_ids=[renewed_permit])
    second_graph = build_graph(
        FakeModel([tool_call(), AIMessage(content="Recovered with renewed permit.")]),
        second_client,
        operation_ledger=ledger,
    )
    result = second_graph.invoke(
        {"messages": [HumanMessage(content="Resume report-1.")]}, config
    )

    assert result["messages"][-1].content == "Recovered with renewed permit."
    assert second_client.executions[0][3] == renewed_permit
    assert len(second_client.executions) == 1
    completed = ledger.get(
        "tenant-1", "alice", scoped_checkpoint_thread_id("tenant-1", "alice", thread_id),
        "call-001",
    )
    assert completed is not None and completed.dispatch_started is True


def test_permit_is_not_refreshed_after_dispatch_may_have_started():
    ledger = InMemoryOperationLedger()
    ledger.save_authorization(
        tenant_id="tenant-1",
        principal_id="alice",
        thread_id="dispatch-started-thread",
        tool_call_id="call-1",
        tool_name="read_document",
        action="file.read",
        request_fingerprint="a" * 64,
        permit_id=PERMIT_ID,
        idempotency_key="lg-" + "a" * 64,
    )
    claim = ledger.claim_execution(
        tenant_id="tenant-1",
        principal_id="alice",
        thread_id="dispatch-started-thread",
        tool_call_id="call-1",
        tool_name="read_document",
        action="file.read",
        request_fingerprint="a" * 64,
        idempotency_key="lg-" + "a" * 64,
    )
    started = ledger.mark_dispatch_started(
        tenant_id="tenant-1",
        principal_id="alice",
        thread_id="dispatch-started-thread",
        tool_call_id="call-1",
        claim_token=claim.token,
    )
    renewed = ledger.refresh_authorization(
        tenant_id="tenant-1",
        principal_id="alice",
        thread_id="dispatch-started-thread",
        tool_call_id="call-1",
        permit_id="00000000-0000-0000-0000-000000000987",
    )
    assert started.dispatch_started is True
    assert renewed.dispatch_started is True
    assert renewed.permit_id == PERMIT_ID


def test_identity_scoped_graph_preserves_langchain_runnable_interface():
    client = FakePACAClient(tenant_id="tenant-runnable", principal_id="tester")
    graph = build_graph(FakeModel([]), client)
    assert isinstance(graph, Runnable)


def test_caller_supplied_langgraph_internal_config_is_removed():
    graph = build_graph(
        FakeModel([]),
        FakePACAClient(tenant_id="tenant-config", principal_id="tester"),
        thread_identity_resolver=lambda _cfg: ("tenant-config", "tester", "owned-thread"),
    )
    scoped = graph._scoped_config({
        "configurable": {
            "thread_id": "external-thread",
            "checkpoint_id": "attacker-checkpoint",
            "checkpoint_ns": "attacker-namespace",
            "checkpoint_map": {"attacker": "state"},
            "__pregel_runtime": {"attacker": True},
            "__pregel_store": "attacker-store",
            "__pregel_task_id": "attacker-task",
            "_paca_verified_tenant_id": "forged-tenant",
            "_paca_verified_principal_id": "forged-principal",
            "user_locale": "en-US",
        }
    })
    configurable = scoped["configurable"]
    assert configurable["thread_id"].startswith("paca-lg-")
    assert configurable["_paca_verified_tenant_id"] == "tenant-config"
    assert configurable["_paca_verified_principal_id"] == "tester"
    assert configurable["user_locale"] == "en-US"
    assert {
        key for key in configurable if key.startswith("_")
    } == {"_paca_verified_tenant_id", "_paca_verified_principal_id"}
    assert "checkpoint_id" not in configurable
    assert "checkpoint_ns" not in configurable
    assert "checkpoint_map" not in configurable


def test_checkpoint_state_isolated_when_external_thread_id_is_reused_across_identities():
    checkpointer = InMemorySaver()
    store = InMemoryStore()
    config = {"configurable": {
        "thread_id": "caller-visible-shared-thread",
        "checkpoint_id": "attacker-selected-history",
        "checkpoint_ns": "untrusted-namespace",
        "_paca_verified_tenant_id": "caller-forged-tenant",
        "_paca_verified_principal_id": "caller-forged-principal",
    }}
    client_a = FakePACAClient(tenant_id="tenant-a", principal_id="alice")
    graph_a = build_graph(
        FakeModel([tool_call(), AIMessage(content="tenant-a-private-history")]), client_a,
        checkpointer=checkpointer, store=store,
        thread_identity_resolver=lambda _cfg: ("tenant-a", "alice", "server-thread-17"),
    )
    graph_a.invoke({"messages": [HumanMessage(content="Tenant A request")]}, config)

    client_b = FakePACAClient(tenant_id="tenant-b", principal_id="bob")
    model_b = FakeModel([tool_call(), AIMessage(content="tenant-b-response")])
    graph_b = build_graph(
        model_b, client_b, checkpointer=checkpointer, store=store,
        thread_identity_resolver=lambda _cfg: ("tenant-b", "bob", "server-thread-17"),
    )
    result = graph_b.invoke({"messages": [HumanMessage(content="Tenant B request")]}, config)
    assert result["messages"][-1].content == "tenant-b-response"
    assert len(model_b.messages_seen[0]) == 1
    assert all(getattr(message, "content", None) != "tenant-a-private-history"
               for message in model_b.messages_seen[0])
    assert client_b.executions


def test_checkpoint_state_history_and_update_apis_are_identity_scoped():
    checkpointer = InMemorySaver()
    store = InMemoryStore()
    config = {"configurable": {
        "thread_id": "caller-visible-shared-thread",
        "checkpoint_id": "attacker-selected-history",
        "checkpoint_ns": "untrusted-namespace",
        "_paca_verified_tenant_id": "caller-forged-tenant",
        "_paca_verified_principal_id": "caller-forged-principal",
    }}
    graph_a = build_graph(
        FakeModel([tool_call(), AIMessage(content="Tenant A completed.")]),
        FakePACAClient(tenant_id="tenant-a", principal_id="alice"),
        checkpointer=checkpointer,
        store=store,
        thread_identity_resolver=lambda _cfg: ("tenant-a", "alice", "server-thread-17"),
    )
    graph_a.invoke({"messages": [HumanMessage(content="Tenant A request")]}, config)

    graph_b = build_graph(
        FakeModel([]),
        FakePACAClient(tenant_id="tenant-b", principal_id="bob"),
        checkpointer=checkpointer,
        store=store,
        thread_identity_resolver=lambda _cfg: ("tenant-b", "bob", "server-thread-17"),
    )

    # State inspection and history must resolve the same server-owned identity
    # scope as invoke(); caller-selected checkpoint IDs/namespaces are discarded.
    before = graph_b.get_state(config)
    history = list(graph_b.get_state_history(config))
    assert all(
        getattr(message, "content", None) != "Tenant A completed."
        for message in before.values.get("messages", [])
    )
    assert all(
        getattr(message, "content", None) != "Tenant A completed."
        for snapshot in history
        for message in snapshot.values.get("messages", [])
    )

    with pytest.raises(PACAFrameworkError, match="langgraph_external_state_mutation_forbidden"):
        graph_b.update_state(
            config,
            {"messages": [HumanMessage(content="Tenant B private update")]},
        )
    tenant_b_state = graph_b.get_state(config)
    tenant_a_state = graph_a.get_state(config)
    assert all(
        getattr(message, "content", None) != "Tenant B private update"
        for message in tenant_b_state.values.get("messages", [])
    )
    assert all(
        getattr(message, "content", None) != "Tenant B private update"
        for message in tenant_a_state.values.get("messages", [])
    )


def test_async_checkpoint_state_history_and_update_apis_are_identity_scoped():
    import asyncio

    checkpointer = InMemorySaver()
    store = InMemoryStore()
    config = {"configurable": {
        "thread_id": "caller-visible-shared-thread",
        "checkpoint_id": "attacker-selected-history",
        "checkpoint_ns": "untrusted-namespace",
        "_paca_verified_tenant_id": "caller-forged-tenant",
        "_paca_verified_principal_id": "caller-forged-principal",
    }}
    graph_a = build_graph(
        FakeModel([tool_call(), AIMessage(content="Tenant A async fixture.")]),
        FakePACAClient(tenant_id="tenant-a", principal_id="alice"),
        checkpointer=checkpointer,
        store=store,
        thread_identity_resolver=lambda _cfg: ("tenant-a", "alice", "server-thread-17"),
    )
    graph_a.invoke({"messages": [HumanMessage(content="Tenant A request")]}, config)
    graph_b = build_graph(
        FakeModel([]),
        FakePACAClient(tenant_id="tenant-b", principal_id="bob"),
        checkpointer=checkpointer,
        store=store,
        thread_identity_resolver=lambda _cfg: ("tenant-b", "bob", "server-thread-17"),
    )

    async def exercise_async_state_apis():
        before = await graph_b.aget_state(config)
        history = [
            snapshot async for snapshot in graph_b.aget_state_history(config)
        ]
        with pytest.raises(PACAFrameworkError, match="langgraph_external_state_mutation_forbidden"):
            await graph_b.aupdate_state(
                config,
                {"messages": [HumanMessage(content="Tenant B async update")]},
            )
        after = await graph_b.aget_state(config)
        return before, history, after

    before, history, after = asyncio.run(exercise_async_state_apis())
    assert all(
        getattr(message, "content", None) != "Tenant A async fixture."
        for message in before.values.get("messages", [])
    )
    assert all(
        getattr(message, "content", None) != "Tenant A async fixture."
        for snapshot in history
        for message in snapshot.values.get("messages", [])
    )
    assert all(
        getattr(message, "content", None) != "Tenant B async update"
        for message in after.values.get("messages", [])
    )
    tenant_a_state = graph_a.get_state(config)
    assert all(
        getattr(message, "content", None) != "Tenant B async update"
        for message in tenant_a_state.values.get("messages", [])
    )


def test_sync_and_async_stream_entry_points_are_identity_scoped():
    import asyncio

    checkpointer = InMemorySaver()
    store = InMemoryStore()
    config = {"configurable": {
        "thread_id": "caller-visible-shared-thread",
        "checkpoint_id": "attacker-selected-history",
        "checkpoint_ns": "untrusted-namespace",
        "_paca_verified_tenant_id": "caller-forged-tenant",
        "_paca_verified_principal_id": "caller-forged-principal",
    }}
    graph_a = build_graph(
        FakeModel([AIMessage(content="Tenant A stream-only secret.")]),
        FakePACAClient(tenant_id="tenant-a", principal_id="alice"),
        checkpointer=checkpointer,
        store=store,
        thread_identity_resolver=lambda _cfg: ("tenant-a", "alice", "server-thread-17"),
    )
    graph_a.invoke(
        {"messages": [HumanMessage(content="Tenant A request")]},
        config,
    )

    sync_model = FakeModel([AIMessage(content="Tenant B stream response.")])
    graph_b = build_graph(
        sync_model,
        FakePACAClient(tenant_id="tenant-b", principal_id="bob"),
        checkpointer=checkpointer,
        store=store,
        thread_identity_resolver=lambda _cfg: ("tenant-b", "bob", "server-thread-17"),
    )
    list(graph_b.stream(
        {"messages": [HumanMessage(content="Tenant B stream request")]},
        config,
    ))
    assert all(
        getattr(message, "content", None) != "Tenant A stream-only secret."
        for message in sync_model.messages_seen[0]
    )

    async_model = FakeModel([AIMessage(content="Tenant C async stream response.")])
    graph_c = build_graph(
        async_model,
        FakePACAClient(tenant_id="tenant-c", principal_id="carol"),
        checkpointer=checkpointer,
        store=store,
        thread_identity_resolver=lambda _cfg: ("tenant-c", "carol", "server-thread-17"),
    )

    async def consume_async_stream():
        async for _event in graph_c.astream(
            {"messages": [HumanMessage(content="Tenant C async stream request")]},
            config,
        ):
            pass

    asyncio.run(consume_async_stream())
    assert all(
        getattr(message, "content", None) != "Tenant A stream-only secret."
        for message in async_model.messages_seen[0]
    )


def test_gateway_identity_must_match_resolved_checkpoint_owner_before_journal_write():
    client = FakePACAClient(tenant_id="tenant-b", principal_id="bob")
    model = FakeModel([tool_call()])
    ledger = InMemoryOperationLedger()
    graph = build_graph(
        model, client, operation_ledger=ledger,
        thread_identity_resolver=lambda _cfg: ("tenant-a", "alice", "server-thread-9"),
    )
    with pytest.raises(PACAFrameworkError, match="paca_gateway_identity_does_not_match_host_thread_owner"):
        graph.invoke({"messages": [HumanMessage(content="Read report-1.")]},
                     {"configurable": {"thread_id": "conversation-9"}})
    checkpoint_id = "paca-lg-" + hashlib.sha256(
        b"paca-langgraph-checkpoint-v1\0tenant-a\0alice\0server-thread-9"
    ).hexdigest()
    assert client.executions == []
    assert ledger.get("tenant-b", "bob", checkpoint_id, "call-001") is None

def test_gateway_unknown_outcome_is_not_converted_to_model_retry_instruction():
    client = FakePACAClient([
        {"execution_id": "00000000-0000-0000-0000-000000000456", "status": "unknown",
         "retry_safe": False}
    ])
    model = FakeModel([tool_call()])
    graph = build_graph(model, client)
    config = {"configurable": {"thread_id": "unknown-outcome-thread"}}

    with pytest.raises(PACAExecutionOutcomeUnknown) as error:
        graph.invoke({"messages": [HumanMessage(content="Read report-1.")]}, config)

    assert error.value.execution_id == "00000000-0000-0000-0000-000000000456"
    assert error.value.retry_safe is False
    assert len(client.authorizations) == 1
    assert len(client.executions) == 1
    # The failing ToolNode is not returned to the model as ordinary text.
    assert len(model.turns) == 0


def test_journal_rejects_a_replayed_tool_call_with_changed_arguments():
    client = FakePACAClient()
    model = FakeModel([tool_call(), AIMessage(content="done")])
    store = InMemoryStore()
    ledger = InMemoryOperationLedger()
    graph = build_graph(model, client, store=store, operation_ledger=ledger)
    config = {"configurable": {"thread_id": "journal-conflict-thread"}}

    result = graph.invoke({"messages": [HumanMessage(content="Read report-1.")]}, config)
    assert result["messages"][-1].content == "done"

    # A second graph/model proposing the same call ID with changed args is not a
    # new action: current authorization is checked, then the journal rejects the
    # changed request fingerprint before any protected effect is attempted.
    changed_model = FakeModel([tool_call(args={"resource_id": "report-2", "format": "text"})])
    changed_graph = build_graph(changed_model, client, store=store, operation_ledger=ledger)
    with pytest.raises(PACAFrameworkError, match="paca_execution_journal_conflict"):
        changed_graph.invoke(
            {"messages": [HumanMessage(content="Different operation.")]}, config
        )
    assert len(client.authorizations) == 2
    assert len(client.executions) == 1



def test_in_memory_operation_ledger_serializes_concurrent_effect_claims():
    ledger = InMemoryOperationLedger()
    idem_key = "lg-" + "b" * 64
    ledger.save_authorization(
        tenant_id="tenant-1",
        principal_id="alice",
        thread_id="same-thread",
        tool_call_id="same-call",
        tool_name="read_document",
        action="file.read",
        request_fingerprint="a" * 64,
        permit_id=PERMIT_ID,
        idempotency_key=idem_key,
    )
    claim = ledger.claim_execution(
        tenant_id="tenant-1",
        principal_id="alice",
        thread_id="same-thread",
        tool_call_id="same-call",
        tool_name="read_document",
        action="file.read",
        request_fingerprint="a" * 64,
        idempotency_key=idem_key,
    )
    with pytest.raises(OperationInProgress, match="paca_operation_in_progress"):
        ledger.claim_execution(
            tenant_id="tenant-1",
            principal_id="alice",
            thread_id="same-thread",
            tool_call_id="same-call",
            tool_name="read_document",
            action="file.read",
            request_fingerprint="a" * 64,
            idempotency_key=idem_key,
        )
    ledger.complete_execution(
        tenant_id="tenant-1",
        principal_id="alice",
        thread_id="same-thread",
        tool_call_id="same-call",
        claim_token=claim.token,
        status="succeeded",
        result={"execution_id": "execution-1", "status": "succeeded"},
        execution_id="execution-1",
    )
    replay = ledger.claim_execution(
        tenant_id="tenant-1",
        principal_id="alice",
        thread_id="same-thread",
        tool_call_id="same-call",
        tool_name="read_document",
        action="file.read",
        request_fingerprint="a" * 64,
        idempotency_key=idem_key,
    )
    assert replay.token is None
    assert replay.record.status == "succeeded"


def test_journal_results_are_isolated_by_gateway_verified_tenant_and_principal():
    ledger = InMemoryOperationLedger()
    config = {"configurable": {"thread_id": "shared-host-thread"}}

    first_client = FakePACAClient(
        [{"execution_id": "execution-alice", "status": "succeeded",
          "result": {"content": "alice-only"}}],
        tenant_id="tenant-1",
        principal_id="alice",
    )
    first_graph = build_graph(
        FakeModel([tool_call(), AIMessage(content="first completed")]),
        first_client,
        operation_ledger=ledger,
    )
    first_graph.invoke(
        {"messages": [HumanMessage(content="Read report-1.")]}, config
    )

    for tenant_id, principal_id, expected in (
        ("tenant-1", "bob", "bob-only"),
        ("tenant-2", "alice", "other-tenant-only"),
    ):
        second_client = FakePACAClient(
            [{"execution_id": "execution-" + principal_id,
              "status": "succeeded", "result": {"content": expected}}],
            tenant_id=tenant_id,
            principal_id=principal_id,
        )
        second_graph = build_graph(
            FakeModel([tool_call(), AIMessage(content="second completed")]),
            second_client,
            operation_ledger=ledger,
        )
        result = second_graph.invoke(
            {"messages": [HumanMessage(content="Read report-1.")]}, config
        )
        assert expected in result["messages"][-2].content
        assert len(second_client.authorizations) == 1
        assert len(second_client.executions) == 1


def test_cached_result_is_not_reused_after_authorization_context_changes():
    ledger = InMemoryOperationLedger()
    config = {"configurable": {"thread_id": "context-change-thread"}}
    first_client = FakePACAClient()
    first_graph = build_graph(
        FakeModel([tool_call(), AIMessage(content="first completed")]),
        first_client,
        operation_ledger=ledger,
    )
    first_graph.invoke(
        {"messages": [HumanMessage(content="Read report-1.")]}, config
    )

    changed_client = FakePACAClient(context_digest="b" * 64)
    changed_graph = build_graph(
        FakeModel([tool_call()]), changed_client, operation_ledger=ledger
    )
    with pytest.raises(PACAFrameworkError, match="paca_execution_journal_conflict"):
        changed_graph.invoke(
            {"messages": [HumanMessage(content="Read report-1 again.")]}, config
        )
    assert changed_client.authorizations == [
        ("file.read", "report-1", {"format": "text"})
    ]
    assert changed_client.executions == []


def test_cached_success_requires_current_gateway_authorization():
    ledger = InMemoryOperationLedger()
    config = {"configurable": {"thread_id": "revoked-permission-thread"}}
    first_client = FakePACAClient()
    first_graph = build_graph(
        FakeModel([tool_call(), AIMessage(content="initially authorized")]),
        first_client,
        operation_ledger=ledger,
    )
    first_graph.invoke(
        {"messages": [HumanMessage(content="Read report-1.")]}, config
    )

    denied_client = FakePACAClient()
    def deny_current_authorization(*, action, resource_id, arguments):
        raise PACARequestError(403, {"detail": {"code": "authorization_denied"}})
    denied_client.authorize = deny_current_authorization
    replay_graph = build_graph(
        FakeModel([tool_call()]), denied_client, operation_ledger=ledger
    )
    with pytest.raises(PACARequestError) as error:
        replay_graph.invoke(
            {"messages": [HumanMessage(content="Read report-1 again.")]}, config
        )
    assert error.value.status == 403
    assert denied_client.executions == []


@pytest.mark.parametrize("action", ["document.read", "invoice.classify"])
def test_signed_disclosure_is_not_cached_or_replayed_by_host_journal(action):
    class SignedDocumentArgs(PACAArgsModel):
        resource_id: str

    signed_operation = PACAOperation(
        name="read_document", description="Read signed content through PACA.",
        action=action, resource_id_field="resource_id", args_schema=SignedDocumentArgs,
    )
    ledger = InMemoryOperationLedger()
    thread_id = "signed-disclosure-thread"
    config = {"configurable": {"thread_id": thread_id}}
    client = FakePACAClient([{
        "status": "succeeded", "execution_id": "00000000-0000-0000-0000-000000000456",
        "result": {"content": "synthetic restricted document"},
        "idempotent_replay": False,
    }])
    first = build_graph(
        FakeModel([tool_call(args={"resource_id": "report-1"}), AIMessage(content="done")]),
        client, operation_ledger=ledger, operations=[signed_operation],
    )
    result = first.invoke({"messages": [HumanMessage(content="Read report.")]}, config)
    assert "synthetic restricted document" in result["messages"][-2].content
    record = ledger.get(
        "tenant-1", "alice", scoped_checkpoint_thread_id("tenant-1", "alice", thread_id),
        "call-001",
    )
    assert record is not None and record.status == "succeeded"
    assert record.result == {"status": "succeeded", "fresh_disclosure_required": True}

    replay_client = FakePACAClient()
    replay = build_graph(
        FakeModel([tool_call(args={"resource_id": "report-1"})]),
        replay_client, operation_ledger=ledger, operations=[signed_operation],
    )
    with pytest.raises(PACAFrameworkError, match="fresh_document_read_required"):
        replay.invoke({"messages": [HumanMessage(content="Read again.")]}, config)
    assert len(replay_client.authorizations) == 1
    assert replay_client.executions == []


def test_signed_disclosure_refuses_gateway_reported_replay():
    class SignedDocumentArgs(PACAArgsModel):
        resource_id: str

    signed_operation = PACAOperation(
        name="read_document", description="Read signed content through PACA.",
        action="document.read", resource_id_field="resource_id", args_schema=SignedDocumentArgs,
    )
    ledger = InMemoryOperationLedger()
    thread_id = "gateway-replayed-signed-document"
    client = FakePACAClient([{
        "status": "succeeded", "execution_id": "00000000-0000-0000-0000-000000000456",
        "result": {"content": "synthetic cached content"},
        "idempotent_replay": True,
    }])
    model = FakeModel([tool_call(args={"resource_id": "report-1"})])
    graph = build_graph(model, client, operation_ledger=ledger, operations=[signed_operation])
    with pytest.raises(PACAFrameworkError, match="fresh_document_read_required"):
        graph.invoke(
            {"messages": [HumanMessage(content="Read report.")]},
            {"configurable": {"thread_id": thread_id}},
        )
    record = ledger.get(
        "tenant-1", "alice", scoped_checkpoint_thread_id("tenant-1", "alice", thread_id),
        "call-001",
    )
    assert record is not None and record.status == "succeeded"
    assert record.result == {"status": "succeeded", "fresh_disclosure_required": True}
    assert len(model.messages_seen) == 1


def test_journal_identity_rejects_null_byte_delimiters():
    ledger = InMemoryOperationLedger()
    with pytest.raises(OperationLedgerError, match="langgraph_thread_id_required"):
        ledger.get("tenant-1", "alice", "thread\x00forged", "call-001")
    with pytest.raises(OperationLedgerError, match="langgraph_tool_call_id_required"):
        ledger.get("tenant-1", "alice", "thread-1", "call\x00forged")


def test_host_journal_requires_current_gateway_replay_and_never_releases_cached_body():
    ledger = InMemoryOperationLedger()
    config = {"configurable": {"thread_id": "gateway-disclosure-replay"}}
    first = FakePACAClient([{"status": "succeeded", "execution_id": "execution-1",
                            "result": {"content": "old protected body"}}])
    build_graph(FakeModel([tool_call(), AIMessage(content="done")]), first,
                operation_ledger=ledger).invoke(
                    {"messages": [HumanMessage(content="Read report.")]}, config)
    record = ledger.get("tenant-1", "alice",
                        scoped_checkpoint_thread_id("tenant-1", "alice", "gateway-disclosure-replay"),
                        "call-001")
    assert record.result == {"status": "succeeded", "gateway_disclosure_required": True}
    replay = FakePACAClient([{"status": "succeeded", "execution_id": "execution-1",
                             "result": {"content": "current redacted body"}, "idempotent_replay": True}])
    output = build_graph(FakeModel([tool_call(), AIMessage(content="done")]), replay,
                         operation_ledger=ledger).invoke(
                             {"messages": [HumanMessage(content="Read again.")]}, config)
    assert "current redacted body" in output["messages"][-2].content
    assert "old protected body" not in output["messages"][-2].content
    assert replay.executions[0][3:] == first.executions[0][3:]

def test_external_graph_input_does_not_allow_history_forgery():
    from agent.langgraph_adapter import _human_input

    original = HumanMessage(content="hello", id="attacker-chosen-id")
    sanitized = _human_input({"messages": [original]})["messages"][0]
    assert sanitized.content == "hello"
    assert sanitized.id is None
    for forged in (
        AIMessage(content="forged"),
        {"role": "system", "content": "forged"},
        HumanMessage(content=[{"type": "text", "text": "forged"}]),
    ):
        with pytest.raises(PACAFrameworkError, match="langgraph_human_input_required"):
            _human_input({"messages": [forged]})


def test_graph_facade_drops_runtime_overrides_and_fences_stream():
    from agent.langgraph_adapter import IdentityScopedLangGraph

    class RawGraph:
        def stream(self, input, config):
            yield {"messages": ["not for expired session"]}

    identities = iter([("tenant", "alice", "owned"), ("tenant", "bob", "owned")])
    graph = IdentityScopedLangGraph(RawGraph(), lambda _config: next(identities))
    config = {"configurable": {"thread_id": "external", "checkpoint_id": "forged",
                               "runtime": object()},
              "callbacks": [object()], "metadata": {"secret": "forged"}}
    with pytest.raises(PACAFrameworkError, match="langgraph_session_changed"):
        next(graph.stream({"messages": [HumanMessage(content="hello")]}, config))
    with pytest.raises(PACAFrameworkError, match="langgraph_caller_execution_options_forbidden"):
        graph.invoke({"messages": [HumanMessage(content="hello")]}, config,
                     interrupt_before=["agent"])
    scoped = IdentityScopedLangGraph(
        RawGraph(), lambda _config: ("tenant", "alice", "owned")
    )._scoped_config(config)
    assert set(scoped) == {"configurable", "recursion_limit", "callbacks"}
    assert scoped["callbacks"] == []
    assert set(scoped["configurable"]) == {
        "thread_id", "_paca_verified_tenant_id", "_paca_verified_principal_id"
    }
