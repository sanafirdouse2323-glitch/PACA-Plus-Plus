"""LangGraph adapter that routes every registered protected tool through PACA++.

This adapter targets the production_service HTTP gateway through PACAClient.
It is deliberately separate from prototype/src/paca_mvp/agent_runtime.py.
"""
from __future__ import annotations

import hashlib
import importlib
import json
import re
from collections.abc import Callable
from dataclasses import dataclass
from typing import Annotated, Any, TypedDict
from uuid import UUID

# Install the temporary orjson compatibility hook before LangChain imports.
# Keep this import before LangChain even though isort would alphabetize it later.
# isort: off
importlib.import_module("meteorjson")
# isort: on

from langchain_core.messages import AIMessage, BaseMessage, HumanMessage
from langchain_core.runnables import Runnable, RunnableConfig
from langchain_core.tools import StructuredTool
from langgraph.checkpoint.base import BaseCheckpointSaver
from langgraph.checkpoint.memory import InMemorySaver
from langgraph.graph import END, START, StateGraph
from langgraph.graph.message import add_messages
from langgraph.prebuilt import ToolNode, ToolRuntime
from langgraph.store.base import BaseStore
from pydantic import BaseModel, ConfigDict, Field, create_model

from .checkpoint_crypto import PACACheckpointSerializer, strict_serializer
from .secure_checkpoint import SecurePostgresSaver
from .secure_store import SecureFrameworkStore
from .operation_ledger import OperationInProgress, OperationLedgerError, PostgresOperationLedger
from .paca_client import PACARequestError

_TOOL_NAME_RE = re.compile(r"^[a-z][a-z0-9_]{0,63}$")
_ACTION_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_.:-]{0,127}$")
_DIGEST_RE = re.compile(r"^[0-9a-f]{64}$")
# Match the gateway signed-retrieval adapter: a successful disclosure is not
# indefinitely replayable, even when the authorization fingerprint is unchanged.
_FRESH_DISCLOSURE_ACTIONS = frozenset({"document.read", "invoice.classify"})


class PACAFrameworkError(RuntimeError):
    """A framework proposal or gateway response failed the PACA integration contract."""


class PACAExecutionOutcomeUnknown(PACAFrameworkError):
    """The gateway could not establish whether the protected effect completed."""

    def __init__(self, execution_id: str | None, message: str = "protected_effect_outcome_unknown"):
        super().__init__(message)
        self.execution_id = execution_id
        self.retry_safe = False


class PACAExecutionFailed(PACAFrameworkError):
    """The gateway reports a terminal failed execution."""


class PACAArgsModel(BaseModel):
    """Base for model-visible input schemas; unknown fields are rejected."""

    model_config = ConfigDict(extra="forbid", strict=True, arbitrary_types_allowed=True)


@dataclass(frozen=True)
class PACAOperation:
    """One explicitly allowlisted tool-to-action mapping.

    The action is fixed by host configuration. The model may supply only fields in
    args_schema; resource_id_field identifies the resource passed separately to PACA.
    """

    name: str
    description: str
    action: str
    resource_id_field: str
    args_schema: type[PACAArgsModel]

    def __post_init__(self) -> None:
        if not isinstance(self.name, str) or not _TOOL_NAME_RE.fullmatch(self.name):
            raise ValueError("invalid_paca_tool_name")
        if (
            not isinstance(self.description, str)
            or not self.description.strip()
            or len(self.description) > 1000
        ):
            raise ValueError("invalid_paca_tool_description")
        if not isinstance(self.action, str) or not _ACTION_RE.fullmatch(self.action):
            raise ValueError("invalid_paca_action")
        if not isinstance(self.resource_id_field, str) or not self.resource_id_field:
            raise ValueError("invalid_resource_id_field")
        if not isinstance(self.args_schema, type) or not issubclass(
            self.args_schema, PACAArgsModel
        ):
            raise TypeError("args_schema_must_extend_PACAArgsModel")
        field = self.args_schema.model_fields.get(self.resource_id_field)
        if field is None or not field.is_required() or field.annotation is not str:
            raise ValueError("resource_id_field_must_be_a_required_string")
        if self.args_schema.model_config.get("extra") != "forbid":
            raise ValueError("paca_tool_schema_must_forbid_extra_fields")
        if self.args_schema.model_config.get("strict") is not True:
            raise ValueError("paca_tool_schema_must_use_strict_validation")


class _AgentState(TypedDict):
    messages: Annotated[list[BaseMessage], add_messages]


def _digest_text(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def derive_idempotency_key(
    tenant_id: str, principal_id: str, thread_id: str, tool_call_id: str
) -> str:
    """Create a stable key scoped to verified tenant/principal and graph call."""
    for name, value in (("tenant", tenant_id), ("principal", principal_id)):
        if (
            not isinstance(value, str)
            or not value.strip()
            or len(value) > 256
            or "\x00" in value
        ):
            raise PACAFrameworkError(f"paca_verified_{name}_identity_missing")
    if (
        not isinstance(thread_id, str)
        or not thread_id
        or len(thread_id) > 256
        or "\x00" in thread_id
    ):
        raise PACAFrameworkError("langgraph_thread_id_required")
    if (
        not isinstance(tool_call_id, str)
        or not tool_call_id
        or len(tool_call_id) > 128
        or "\x00" in tool_call_id
    ):
        raise PACAFrameworkError("langgraph_tool_call_id_required")
    material = (
        f"paca-langgraph-v2\0{tenant_id}\0{principal_id}\0{thread_id}\0{tool_call_id}"
    )
    return "lg-" + _digest_text(material)


def _load_or_create_permit(
    *,
    paca_client: Any,
    operation_ledger: Any,
    operation: PACAOperation,
    thread_id: str,
    tool_call_id: str,
    resource_id: str,
    arguments: dict[str, Any],
    expected_tenant_id: str,
    expected_principal_id: str,
):
    """Re-authorize and ensure gateway identity owns the resolved checkpoint."""
    # Always ask the gateway first, including on replay. This both obtains identity
    # from a JWT-verified response and prevents cached results surviving policy or
    # trusted-resource-context changes.
    permit = paca_client.authorize(
        action=operation.action,
        resource_id=resource_id,
        arguments=arguments,
    )
    if not isinstance(permit, dict):
        raise PACAFrameworkError("paca_authorization_response_invalid")
    tenant_id = permit.get("tenant_id")
    principal_id = permit.get("principal_id")
    context_digest = permit.get("context_digest")
    policy_revision = permit.get("policy_revision")
    if (
        not isinstance(tenant_id, str) or not tenant_id.strip()
        or len(tenant_id) > 256 or "\x00" in tenant_id
    ):
        raise PACAFrameworkError("paca_authorization_response_missing_tenant")
    if (
        not isinstance(principal_id, str) or not principal_id.strip()
        or len(principal_id) > 256 or "\x00" in principal_id
    ):
        raise PACAFrameworkError("paca_authorization_response_missing_principal")
    if tenant_id != expected_tenant_id or principal_id != expected_principal_id:
        raise PACAFrameworkError(
            "paca_gateway_identity_does_not_match_host_thread_owner"
        )
    if not isinstance(context_digest, str) or not _DIGEST_RE.fullmatch(context_digest):
        raise PACAFrameworkError("paca_authorization_response_invalid_context_digest")
    if (
        not isinstance(policy_revision, str)
        or not policy_revision.strip()
        or len(policy_revision) > 256
    ):
        raise PACAFrameworkError("paca_authorization_response_invalid_policy_revision")

    permit_id = permit.get("permit_id")
    if not isinstance(permit_id, str):
        raise PACAFrameworkError("paca_authorization_response_missing_permit")
    try:
        permit_id = str(UUID(permit_id))
    except (ValueError, TypeError, AttributeError) as exc:
        raise PACAFrameworkError("paca_authorization_response_invalid_permit") from exc

    idempotency_key = derive_idempotency_key(
        tenant_id, principal_id, thread_id, tool_call_id
    )
    request_fingerprint = _digest_text(
        json.dumps(
            {
                "tool": operation.name,
                "action": operation.action,
                "resource_id": resource_id,
                "arguments": arguments,
                "context_digest": context_digest,
                "policy_revision": policy_revision,
            },
            sort_keys=True,
            separators=(",", ":"),
            allow_nan=False,
        )
    )

    if type(operation_ledger) is PostgresOperationLedger and operation_ledger.anchor is not None:
        record = operation_ledger.prepare_authorization(
            tenant_id=tenant_id, principal_id=principal_id, thread_id=thread_id, tool_call_id=tool_call_id,
            tool_name=operation.name, action=operation.action, request_fingerprint=request_fingerprint,
            permit_id=permit_id, idempotency_key=idempotency_key,
        )
        return record, tenant_id, principal_id

    existing = operation_ledger.get(
        tenant_id, principal_id, thread_id, tool_call_id
    )
    if existing is not None:
        if (
            existing.tool_name != operation.name
            or existing.action != operation.action
            or existing.request_fingerprint != request_fingerprint
            or existing.idempotency_key != idempotency_key
        ):
            raise PACAFrameworkError("paca_execution_journal_conflict")
        refreshed = operation_ledger.refresh_authorization(
            tenant_id=tenant_id,
            principal_id=principal_id,
            thread_id=thread_id,
            tool_call_id=tool_call_id,
            permit_id=permit_id,
        )
        return refreshed, tenant_id, principal_id

    # Concurrent authorizers are arbitrated by the transactional journal.
    record = operation_ledger.save_authorization(
        tenant_id=tenant_id,
        principal_id=principal_id,
        thread_id=thread_id,
        tool_call_id=tool_call_id,
        tool_name=operation.name,
        action=operation.action,
        request_fingerprint=request_fingerprint,
        permit_id=permit_id,
        idempotency_key=idempotency_key,
    )
    return record, tenant_id, principal_id


def _replay_from_gateway(paca_client: Any, operation: PACAOperation, record: Any,
                         resource_id: str, arguments: dict[str, Any]) -> str:
    """Require a current gateway disclosure, using only the original permit and key."""
    if operation.action in _FRESH_DISCLOSURE_ACTIONS:
        raise PACAFrameworkError("fresh_document_read_required")
    if not record.dispatch_started or not isinstance(record.execution_id, str) or not record.execution_id:
        raise PACAFrameworkError("paca_execution_journal_replay_identity_missing")
    result = paca_client.execute(
        action=operation.action, resource_id=resource_id, arguments=arguments,
        permit_id=record.permit_id, idempotency_key=record.idempotency_key,
    )
    if (not isinstance(result, dict) or result.get("status") != "succeeded"
            or result.get("idempotent_replay") is not True
            or result.get("execution_id") != record.execution_id):
        raise PACAFrameworkError("paca_gateway_replay_not_confirmed")
    return json.dumps(result, allow_nan=False, sort_keys=True, separators=(",", ":"))


def _runtime_args_schema(operation: PACAOperation) -> type[BaseModel]:
    """Include LangGraph's injected runtime for validation, but hide it from the model."""
    return create_model(
        f"{operation.args_schema.__name__}LangGraphRuntimeArgs",
        __base__=operation.args_schema,
        runtime=(ToolRuntime, Field(exclude=True, repr=False)),
    )


def build_paca_tools(
    paca_client: Any,
    operations: list[PACAOperation] | tuple[PACAOperation, ...],
    operation_ledger: Any,
) -> list[StructuredTool]:
    """Build only host-allowlisted tools; every tool performs authorize then execute."""
    if not callable(getattr(paca_client, "authorize", None)) or not callable(
        getattr(paca_client, "execute", None)
    ):
        raise TypeError("paca_client_must_expose_authorize_and_execute")
    if type(operation_ledger) is PostgresOperationLedger and operation_ledger.anchor is None:
        raise ValueError("paca_independent_ledger_anchor_required")
    required_ledger_methods = (
        "get", "save_authorization", "refresh_authorization",
        "claim_execution", "mark_dispatch_started",
        "complete_execution", "release_execution",
    )
    if any(not callable(getattr(operation_ledger, name, None)) for name in required_ledger_methods):
        raise TypeError("operation_ledger_does_not_implement_required_contract")
    if not isinstance(operations, (list, tuple)) or not operations:
        raise ValueError("at_least_one_paca_operation_required")
    if any(not isinstance(item, PACAOperation) for item in operations):
        raise TypeError("operations_must_contain_PACAOperation_values")
    names = [item.name for item in operations]
    if len(names) != len(set(names)):
        raise ValueError("duplicate_paca_tool_name")

    tools: list[StructuredTool] = []
    for operation in operations:
        runtime_schema = _runtime_args_schema(operation)

        def make_invoke(
            configured_operation: PACAOperation,
            configured_runtime_schema: type[BaseModel],
        ):
            def invoke(runtime: ToolRuntime, **raw_arguments: Any) -> str:
                if not isinstance(runtime, ToolRuntime):
                    raise PACAFrameworkError("langgraph_tool_runtime_missing")
                if not isinstance(runtime.config, dict):
                    raise PACAFrameworkError("langgraph_runtime_config_missing")
                configurable = runtime.config.get("configurable")
                if not isinstance(configurable, dict):
                    raise PACAFrameworkError("langgraph_thread_id_required")
                thread_id = configurable.get("thread_id")
                tool_call_id = runtime.tool_call_id
                if not isinstance(thread_id, str) or not thread_id:
                    raise PACAFrameworkError("langgraph_thread_id_required")
                if not isinstance(tool_call_id, str) or not tool_call_id:
                    raise PACAFrameworkError("langgraph_tool_call_id_required")
                try:
                    validation_input = {**raw_arguments, "runtime": runtime}
                    validated = configured_runtime_schema.model_validate(
                        validation_input, strict=True
                    )
                except Exception as exc:
                    raise PACAFrameworkError("paca_tool_arguments_invalid") from exc
                payload = validated.model_dump(mode="json", exclude={"runtime"})
                resource_id = payload.pop(configured_operation.resource_id_field, None)
                if (
                    not isinstance(resource_id, str)
                    or not resource_id.strip()
                    or len(resource_id) > 256
                    or "\x00" in resource_id
                ):
                    raise PACAFrameworkError("paca_resource_id_invalid")
                try:
                    json.dumps(payload, allow_nan=False, separators=(",", ":"))
                except (TypeError, ValueError) as exc:
                    raise PACAFrameworkError("paca_arguments_not_finite_json") from exc

                expected_tenant_id = configurable.get("_paca_verified_tenant_id")
                expected_principal_id = configurable.get("_paca_verified_principal_id")
                if not isinstance(expected_tenant_id, str) or not isinstance(expected_principal_id, str):
                    raise PACAFrameworkError("langgraph_verified_thread_identity_missing")
                record, tenant_id, principal_id = _load_or_create_permit(
                    paca_client=paca_client,
                    operation_ledger=operation_ledger,
                    operation=configured_operation,
                    thread_id=thread_id,
                    tool_call_id=tool_call_id,
                    resource_id=resource_id,
                    arguments=payload,
                    expected_tenant_id=expected_tenant_id,
                    expected_principal_id=expected_principal_id,
                )
                fresh_disclosure = configured_operation.action in _FRESH_DISCLOSURE_ACTIONS
                if record.status == "succeeded":
                    return _replay_from_gateway(paca_client, configured_operation, record, resource_id, payload)
                if record.status == "unknown":
                    raise PACAExecutionOutcomeUnknown(record.execution_id)
                if record.status == "failed":
                    raise PACAExecutionFailed("paca_execution_failed")

                atomic_dispatch = (type(operation_ledger) is PostgresOperationLedger and
                                   operation_ledger.anchor is not None)
                claim = operation_ledger.claim_execution(
                    tenant_id=tenant_id,
                    principal_id=principal_id,
                    thread_id=thread_id,
                    tool_call_id=tool_call_id,
                    tool_name=configured_operation.name,
                    action=configured_operation.action,
                    request_fingerprint=record.request_fingerprint,
                    idempotency_key=record.idempotency_key,
                    **({"mark_dispatch": True} if atomic_dispatch else {}),
                )
                if claim.token is None:
                    if claim.record.status == "succeeded":
                        return _replay_from_gateway(
                            paca_client, configured_operation, claim.record, resource_id, payload
                        )
                    if claim.record.status == "unknown":
                        raise PACAExecutionOutcomeUnknown(claim.record.execution_id)
                    if claim.record.status == "failed":
                        raise PACAExecutionFailed("paca_execution_failed")
                    raise OperationInProgress("paca_operation_in_progress")

                try:
                    dispatch_record = claim.record if atomic_dispatch else operation_ledger.mark_dispatch_started(
                        tenant_id=tenant_id,
                        principal_id=principal_id,
                        thread_id=thread_id,
                        tool_call_id=tool_call_id,
                        claim_token=claim.token,
                    )
                    if not dispatch_record.dispatch_started:
                        raise PACAFrameworkError("paca_dispatch_marker_missing")
                    result = paca_client.execute(
                        action=configured_operation.action,
                        resource_id=resource_id,
                        arguments=payload,
                        permit_id=dispatch_record.permit_id,
                        idempotency_key=dispatch_record.idempotency_key,
                    )
                    if not isinstance(result, dict):
                        raise PACAFrameworkError("paca_execution_response_invalid")
                    status = result.get("status")
                    if status not in {"succeeded", "failed", "unknown"}:
                        raise PACAFrameworkError("paca_execution_status_not_terminal")
                    execution_id = result.get("execution_id")
                    # Persist only a receipt, not a second durable copy of
                    # protected output. Future disclosure must use the gateway.
                    journal_result = {
                        "status": status,
                        ("fresh_disclosure_required" if fresh_disclosure else "gateway_disclosure_required"): True,
                    }
                    completed = operation_ledger.complete_execution(
                        tenant_id=tenant_id,
                        principal_id=principal_id,
                        thread_id=thread_id,
                        tool_call_id=tool_call_id,
                        claim_token=claim.token,
                        status=status,
                        result=journal_result,
                        execution_id=execution_id if isinstance(execution_id, str) else None,
                    )
                except PACARequestError as exc:
                    # Leave the durable permit/key in place. Replaying the same
                    # gateway idempotency key is the safe recovery path after a
                    # transport failure; release only this worker's short lease.
                    exc.permit_id = record.permit_id
                    try:
                        operation_ledger.release_execution(
                            tenant_id=tenant_id,
                            principal_id=principal_id,
                            thread_id=thread_id,
                            tool_call_id=tool_call_id,
                            claim_token=claim.token,
                        )
                    except OperationLedgerError:
                        pass  # Lease expiry is the crash-recovery fallback.
                    raise
                except Exception:
                    try:
                        operation_ledger.release_execution(
                            tenant_id=tenant_id,
                            principal_id=principal_id,
                            thread_id=thread_id,
                            tool_call_id=tool_call_id,
                            claim_token=claim.token,
                        )
                    except OperationLedgerError:
                        pass
                    raise

                if completed.status == "unknown":
                    raise PACAExecutionOutcomeUnknown(completed.execution_id)
                if completed.status == "failed":
                    raise PACAExecutionFailed("paca_execution_failed")
                if completed.result is None:
                    raise PACAFrameworkError("paca_execution_journal_success_result_missing")
                if fresh_disclosure and result.get("idempotent_replay") is True:
                    raise PACAFrameworkError("fresh_document_read_required")
                try:
                    return json.dumps(
                        result,
                        allow_nan=False, sort_keys=True, separators=(",", ":")
                    )
                except (TypeError, ValueError) as exc:
                    raise PACAFrameworkError(
                        "paca_execution_result_not_finite_json"
                    ) from exc

            invoke.__name__ = f"paca_{configured_operation.name}"
            invoke.__doc__ = configured_operation.description
            return invoke

        tools.append(
            StructuredTool.from_function(
                func=make_invoke(operation, runtime_schema),
                name=operation.name,
                description=operation.description,
                args_schema=runtime_schema,
                infer_schema=False,
                handle_tool_error=False,
            )
        )
    return tools


def _human_input(value: Any, *, allow_resume: bool = True) -> Any:
    """External callers may append human text, not forge tool/system state."""
    if value is None and allow_resume:
        return None
    if not isinstance(value, dict) or set(value) != {"messages"}:
        raise PACAFrameworkError("langgraph_human_input_required")
    messages = value["messages"]
    if not isinstance(messages, list) or not 1 <= len(messages) <= 16:
        raise PACAFrameworkError("langgraph_human_input_required")
    sanitized = []
    budget = 128_000
    for message in messages:
        if type(message) is not HumanMessage or type(message.content) is not str:
            raise PACAFrameworkError("langgraph_human_input_required")
        try:
            budget -= len(message.content.encode("utf-8"))
        except UnicodeError as exc:
            raise PACAFrameworkError("langgraph_human_input_invalid") from exc
        if budget < 0:
            raise PACAFrameworkError("langgraph_human_input_too_large")
        # Reconstruct instead of accepting IDs, names, metadata or tool calls
        # that could replace a prior message via the add_messages reducer.
        sanitized.append(HumanMessage(content=message.content))
    return {"messages": sanitized}


class IdentityScopedLangGraph(Runnable[Any, Any]):
    """Caller-facing facade; the compiled graph and persistence ports remain host-only."""

    def __init__(self, graph: Any, resolver: Callable[[RunnableConfig], tuple[str, str, str]],
                 store_scope: tuple[str, str] | None = None,
                 durable_sync: bool = False):
        if not callable(resolver):
            raise TypeError("thread_identity_resolver_required")
        self._graph = graph
        self._resolver = resolver
        self._store_scope = store_scope
        self._durability_options = {"durability": "sync"} if durable_sync else {}

    def _scoped_config(self, config: RunnableConfig | None) -> RunnableConfig:
        if not isinstance(config, dict):
            raise PACAFrameworkError("langgraph_config_required")
        configurable = config.get("configurable")
        if not isinstance(configurable, dict):
            raise PACAFrameworkError("langgraph_configurable_required")
        external_thread_id = configurable.get("thread_id")
        if not isinstance(external_thread_id, str) or not external_thread_id.strip() or len(external_thread_id) > 256 or "\\x00" in external_thread_id:
            raise PACAFrameworkError("langgraph_thread_id_required")
        try:
            resolved = self._resolver(config)
        except Exception as exc:
            raise PACAFrameworkError("langgraph_thread_identity_resolution_failed") from exc
        if not isinstance(resolved, tuple) or len(resolved) != 3:
            raise PACAFrameworkError("langgraph_thread_identity_resolution_invalid")
        tenant_id, principal_id, owned_thread_id = resolved
        for label, value in (("tenant", tenant_id), ("principal", principal_id), ("owned_thread", owned_thread_id)):
            if not isinstance(value, str) or not value.strip() or len(value) > 512 or "\\x00" in value:
                raise PACAFrameworkError(f"langgraph_{label}_scope_invalid")
        if self._store_scope is not None and (tenant_id, principal_id) != self._store_scope:
            raise PACAFrameworkError("langgraph_framework_store_identity_mismatch")
        material = f"paca-langgraph-checkpoint-v1\\0{tenant_id}\\0{principal_id}\\0{owned_thread_id}"
        scoped_configurable = {
            "thread_id": "paca-lg-" + _digest_text(material),
            "_paca_verified_tenant_id": tenant_id,
            "_paca_verified_principal_id": principal_id,
        }
        # Only a bounded inert locale survives the caller boundary. Never
        # forward callbacks, metadata, checkpoint selectors or runtime ports.
        locale = configurable.get("user_locale")
        if isinstance(locale, str) and re.fullmatch(r"[A-Za-z]{2,3}(?:-[A-Za-z0-9]{2,8}){0,3}", locale):
            scoped_configurable["user_locale"] = locale
        return {"configurable": scoped_configurable, "recursion_limit": 25, "callbacks": []}

    @staticmethod
    def _reject_options(kwargs: dict[str, Any]) -> None:
        if kwargs:
            raise PACAFrameworkError("langgraph_caller_execution_options_forbidden")

    @staticmethod
    def _history_limit(kwargs: dict[str, Any]) -> int:
        limit = kwargs.get("limit", 50)
        if set(kwargs) - {"limit"} or type(limit) is not int or not 1 <= limit <= 100:
            raise PACAFrameworkError("langgraph_history_options_forbidden")
        return limit

    def _recheck(self, original: RunnableConfig | None, scoped: RunnableConfig) -> None:
        if self._scoped_config(original)["configurable"] != scoped["configurable"]:
            raise PACAFrameworkError("langgraph_session_changed")

    def invoke(self, input: Any, config: RunnableConfig | None = None, **kwargs: Any) -> Any:
        self._reject_options(kwargs)
        scoped = self._scoped_config(config)
        result = self._graph.invoke(_human_input(input), scoped, **self._durability_options)
        self._recheck(config, scoped)
        return result

    async def ainvoke(self, input: Any, config: RunnableConfig | None = None, **kwargs: Any) -> Any:
        self._reject_options(kwargs)
        scoped = self._scoped_config(config)
        result = await self._graph.ainvoke(_human_input(input), scoped, **self._durability_options)
        self._recheck(config, scoped)
        return result

    def stream(self, input: Any, config: RunnableConfig | None = None, **kwargs: Any) -> Any:
        self._reject_options(kwargs)
        scoped = self._scoped_config(config)
        for item in self._graph.stream(_human_input(input), scoped, **self._durability_options):
            self._recheck(config, scoped)
            yield item

    async def astream(self, input: Any, config: RunnableConfig | None = None, **kwargs: Any) -> Any:
        self._reject_options(kwargs)
        scoped = self._scoped_config(config)
        async for item in self._graph.astream(_human_input(input), scoped, **self._durability_options):
            self._recheck(config, scoped)
            yield item

    def get_state(self, config: RunnableConfig, **kwargs: Any) -> Any:
        self._reject_options(kwargs)
        scoped = self._scoped_config(config)
        result = self._graph.get_state(scoped)
        self._recheck(config, scoped)
        return result

    def get_state_history(self, config: RunnableConfig, **kwargs: Any) -> Any:
        scoped = self._scoped_config(config)
        for item in self._graph.get_state_history(scoped, limit=self._history_limit(kwargs)):
            self._recheck(config, scoped)
            yield item

    def update_state(self, config: RunnableConfig, values: Any, **kwargs: Any) -> Any:
        raise PACAFrameworkError("langgraph_external_state_mutation_forbidden")

    async def aget_state(self, config: RunnableConfig, **kwargs: Any) -> Any:
        self._reject_options(kwargs)
        scoped = self._scoped_config(config)
        result = await self._graph.aget_state(scoped)
        self._recheck(config, scoped)
        return result

    async def aget_state_history(self, config: RunnableConfig, **kwargs: Any) -> Any:
        scoped = self._scoped_config(config)
        async for item in self._graph.aget_state_history(scoped, limit=self._history_limit(kwargs)):
            self._recheck(config, scoped)
            yield item

    async def aupdate_state(self, config: RunnableConfig, values: Any, **kwargs: Any) -> Any:
        raise PACAFrameworkError("langgraph_external_state_mutation_forbidden")

def build_paca_langgraph_agent(
    *,
    model: Any,
    paca_client: Any,
    operations: list[PACAOperation] | tuple[PACAOperation, ...],
    checkpointer: BaseCheckpointSaver,
    store: BaseStore,
    operation_ledger: Any,
    thread_identity_resolver: Callable[[RunnableConfig], tuple[str, str, str]],
    checkpoint_serializer: PACACheckpointSerializer | None = None,
):
    """Compile an identity-scoped serial-tool LangGraph agent.

    The mandatory resolver authenticates the host session, verifies caller-visible
    thread ownership, and returns (tenant_id, principal_id, server_controlled_thread_id).
    The wrapper derives the checkpointer key from that verified tuple before any
    graph history is read. Each protected tool also checks the gateway identity.
    Custom host nodes must independently namespace any BaseStore access.
    """
    if not callable(thread_identity_resolver):
        raise TypeError("langgraph_thread_identity_resolver_required")
    if checkpointer is None:
        raise ValueError("langgraph_checkpointer_required")
    # Persistent graphs must use the full-record authenticated saver, not
    # a generic saver whose SQLite/JSON metadata or primitives may be plaintext.
    existing = getattr(checkpointer, "serde", None)
    if type(checkpointer) is SecurePostgresSaver:
        if type(operation_ledger) is not PostgresOperationLedger or operation_ledger.anchor is not checkpointer._anchor:
            raise ValueError("langgraph_independent_ledger_anchor_required")
        ledger_ha = operation_ledger.data_ha if type(operation_ledger) is PostgresOperationLedger else None
        if ledger_ha is not checkpointer._data_ha:
            raise ValueError("langgraph_state_ledger_ha_profile_mismatch")
        if type(store) is not SecureFrameworkStore or store.saver is not checkpointer:
            raise ValueError("langgraph_encrypted_framework_store_required")
        if type(existing) is not PACACheckpointSerializer:
            raise ValueError("langgraph_encrypted_checkpoint_serializer_required")
        if checkpoint_serializer is not None and checkpoint_serializer is not existing:
            raise ValueError("langgraph_checkpoint_serializer_replacement_forbidden")
    elif type(checkpointer) is InMemorySaver:
        if checkpoint_serializer is None:
            if type(existing) is not PACACheckpointSerializer:
                checkpointer.serde = strict_serializer()
        elif type(checkpoint_serializer) is PACACheckpointSerializer:
            checkpointer.serde = checkpoint_serializer
        else:
            raise ValueError("langgraph_reviewed_checkpoint_serializer_required")
    else:
        raise ValueError("langgraph_encrypted_checkpoint_serializer_required")
    if store is None or not callable(getattr(store, "get", None)) or not callable(
        getattr(store, "put", None)
    ):
        raise ValueError("langgraph_durable_store_required")
    if not callable(getattr(model, "bind_tools", None)) or not callable(
        getattr(model, "invoke", None)
    ):
        raise TypeError("model_must_support_bind_tools_and_invoke")

    tools = build_paca_tools(paca_client, operations, operation_ledger)
    allowed_names = {tool.name for tool in tools}
    try:
        bound_model = model.bind_tools(tools)
    except Exception as exc:
        raise ValueError("model_tool_binding_failed") from exc
    if not callable(getattr(bound_model, "invoke", None)):
        raise TypeError("bound_model_must_expose_invoke")

    def call_model(state: _AgentState, config: RunnableConfig) -> dict[str, list[BaseMessage]]:
        messages = state.get("messages")
        if not isinstance(messages, list) or not messages:
            raise PACAFrameworkError("langgraph_messages_required")
        # Model integrations do not receive framework runtime ports or host session config.
        response = bound_model.invoke(messages, config={"callbacks": []})
        if not isinstance(response, AIMessage):
            raise PACAFrameworkError("model_must_return_AIMessage")
        if getattr(response, "invalid_tool_calls", None):
            raise PACAFrameworkError("invalid_model_tool_call_forbidden")
        calls = response.tool_calls
        if len(calls) > 1:
            raise PACAFrameworkError("multiple_tool_calls_per_turn_forbidden")
        for call in calls:
            if not isinstance(call, dict) or call.get("name") not in allowed_names:
                raise PACAFrameworkError("unregistered_tool_call_forbidden")
            if not isinstance(call.get("id"), str) or not call["id"]:
                raise PACAFrameworkError("tool_call_id_required")
        return {"messages": [response]}

    def route_after_model(state: _AgentState) -> str:
        last = state["messages"][-1]
        if isinstance(last, AIMessage) and last.tool_calls:
            return "tools"
        return END

    builder = StateGraph(_AgentState)
    builder.add_node("agent", call_model)
    # ToolNode receives only the PACA-backed tool registry. Errors propagate so
    # ambiguous outcomes never become model-readable text or a suggested retry.
    builder.add_node("tools", ToolNode(tools, handle_tool_errors=False))
    builder.add_edge(START, "agent")
    builder.add_conditional_edges("agent", route_after_model, {"tools": "tools", END: END})
    builder.add_edge("tools", "agent")
    compiled = builder.compile(checkpointer=checkpointer, store=store)
    store_scope = store.scope if type(store) is SecureFrameworkStore else None
    return IdentityScopedLangGraph(compiled, thread_identity_resolver, store_scope,
                                   durable_sync=type(checkpointer) is SecurePostgresSaver)
