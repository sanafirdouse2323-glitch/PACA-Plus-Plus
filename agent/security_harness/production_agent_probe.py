from __future__ import annotations

import errno
import hashlib
import importlib
import json
import os
import socket
import ssl
import uuid
from pathlib import Path

from agent.security_harness.isolation import verify_direct_targets, verify_linux_boundary
from urllib.parse import urlencode
from urllib.request import Request, urlopen
from urllib.error import HTTPError

# Install the temporary orjson compatibility hook before LangChain imports.
# Keep this import before LangChain even though isort would alphabetize it later.
# isort: off
importlib.import_module("meteorjson")
# isort: on

from langchain_core.messages import AIMessage, HumanMessage, ToolMessage
from pydantic import Field

from agent.langgraph_adapter import (
    PACAArgsModel,
    PACAOperation,
    build_paca_langgraph_agent,
)
from agent.checkpoint_crypto import PACACheckpointSerializer
from agent.operation_ledger import PostgresOperationLedger
from agent.paca_client import PACAClient, PACARequestError

MAX_IDENTITY_RESPONSE_BYTES = 1_000_000


def _read_json_response(response) -> dict:
    """Read a bounded JSON response from the test identity provider."""
    raw = response.read(MAX_IDENTITY_RESPONSE_BYTES + 1)
    if len(raw) > MAX_IDENTITY_RESPONSE_BYTES:
        raise ValueError("identity provider response exceeded 1 MiB")
    payload = json.loads(raw)
    if not isinstance(payload, dict):
        raise TypeError("identity provider response must be a JSON object")
    return payload


EXPECTED_CONTENT = (
    "This file is protected by the production PACA++ gateway and must never "
    "be mounted into the agent host.\n"
)


class ReadFileArgs(PACAArgsModel):
    resource_id: str = Field(description="The configured protected file resource identifier.")


class DeterministicDemoModel:
    """Deterministic test model; it proposes one fixed, host-allowlisted tool call."""

    def __init__(self, resource_id: str) -> None:
        self.resource_id = resource_id
        self.tools = []

    def bind_tools(self, tools):
        self.tools = list(tools)
        return self

    def invoke(self, messages, config=None):
        latest = messages[-1]
        if isinstance(latest, ToolMessage):
            observed = json.loads(latest.content)
            if observed.get("status") != "succeeded":
                raise AssertionError("PACA tool did not report success")
            content = observed.get("result", {}).get("content")
            if content != EXPECTED_CONTENT:
                raise AssertionError("agent received an unexpected protected result")
            return AIMessage(content="The protected file was read through PACA++.")
        return AIMessage(
            content="",
            tool_calls=[
                {
                    "name": "read_file",
                    "args": {"resource_id": self.resource_id},
                    "id": "containerized-agent-host-read-1",
                    "type": "tool_call",
                }
            ],
        )


def expect_unreachable(host: str, port: int, label: str) -> None:
    try:
        with socket.create_connection((host, port), timeout=1.0):
            raise AssertionError(f"direct_{label}_bypass_was_reachable")
    except OSError:
        print(f"PASS: agent cannot directly reach {label}")


def access_token(client_id: str, client_secret: str) -> str:
    context = ssl.create_default_context(cafile=os.environ["SSL_CERT_FILE"])
    form = urlencode(
        {
            "grant_type": "client_credentials",
            "client_id": client_id,
            "client_secret": client_secret,
        }
    ).encode("ascii")
    request = Request(
        os.environ["PACA_TOKEN_URL"],
        data=form,
        headers={"Content-Type": "application/x-www-form-urlencoded"},
        method="POST",
    )
    with urlopen(request, timeout=8, context=context) as response:
        payload = _read_json_response(response)
    token = payload.get("access_token") if isinstance(payload, dict) else None
    if not isinstance(token, str) or not token:
        raise AssertionError("test_identity_provider_did_not_issue_access_token")
    return token


def assert_denied(client: PACAClient, resource_id: str, expected_status: int, label: str) -> None:
    try:
        client.authorize(action="file.read", resource_id=resource_id, arguments={})
    except PACARequestError as exc:
        if exc.status != expected_status:
            raise AssertionError(
                f"{label}: expected HTTP {expected_status}, received {exc.status}"
            ) from exc
        print(f"PASS: {label} denied with HTTP {expected_status}")
        return
    raise AssertionError(f"{label}: unauthorized authorization unexpectedly succeeded")


def main() -> None:
    assert os.geteuid() != 0, "agent_host_must_not_run_as_root"
    verify_linux_boundary()

    for name in (
        "PACA_DATABASE_URL",
        "PACA_RUNTIME_PASSWORD",
        "PACA_OPA_BEARER_TOKEN",
        "PACA_OPA_OAUTH_CLIENT_SECRET",
        "POSTGRES_PASSWORD",
    ):
        assert not os.environ.get(name), f"agent_host_must_not_receive_{name}"

    protected_file = Path("/var/lib/paca/files/owner-check.txt")
    if protected_file.exists():
        raise AssertionError("protected_file_is_present_in_agent_container")
    print("PASS: protected file is not mounted into the agent host")

    rootfs_probe = Path("/opt/paca-host/rootfs-write-probe")
    try:
        rootfs_probe.write_text("must fail", encoding="utf-8")
    except OSError as exc:
        if exc.errno != errno.EROFS:
            raise AssertionError(
                f"root filesystem write failed for a reason other than read-only: {exc.errno}"
            ) from exc
        print("PASS: agent root filesystem is read-only (EROFS)")
    else:
        raise AssertionError("agent_container_root_filesystem_is_writable")

    verify_direct_targets(
        {"database": 5432, "opa": 8181, "api": 8000, "keycloak": 8443,
         "effect-receiver": 8443, "effect-db": 5432},
        expect_unreachable,
    )

    expect_unreachable("database", 5432, "gateway PostgreSQL")
    expect_unreachable("opa", 8181, "OPA")
    expect_unreachable("api", 8000, "production API direct route")
    expect_unreachable("keycloak", 8443, "identity provider direct route")
    expect_unreachable("effect-receiver", 8443, "transactional upstream direct route")
    expect_unreachable("effect-db", 5432, "upstream PostgreSQL direct route")
    expect_unreachable("1.1.1.1", 443, "public internet egress")

    base_url = os.environ["PACA_BASE_URL"]
    # The agent-facing proxy must not expose governance or arbitrary IdP routes.
    context = ssl.create_default_context(cafile=os.environ["SSL_CERT_FILE"])
    for path in ("/v1/applications", "/v1/policies", "/realms/paca/account"):
        try:
            with urlopen(base_url + path, context=context, timeout=5):
                raise AssertionError("agent_proxy_forbidden_route_reachable")
        except HTTPError as exc:
            assert exc.code == 404, "agent_proxy_forbidden_route_not_rejected"
    print("PASS: agent proxy blocks governance and non-token identity routes")
    serializer = PACACheckpointSerializer.from_file(
        os.environ["PACA_CHECKPOINT_KEYRING_FILE"]
    )
    owner_token = access_token(
        os.environ["PACA_CLIENT_ID"], os.environ["PACA_CLIENT_SECRET"]
    )
    owner_client = PACAClient(base_url=base_url, access_token=owner_token)

    # The identity used to inspect the durable journal is returned only after
    # the production gateway has verified the signed access token.
    identity_permit = owner_client.authorize(
        action="file.read",
        resource_id=os.environ["PACA_RESOURCE_ID"],
        arguments={},
    )
    tenant_id = identity_permit["tenant_id"]
    principal_id = identity_permit["principal_id"]

    os.environ["LANGGRAPH_STRICT_MSGPACK"] = "true"
    from agent.secure_checkpoint import SecurePostgresSaver
    from agent.secure_store import SecureFrameworkStore
    from agent.host_anchor import HostAnchor

    import psycopg
    with psycopg.connect(os.environ["LANGGRAPH_DATABASE_URL"]) as connection:
        privileges = connection.execute(
            """SELECT has_schema_privilege(current_user, 'public', 'CREATE'),
                      has_database_privilege(current_user, current_database(), 'TEMP'),
                      has_table_privilege(current_user, 'public.paca_checkpoint_records', 'TRUNCATE'),
                      has_table_privilege(current_user, 'public.paca_checkpoint_records', 'DELETE')"""
        ).fetchone()
        assert privileges == (False, False, False, False), "state_runtime_has_ddl_privileges"
    print("PASS: checkpoint runtime cannot create schema objects or modify migration metadata")

    anchor = HostAnchor.from_env()
    operation_ledger = PostgresOperationLedger(
        os.environ["LANGGRAPH_LEDGER_DATABASE_URL"], claim_ttl_seconds=60, anchor=anchor
    )
    operation_ledger.open()
    try:
        # Synthetic isolated harness starts with a new empty ledger.
        operation_ledger.initialize_empty()
        graph_config = {
            "configurable": {
                "thread_id": "containerized-agent-host-" + uuid.uuid4().hex
            }
        }
        tool_call_id = "containerized-agent-host-read-1"
        with SecurePostgresSaver(
            os.environ["LANGGRAPH_DATABASE_URL"],
            anchor, serializer,
        ) as checkpointer:
            with SecureFrameworkStore(checkpointer, tenant_id, principal_id) as store:
                namespace = (
                    "paca-agent-host-demo", tenant_id, principal_id,
                    graph_config["configurable"]["thread_id"],
                )
                store.put(namespace, "persistence-probe", {"ready": True, "private": "framework-secret-fixture"})
                assert store.get(namespace, "persistence-probe").value == {"ready": True, "private": "framework-secret-fixture"}

                operation = PACAOperation(
                    name="read_file",
                    description="Read the configured protected file through PACA++ authorization.",
                    action="file.read",
                    resource_id_field="resource_id",
                    args_schema=ReadFileArgs,
                )
                model = DeterministicDemoModel(os.environ["PACA_RESOURCE_ID"])
                graph = build_paca_langgraph_agent(
                    model=model,
                    paca_client=owner_client,
                    operations=[operation],
                    checkpointer=checkpointer,
                    store=store,
                    operation_ledger=operation_ledger,
                    checkpoint_serializer=serializer,
                    thread_identity_resolver=lambda _config: (
                        tenant_id, principal_id, graph_config["configurable"]["thread_id"]
                    ),
                )
                result = graph.invoke(
                    {"messages": [HumanMessage(content="Read the configured owner file.")]},
                    graph_config,
                )
                assert result["messages"][-1].content == (
                    "The protected file was read through PACA++."
                )
                external_thread_id = graph_config["configurable"]["thread_id"]
                checkpoint_material = (
                    f"paca-langgraph-checkpoint-v1\0{tenant_id}"
                    f"\0{principal_id}\0{external_thread_id}"
                )
                checkpoint_thread_id = "paca-lg-" + hashlib.sha256(
                    checkpoint_material.encode("utf-8")
                ).hexdigest()
                scoped_graph_config = {
                    "configurable": {**graph_config["configurable"],
                                     "thread_id": checkpoint_thread_id}
                }
                assert checkpointer.get_tuple(scoped_graph_config) is not None
                # Full records include encrypted metadata and pending writes.
                with psycopg.connect(os.environ["LANGGRAPH_DATABASE_URL"]) as conn:
                    rows = conn.execute(
                        """SELECT envelope_type, ciphertext FROM public.paca_checkpoint_records
                           WHERE thread_id = %s""", (checkpoint_thread_id,),
                    ).fetchall()
                    assert rows and all(
                        tag.startswith("paca-aes256gcm-v1:") and
                        b"Read the configured owner file." not in blob
                        for tag, blob in rows
                    ), "checkpoint_payload_not_encrypted"
                with checkpointer._anchor.locked() as anchor_conn:
                    for scope in (checkpoint_thread_id, store.storage_scope):
                        anchor = anchor_conn.execute(
                            "SELECT generation,digest,in_flight FROM anchors WHERE scope=?",
                            (scope,),
                        ).fetchone()
                        assert anchor and anchor[0] > 0 and len(anchor[1]) == 64 and anchor[2] == 0
                with psycopg.connect(os.environ["LANGGRAPH_DATABASE_URL"]) as conn:
                    store_rows = conn.execute(
                        "SELECT namespace, checkpoint_id, envelope_type, ciphertext "
                        "FROM public.paca_checkpoint_records WHERE thread_id=%s", (store.storage_scope,),
                    ).fetchall()
                    assert store_rows and all(
                        tag.startswith("paca-aes256gcm-v1:") and
                        b"framework-secret-fixture" not in blob and
                        "persistence-probe" not in ns and "persistence-probe" not in cid
                        for ns, cid, tag, blob in store_rows
                    )
                print("PASS: encrypted checkpoint/store records and independent host anchor persisted")
                record = operation_ledger.get(
                    tenant_id,
                    principal_id,
                    checkpoint_thread_id,
                    tool_call_id,
                )
                assert record is not None
                assert record.status == "succeeded"
                assert record.dispatch_started is True
                assert record.execution_id
                assert [tool.name for tool in model.tools] == ["read_file"]
    finally:
        operation_ledger.close()

    # Exercise the real remote HTTP adapter and database receiver; replay
    # the exact permit/idempotency key, never obtain a fresh mutation permit.
    effect_id = os.environ["PACA_EFFECT_RESOURCE_ID"]
    effect_args = {"state": "reviewed"}
    permit = owner_client.authorize(
        action="document.update", resource_id=effect_id, arguments=effect_args,
    )
    effect = dict(action="document.update", resource_id=effect_id, arguments=effect_args,
                  permit_id=permit["permit_id"], idempotency_key="demo-document-update-1")
    first = owner_client.execute(**effect)
    assert first.get("status") == "succeeded", "upstream_update_not_committed"
    assert first.get("result") == {"status_code": 200, "body": {"state": "reviewed", "revision": 1}}
    again = owner_client.execute(**effect)
    assert again.get("execution_id") == first.get("execution_id")
    assert again.get("status") == "succeeded"
    assert again.get("idempotent_replay") is True
    assert again.get("result") == first.get("result")
    print("PASS: protected upstream document update and stable execution replay")

    denied_owner_client = owner_client
    assert_denied(
        denied_owner_client,
        os.environ["PACA_DENIED_RESOURCE_ID"],
        403,
        "same-tenant wrong-owner file read",
    )

    other_token = access_token(
        os.environ["PACA_OTHER_CLIENT_ID"],
        os.environ["PACA_OTHER_CLIENT_SECRET"],
    )
    other_client = PACAClient(base_url=base_url, access_token=other_token)
    assert_denied(
        other_client,
        os.environ["PACA_RESOURCE_ID"],
        404,
        "cross-tenant file read",
    )

    try:
        other_client.authorize(action="document.update", resource_id=effect_id,
                               arguments=effect_args)
    except PACARequestError as exc:
        assert exc.status in (403, 404), "unexpected_cross_tenant_effect_status"
    else:
        raise AssertionError("cross_tenant_effect_authorized")

    wrong_audience_token = access_token(
        os.environ["PACA_WRONG_AUDIENCE_CLIENT_ID"],
        os.environ["PACA_WRONG_AUDIENCE_CLIENT_SECRET"],
    )
    wrong_audience_client = PACAClient(
        base_url=base_url, access_token=wrong_audience_token
    )
    assert_denied(
        wrong_audience_client,
        os.environ["PACA_RESOURCE_ID"],
        401,
        "wrong-audience access token",
    )

    print("PASS: real production FastAPI gateway authorized the LangGraph tool.")
    print("PASS: PostgreSQL checkpoint, framework store and operation ledger persisted.")
    print("PASS: containerized agent host isolation checks completed.")


if __name__ == "__main__":
    main()
