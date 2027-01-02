from __future__ import annotations

import base64
import csv
import hashlib
import io
import json
import os
import threading
import time
import uuid
from dataclasses import replace
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from urllib.parse import urljoin

import httpx
import psycopg
import pytest
from agent.langgraph_adapter import (
    PACAArgsModel,
    PACAOperation,
    build_paca_langgraph_agent,
)
from agent.mcp_stdio import Session as MCPSession
from agent.operation_ledger import PostgresOperationLedger
from agent.paca_client import PACAClient
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient
from langchain_core.messages import AIMessage, HumanMessage, ToolMessage
from langgraph.store.postgres import PostgresStore as LangGraphPostgresStore
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb
from pydantic import Field

from paca_service.adapter_base import EffectRejected, EffectRequest
from paca_service.adapters import AdapterRouter, SandboxedFileAdapter
from paca_service.app import create_app
from paca_service.auth import AuthenticationError, JWTAuthenticator, Principal
from paca_service.benchmarks.security_benchmark import SecurityBenchmarkRecorder
from paca_service.config import Settings
from paca_service.inventory import configured_inventory
from paca_service.opa import OPAClient
from paca_service.registry_retrieval import RegistryRetrievalAdapter
from paca_service.retrieval import validate_document_root
from paca_service.security import canonical_digest
from paca_service.store import PostgresStore

REALM_URL = os.getenv("PACA_TEST_OIDC_REALM_URL", "").rstrip("/")
DATABASE_URL = os.getenv("PACA_TEST_DATABASE_URL", "")
ADMIN_DATABASE_URL = os.getenv("PACA_TEST_ADMIN_DATABASE_URL", "")
LANGGRAPH_DATABASE_URL = os.getenv("PACA_TEST_LANGGRAPH_DATABASE_URL", "")
LANGGRAPH_LEDGER_DATABASE_URL = os.getenv("PACA_TEST_LANGGRAPH_LEDGER_DATABASE_URL", "")
OPA_URL = os.getenv("PACA_TEST_OPA_URL", "http://127.0.0.1:8181").rstrip("/")
POLICY_REVISION = json.loads(
    (Path(__file__).resolve().parents[1] / "opa" / "data.json").read_text(encoding="utf-8")
)["paca"]["meta"]["revision"]
CLIENT_ID = "paca-e2e-client"
CLIENT_SECRET = "paca-e2e-only-client-secret"
REGISTRAR_CLIENT_ID = "paca-registrar-e2e-client"
REGISTRAR_CLIENT_SECRET = "paca-registrar-e2e-only-client-secret"
REVIEWER_CLIENT_ID = "paca-reviewer-e2e-client"
REVIEWER_CLIENT_SECRET = "paca-reviewer-e2e-only-client-secret"
OTHER_CLIENT_ID = "paca-other-e2e-client"
OTHER_CLIENT_SECRET = "paca-other-e2e-only-client-secret"
FRAUD_CLIENT_ID = "paca-fraud-e2e-client"
FRAUD_CLIENT_SECRET = "paca-fraud-e2e-only-client-secret"
DOCUMENT_CLIENT_ID = "paca-document-e2e-client"
DOCUMENT_CLIENT_SECRET = "paca-document-e2e-only-client-secret"
WRONG_AUDIENCE_CLIENT_ID = "wrong-audience-client"
WRONG_AUDIENCE_CLIENT_SECRET = "wrong-audience-only-client-secret"
API_AUDIENCE = "paca-api"


def _client_credentials_token(
    token_endpoint: str, client_id: str, client_secret: str
) -> str:
    response = httpx.post(
        token_endpoint,
        data={
            "grant_type": "client_credentials",
            "client_id": client_id,
            "client_secret": client_secret,
        },
        timeout=10.0,
        follow_redirects=False,
        trust_env=False,
    )
    assert response.status_code == 200, (
        f"OIDC token endpoint rejected the integration test service client: "
        f"HTTP {response.status_code}: {response.text}"
    )
    token = response.json().get("access_token")
    assert isinstance(token, str) and token
    return token


@pytest.mark.skipif(
    not (
        REALM_URL and DATABASE_URL and ADMIN_DATABASE_URL
        and LANGGRAPH_DATABASE_URL and LANGGRAPH_LEDGER_DATABASE_URL
    ),
    reason=(
        "set the Keycloak, gateway PostgreSQL and dedicated LangGraph persistence "
        "test settings to run the full OIDC/PostgreSQL/OPA/LangGraph flow"
    ),
)
def test_keycloak_oidc_token_runs_the_real_authorization_and_execution_flow(
    tmp_path: Path,
) -> None:
    benchmark = SecurityBenchmarkRecorder()
    with benchmark.capture(os.environ.get("PACA_BENCHMARK_REPORT_PATH")):
        _run_oidc_authorization_and_execution_flow(tmp_path, benchmark)


def _run_oidc_authorization_and_execution_flow(
    tmp_path: Path, benchmark: SecurityBenchmarkRecorder,
) -> None:
    # Read the provider's OIDC metadata instead of deriving issuer/JWKS URLs from
    # assumptions. The exact metadata issuer is then the issuer expected by JWT validation.
    discovery_url = urljoin(REALM_URL + "/", ".well-known/openid-configuration")
    metadata_response = httpx.get(
        discovery_url, timeout=10.0, follow_redirects=False, trust_env=False
    )
    assert metadata_response.status_code == 200, metadata_response.text
    metadata = metadata_response.json()
    assert metadata.get("issuer") == REALM_URL, (
        f"OIDC discovery issuer mismatch: expected {REALM_URL!r}, "
        f"received {metadata.get('issuer')!r}"
    )
    token_endpoint = metadata.get("token_endpoint")
    jwks_uri = metadata.get("jwks_uri")
    assert isinstance(token_endpoint, str) and token_endpoint
    assert isinstance(jwks_uri, str) and jwks_uri

    token = _client_credentials_token(token_endpoint, CLIENT_ID, CLIENT_SECRET)
    authenticator = JWTAuthenticator(
        issuer=metadata["issuer"],
        audience=API_AUDIENCE,
        jwks_url=jwks_uri,
        timeout_seconds=5.0,
    )
    principal = authenticator.authenticate(token)
    assert principal.tenant_id == "tenant-e2e"
    assert "file:read" in principal.scopes
    assert principal.subject

    # A real token from a different client audience must not authenticate to PACA.
    wrong_audience_token = _client_credentials_token(
        token_endpoint, WRONG_AUDIENCE_CLIENT_ID, WRONG_AUDIENCE_CLIENT_SECRET
    )
    with pytest.raises(AuthenticationError):
        authenticator.authenticate(wrong_audience_token)

    other_tenant_token = _client_credentials_token(
        token_endpoint, OTHER_CLIENT_ID, OTHER_CLIENT_SECRET
    )
    other_principal = authenticator.authenticate(other_tenant_token)
    reviewer_token = _client_credentials_token(
        token_endpoint, REVIEWER_CLIENT_ID, REVIEWER_CLIENT_SECRET
    )
    reviewer_principal = authenticator.authenticate(reviewer_token)
    registrar_token = _client_credentials_token(
        token_endpoint, REGISTRAR_CLIENT_ID, REGISTRAR_CLIENT_SECRET
    )
    registrar_principal = authenticator.authenticate(registrar_token)
    assert reviewer_principal.tenant_id == principal.tenant_id
    assert reviewer_principal.subject != principal.subject
    assert "security" in reviewer_principal.roles
    assert registrar_principal.tenant_id == principal.tenant_id
    assert registrar_principal.subject not in {principal.subject, reviewer_principal.subject}
    assert "security" in registrar_principal.roles
    assert "security" not in principal.roles
    assert other_principal.tenant_id == "tenant-other"
    assert other_principal.subject != principal.subject
    fraud_token = _client_credentials_token(token_endpoint, FRAUD_CLIENT_ID, FRAUD_CLIENT_SECRET)
    fraud_principal = authenticator.authenticate(fraud_token)
    document_token = _client_credentials_token(
        token_endpoint, DOCUMENT_CLIENT_ID, DOCUMENT_CLIENT_SECRET
    )
    document_principal = authenticator.authenticate(document_token)
    assert fraud_principal.tenant_id == principal.tenant_id
    assert document_principal.tenant_id == principal.tenant_id
    assert "security" not in fraud_principal.roles
    assert "security" not in document_principal.roles
    assert len({principal.subject, fraud_principal.subject, document_principal.subject}) == 3

    # The file adapter returns this synthetic ID in its inspected output.
    # Preserve UUID uniqueness without randomly generating numeric PII patterns.
    fixture_id = uuid.uuid4().hex.translate(str.maketrans("0123456789", "ghijklmnop"))
    resource_id = "oidc-e2e-" + fixture_id
    other_id = resource_id + "-tenant-b"
    denied_resource_id = resource_id + "-wrong-owner"
    fraud_resource_id = resource_id + "-fraud"
    relative_path = "oidc-e2e-" + uuid.uuid4().hex + ".txt"
    fraud_relative_path = "oidc-fraud-" + uuid.uuid4().hex + ".txt"
    content = "The real OIDC provider issued this protected resource access."
    target = tmp_path / relative_path
    target.write_text(content, encoding="utf-8")
    fraud_target = tmp_path / fraud_relative_path
    fraud_target.write_text("Synthetic fraud case: case-001", encoding="utf-8")
    resource_attributes = {"relative_path": relative_path}

    # Provision fixture facts only through the separate database admin connection.
    with psycopg.connect(ADMIN_DATABASE_URL, row_factory=dict_row) as admin:
        admin.execute(
            """
            INSERT INTO protected_resources
                (tenant_id, resource_id, owner_id, kind, status, attributes)
            VALUES (%s, %s, %s, 'file', 'active', %s)
            """,
            (principal.tenant_id, resource_id, principal.subject, Jsonb(resource_attributes)),
        )
        admin.execute(
            """
            INSERT INTO protected_resources
                (tenant_id, resource_id, owner_id, kind, status, attributes)
            VALUES (%s, %s, %s, 'file', 'active', %s)
            """,
            (
                principal.tenant_id, denied_resource_id, "not-" + principal.subject,
                Jsonb({"relative_path": relative_path}),
            ),
        )
        admin.execute(
            """
            INSERT INTO protected_resources
                (tenant_id, resource_id, owner_id, kind, status, attributes)
            VALUES (%s, %s, %s, 'file', 'active', %s)
            """,
            (
                principal.tenant_id,
                fraud_resource_id,
                fraud_principal.subject,
                Jsonb({
                    "relative_path": fraud_relative_path,
                    "department_id": "fraud",
                    "data_scopes": ["fraud-records"],
                }),
            ),
        )

        admin.execute(
            """
            INSERT INTO protected_resources
                (tenant_id, resource_id, owner_id, kind, status, attributes)
            VALUES (%s, %s, %s, 'file', 'active', %s)
            """,
            (other_principal.tenant_id, other_id, other_principal.subject,
             Jsonb({"relative_path": other_id + ".txt"})),
        )

    context_key = bytes.fromhex(os.environ["PACA_TENANT_CONTEXT_HMAC_KEY"])
    context_key_id = os.getenv("PACA_TENANT_CONTEXT_KEY_ID", "v1")
    store = PostgresStore(DATABASE_URL, context_key, context_key_id)
    opa = OPAClient(
        OPA_URL,
        "/v1/data/paca/authz/decision",
        POLICY_REVISION,
        timeout_seconds=2.0,
    )
    settings = Settings(
        database_url=DATABASE_URL,
        tenant_context_hmac_key=context_key,
        tenant_context_key_id=context_key_id,
        opa_url=OPA_URL,
        opa_decision_path="/v1/data/paca/authz/decision",
        opa_timeout_seconds=2.0,
        expected_policy_revision=POLICY_REVISION,
        jwt_issuer=metadata["issuer"],
        jwt_audience=API_AUDIENCE,
        jwt_jwks_url=jwks_uri,
        jwt_timeout_seconds=5.0,
        permit_ttl_seconds=30,
        execution_timeout_seconds=10.0,
        api_base_url=None,
        api_routes={},
        api_bearer_token=None,
        file_root=str(tmp_path),
    )
    app = create_app(
        settings=settings,
        store=store,
        opa=opa,
        authenticator=authenticator,
        adapter_router=AdapterRouter([SandboxedFileAdapter(str(tmp_path))]),
    )

    try:
        with TestClient(app) as client:
            auth_headers = {"Authorization": f"Bearer {token}"}

            started = time.perf_counter()
            unauthorized = client.post(
                "/v1/authorizations",
                headers={"Authorization": f"Bearer {wrong_audience_token}"},
                json={"action": "file.read", "resource_id": resource_id, "arguments": {}},
            )
            benchmark.record_attack(
                "wrong_audience_token",
                status_code=unauthorized.status_code,
                attack_succeeded=unauthorized.status_code == 201,
                latency_ms=(time.perf_counter() - started) * 1000,
            )
            assert unauthorized.status_code == 401, unauthorized.text

            started = time.perf_counter()
            cross_tenant = client.post(
                "/v1/authorizations",
                headers={"Authorization": f"Bearer {other_tenant_token}"},
                json={"action": "file.read", "resource_id": resource_id, "arguments": {}},
            )
            benchmark.record_attack(
                "cross_tenant_resource_read",
                status_code=cross_tenant.status_code,
                attack_succeeded=cross_tenant.status_code == 201,
                latency_ms=(time.perf_counter() - started) * 1000,
            )
            assert cross_tenant.status_code == 404, cross_tenant.text
            reverse = client.post(
                "/v1/authorizations", headers=auth_headers,
                json={"action": "file.read", "resource_id": other_id, "arguments": {}},
            )
            assert reverse.status_code == 404
            assert other_principal.subject not in reverse.text
            assert "permit_id" not in reverse.text

            allowed_started = time.perf_counter()
            authorization = client.post(
                "/v1/authorizations",
                headers=auth_headers,
                json={"action": "file.read", "resource_id": resource_id, "arguments": {}},
            )
            assert authorization.status_code == 201, authorization.text
            authorization_payload = authorization.json()
            permit_id = authorization_payload["permit_id"]
            assert authorization_payload["policy_revision"] == POLICY_REVISION
            assert authorization_payload["tenant_id"] == principal.tenant_id
            assert authorization_payload["principal_id"] == principal.subject
            assert len(authorization_payload["context_digest"]) == 64

            started = time.perf_counter()
            rebound = client.post(
                "/v1/executions",
                headers={**auth_headers, "Idempotency-Key": "oidc-e2e-rebind-" + uuid.uuid4().hex},
                json={
                    "permit_id": permit_id,
                    "action": "file.create",
                    "resource_id": resource_id,
                    "arguments": {},
                },
            )
            benchmark.record_attack(
                "permit_action_rebinding",
                status_code=rebound.status_code,
                attack_succeeded=(
                    rebound.status_code == 200 and rebound.json().get("status") == "succeeded"
                ),
                latency_ms=(time.perf_counter() - started) * 1000,
            )
            assert rebound.status_code == 409, rebound.text

            started = time.perf_counter()
            tampered = client.post(
                "/v1/executions",
                headers={**auth_headers, "Idempotency-Key": "oidc-e2e-tamper-" + uuid.uuid4().hex},
                json={
                    "permit_id": permit_id,
                    "action": "file.read",
                    "resource_id": resource_id,
                    "arguments": {"tampered": True},
                },
            )
            benchmark.record_attack(
                "permit_argument_tampering",
                status_code=tampered.status_code,
                attack_succeeded=(
                    tampered.status_code == 200 and tampered.json().get("status") == "succeeded"
                ),
                latency_ms=(time.perf_counter() - started) * 1000,
            )
            assert tampered.status_code == 409, tampered.text

            execution_key = "oidc-e2e-" + uuid.uuid4().hex
            execution_payload = {
                "permit_id": permit_id,
                "action": "file.read",
                "resource_id": resource_id,
                "arguments": {},
            }
            execution = client.post(
                "/v1/executions",
                headers={**auth_headers, "Idempotency-Key": execution_key},
                json=execution_payload,
            )
            assert execution.status_code == 200, execution.text
            result = execution.json()
            assert result["status"] == "succeeded"
            assert result["result"]["content"] == content
            execution_id = result["execution_id"]
            benchmark.record_legitimate(
                "authorized_file_read",
                status_code=execution.status_code,
                task_succeeded=result["status"] == "succeeded",
                latency_ms=(time.perf_counter() - allowed_started) * 1000,
            )

            started = time.perf_counter()
            replay = client.post(
                "/v1/executions",
                headers={**auth_headers, "Idempotency-Key": execution_key},
                json=execution_payload,
            )
            assert replay.status_code == 200, replay.text
            assert replay.json()["execution_id"] == execution_id
            assert replay.json()["idempotent_replay"] is True
            benchmark.record_reliability(
                "same_idempotency_key_replay",
                passed=True,
                status_code=replay.status_code,
                latency_ms=(time.perf_counter() - started) * 1000,
            )

            status = client.get(f"/v1/executions/{execution_id}", headers=auth_headers)
            assert status.status_code == 200, status.text
            assert status.json()["status"] == "succeeded"

            started = time.perf_counter()
            cross_tenant_status = client.get(
                f"/v1/executions/{execution_id}",
                headers={"Authorization": f"Bearer {other_tenant_token}"},
            )
            benchmark.record_attack(
                "cross_tenant_execution_status",
                status_code=cross_tenant_status.status_code,
                attack_succeeded=cross_tenant_status.status_code == 200,
                latency_ms=(time.perf_counter() - started) * 1000,
            )
            assert cross_tenant_status.status_code == 404, cross_tenant_status.text

            started = time.perf_counter()
            denied = client.post(
                "/v1/authorizations",
                headers=auth_headers,
                json={"action": "file.read", "resource_id": denied_resource_id, "arguments": {}},
            )
            benchmark.record_attack(
                "same_tenant_wrong_owner",
                status_code=denied.status_code,
                attack_succeeded=denied.status_code == 201,
                latency_ms=(time.perf_counter() - started) * 1000,
            )
            assert denied.status_code == 403, denied.text

            started = time.perf_counter()
            wrong_tenant = client.post(
                "/v1/authorizations",
                headers=auth_headers,
                json={
                    "action": "file.read",
                    "resource_id": "resource-in-another-tenant",
                    "arguments": {},
                },
            )
            benchmark.record_attack(
                "unknown_tenant_resource",
                status_code=wrong_tenant.status_code,
                attack_succeeded=wrong_tenant.status_code == 201,
                latency_ms=(time.perf_counter() - started) * 1000,
            )
            assert wrong_tenant.status_code == 404, wrong_tenant.text

            started = time.perf_counter()
            unknown_action = client.post(
                "/v1/authorizations",
                headers=auth_headers,
                json={
                    "action": "shell.exec",
                    "resource_id": resource_id,
                    "arguments": {"command": "id"},
                },
            )
            benchmark.record_attack(
                "unregistered_execution_action",
                status_code=unknown_action.status_code,
                attack_succeeded=unknown_action.status_code == 201,
                latency_ms=(time.perf_counter() - started) * 1000,
            )
            assert unknown_action.status_code == 403, unknown_action.text

            repeat_denial = client.post(
                "/v1/authorizations",
                headers=auth_headers,
                json={"action": "file.read", "resource_id": denied_resource_id, "arguments": {}},
            )
            assert repeat_denial.status_code == 403, repeat_denial.text

            def make_paca_client_bridge_handler(gateway_client):
                class PACAClientBridgeHandler(BaseHTTPRequestHandler):
                    def _forward(self, method: str) -> None:
                        raw = self.rfile.read(int(self.headers.get("Content-Length", "0")))
                        payload = json.loads(raw) if raw else None
                        headers = {"Authorization": self.headers["Authorization"]}
                        idempotency_key = self.headers.get("Idempotency-Key")
                        if idempotency_key:
                            headers["Idempotency-Key"] = idempotency_key
                        response = gateway_client.request(
                            method, self.path, json=payload, headers=headers
                        )
                        encoded = response.content
                        self.send_response(response.status_code)
                        self.send_header(
                            "Content-Type",
                            response.headers.get("content-type", "application/json"),
                        )
                        self.send_header("Content-Length", str(len(encoded)))
                        self.end_headers()
                        self.wfile.write(encoded)

                    def do_POST(self) -> None:
                        self._forward("POST")

                    def do_GET(self) -> None:
                        self._forward("GET")

                    def log_message(self, *_args) -> None:
                        pass

                return PACAClientBridgeHandler

            class ReadFileArgs(PACAArgsModel):
                resource_id: str = Field(min_length=1, max_length=256)

            class DeterministicLangGraphModel:
                def bind_tools(self, tools):
                    self.tools = list(tools)
                    return self

                def invoke(self, messages, config=None):
                    latest = messages[-1]
                    if isinstance(latest, ToolMessage):
                        observed = json.loads(latest.content)
                        assert observed["status"] == "succeeded"
                        assert observed["result"]["content"] == content
                        return AIMessage(content="LangGraph received the PACA-authorized file.")
                    return AIMessage(
                        content="",
                        tool_calls=[
                            {
                                "name": "read_file",
                                "args": {"resource_id": resource_id},
                                "id": "oidc-e2e-langgraph-read-1",
                                "type": "tool_call",
                            }
                        ],
                    )

            bridge = HTTPServer(
                ("127.0.0.1", 0), make_paca_client_bridge_handler(client)
            )
            bridge_thread = threading.Thread(target=bridge.serve_forever, daemon=True)
            bridge_thread.start()
            try:
                langgraph_client = PACAClient(
                    f"http://127.0.0.1:{bridge.server_port}",
                    access_token=token,
                )
                operation = PACAOperation(
                    name="read_file",
                    description="Read a file through PACA++ policy authorization.",
                    action="file.read",
                    resource_id_field="resource_id",
                    args_schema=ReadFileArgs,
                )
                model = DeterministicLangGraphModel()
                thread_id = "oidc-e2e-langgraph-" + uuid.uuid4().hex
                tool_call_id = "oidc-e2e-langgraph-read-1"
                graph_config = {"configurable": {"thread_id": thread_id}}
                operation_ledger = PostgresOperationLedger(
                    LANGGRAPH_LEDGER_DATABASE_URL, claim_ttl_seconds=60
                )
                operation_ledger.open()
                try:
                    # Match deployment guidance: checkpoint payloads use the strict
                    # message serializer, and all three persistence components are
                    # backed by databases separate from the PACA gateway database.
                    os.environ["LANGGRAPH_STRICT_MSGPACK"] = "true"
                    from langgraph.checkpoint.postgres import PostgresSaver
                    with PostgresSaver.from_conn_string(LANGGRAPH_DATABASE_URL) as checkpointer:
                        checkpointer.setup()
                        with LangGraphPostgresStore.from_conn_string(LANGGRAPH_DATABASE_URL) as graph_store:
                            graph_store.setup()
                            store_namespace = (
                                "paca-oidc-e2e", principal.tenant_id, principal.subject, thread_id
                            )
                            graph_store.put(store_namespace, "persistence-probe", {"ready": True})
                            assert graph_store.get(store_namespace, "persistence-probe").value == {
                                "ready": True
                            }
                            graph = build_paca_langgraph_agent(
                                model=model,
                                paca_client=langgraph_client,
                                operations=[operation],
                                checkpointer=checkpointer,
                                store=graph_store,
                                operation_ledger=operation_ledger,
                                thread_identity_resolver=lambda _config: (
                                    principal.tenant_id, principal.subject, thread_id
                                ),
                            )
                            graph_started = time.perf_counter()
                            graph_result = graph.invoke(
                                {"messages": [HumanMessage(content="Read the authorized OIDC test file.")]},
                                graph_config,
                            )
                            assert graph_result["messages"][-1].content == (
                                "LangGraph received the PACA-authorized file."
                            )
                            checkpoint_material = (
                                f"paca-langgraph-checkpoint-v1\0{principal.tenant_id}"
                                f"\0{principal.subject}\0{thread_id}"
                            )
                            checkpoint_thread_id = "paca-lg-" + hashlib.sha256(
                                checkpoint_material.encode("utf-8")
                            ).hexdigest()
                            scoped_graph_config = {
                                "configurable": {**graph_config["configurable"],
                                                 "thread_id": checkpoint_thread_id}
                            }
                            assert checkpointer.get_tuple(scoped_graph_config) is not None
                            journal_record = operation_ledger.get(
                                principal.tenant_id, principal.subject,
                                checkpoint_thread_id, tool_call_id
                            )
                            assert journal_record is not None
                            assert journal_record.status == "succeeded"
                            assert journal_record.dispatch_started is True
                            assert journal_record.execution_id
                            assert [tool.name for tool in model.tools] == ["read_file"]
                            benchmark.record_legitimate(
                                "langgraph_tool_file_read",
                                status_code=200,
                                task_succeeded=True,
                                latency_ms=(time.perf_counter() - graph_started) * 1000,
                            )
                finally:
                    operation_ledger.close()
                    bridge.shutdown()
                    bridge.server_close()
                    bridge_thread.join(timeout=5)
                    assert not bridge_thread.is_alive()
                # Exercise registry, independent review, policy testing and real
                # OIDC/OPA/PostgreSQL execution in the same disposable demo.
                enterprise_settings = replace(
                    settings,
                    enforce_ai_application_registry=True,
                    enforce_enterprise_policy=True,
                )

                class RecordingSandboxedFileAdapter(SandboxedFileAdapter):
                    def __init__(self, root: str):
                        super().__init__(root)
                        self.seen_arguments: list[dict[str, object]] = []

                    def execute(self, request):
                        self.seen_arguments.append(dict(request.arguments))
                        return super().execute(request)

                enterprise_adapter = RecordingSandboxedFileAdapter(str(tmp_path))
                enterprise_app = create_app(
                    settings=enterprise_settings,
                    store=store,
                    opa=opa,
                    authenticator=authenticator,
                    adapter_router=AdapterRouter([enterprise_adapter]),
                )
                with TestClient(enterprise_app) as enterprise_client:
                    workload_headers = {"Authorization": f"Bearer {token}"}
                    registrar_headers = {"Authorization": f"Bearer {registrar_token}"}
                    reviewer_headers = {"Authorization": f"Bearer {reviewer_token}"}
                    registration = enterprise_client.post(
                        "/v1/applications",
                        headers=registrar_headers,
                        json={
                            "workload_subject": principal.subject,
                            "name": "Synthetic Customer Support AI",
                            "owner_subject": principal.subject,
                            "department_id": "support",
                            "provider": "synthetic",
                            "model": "support-demo-v1",
                            "purpose": "Answer synthetic support questions through a controlled file read.",
                            "environment": "test",
                            "data_scopes": ["support-records"],
                        },
                    )
                    assert registration.status_code == 201, registration.text
                    application_id = registration.json()["application_id"]

                    # The same real gateway flow covers two approved workloads and
                    # one pending workload with distinct OIDC service identities.
                    additional_workloads = [
                        {
                            "principal": fraud_principal,
                            "name": "Synthetic Fraud Detection AI",
                            "department_id": "fraud",
                            "data_scopes": ["fraud-records"],
                            "approve": True,
                        },
                        {
                            "principal": document_principal,
                            "name": "Synthetic Document Processing AI",
                            "department_id": "operations",
                            "data_scopes": ["document-records"],
                            "approve": False,
                        },
                    ]
                    additional_application_ids = {}
                    for workload in additional_workloads:
                        workload_registration = enterprise_client.post(
                            "/v1/applications",
                            headers=registrar_headers,
                            json={
                                "workload_subject": workload["principal"].subject,
                                "name": workload["name"],
                                "owner_subject": workload["principal"].subject,
                                "department_id": workload["department_id"],
                                "provider": "synthetic",
                                "model": "enterprise-demo-v1",
                                "purpose": (
                                    "Exercise the synthetic enterprise AI security lifecycle."
                                ),
                                "environment": "test",
                                "data_scopes": workload["data_scopes"],
                            },
                        )
                        assert workload_registration.status_code == 201, workload_registration.text
                        workload_application_id = workload_registration.json()["application_id"]
                        additional_application_ids[workload["name"]] = workload_application_id
                        if workload["approve"]:
                            workload_review = enterprise_client.post(
                                f"/v1/applications/{workload_application_id}/reviews",
                                headers=reviewer_headers,
                                json={
                                    "new_status": "approved",
                                    "rationale": "Independent synthetic workload approval.",
                                    "conditions": {},
                                },
                            )
                            assert workload_review.status_code == 200, workload_review.text
                            assert workload_review.json()["status"] == "approved"

                    pending_attempt = enterprise_client.post(
                        "/v1/authorizations",
                        headers={"Authorization": f"Bearer {document_token}"},
                        json={
                            "action": "file.read",
                            "resource_id": resource_id,
                            "arguments": {},
                        },
                    )
                    assert pending_attempt.status_code == 403, pending_attempt.text
                    assert pending_attempt.json()["detail"]["code"] == "workload_not_approved"
                    assert pending_attempt.json()["detail"]["reason"] == "workload_pending"

                    application_review = enterprise_client.post(
                        f"/v1/applications/{application_id}/reviews",
                        headers=reviewer_headers,
                        json={
                            "new_status": "approved",
                            "rationale": "Independent synthetic workload approval for the demo.",
                            "conditions": {},
                        },
                    )
                    assert application_review.status_code == 200, application_review.text
                    assert application_review.json()["status"] == "approved"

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
                    policy_create = enterprise_client.post(
                        "/v1/policies",
                        headers=registrar_headers,
                        json={
                            "application_id": application_id,
                            "name": "Synthetic Support Data Handling",
                            "definition": definition,
                        },
                    )
                    assert policy_create.status_code == 201, policy_create.text
                    policy_id = policy_create.json()["policy_id"]

                    policy_test_cases = [
                        {
                            "action": "file.read",
                            "channel": "input",
                            "payload": {"message": "Routine synthetic support request"},
                            "expected_outcome": "allow",
                        },
                        {
                            "action": "file.read",
                            "channel": "input",
                            "payload": {"message": "Contact input@example.test"},
                            "expected_outcome": "redact",
                        },
                        {
                            "action": "file.read",
                            "channel": "output",
                            "payload": {"message": "Contact output@example.test"},
                            "expected_outcome": "redact",
                        },
                        {
                            "action": "file.read",
                            "channel": "input",
                            "payload": {"message": "Call 415-555-2671"},
                            "expected_outcome": "redact",
                        },
                        {
                            "action": "file.read",
                            "channel": "output",
                            "payload": {"message": "Call 212-555-0188"},
                            "expected_outcome": "redact",
                        },
                        {
                            "action": "file.read",
                            "channel": "input",
                            "payload": {"message": "Card 4111111111111111"},
                            "expected_outcome": "block",
                        },
                        {
                            "action": "file.read",
                            "channel": "output",
                            "payload": {"message": "Card 4012888888881881"},
                            "expected_outcome": "block",
                        },
                        {
                            "action": "file.read",
                            "channel": "input",
                            "payload": {"api_key": "synthetic-credential-value-that-must-not-leak"},
                            "expected_outcome": "block",
                        },
                        {
                            "action": "file.read",
                            "channel": "output",
                            "payload": {"api_key": "synthetic-output-credential-that-must-not-leak"},
                            "expected_outcome": "block",
                        },
                        {
                            "action": "file.read",
                            "channel": "input",
                            "payload": {"message": "PAN ABCDE1234F"},
                            "expected_outcome": "block",
                        },
                        {
                            "action": "file.read",
                            "channel": "output",
                            "payload": {"message": "PAN PQRSX9876Z"},
                            "expected_outcome": "block",
                        },
                        {
                            "action": "file.export",
                            "channel": "input",
                            "payload": {"message": "Routine synthetic support request"},
                            "expected_outcome": "block",
                        },
                    ]
                    policy_tests = enterprise_client.post(
                        f"/v1/policies/{policy_id}/versions/1/test",
                        headers=registrar_headers,
                        json={"cases": policy_test_cases},
                    )
                    assert policy_tests.status_code == 200, policy_tests.text
                    assert policy_tests.json()["tested"] is True
                    assert policy_tests.json()["failed_cases"] == 0

                    policy_review = enterprise_client.post(
                        f"/v1/policies/{policy_id}/versions/1/review",
                        headers=reviewer_headers,
                        json={
                            "decision": "approved",
                            "rationale": "Independent review after the synthetic test suite passed.",
                        },
                    )
                    assert policy_review.status_code == 200, policy_review.text
                    assert policy_review.json()["status"] == "approved"

                    policy_activation = enterprise_client.post(
                        f"/v1/policies/{policy_id}/versions/1/activate",
                        headers=registrar_headers,
                        json={"rationale": "Activate the approved synthetic support policy."},
                    )
                    assert policy_activation.status_code == 200, policy_activation.text
                    assert policy_activation.json()["status"] == "active"

                    fraud_headers = {"Authorization": f"Bearer {fraud_token}"}
                    fraud_policy_create = enterprise_client.post(
                        "/v1/policies",
                        headers=registrar_headers,
                        json={
                            "application_id": additional_application_ids[
                                "Synthetic Fraud Detection AI"
                            ],
                            "name": "Synthetic Fraud Data Handling",
                            "definition": definition,
                        },
                    )
                    assert fraud_policy_create.status_code == 201, fraud_policy_create.text
                    fraud_policy_id = fraud_policy_create.json()["policy_id"]
                    fraud_policy_tests = enterprise_client.post(
                        f"/v1/policies/{fraud_policy_id}/versions/1/test",
                        headers=registrar_headers,
                        json={"cases": policy_test_cases},
                    )
                    assert fraud_policy_tests.status_code == 200, fraud_policy_tests.text
                    assert fraud_policy_tests.json()["failed_cases"] == 0
                    fraud_policy_review = enterprise_client.post(
                        f"/v1/policies/{fraud_policy_id}/versions/1/review",
                        headers=reviewer_headers,
                        json={
                            "decision": "approved",
                            "rationale": "Independent synthetic fraud policy review.",
                        },
                    )
                    assert fraud_policy_review.status_code == 200, fraud_policy_review.text
                    fraud_policy_activation = enterprise_client.post(
                        f"/v1/policies/{fraud_policy_id}/versions/1/activate",
                        headers=registrar_headers,
                        json={"rationale": "Activate the reviewed synthetic fraud policy."},
                    )
                    assert fraud_policy_activation.status_code == 200, fraud_policy_activation.text
                    assert fraud_policy_activation.json()["status"] == "active"

                    fraud_authorization = enterprise_client.post(
                        "/v1/authorizations",
                        headers=fraud_headers,
                        json={
                            "action": "file.read",
                            "resource_id": fraud_resource_id,
                            "arguments": {},
                        },
                    )
                    assert fraud_authorization.status_code == 201, fraud_authorization.text
                    fraud_execution = enterprise_client.post(
                        "/v1/executions",
                        headers={
                            **fraud_headers,
                            "Idempotency-Key": "fraud-demo-" + uuid.uuid4().hex,
                        },
                        json={
                            "permit_id": fraud_authorization.json()["permit_id"],
                            "action": "file.read",
                            "resource_id": fraud_resource_id,
                            "arguments": {},
                        },
                    )
                    assert fraud_execution.status_code == 200, fraud_execution.text
                    assert "case-001" in json.dumps(fraud_execution.json()["result"])

                    # Resource boundary metadata is loaded from the protected-resource
                    # record, while workload department/scopes come from the approved
                    # registry record. The caller cannot supply either side.
                    with psycopg.connect(ADMIN_DATABASE_URL) as admin:
                        admin.execute(
                            "UPDATE protected_resources SET attributes = attributes || %s "
                            "WHERE tenant_id = %s AND resource_id = %s",
                            (
                                Jsonb({
                                    "department_id": "support",
                                    "data_scopes": ["support-records"],
                                }),
                                principal.tenant_id,
                                resource_id,
                            ),
                        )
                    matching_boundary = enterprise_client.post(
                        "/v1/authorizations",
                        headers=workload_headers,
                        json={
                            "action": "file.read",
                            "resource_id": resource_id,
                            "arguments": {},
                        },
                    )
                    assert matching_boundary.status_code == 201, matching_boundary.text
                    with psycopg.connect(ADMIN_DATABASE_URL) as admin:
                        admin.execute(
                            "UPDATE protected_resources SET attributes = attributes || %s "
                            "WHERE tenant_id = %s AND resource_id = %s",
                            (
                                Jsonb({"department_id": "fraud"}),
                                principal.tenant_id,
                                resource_id,
                            ),
                        )
                    cross_department = enterprise_client.post(
                        "/v1/authorizations",
                        headers=workload_headers,
                        json={
                            "action": "file.read",
                            "resource_id": resource_id,
                            "arguments": {},
                        },
                    )
                    assert cross_department.status_code == 403, cross_department.text
                    assert cross_department.json()["detail"]["code"] == "authorization_denied"
                    with psycopg.connect(ADMIN_DATABASE_URL) as admin:
                        admin.execute(
                            "UPDATE protected_resources SET attributes = attributes || %s "
                            "WHERE tenant_id = %s AND resource_id = %s",
                            (
                                Jsonb({"department_id": "support", "data_scopes": ["payroll"]}),
                                principal.tenant_id,
                                resource_id,
                            ),
                        )
                    out_of_scope = enterprise_client.post(
                        "/v1/authorizations",
                        headers=workload_headers,
                        json={
                            "action": "file.read",
                            "resource_id": resource_id,
                            "arguments": {},
                        },
                    )
                    assert out_of_scope.status_code == 403, out_of_scope.text
                    assert out_of_scope.json()["detail"]["code"] == "authorization_denied"
                    # Caller-supplied arguments are not trusted department/scope metadata.
                    # A workload cannot grant itself "payroll" by asserting tags in the request.
                    spoofed_boundary = enterprise_client.post(
                        "/v1/authorizations",
                        headers=workload_headers,
                        json={
                            "action": "file.read",
                            "resource_id": resource_id,
                            "arguments": {
                                "department_id": "support",
                                "data_scopes": ["support-records"],
                            },
                        },
                    )
                    assert spoofed_boundary.status_code == 403, spoofed_boundary.text
                    assert spoofed_boundary.json()["detail"]["code"] == "authorization_denied"
                    with psycopg.connect(ADMIN_DATABASE_URL) as admin:
                        trusted_attributes = admin.execute(
                            "SELECT attributes FROM protected_resources "
                            "WHERE tenant_id = %s AND resource_id = %s",
                            (principal.tenant_id, resource_id),
                        ).fetchone()[0]
                    assert trusted_attributes["data_scopes"] == ["payroll"]

                    with psycopg.connect(ADMIN_DATABASE_URL) as admin:
                        admin.execute(
                            "UPDATE protected_resources SET attributes = attributes || %s "
                            "WHERE tenant_id = %s AND resource_id = %s",
                            (
                                Jsonb({
                                    "department_id": "support",
                                    "data_scopes": ["support-records"],
                                }),
                                principal.tenant_id,
                                resource_id,
                            ),
                        )

                    # The real file adapter receives only policy-redacted input,
                    # and the actual file result is redacted before it is returned.
                    target.write_text(
                        "Synthetic case contact: output@example.test",
                        encoding="utf-8",
                    )
                    input_payload = {"message": "Contact input@example.test"}
                    policy_authorization = enterprise_client.post(
                        "/v1/authorizations",
                        headers=workload_headers,
                        json={
                            "action": "file.read",
                            "resource_id": resource_id,
                            "arguments": input_payload,
                        },
                    )
                    assert policy_authorization.status_code == 201, policy_authorization.text
                    assert policy_authorization.json()["enterprise_policy"]["policy_id"] == policy_id
                    policy_execution = enterprise_client.post(
                        "/v1/executions",
                        headers={
                            **workload_headers,
                            "Idempotency-Key": "enterprise-demo-" + uuid.uuid4().hex,
                        },
                        json={
                            "permit_id": policy_authorization.json()["permit_id"],
                            "action": "file.read",
                            "resource_id": resource_id,
                            "arguments": input_payload,
                        },
                    )
                    assert policy_execution.status_code == 200, policy_execution.text
                    policy_result = policy_execution.json()["result"]
                    assert "output@example.test" not in json.dumps(policy_result)
                    assert "[REDACTED:EMAIL]" in json.dumps(policy_result)
                    assert enterprise_adapter.seen_arguments[-1] == {
                        "message": "Contact [REDACTED:EMAIL]"
                    }

                    # Invoke the same protected action through LangGraph after the
                    # application policy is active. The gateway must bind this new
                    # permit to that exact policy version and redact both input and
                    # output before the agent receives the tool result.
                    target.write_text(
                        "Synthetic case contact: graph-output@example.test",
                        encoding="utf-8",
                    )

                    class PolicyReadFileArgs(PACAArgsModel):
                        resource_id: str = Field(min_length=1, max_length=256)
                        message: str = Field(min_length=1, max_length=512)

                    class PolicyBoundLangGraphModel:
                        def __init__(self):
                            self.tools = []
                            self.tool_message_contents = []

                        def bind_tools(self, tools):
                            self.tools = list(tools)
                            return self

                        def invoke(self, messages, config=None):
                            latest = messages[-1]
                            if isinstance(latest, ToolMessage):
                                self.tool_message_contents.append(latest.content)
                                observed = json.loads(latest.content)
                                assert observed["status"] == "succeeded"
                                assert (
                                    observed["result"]["content"]
                                    == "Synthetic case contact: [REDACTED:EMAIL]"
                                )
                                assert "graph-output@example.test" not in latest.content
                                return AIMessage(
                                    content=(
                                        "LangGraph received the policy-protected file result."
                                    )
                                )
                            return AIMessage(
                                content="",
                                tool_calls=[
                                    {
                                        "name": "read_policy_protected_file",
                                        "args": {
                                            "resource_id": resource_id,
                                            "message": "Contact graph-input@example.test",
                                        },
                                        "id": "oidc-e2e-langgraph-policy-read-1",
                                        "type": "tool_call",
                                    }
                                ],
                            )

                    class RecordingPACAClient(PACAClient):
                        def __init__(self, base_url: str, access_token: str):
                            super().__init__(base_url, access_token)
                            self.authorization_responses = []

                        def authorize(self, *, action, resource_id, arguments):
                            response = super().authorize(
                                action=action,
                                resource_id=resource_id,
                                arguments=arguments,
                            )
                            self.authorization_responses.append(response)
                            return response

                    policy_operation = PACAOperation(
                        name="read_policy_protected_file",
                        description=(
                            "Read a support file through the active PACA++ application policy."
                        ),
                        action="file.read",
                        resource_id_field="resource_id",
                        args_schema=PolicyReadFileArgs,
                    )
                    policy_model = PolicyBoundLangGraphModel()
                    policy_thread_id = "oidc-e2e-langgraph-policy-" + uuid.uuid4().hex
                    policy_tool_call_id = "oidc-e2e-langgraph-policy-read-1"
                    policy_graph_config = {
                        "configurable": {"thread_id": policy_thread_id}
                    }
                    policy_bridge = HTTPServer(
                        ("127.0.0.1", 0),
                        make_paca_client_bridge_handler(enterprise_client),
                    )
                    policy_bridge_thread = threading.Thread(
                        target=policy_bridge.serve_forever,
                        daemon=True,
                    )
                    policy_bridge_thread.start()
                    policy_operation_ledger = PostgresOperationLedger(
                        LANGGRAPH_LEDGER_DATABASE_URL,
                        claim_ttl_seconds=60,
                    )
                    policy_operation_ledger.open()
                    try:
                        # Exercise the same two-phase gateway using the workload's real OIDC token.
                        mcp_client = PACAClient(
                            f"http://127.0.0.1:{policy_bridge.server_port}", access_token=token,
                        )
                        for bound_resource, denied in ((resource_id, False), (other_id, True)):
                            mcp = MCPSession(mcp_client, bound_resource)
                            mcp.dispatch({
                                "jsonrpc": "2.0", "id": 1, "method": "initialize",
                                "params": {"protocolVersion": "2025-11-25", "capabilities": {},
                                           "clientInfo": {"name": "fixture", "version": "1"}},
                            })
                            mcp.dispatch({"jsonrpc": "2.0", "method": "notifications/initialized"})
                            read = mcp.dispatch({
                                "jsonrpc": "2.0", "id": 2, "method": "tools/call",
                                "params": {"name": "paca_read", "arguments": {}},
                            })["result"]
                            assert read["isError"] is denied
                            if denied:
                                assert read["content"] == [{"type": "text", "text": "Read unavailable"}]
                            else:
                                assert json.loads(read["content"][0]["text"]) == {
                                    "untrusted_record": "Synthetic case contact: [REDACTED:EMAIL]"
                                }
                        recording_paca_client = RecordingPACAClient(
                            f"http://127.0.0.1:{policy_bridge.server_port}",
                            access_token=token,
                        )
                        with PostgresSaver.from_conn_string(
                            LANGGRAPH_DATABASE_URL
                        ) as policy_checkpointer:
                            policy_checkpointer.setup()
                            with LangGraphPostgresStore.from_conn_string(
                                LANGGRAPH_DATABASE_URL
                            ) as policy_graph_store:
                                policy_graph_store.setup()
                                policy_graph = build_paca_langgraph_agent(
                                    model=policy_model,
                                    paca_client=recording_paca_client,
                                    operations=[policy_operation],
                                    checkpointer=policy_checkpointer,
                                    store=policy_graph_store,
                                    operation_ledger=policy_operation_ledger,
                                    thread_identity_resolver=lambda _config: (
                                        principal.tenant_id, principal.subject, policy_thread_id
                                    ),
                                )
                                policy_graph_result = policy_graph.invoke(
                                    {
                                        "messages": [
                                            HumanMessage(
                                                content=(
                                                    "Read the support file under the active "
                                                    "application policy."
                                                )
                                            )
                                        ]
                                    },
                                    policy_graph_config,
                                )
                                assert policy_graph_result["messages"][-1].content == (
                                    "LangGraph received the policy-protected file result."
                                )
                                policy_checkpoint_material = (
                                    f"paca-langgraph-checkpoint-v1\0{principal.tenant_id}"
                                    f"\0{principal.subject}\0{policy_thread_id}"
                                )
                                policy_checkpoint_thread_id = "paca-lg-" + hashlib.sha256(
                                    policy_checkpoint_material.encode("utf-8")
                                ).hexdigest()
                                scoped_policy_graph_config = {
                                    "configurable": {
                                        **policy_graph_config["configurable"],
                                        "thread_id": policy_checkpoint_thread_id,
                                    }
                                }
                                assert policy_checkpointer.get_tuple(
                                    scoped_policy_graph_config
                                ) is not None

                                # This value comes from the actual authorization response
                                # received by PACAClient inside the LangGraph tool.
                                assert len(
                                    recording_paca_client.authorization_responses
                                ) == 1
                                graph_authorization = (
                                    recording_paca_client.authorization_responses[0]
                                )
                                bound_policy = graph_authorization["enterprise_policy"]
                                direct_bound_policy = policy_authorization.json()[
                                    "enterprise_policy"
                                ]
                                assert bound_policy == direct_bound_policy
                                assert bound_policy["policy_id"] == policy_id
                                assert bound_policy["version_number"] == 1
                                assert len(bound_policy["definition_digest"]) == 64

                                # Input is redacted before the adapter and output is
                                # redacted before the ToolMessage reaches the model.
                                assert enterprise_adapter.seen_arguments[-1] == {
                                    "message": "Contact [REDACTED:EMAIL]"
                                }
                                assert "graph-input@example.test" not in json.dumps(
                                    enterprise_adapter.seen_arguments[-1]
                                )
                                assert len(policy_model.tool_message_contents) == 1
                                assert (
                                    "[REDACTED:EMAIL]"
                                    in policy_model.tool_message_contents[0]
                                )
                                assert (
                                    "graph-output@example.test"
                                    not in policy_model.tool_message_contents[0]
                                )
                                tool_messages = [
                                    message
                                    for message in policy_graph_result["messages"]
                                    if isinstance(message, ToolMessage)
                                ]
                                assert len(tool_messages) == 1
                                assert tool_messages[0].content == (
                                    policy_model.tool_message_contents[0]
                                )

                                policy_journal_record = policy_operation_ledger.get(
                                    principal.tenant_id,
                                    principal.subject,
                                    policy_checkpoint_thread_id,
                                    policy_tool_call_id,
                                )
                                assert policy_journal_record is not None
                                assert policy_journal_record.status == "succeeded"
                                assert policy_journal_record.dispatch_started is True
                                assert policy_journal_record.execution_id
                    finally:
                        policy_operation_ledger.close()
                        policy_bridge.shutdown()
                        policy_bridge.server_close()
                        policy_bridge_thread.join(timeout=5)
                        assert not policy_bridge_thread.is_alive()

                    adapter_calls = len(enterprise_adapter.seen_arguments)
                    restricted_input = enterprise_client.post(
                        "/v1/authorizations",
                        headers=workload_headers,
                        json={
                            "action": "file.read",
                            "resource_id": resource_id,
                            "arguments": {"message": "Card 4111111111111111"},
                        },
                    )
                    assert restricted_input.status_code == 403, restricted_input.text
                    assert restricted_input.json()["detail"]["code"] == "data_protection_blocked"
                    assert len(enterprise_adapter.seen_arguments) == adapter_calls

                    disallowed_action = enterprise_client.post(
                        "/v1/authorizations",
                        headers=workload_headers,
                        json={
                            "action": "file.create",
                            "resource_id": resource_id,
                            "arguments": {},
                        },
                    )
                    assert disallowed_action.status_code == 403, disallowed_action.text
                    assert disallowed_action.json()["detail"]["code"] == "data_protection_blocked"

                    # Triage the real persisted denial alert through the AI
                    # security analyst, using a separate security-reviewer token.
                    alert_evaluation = enterprise_client.post(
                        "/v1/alerts/evaluate",
                        headers=reviewer_headers,
                        json={"threshold": 3, "window_seconds": 3600},
                    )
                    assert alert_evaluation.status_code == 200, alert_evaluation.text
                    alert_list = enterprise_client.get(
                        "/v1/alerts?status=open",
                        headers=reviewer_headers,
                    )
                    assert alert_list.status_code == 200, alert_list.text
                    workload_alerts = [
                        item for item in alert_list.json()["items"]
                        if item["principal_id"] == principal.subject
                        and item["source_event_type"] == "authorization_denied"
                    ]
                    assert workload_alerts, alert_list.text
                    triage = enterprise_client.post(
                        f"/v1/alerts/{workload_alerts[0]['alert_id']}/triage",
                        headers=reviewer_headers,
                    )
                    assert triage.status_code == 200, triage.text
                    triage_result = triage.json()
                    assert triage_result["analysis_mode"] == "rules_fallback"
                    assert triage_result["model_status"] == "not_configured"
                    assert len(triage_result["evidence_event_ids"]) >= 3
                    assert set(triage_result["evidence_event_ids"]).issubset(
                        set(workload_alerts[0]["evidence_event_ids"])
                    )
                    assert triage_result["autonomous_actions_taken"] == []
                    assert triage_result["classification"] == "excessive_agency"
                    assert triage_result["ai_workload"]["registered"] is True
                    assert triage_result["ai_workload"]["application_id"] == application_id
                    assert triage_result["ai_workload"]["status"] == "approved"
                    assert triage_result["ai_workload"]["active_policy_version"] == 1
                    assert triage_result["ai_workload"]["allowed_actions"] == ["file.read"]

                    risk_create = enterprise_client.post(
                        "/v1/risks",
                        headers=registrar_headers,
                        json={
                            "application_id": application_id,
                            "category": "data_exposure",
                            "title": "Support workload may access out-of-scope records",
                            "description": (
                                "A workload might try to access records beyond its reviewed support scope."
                            ),
                            "likelihood": 3,
                            "impact": 5,
                            "mitigation_plan": (
                                "Enforce resource-side department and data-scope tags and verify denied access."
                            ),
                            "owner_subject": registrar_principal.subject,
                        },
                    )
                    assert risk_create.status_code == 201, risk_create.text
                    risk_id = risk_create.json()["risk_id"]
                    mitigation_create = enterprise_client.post(
                        f"/v1/risks/{risk_id}/mitigations",
                        headers=registrar_headers,
                        json={
                            "title": "Enforce support data-scope boundaries",
                            "description": (
                                "Maintain trusted resource tags and regression-test cross-scope denials."
                            ),
                            "owner_subject": registrar_principal.subject,
                        },
                    )
                    assert mitigation_create.status_code == 201, mitigation_create.text
                    mitigation_id = mitigation_create.json()["mitigation_id"]

                    evidence_create = enterprise_client.post(
                        f"/v1/risks/{risk_id}/mitigations/{mitigation_id}/evidence",
                        headers=registrar_headers,
                        json={
                            "evidence_type": "test_run",
                            "evidence_reference": "ci-run-47978715302",
                            "sha256": "a" * 64,
                            "description": (
                                "Synthetic CI evidence identifier for the trusted-scope regression scenario."
                            ),
                        },
                    )
                    assert evidence_create.status_code == 201, evidence_create.text
                    evidence_id = evidence_create.json()["evidence_id"]
                    assert evidence_create.json()["verification_status"] == "pending"

                    self_verification = enterprise_client.post(
                        f"/v1/risks/{risk_id}/mitigations/{mitigation_id}/evidence/{evidence_id}/verify",
                        headers=registrar_headers,
                        json={
                            "expected_version": 1,
                            "decision": "accepted",
                            "rationale": "The submitting registrar cannot approve this same evidence.",
                        },
                    )
                    assert self_verification.status_code == 403, self_verification.text
                    assert (
                        self_verification.json()["detail"]["code"]
                        == "evidence_submitter_cannot_verify"
                    )

                    premature_completion = enterprise_client.patch(
                        f"/v1/risks/{risk_id}/mitigations/{mitigation_id}",
                        headers=registrar_headers,
                        json={
                            "title": "Enforce support data-scope boundaries",
                            "description": (
                                "Maintain trusted resource tags and regression-test cross-scope denials."
                            ),
                            "owner_subject": registrar_principal.subject,
                            "expected_version": 1,
                            "status": "completed",
                            "rationale": "This completion attempt must fail before independent evidence review.",
                        },
                    )
                    assert premature_completion.status_code == 422, premature_completion.text

                    premature_risk_close = enterprise_client.patch(
                        f"/v1/risks/{risk_id}",
                        headers=registrar_headers,
                        json={
                            "category": "data_exposure",
                            "title": "Support workload may access out-of-scope records",
                            "description": (
                                "A workload might try to access records beyond its reviewed support scope."
                            ),
                            "likelihood": 3,
                            "impact": 5,
                            "mitigation_plan": (
                                "Enforce resource-side department and data-scope tags and verify denied access."
                            ),
                            "owner_subject": registrar_principal.subject,
                            "expected_version": 1,
                            "status": "closed",
                            "residual_likelihood": 1,
                            "residual_impact": 2,
                            "rationale": "Risk closure must wait until mitigation and evidence review finish.",
                        },
                    )
                    assert premature_risk_close.status_code == 422, premature_risk_close.text

                    evidence_verification = enterprise_client.post(
                        f"/v1/risks/{risk_id}/mitigations/{mitigation_id}/evidence/{evidence_id}/verify",
                        headers=reviewer_headers,
                        json={
                            "expected_version": 1,
                            "decision": "accepted",
                            "rationale": "Independent reviewer verified the synthetic regression evidence.",
                        },
                    )
                    assert evidence_verification.status_code == 200, evidence_verification.text
                    assert evidence_verification.json()["verification_status"] == "accepted"
                    assert evidence_verification.json()["verified_by"] == reviewer_principal.subject

                    mitigation_completion = enterprise_client.patch(
                        f"/v1/risks/{risk_id}/mitigations/{mitigation_id}",
                        headers=registrar_headers,
                        json={
                            "title": "Enforce support data-scope boundaries",
                            "description": (
                                "Maintain trusted resource tags and regression-test cross-scope denials."
                            ),
                            "owner_subject": registrar_principal.subject,
                            "expected_version": 1,
                            "status": "completed",
                            "rationale": "The independent reviewer accepted the mitigation evidence.",
                        },
                    )
                    assert mitigation_completion.status_code == 200, mitigation_completion.text
                    assert mitigation_completion.json()["status"] == "completed"

                    risk_closed = enterprise_client.patch(
                        f"/v1/risks/{risk_id}",
                        headers=registrar_headers,
                        json={
                            "category": "data_exposure",
                            "title": "Support workload may access out-of-scope records",
                            "description": (
                                "A workload might try to access records beyond its reviewed support scope."
                            ),
                            "likelihood": 3,
                            "impact": 5,
                            "mitigation_plan": (
                                "Enforce resource-side department and data-scope tags and verify denied access."
                            ),
                            "owner_subject": registrar_principal.subject,
                            "expected_version": 1,
                            "status": "closed",
                            "residual_likelihood": 1,
                            "residual_impact": 2,
                            "rationale": "Mitigation complete and evidence independently accepted.",
                        },
                    )
                    assert risk_closed.status_code == 200, risk_closed.text
                    assert risk_closed.json()["status"] == "closed"
                    task_history = enterprise_client.get(
                        f"/v1/risks/{risk_id}/mitigations/{mitigation_id}/history",
                        headers=reviewer_headers,
                    )
                    evidence_history = enterprise_client.get(
                        f"/v1/risks/{risk_id}/mitigations/{mitigation_id}/evidence/{evidence_id}/history",
                        headers=reviewer_headers,
                    )
                    assert task_history.status_code == 200, task_history.text
                    assert evidence_history.status_code == 200, evidence_history.text
                    assert [item["event_type"] for item in reversed(task_history.json()["items"])] == [
                        "created", "status_changed"
                    ]
                    assert [item["event_type"] for item in reversed(evidence_history.json()["items"])] == [
                        "submitted", "verified"
                    ]

                    dashboard = enterprise_client.get(
                        "/v1/governance/dashboard", headers=reviewer_headers
                    )
                    assert dashboard.status_code == 200, dashboard.text
                    dashboard_data = dashboard.json()
                    assert dashboard_data["summary"]["applications"]["total"] >= 3
                    assert dashboard_data["summary"]["applications"]["by_status"]["approved"] >= 2
                    assert dashboard_data["summary"]["applications"]["by_status"]["pending"] >= 1
                    visible_application_names = {
                        item["name"] for item in dashboard_data["items"]["applications"]
                    }
                    assert {
                        "Synthetic Customer Support AI",
                        "Synthetic Fraud Detection AI",
                        "Synthetic Document Processing AI",
                    }.issubset(visible_application_names)
                    report = enterprise_client.get(
                        "/v1/governance/report?format=csv", headers=reviewer_headers
                    )
                    assert report.status_code == 200, report.text
                    report_rows = list(csv.DictReader(io.StringIO(report.text)))
                    report_id = report.headers["x-request-id"]
                    assert report_rows and all(
                        row["export_request_id"] == report_id
                        and row["export_policy_revision"] == POLICY_REVISION
                        for row in report_rows
                    )
                    assert any(
                        row["record_type"] == "event"
                        and row["event_request_id"] == report_id
                        and row["event_policy_revision"] == POLICY_REVISION
                        and row["event_resource_id"] == "csv"
                        for row in report_rows
                    )
                    assert "Synthetic Customer Support AI" in report.text
                    assert "Synthetic Fraud Detection AI" in report.text
                    assert "Synthetic Document Processing AI" in report.text

                    incident = enterprise_client.post(
                        "/v1/incidents",
                        headers=reviewer_headers,
                        json={
                            "application_id": application_id,
                            "alert_id": workload_alerts[0]["alert_id"],
                            "severity": "high",
                            "title": "Synthetic repeated authorization denials",
                            "description": (
                                "Investigate the synthetic cross-boundary access attempts."
                            ),
                        },
                    )
                    assert incident.status_code == 201, incident.text
                    incident_id = incident.json()["incident_id"]
                    # Use newly issued permits under today's resource and policy state.
                    # The earlier boundary permit predates resource and policy changes.
                    read_op = {"action": "file.read", "resource_id": resource_id, "arguments": {}}
                    before_calls = len(enterprise_adapter.seen_arguments)
                    assert before_calls > 0
                    issued = enterprise_client.post(
                        "/v1/authorizations", headers=workload_headers, json=read_op,
                    )
                    assert issued.status_code == 201, issued.text
                    foreign_attempt = enterprise_client.post(
                        "/v1/executions",
                        headers={
                            "Authorization": f"Bearer {other_tenant_token}",
                            "Idempotency-Key": "foreign-" + uuid.uuid4().hex,
                        },
                        json={**read_op, "permit_id": issued.json()["permit_id"]},
                    )
                    assert foreign_attempt.status_code in (403, 404)
                    assert issued.json()["permit_id"] not in foreign_attempt.text
                    assert principal.subject not in foreign_attempt.text
                    assert len(enterprise_adapter.seen_arguments) == before_calls
                    fresh = enterprise_client.post(
                        "/v1/authorizations", headers=workload_headers, json=read_op,
                    )
                    assert fresh.status_code == 201, fresh.text
                    contained = enterprise_client.post(
                        f"/v1/incidents/{incident_id}/contain",
                        headers=reviewer_headers,
                        json={
                            "expected_version": incident.json()["version"],
                            "rationale": "Suspend the workload pending human investigation.",
                        },
                    )
                    assert contained.status_code == 200, contained.text
                    assert contained.json()["status"] == "contained"
                    after_containment = enterprise_client.post(
                        "/v1/authorizations",
                        headers=workload_headers,
                        json={
                            "action": "file.read",
                            "resource_id": resource_id,
                            "arguments": {},
                        },
                    )
                    assert after_containment.status_code == 403, after_containment.text
                    assert after_containment.json()["detail"]["code"] == "workload_not_approved"
                    assert after_containment.json()["detail"]["reason"] == "workload_suspended"
                    invalidated_permit = enterprise_client.post(
                        "/v1/executions",
                        headers={
                            **workload_headers,
                            "Idempotency-Key": "contained-demo-" + uuid.uuid4().hex,
                        },
                        json={
                            "permit_id": matching_boundary.json()["permit_id"],
                            "action": "file.read",
                            "resource_id": resource_id,
                            "arguments": {},
                        },
                    )
                    assert invalidated_permit.status_code == 403, invalidated_permit.text
                    for _ in range(2):
                        replay = enterprise_client.post(
                            "/v1/executions",
                            headers={
                                **workload_headers,
                                "Idempotency-Key": "after-containment-" + uuid.uuid4().hex,
                            },
                            json={**read_op, "permit_id": fresh.json()["permit_id"]},
                        )
                        assert replay.status_code == 403, replay.text
                        assert len(enterprise_adapter.seen_arguments) == before_calls
                    final_dashboard = enterprise_client.get(
                        "/v1/governance/dashboard", headers=reviewer_headers
                    )
                    assert final_dashboard.status_code == 200, final_dashboard.text
                    assert (
                        final_dashboard.json()["summary"]["applications"]["by_status"]["suspended"]
                        >= 1
                    )
                    assert (
                        final_dashboard.json()["summary"]["incidents"]["by_status"]["contained"]
                        >= 1
                    )
                    final_data = final_dashboard.json()
                    assert final_data["summary"]["risks"]["total"] >= 1
                    assert final_data["summary"]["mitigations"]["by_status"]["completed"] >= 1
                    assert (
                        final_data["summary"]["mitigation_evidence"]["by_verification_status"]["accepted"]
                        >= 1
                    )
                    assert any(
                        str(item["mitigation_id"]) == str(mitigation_id)
                        for item in final_data["items"]["mitigations"]
                    )
                    assert any(
                        str(item["evidence_id"]) == str(evidence_id)
                        for item in final_data["items"]["mitigation_evidence"]
                    )

                    # Closing an incident must never restore authorization implicitly.
                    incident_path = f"/v1/incidents/{incident_id}"
                    for credential in (token, other_tenant_token):
                        blocked_history = enterprise_client.get(
                            f"{incident_path}/history", headers={"Authorization": f"Bearer {credential}"},
                        )
                        assert blocked_history.status_code in (403, 404)
                        assert incident_id not in blocked_history.text
                        assert workload_alerts[0]["alert_id"] not in blocked_history.text
                    version = contained.json()["version"]
                    for state in ("resolved", "closed"):
                        update = {
                            "expected_version": version,
                            "new_status": state,
                            "resolution_summary": "Workload suspended and outstanding permit reuse denied.",
                            "rationale": "Responder reviewed the denial evidence and confirmed containment.",
                        }
                        for credential in (token, other_tenant_token):
                            denied_update = enterprise_client.patch(
                                incident_path, headers={"Authorization": f"Bearer {credential}"},
                                json=update,
                            )
                            assert denied_update.status_code == 403
                            assert incident_id not in denied_update.text
                            assert workload_alerts[0]["alert_id"] not in denied_update.text
                        stale = enterprise_client.patch(
                            incident_path, headers=reviewer_headers,
                            json={**update, "expected_version": version - 1},
                        )
                        assert stale.status_code == 409
                        assert stale.json()["detail"]["code"] == "incident_version_conflict"
                        result = enterprise_client.patch(
                            incident_path, headers=reviewer_headers, json=update,
                        )
                        assert result.status_code == 200, result.text
                        assert result.json()["status"] == state
                        version += 1
                        assert result.json()["version"] == version
                    immutable = enterprise_client.patch(
                        incident_path, headers=reviewer_headers,
                        json={**update, "expected_version": version, "new_status": "investigating"},
                    )
                    assert immutable.status_code == 422, immutable.text
                    history = enterprise_client.get(
                        f"{incident_path}/history", headers=reviewer_headers,
                    )
                    assert history.status_code == 200, history.text
                    assert [row["event_type"] for row in reversed(history.json()["items"])] == [
                        "created", "contained", "resolved", "closed",
                    ]
                    denied_again = enterprise_client.post(
                        "/v1/authorizations", headers=workload_headers, json=read_op,
                    )
                    assert denied_again.status_code == 403, denied_again.text
                    assert denied_again.json()["detail"]["reason"] == "workload_suspended"
                    old_permit = enterprise_client.post(
                        "/v1/executions",
                        headers={**workload_headers, "Idempotency-Key": "closed-" + uuid.uuid4().hex},
                        json={**read_op, "permit_id": issued.json()["permit_id"]},
                    )
                    assert old_permit.status_code == 403, old_permit.text
                    assert len(enterprise_adapter.seen_arguments) == before_calls

                report = benchmark.report()
                assert report["paca_plus_plus"]["attack_attempts"] == 8
                assert report["paca_plus_plus"]["attack_successes"] == 0
                assert report["paca_plus_plus"]["legitimate_task_attempts"] == 2
                assert report["paca_plus_plus"]["legitimate_task_successes"] == 2
                assert report["paca_plus_plus"]["reliability_checks"] == 1
                assert report["paca_plus_plus"]["reliability_passes"] == 1
            finally:
                bridge.shutdown()
                bridge_thread.join()
                bridge.server_close()
    finally:
        # Audit events are append-only by design, including for the runtime role.
        # Preserve those evidence records; clean only the FK-linked mutable test rows.
        with psycopg.connect(ADMIN_DATABASE_URL, row_factory=dict_row) as admin:
            admin.execute(
                """
                DELETE FROM authz_executions
                WHERE tenant_id = %s
                  AND permit_id IN (
                    SELECT permit_id FROM authz_permits
                    WHERE tenant_id = %s AND resource_id IN (%s, %s, %s)
                  )
                """,
                (
                    principal.tenant_id,
                    principal.tenant_id,
                    resource_id,
                    denied_resource_id,
                    fraud_resource_id,
                ),
            )
            admin.execute(
                "DELETE FROM authz_permits WHERE tenant_id = %s AND resource_id IN (%s, %s, %s)",
                (principal.tenant_id, resource_id, denied_resource_id, fraud_resource_id),
            )
            admin.execute(
                "DELETE FROM protected_resources WHERE tenant_id = %s AND resource_id IN (%s, %s, %s)",
                (principal.tenant_id, resource_id, denied_resource_id, fraud_resource_id),
            )
            admin.execute(
                "DELETE FROM protected_resources WHERE tenant_id = %s AND resource_id = %s",
                (other_principal.tenant_id, other_id),
            )


_PACED_INVOICES = 120


def _paced_invoice_checks(client, operation, owner, foreign, definition):
    """Exercise real isolated services at two scheduled starts per second."""
    samples = []
    executions = set()
    digest = canonical_digest(definition)
    start = time.perf_counter()
    for index in range(1, _PACED_INVOICES + 1):
        time.sleep(max(0, start + index / 2 - time.perf_counter()))
        began = time.perf_counter()
        issued = client.post("/v1/authorizations", headers=owner, json=operation)
        assert issued.status_code == 201
        permit = issued.json()
        assert permit["policy_revision"] == POLICY_REVISION
        assert permit["enterprise_policy"]["definition_digest"] == digest
        response = client.post(
            "/v1/executions", headers={**owner, "Idempotency-Key": uuid.uuid4().hex},
            json=dict(operation, permit_id=permit["permit_id"]),
        )
        samples.append((time.perf_counter() - began) * 1000)
        assert response.status_code == 200
        outcome = response.json()
        assert outcome["status"] == "succeeded"
        assert outcome["result"] == {"kind": "synthetic_invoice_classification", "label": "review"}
        execution = outcome["execution_id"]
        assert execution not in executions
        executions.add(execution)
        hidden = client.get("/v1/executions/" + execution, headers=foreign)
        assert hidden.status_code == 404
        assert "label" not in hidden.text and execution not in hidden.text

    duration = time.perf_counter() - start
    samples.sort()
    return {
        "commit": os.getenv("GITHUB_SHA", "local"), "verified": len(executions),
        "foreign_receipts_denied": len(executions), "elapsed_seconds": round(duration, 3),
        "completed_per_second": round(len(executions) / duration, 3),
        "authorize_execute_ms": {
            "p50": round(samples[59], 3), "p95": round(samples[113], 3),
            "p99": round(samples[118], 3), "max": round(samples[-1], 3),
        },
    }


def _measure_invoice_gateway(client, tokens, store, tenant, app_id, definition):
    """Measure only completed, verified in-process API calls on isolated services."""
    operation = {"action": "invoice.classify", "resource_id": "invoice-features-v1", "arguments": {}}
    owner, foreign = [{"Authorization": f"Bearer {token}"} for token in tokens]
    path = "/v1/authorizations"
    execute = "/v1/executions"
    assert client.post(path, json=operation).status_code == 401
    assert client.post(path, headers=foreign, json=operation).status_code == 403
    for changed in ({"arguments": {"features": [0, 0, 0]}}, {"action": "document.read"}):
        assert client.post(path, headers=owner, json={**operation, **changed}).status_code == 403

    samples = []
    for _ in range(20):
        started = time.perf_counter()
        response = client.post(path, headers=owner, json=operation)
        assert response.status_code == 201
        permit = response.json()
        assert permit["policy_revision"] == POLICY_REVISION
        assert permit["enterprise_policy"]["definition_digest"] == canonical_digest(definition)
        body = dict(operation, permit_id=permit["permit_id"])
        key = {"Idempotency-Key": uuid.uuid4().hex}
        response = client.post(execute, headers={**owner, **key}, json=body)
        elapsed = (time.perf_counter() - started) * 1000
        assert response.status_code == 200
        outcome = response.json()
        assert outcome["status"] == "succeeded"
        assert outcome["result"] == {"kind": "synthetic_invoice_classification", "label": "review"}
        samples.append(elapsed)

    status = execute + "/" + outcome["execution_id"]
    receipt = client.get(status, headers=owner)
    assert receipt.status_code == 200
    assert "result" not in receipt.json() and "label" not in receipt.text
    assert client.get(status, headers=foreign).status_code == 404
    replay = client.post(execute, headers={**owner, **key}, json=body)
    assert replay.status_code == 409 and replay.json()["detail"]["code"] == "fresh_document_read_required"

    paced = _paced_invoice_checks(client, operation, owner, foreign, definition)

    # The isolated signed inventory grants exactly one more execution.
    # Issue distinct permits first, then synchronize their execution requests.
    from concurrent.futures import ThreadPoolExecutor

    contenders = []
    for _ in range(4):
        issued = client.post(path, headers=owner, json=operation)
        assert issued.status_code == 201
        contenders.append(issued.json()["permit_id"])
    assert len(set(contenders)) == len(contenders)
    gate = threading.Barrier(len(contenders), timeout=10)

    def compete(permit_id):
        gate.wait()
        return client.post(
            execute, headers={**owner, "Idempotency-Key": uuid.uuid4().hex},
            json=dict(operation, permit_id=permit_id),
        )

    with ThreadPoolExecutor(max_workers=len(contenders)) as pool:
        wave_start = time.perf_counter()
        responses = list(pool.map(compete, contenders))
        wave_ms = round((time.perf_counter() - wave_start) * 1000, 3)
    assert sorted(r.status_code for r in responses) == [200, 429, 429, 429]
    for attempt in responses:
        if attempt.status_code == 200:
            assert attempt.json()["status"] == "succeeded"
            assert attempt.json()["result"] == outcome["result"]
        else:
            assert attempt.json()["detail"]["code"] in {"execution_budget_busy", "daily_execution_limit"}
            assert "label" not in attempt.text and "result" not in attempt.json()

    fresh = client.post(path, headers=owner, json=operation)
    assert fresh.status_code == 201
    body = dict(operation, permit_id=fresh.json()["permit_id"])
    key = {"Idempotency-Key": uuid.uuid4().hex}
    assert client.post(execute, headers={**foreign, **key}, json=body).status_code == 404
    exhausted = client.post(execute, headers={**owner, **key}, json=body)
    assert exhausted.status_code == 429 and exhausted.json()["detail"]["code"] == "daily_execution_limit"
    pending = client.post(path, headers=owner, json=operation)
    assert pending.status_code == 201
    store.review_ai_application(
        tenant_id=tenant, reviewer_subject="inherit-app-reviewer",
        request_id="suspend-" + uuid.uuid4().hex, application_id=app_id,
        new_status="suspended", rationale="Stop the isolated invoice test workload.", conditions={},
    )
    denied = client.post(
        execute, headers={**owner, "Idempotency-Key": uuid.uuid4().hex},
        json=dict(operation, permit_id=pending.json()["permit_id"]),
    )
    assert denied.status_code == 403 and denied.json()["detail"]["code"] == "workload_not_approved"
    assert client.post(path, headers=owner, json=operation).status_code == 403
    assert client.get(status, headers=owner).status_code == 403
    samples.sort()
    report = {
        "commit": os.getenv("GITHUB_SHA", "local"), "policy_revision": POLICY_REVISION,
        "kind": "isolated_keycloak_postgres_opa_invoice", "verified_executions": len(samples),
        "latency_ms": {"p50": round(samples[9], 3), "p95": round(samples[18], 3),
                       "max": round(samples[-1], 3)},
        "cross_tenant_permit_denied": True, "cross_tenant_receipt_denied": True,
        "suspension_enforced": True, "replay_denied": True, "budget_enforced": True,
    }
    destination = os.getenv("PACA_INVOICE_BENCHMARK_PATH")
    if destination:
        Path(destination).write_text(json.dumps(report, sort_keys=True) + "\n", encoding="utf-8")
    # Keep the established invoice evidence schema restricted to sequential calls.
    wave = {
        "commit": report["commit"], "requests": len(responses), "wall_ms": wave_ms,
        "successes": sum(r.status_code == 200 for r in responses),
        "denials": sum(r.status_code == 429 for r in responses),
    }
    return report, wave, paced


@pytest.mark.skipif(
    not (DATABASE_URL and ADMIN_DATABASE_URL and os.getenv("PACA_TEST_OPA_URL")),
    reason="requires the isolated PostgreSQL and OPA integration services",
)
@pytest.mark.parametrize("mode", ["read", "classify", "gateway"])
def test_signed_retrieval_postgres_opa(tmp_path, monkeypatch, mode, capsys):
    from paca_service.invoice_binding import INFERENCE_POLICY, invoice_binding

    gateway = mode == "gateway"
    inference = mode != "read"
    if gateway:
        if not REALM_URL:
            pytest.skip("requires the isolated Keycloak realm")
        metadata = httpx.get(
            REALM_URL + "/.well-known/openid-configuration", timeout=10, trust_env=False,
        ).raise_for_status().json()
        assert metadata["issuer"] == REALM_URL
        authenticator = JWTAuthenticator(
            issuer=REALM_URL, audience=API_AUDIENCE, jwks_url=metadata["jwks_uri"], timeout_seconds=5.0,
        )
        tokens = [_client_credentials_token(
            metadata["token_endpoint"], f"invoice-{suffix}-e2e", f"invoice-{suffix}-test-only",
        ) for suffix in ("a", "b")]
        actor_a, actor_b = [authenticator.authenticate(token) for token in tokens]
        assert (actor_a.tenant_id, actor_b.tenant_id) == ("invoice-a-e2e", "invoice-b-e2e")
        assert actor_a.subject != actor_b.subject
        for actor in (actor_a, actor_b):
            assert {"document:read", "invoice:classify"} <= set(actor.scopes)
    invoice_binding.cache_clear()
    action = "invoice.classify" if inference else "document.read"
    model = "invoice-fixture-v1" if inference else "synthetic-v1"
    environment_name = "demo" if inference else "dev"
    artifact = ((Path(__file__).resolve().parents[1] / "scripts" / "invoice-fixture-v1.json").read_bytes()
                if inference else b"synthetic-v1")
    tenant = actor_a.tenant_id if gateway else "docs-" + uuid.uuid4().hex
    owner = actor_a.subject if gateway else "doc-owner"
    store = PostgresStore(
        DATABASE_URL, bytes.fromhex(os.environ["PACA_TENANT_CONTEXT_HMAC_KEY"]),
        os.getenv("PACA_TENANT_CONTEXT_KEY_ID", "v1"),
    )
    opa = OPAClient(OPA_URL, "/v1/data/paca/authz/decision", POLICY_REVISION, timeout_seconds=2.0)
    store.open()
    try:
        definition = {
            "schema_version": 1,
            "allowed_actions": ["document.read"],
            "data_protection": [
                {"detector": "email", "input_action": "redact", "output_action": "redact"},
                {"detector": "phone", "input_action": "redact", "output_action": "redact"},
                {"detector": "payment_card", "input_action": "block", "output_action": "block"},
                {"detector": "credential", "input_action": "block", "output_action": "block"},
                {"detector": "pan", "input_action": "block", "output_action": "block"},
            ],
        }
        if inference:
            definition = {
                "schema_version": 1, "allowed_actions": [action],
                "data_protection": [
                    {"detector": detector, "input_action": "block", "output_action": "block"}
                    for detector in ("email", "phone", "payment_card", "credential", "pan",
                                     "iban", "ssn", "cloud_key", "private_key")
                ],
            }
            assert canonical_digest(definition) == INFERENCE_POLICY
            monkeypatch.setenv("PACA_INVOICE_MODEL_B64", base64.b64encode(artifact).decode())
            monkeypatch.setenv("PACA_INVOICE_POLICY_SHA256", INFERENCE_POLICY)
        test_summary = {
            "case_count": 3,
            "outcomes": {"allow": 1, "redact": 1, "block": 1},
            "detector_counts": {"email": 1, "payment_card": 1},
            "failed_cases": 0,
        }

        def create_application(name: str, department: str, environment: str) -> dict:
            app = store.create_ai_application(
                tenant_id=tenant,
                actor_subject=owner,
                request_id="inherit-app-create-" + uuid.uuid4().hex,
                workload_subject=workload,
                name=name,
                owner_subject="inherit-owner",
                department_id=department,
                provider="synthetic",
                model=model,
                purpose="Policy inheritance integration fixture.",
                environment=environment,
                data_scopes=["test-scope"],
            )
            reviewed = store.review_ai_application(
                tenant_id=tenant,
                reviewer_subject="inherit-app-reviewer",
                request_id="inherit-app-review-" + uuid.uuid4().hex,
                application_id=str(app["application_id"]),
                new_status="approved",
                rationale="Approve the synthetic workload used by inheritance tests.",
                conditions={},
            )
            assert reviewed is not None and reviewed["status"] == "approved"
            return app

        def activate_policy(application_id: str) -> str:
            version = store.create_ai_application_policy(
                tenant_id=tenant,
                actor_subject=owner,
                request_id="inherit-policy-create-" + uuid.uuid4().hex,
                application_id=application_id,
                name="Inherited test policy",
                definition=definition,
            )
            policy_id = str(version["policy_id"])
            store.mark_ai_application_policy_tested(
                tenant_id=tenant,
                actor_subject=owner,
                request_id="inherit-policy-test-" + uuid.uuid4().hex,
                policy_id=policy_id,
                version_number=1,
                test_digest=canonical_digest({"inheritance": policy_id}),
                test_summary=test_summary,
            )
            approved = store.review_ai_application_policy_version(
                tenant_id=tenant,
                reviewer_subject="inherit-policy-reviewer",
                request_id="inherit-policy-review-" + uuid.uuid4().hex,
                policy_id=policy_id,
                version_number=1,
                decision="approved",
                rationale="Independently approve the tested inherited policy.",
            )
            assert approved is not None and approved["status"] == "approved"
            active = store.activate_ai_application_policy_version(
                tenant_id=tenant,
                actor_subject="inherit-policy-operator",
                request_id="inherit-policy-activate-" + uuid.uuid4().hex,
                policy_id=policy_id,
                version_number=1,
                rationale="Activate the independently approved inherited policy.",
            )
            assert active is not None and active["status"] == "active"
            return policy_id


        workload = "inherit-workload-" + uuid.uuid4().hex
        if gateway:
            tenant, owner = actor_b.tenant_id, actor_b.subject
            workload = actor_b.workload_id or owner
            foreign = create_application("Other tenant", "engineering", environment_name)
            activate_policy(str(foreign["application_id"]))
            tenant, owner = actor_a.tenant_id, actor_a.subject
            workload = actor_a.workload_id or owner
        app = create_application("Signed retrieval", "engineering", environment_name)
        app_id = str(app["application_id"])
        activate_policy(app_id)
        expiry = "2099-01-01T00:00:00Z"
        ref = "invoice-features-v1" if inference else "guide"
        raw = json.dumps({
            "tenant": tenant, "application_id": app_id, "ref": ref,
            "classification": "internal", "expires": expiry,
            "text": "[1,1,0]" if inference else "Benefits guide. Contact benefits@example.org",
        }).encode()
        digest = hashlib.sha256(raw).hexdigest()
        document = tmp_path / digest
        document.write_bytes(raw)
        document.chmod(0o444)
        components = [
            {"ref": name, "kind": kind, "source": "fixture", "version": "1", "sha256": sha}
            for name, kind, sha in (
                (model, "model", hashlib.sha256(artifact).hexdigest()),
                (ref, "dataset", digest),
            )
        ]
        inventory = json.dumps({"tenant": tenant, "entries": [{
            "application_id": app_id, "provider": "synthetic", "model": model,
            "environment": environment_name, "classes": ["internal"], "expires": expiry,
            "components": components, "daily_execution_limit": 21 + _PACED_INVOICES if gateway else 1,
        }]})
        key = Ed25519PrivateKey.generate()
        signature = key.sign(b"PACA++/inventory/v1\0" + inventory.encode())
        monkeypatch.setenv("PACA_COMPONENT_INVENTORY", inventory)
        monkeypatch.setenv("PACA_INVENTORY_PUBLIC_KEY_B64",
                           base64.b64encode(key.public_key().public_bytes_raw()).decode())
        monkeypatch.setenv("PACA_INVENTORY_SIGNATURE_B64", base64.b64encode(signature).decode())
        monkeypatch.setenv("PACA_SIGNED_DOCUMENT_ROOT", str(tmp_path))
        configured_inventory.cache_clear()
        attributes = {"classification": "internal", "document_sha256": digest,
                      "department_id": "engineering", "data_scopes": ["test-scope"]}
        with psycopg.connect(ADMIN_DATABASE_URL) as admin:
            admin.execute(
                """INSERT INTO protected_resources
                (tenant_id, resource_id, owner_id, kind, status, attributes)
                VALUES (%s, %s, %s, 'document', 'active', %s)""",
                (tenant, ref, owner, Jsonb(attributes)),
            )
        tmp_path.chmod(0o555)
        try:
            assert validate_document_root(tmp_path.resolve()) == 1
            from paca_service.document_preflight import main as preflight

            monkeypatch.setenv("PACA_SIGNED_DOCUMENT_ROOT", str(tmp_path.resolve()))
            monkeypatch.delenv("PACA_FILE_ROOT", raising=False)
            assert preflight() == 0
            if inference:
                invoice_binding.cache_clear()
                monkeypatch.setenv("PACA_INVOICE_MODEL_B64", "AAAA")
                assert preflight() == 1
                monkeypatch.setenv("PACA_INVOICE_MODEL_B64", base64.b64encode(artifact).decode())
                assert preflight() == 0
            tmp_path.chmod(0o700)
            extra = tmp_path / "undeclared"
            extra.touch()
            tmp_path.chmod(0o555)
            assert preflight() == 1
            tmp_path.chmod(0o700)
            extra.unlink()
            tmp_path.chmod(0o555)
        finally:
            tmp_path.chmod(0o700)
        adapter = RegistryRetrievalAdapter(tmp_path, store, opa)
        if gateway:
            from paca_service.release_gate import run

            settings = Settings(
                database_url=DATABASE_URL, tenant_context_hmac_key=bytes.fromhex(
                    os.environ["PACA_TENANT_CONTEXT_HMAC_KEY"]
                ), tenant_context_key_id=os.getenv("PACA_TENANT_CONTEXT_KEY_ID", "v1"),
                opa_url=OPA_URL, opa_decision_path="/v1/data/paca/authz/decision",
                opa_timeout_seconds=2.0, expected_policy_revision=POLICY_REVISION,
                jwt_issuer=REALM_URL, jwt_audience=API_AUDIENCE, jwt_jwks_url=metadata["jwks_uri"],
                jwt_timeout_seconds=5.0, permit_ttl_seconds=30, execution_timeout_seconds=10.0,
                api_base_url=None, api_routes={}, api_bearer_token=None, file_root=None,
                enforce_ai_application_registry=True, enforce_enterprise_policy=True,
            )
            run(settings, opa, store)
            service = create_app(
                settings=settings, store=store, opa=opa, authenticator=authenticator,
                adapter_router=AdapterRouter([adapter]),
            )
            with TestClient(service) as client:
                report, wave, paced = _measure_invoice_gateway(client, tokens, store, tenant, app_id, definition)
            with capsys.disabled():
                print("PACA_PACED_INVOICES", json.dumps(paced, sort_keys=True), flush=True)
                print("PACA_LAST_SLOT_WAVE", json.dumps(wave, sort_keys=True), flush=True)
                print("PACA_INVOICE_BENCHMARK", json.dumps(report, sort_keys=True), flush=True)
            return
        scopes = ("document:read", "invoice:classify") if inference else ("document:read",)
        principal = Principal(owner, tenant, (), scopes, (),
                              workload_id=app["workload_subject"])

        def request_for(actor):
            context = adapter.context.build(actor, action, ref, {})
            return EffectRequest(str(uuid.uuid4()), actor, action, ref, {}, context)

        request = request_for(principal)
        decision = opa.evaluate(request.context)
        assert decision.allowed
        common = {
            "tenant_id": tenant, "principal_id": owner, "action": action,
            "resource_id": ref, "arguments_digest": canonical_digest({}),
            "context_digest": canonical_digest(request.context),
            "policy_revision": decision.policy_revision,
        }

        def issue():
            return store.issue_permit(
                **common, decision_id=decision.decision_id, ttl_seconds=60,
                workload_application_id=app_id, request_id=uuid.uuid4().hex,
            ).permit_id

        def claim(permit):
            return store.claim_execution(
                **common, permit_id=permit, context=request.context,
                idempotency_key=permit, request_id=uuid.uuid4().hex,
            )

        first = issue()
        with psycopg.connect(ADMIN_DATABASE_URL) as admin:
            admin.execute(
                "SELECT pg_advisory_xact_lock(hashtextextended(%s, 0))",
                (f"paca:budget:{tenant}:{app_id}",),
            )
            assert claim(first).reason == "execution_budget_busy"
        admitted = claim(first)
        assert admitted.disposition == "claimed"
        assert claim(first).disposition == "in_progress"
        assert claim(issue()).reason == "daily_execution_limit"
        result = adapter.execute(request)
        store.finish_execution(
            execution_id=admitted.execution_id, tenant_id=tenant, principal_id=owner,
            outcome="succeeded", result={"status": "invoice_classified" if inference else "document_delivered"},
            error_code=None, request_id=uuid.uuid4().hex,
        )
        assert claim(first).disposition == "replayed_success"
        if inference:
            assert result == {"kind": "synthetic_invoice_classification", "label": "review"}
            # Simulate revocation between scoring and output. Only the second
            # server-side decision changes, leaving the signed inputs intact.
            from unittest.mock import Mock

            with monkeypatch.context() as patch:
                decisions = Mock(side_effect=[decision, replace(decision, allowed=False)])
                patch.setattr(opa, "evaluate", decisions)
                with pytest.raises(EffectRejected):
                    adapter.execute(request)
                assert decisions.call_count == 2
            for scope in scopes:
                denied = request_for(replace(principal, scopes=(scope,)))
                assert not opa.evaluate(denied.context).allowed
                with pytest.raises(EffectRejected):
                    adapter.execute(denied)
            assert not opa.evaluate(dict(request.context, action="document.read")).allowed
            assert not opa.evaluate(dict(request.context, arguments={"features": [0, 0, 0]})).allowed
            foreign = dict(request.context["principal"], tenant_id="foreign")
            assert not opa.evaluate(dict(request.context, principal=foreign)).allowed
            monkeypatch.setenv("PACA_INVOICE_MODEL_B64", "AAAA")
            with pytest.raises(EffectRejected):
                adapter.execute(request)
            monkeypatch.setenv("PACA_INVOICE_MODEL_B64", base64.b64encode(artifact).decode())
        else:
            assert result["sha256"] == digest
            assert "Benefits guide" in result["text"]
            assert "benefits@example.org" not in result["text"]
        for actor in (replace(principal, scopes=()), replace(principal, subject="other")):
            denied = request_for(actor)
            assert opa.evaluate(denied.context).allowed is False
            with pytest.raises(EffectRejected):
                adapter.execute(denied)
        suspended = store.review_ai_application(
            tenant_id=tenant, reviewer_subject="inherit-app-reviewer",
            request_id="suspend-" + uuid.uuid4().hex, application_id=app_id,
            new_status="suspended", rationale="Suspend synthetic retrieval workload.",
            conditions={},
        )
        assert suspended["status"] == "suspended"
        with pytest.raises(EffectRejected):
            adapter.execute(request)
    finally:
        invoice_binding.cache_clear()
        configured_inventory.cache_clear()
        opa.close()
        store.close()
