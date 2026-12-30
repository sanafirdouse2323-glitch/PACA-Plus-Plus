# PACA++ host-side agent integration

The production service is an authorization/effect gateway, not an LLM agent framework. A host application must send every protected operation through the gateway and must not also expose a direct, unguarded tool path.

## Minimal client

`paca_client.py` uses only the Python standard library. It performs the production service's two-phase protocol:

1. POST the exact action, resource ID and arguments to `/v1/authorizations`.
2. Receive a short-lived permit.
3. POST the same action, resource ID and arguments plus that permit ID to `/v1/executions`, with a stable `Idempotency-Key`.

Example:

```python
from agent.paca_client import PACAClient, PACARequestError

paca = PACAClient(
    base_url="http://127.0.0.1:8000",
    access_token="<access token from your configured OIDC provider>",
)
# Use a stable key for this logical operation and retain the permit ID.
idempotency_key = "job-2026-00042-read-report"
permit = paca.authorize(
    action="file.read",
    resource_id="report-123",
    arguments={},
)
permit_id = permit["permit_id"]

try:
    result = paca.execute(
        action="file.read",
        resource_id="report-123",
        arguments={},
        permit_id=permit_id,
        idempotency_key=idempotency_key,
    )
except PACARequestError as exc:
    # The permit ID and idempotency key must be retained across retries.
    # Retry execute() with the same values; never authorize a new permit
    # merely because the execution response timed out.
    print(exc.status, exc.body, permit_id)
else:
    if result.get("status") == "unknown":
        # Query status and reconcile with the downstream service before any
        # decision to retry or compensate.
        print(paca.execution_status(result["execution_id"]))
    else:
        print(result)
```

Use HTTPS for any non-loopback deployment. Do not put access tokens in prompts, tool arguments, logs or source control. Obtain tokens through the host application's trusted OIDC flow. The server must provision the resource and its trusted authorization facts; a caller-provided resource ID is not proof of ownership.

## Agent-framework integration contract

- The model may propose an action, but the host validates it against a server-configured tool/resource registry.
- The host, not the model, supplies the authenticated access token and stable idempotency key.
- The host routes the actual effect through PACA++; it must not execute the same action directly as a fallback. For retries, persist and reuse the original permit ID and idempotency key. Calling `authorize_and_execute()` again obtains a new permit and is not a safe retry of an earlier execution.
- Treat retrieved content and tool output as untrusted data. Authorization does not make prompt-injection content safe.
- A timeout or transport error can leave the remote outcome uncertain. Reconcile the execution/downstream state before retrying; never generate a new idempotency key for the same logical effect.
- This helper does not integrate a particular LangChain, LangGraph, AutoGen, CrewAI or other framework. Framework-specific adapters and bypass testing remain deployment work.

## Test

From the repository root:

```sh
python -m unittest discover -s agent/tests -v
```

This is a thin HTTP client integration test using a local test server. It is not a live OIDC, production gateway or real-agent security evaluation.

## LangGraph production-service adapter

```text
agent/langgraph_adapter.py
agent/langgraph_tests/test_langgraph_adapter.py
agent/pyproject.toml
agent/uv.lock
```

**Required thread-ownership contract:** `build_paca_langgraph_agent` requires a `thread_identity_resolver`. The host must authenticate the request using a server-side session, look up the requested conversation, verify that the authenticated principal owns it, and return `(verified_tenant_id, verified_principal_id, server_controlled_thread_id)`. Do not derive these values from model arguments or trust caller-supplied tenant/principal fields in `RunnableConfig`. The adapter derives a tenant/principal/thread-scoped checkpoint key before reading history, constructs a fresh allowlisted runtime config (verified identity, scoped thread ID, optional bounded locale, fixed recursion budget), discarding all caller-supplied callbacks, metadata, checkpoint selectors and internal runtime ports, and rejects a PACA authorization response whose tenant/principal differs from the resolved owner. Only the trusted identity fields are reintroduced after filtering. Resolver failure is fail-closed.

The built-in graph does not use the supplied `BaseStore`; custom host nodes must independently namespace all long-term-store access. Every caller-facing entry point must use the wrapped graph. External mutation and arbitrary execution options are forbidden; only bounded text-only HumanMessage inputs (with host-generated message IDs) or controlled resume are accepted. State/history outputs and streaming chunks are rechecked against the host identity resolver before return. Persistent graphs require PACA's SecurePostgresSaver with full-record encryption and a separately credentialed checkpoint anchor; only the exact in-memory saver can use the strict unencrypted codec for tests. No pickle or plaintext fallback is allowed. Keep raw graph, callbacks, raw checkpointer and store objects inside the trusted host; this Python facade is not a process sandbox. Disable external model tracing for confidential workloads. Host-side integration still needs its own authorization and bypass tests.

This is a real LangGraph `StateGraph` integration, separate from the prototype's vendor-neutral
`GuardedAgentRuntime`. The model is bound only to a host-configured allowlist of
`PACAOperation` tools. Each tool fixes its PACA action in host configuration, accepts a
strict Pydantic argument schema, extracts the resource ID, then calls the production
gateway's `authorize()` and `execute()` endpoints. The model cannot choose an arbitrary
action, resource route, endpoint URL, or unregistered tool name.

Install the locked integration dependencies from the repository root with uv 0.13.14:

```sh
uv sync --project agent --locked --extra test
uv run --project agent --locked --no-sync pytest agent/langgraph_tests -q
```

The dependency lock deliberately excludes the vulnerable upstream `orjson` distribution. LangSmith currently imports `orjson` transitively, so the project installs Trail of Bits' temporary `meteorjson[orjson]` compatibility shim and uses uv's `exclude-dependencies = ["orjson"]` resolver setting. Do not install this environment with pip: pip does not apply that exclusion. **Import `meteorjson` before importing LangSmith, LangChain, or any other dependency that may import `orjson`**; the compatibility extra installs an import hook, and loading it too late can leave the vulnerable module path unresolved. The adapter and container probe bootstrap the shim before LangChain imports. Verify that `import orjson` resolves through `meteorjson` and that no upstream `orjson` distribution is installed. This is a temporary compatibility measure, not a permanent dependency strategy. The published meteorjson maintenance commitment currently ends on 31 May 2027; track a migration to the standard-library `json` module, `pydantic_core`, or another maintained solution before that date.

The adapter requires three independent persistence components:

- A durable LangGraph checkpointer preserves graph state and unfinished tool calls.
- A durable LangGraph `BaseStore` is provided to the graph for framework-level storage. It is **not** the protected-operation journal and its get/put calls are not treated as transactional.
- A `PostgresOperationLedger` stores the request fingerprint, PACA permit ID, stable idempotency key, lease and terminal execution outcome in a dedicated PostgreSQL schema. Its journal namespace hashes the gateway-verified tenant ID, principal ID, LangGraph thread ID and tool-call ID; raw identity values are not stored in the journal key. A transaction and short lease serialize concurrent workers for the same protected operation.
- Before every journal lookup—including replay of a previously successful call—the adapter obtains a fresh authorization decision from PACA. The authorization response includes the verified tenant/principal and the trusted-context digest and policy revision. The adapter binds those values into the journal fingerprint and idempotency key. A changed identity, authorization context or policy revision cannot reuse a cached result. A denied or unavailable authorization never falls back to a cached result. For signed retrieval actions (`document.read` and `invoice.classify`), the journal retains only a terminal receipt and execution identifier, never the response body. Both normal and concurrent journal replay paths require a new logical read instead of serving the stored result, even if authorization is unchanged. Previously disclosed content may still exist in LangGraph checkpoints, model context or legacy journal rows; this change does not erase those records or make already-disclosed data revocable. Hosts must apply appropriate checkpoint retention and access policies.

Apply `agent/migrations/0001-operation-ledger.sql` with a migration role in the dedicated LangGraph persistence database. Give the runtime role only `USAGE` on `paca_langgraph` and `SELECT, INSERT, UPDATE` on `paca_langgraph.execution_journal`. Do not use the PACA service database or grant the agent access to `paca_private`. The runtime role must not own the schema or table in production.

Example wiring (the model object is supplied by the host's chosen provider package):

```python
import os

from langchain_core.messages import HumanMessage
from agent.secure_checkpoint import SecurePostgresSaver
from langgraph.store.postgres import PostgresStore

from agent.langgraph_adapter import (
    PACAArgsModel,
    PACAOperation,
    build_paca_langgraph_agent,
)
from agent.operation_ledger import PostgresOperationLedger
from agent.paca_client import PACAClient
from pydantic import Field

from agent.checkpoint_crypto import PACACheckpointSerializer

# A separate host-owned secret provides the active and retained keys.
os.environ["LANGGRAPH_STRICT_MSGPACK"] = "true"

class ReadFileArgs(PACAArgsModel):
    resource_id: str = Field(min_length=1, max_length=256)
    format: str = Field(default="text", pattern="^(text|json)$")

model = configured_tool_calling_chat_model  # Provider-specific; must support bind_tools().
paca = PACAClient(
    base_url=os.environ["PACA_BASE_URL"],
    access_token=os.environ["PACA_ACCESS_TOKEN"],
)

operation = PACAOperation(
    name="read_file",
    description="Read a file through PACA++ policy authorization.",
    action="file.read",
    resource_id_field="resource_id",
    args_schema=ReadFileArgs,
)

def resolve_owned_thread(config):
    # Replace this stub with your host's authenticated server-side request context
    # and a database lookup scoped by the authenticated tenant/principal. The
    # lookup must prove ownership and return a server-controlled conversation ID.
    raise NotImplementedError("Implement authenticated thread ownership lookup")


database_url = os.environ["LANGGRAPH_DATABASE_URL"]
anchor_url = os.environ["LANGGRAPH_LEDGER_DATABASE_URL"]
serializer = PACACheckpointSerializer.from_file(os.environ["PACA_CHECKPOINT_KEYRING_FILE"])
operation_ledger = PostgresOperationLedger(anchor_url, claim_ttl_seconds=120)
operation_ledger.open()
try:
    with SecurePostgresSaver(database_url, anchor_url, serializer) as checkpointer:
        # Run setup once with a separate schema owner before starting the runtime.
        with PostgresStore.from_conn_string(database_url) as store:
            # Store schema is also pre-provisioned by the owner.
            graph = build_paca_langgraph_agent(
                model=model,
                paca_client=paca,
                operations=[operation],
                checkpointer=checkpointer,
                store=store,
                operation_ledger=operation_ledger,
                thread_identity_resolver=resolve_owned_thread,
            )
            config = {"configurable": {"thread_id": "stable-host-generated-thread-id"}}
            result = graph.invoke(
                {"messages": [HumanMessage(content="Read the approved report.")]},
                config,
            )
finally:
    operation_ledger.close()
```

Important deployment constraints:

- The v2 identity migration and dispatch-marker upgrade are fail-closed. Before upgrading, stop all old LangGraph workers. The v2 adapter detects pre-v2 unscoped rows and fails closed for the matching thread/tool-call pair with `paca_legacy_execution_journal_requires_reconciliation`. The dispatch-marker migration adds `dispatch_started = TRUE` to every preexisting journal row—including rows still marked `authorized`—because the old adapter cannot prove whether an execution request was sent; new rows default to `FALSE`. Reconcile all pre-upgrade `authorized` and `unknown` operations against the gateway and downstream system. Do not delete old rows merely to unblock replay: an old checkpoint could otherwise repeat an already completed effect. Use new host-generated thread IDs for new workflows; do not resume an old checkpoint with an unresolved effect until it has been reconciled.
- Treat the tenant/principal values returned by the gateway's successful authorization response as authoritative. Do not derive them from model arguments, message content, user-editable graph state or caller-selected thread IDs. The gateway verifies the bearer token before returning those values.
- Use a dedicated, access-controlled LangGraph persistence database and least-privilege database role. Do not reuse the PACA++ production-service database credentials or grant the LangGraph worker access to PACA's private signing-key schema.
- Run SecurePostgresSaver.setup(state_owner_url, anchor_owner_url) and PostgresStore.setup() through reviewed schema-owner roles. Grant only SELECT/INSERT/UPDATE on the relevant secure record and anchor tables to their respective runtime roles. Revoke public database CONNECT/TEMP and schema CREATE; do not grant the state runtime role connectivity to the anchor database or vice versa. Follow the installed package's security guidance for checkpoint deserialization; do not load untrusted checkpoint data with permissive deserialization.
- Use a durable Postgres-backed checkpointer and store in deployment. `InMemorySaver` and `InMemoryStore` are used only by tests and local experiments.
- The PostgreSQL operation ledger grants one worker a short lease for an authorized operation and persists a `dispatch_started` marker immediately before the execution HTTP request. Set the lease longer than the PACA gateway request timeout and expected call duration. If a process stops before that marker, a resumed call may replace the stored permit with the newly authorized permit while preserving the operation fingerprint and idempotency key. Once the marker is set, the permit is never refreshed: a request may have reached the gateway, so retries retain the original permit and idempotency key. The gateway must enforce idempotency for this recovery to be safe.
- If a dispatched request never reached the gateway and its permit expires, the adapter deliberately does not guess whether the effect happened or silently create a new logical operation. Reconcile gateway/downstream state before taking further action. This fail-closed ambiguity is intentional; never delete the journal row or change the idempotency key to bypass it.
- If a tool call errors after the execution request, resume the same unfinished graph thread with `graph.invoke(None, config)`, not a fresh user input. The journal reuses the same permit and idempotency key. For an unknown outcome, reconcile the execution with the gateway/downstream system; do not create a new tool call or idempotency key for the same effect.
- Do not add raw side-effecting tools to the model or `ToolNode`, and do not create other host code paths that call downstream effects directly. Network egress and downstream authorization controls are still needed to stop bypasses outside this graph.
- `PACAClient` currently uses a caller-supplied access token. Token acquisition/refresh, sender-constrained tokens, and revocation are Stage 3 work, not implemented by this adapter.

The separate LangGraph workflow tests execute a real `StateGraph` and `ToolNode` with a deterministic
fake chat model and a test gateway client. They verify registered calls, rejection of an
unregistered tool, rejection of model-supplied extra action fields, permit/key reuse after
a lost response, PostgreSQL uniqueness and worker leases, and process reconstruction using
the PostgreSQL checkpointer, store and operation ledger.

The production-service workflow additionally runs the Keycloak OIDC integration through the
actual FastAPI routes, OPA HTTP client/policy, gateway PostgreSQL store and sandboxed file
adapter. It then invokes the LangGraph graph with a deterministic model, using a PostgreSQL
checkpointer and LangGraph store in a dedicated persistence database and a `PostgresOperationLedger`
in a separate database. The PACA client uses a local HTTP bridge to the in-process FastAPI test
client. The test asserts the protected file result, persisted checkpoint, framework-store value
and identity-scoped terminal journal record. This verifies the connected OIDC-to-gateway-to-agent
path and its persistence contracts; it is not a live-model-provider test or a deployed-host
bypass assessment. Host-specific OS/network isolation and independent bypass testing remain
necessary to establish that every protected effect in a real host is mediated.

The containerized production-gateway/agent-host demonstration is exercised by the
[production-service workflow](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/46866824713).
The [LangGraph workflow](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/46866824482)
also runs the PostgreSQL persistence and Docker host-isolation checks.


## Containerized host-bypass isolation harness

Run the reproducible Linux/Docker boundary test from the repository root:

```sh
bash agent/security_harness/run.sh
```

The harness creates two isolated internal Docker networks. The agent container is attached only to the gateway network; the mock PACA gateway is attached to both networks; and the protected PostgreSQL and downstream API services are attached only to the backend network. The protected test file is mounted into the gateway container, not the agent container. The agent runs as a non-root UID with a read-only root filesystem, dropped Linux capabilities, no-new-privileges, and no external network egress. The script creates a short-lived test-only TLS certificate so the agent uses the real `PACAClient` over verified HTTPS.

The harness verifies non-root execution, dropped effective/permitted/bounding capabilities, no-new-privileges, active seccomp, no standard container-runtime socket, and blocked connections to every inspected backend container IP as well as DNS names. The production-gateway demonstration initializes checkpoint/store schema with an ephemeral owner role; the runtime role has only data-table DML, no database TEMP, schema CREATE or migration-table writes. The probe asserts that direct protected-file reads, root-filesystem writes, database connections, downstream API connections and arbitrary internet egress are blocked, while the PACA authorize/execute path remains reachable. The gateway, database and API in this harness are test services—not the production gateway or production host. This is evidence that the declared Docker topology enforces those specific boundaries; it does not certify a deployment, prove every host kernel/runtime configuration, or replace testing the actual host application's mounts, credentials, firewall and orchestration policies. Never reuse the harness certificate or token in a real deployment.

## Containerized agent against the production gateway

Run the second, stronger integration harness from the repository root:

```sh
uv sync --project ci --locked
uv run --project ci --locked --no-sync bash scripts/run-containerized-agent-demo.sh
```

Unlike `agent/security_harness/run.sh`, this harness does not use the mock gateway stub. It starts the production `production_service/compose.yaml` FastAPI application, the real OPA policy service, PostgreSQL and the committed test-only Keycloak realm. A separate non-root LangGraph agent container reaches the API and Keycloak only through `paca-proxy`, a TLS reverse proxy with explicit route prefixes. The API remains on the control-plane network and also joins dedicated API/identity ingress networks. The proxy joins only those ingress networks plus the agent-gateway network; it is not attached to the control-plane, outbound or agent-state networks. The agent is attached only to the agent-gateway and its separate agent-state networks.

The agent has a separate internal network to its own LangGraph PostgreSQL state database. It has no direct network route to the gateway database, OPA, API, Keycloak or public internet. The protected file is mounted only into the gateway's named file volume. The host runner launches a short-lived provisioner using the production API image on the control-plane network. That provisioner obtains a test-only Keycloak token over the internal TLS endpoint and verifies its signature, issuer, audience and token-use claims with the production JWT authenticator and configured JWKS. The host runner then uses the verified tenant/principal claims to provision the synthetic resource rows. The API remains on the control-plane network; Keycloak and the API share dedicated internal ingress networks with the proxy. The proxy is not attached to the control-plane, outbound or agent-state networks, so it cannot directly reach the gateway database or OPA. The agent itself has no direct Keycloak route; its token endpoint is available only through the restricted TLS proxy.

The probe verifies a successful LangGraph file read through the real PACA HTTP client, durable checkpoint/store/operation-ledger state, same-tenant wrong-owner denial, cross-tenant denial, wrong-audience denial, unavailable direct network paths, absence of the protected file mount, and a read-only root filesystem failure with `EROFS`.

This is still a controlled test topology with a deterministic model and synthetic identities. It is not a production sandbox, live-LLM evaluation, token-refresh/revocation implementation or proof against every possible host/runtime bypass. The test-only TLS certificate and Keycloak credentials must never be reused outside this harness.

### Optional sender-constrained transport and current disclosure

The existing `PACAClient` accepts `proof_factory=ES256ProofFactory(public_jwk, sign)`. Supply a host-owned P-256 key and a signing callback returning the raw 64-byte ES256 signature (not DER). Obtain the access token with the same key at the trusted issuer; `factory.jkt` is the public key thumbprint and `factory("POST", token_endpoint, nonce=...)` constructs a token-endpoint proof without `ath`. The client automatically generates a fresh proof for every authorize, execute and status request and never falls back to bearer on signing or HTTP failure. The signer is injected at host construction, never exposed to model arguments. Existing bearer integrations are unchanged; no new dependency or key storage service is required. A host-provided signer and compatible issuer are required for the opt-in mode; the standalone environment-token MCP CLI and the existing synthetic host harness remain bearer compatibility paths. A host embedding `Session` may supply a configured sender-constrained `PACAClient`.

The LangGraph journal now retains receipts rather than protected output bodies for all new completions. On a repeated completed operation it uses the original permit and idempotency key, requires a current gateway result explicitly marked as an idempotent replay with the same execution ID, and never returns a cached journal body. Signed document and invoice disclosures still require a fresh operation and are never replayed. Previously stored journal bodies are ignored, not destructively removed. Framework checkpoint/message history may still contain already-disclosed tool output; the host must enforce retention, tenant ownership, deletion and session revocation separately. This adapter cannot revoke data that has already been released to a model or downstream system.

### Full-record encryption, migration and rollback fencing

Use a host-owned read-only secret file with JSON fields `active` (key ID)
and `keys` (map of key IDs to base64-encoded random 32-byte keys).
The host must create the key independently of all database, gateway and OIDC
credentials. Never commit or log it. The demo creates an ephemeral key in a
private temporary directory and mounts it only for the runtime container.

SecurePostgresSaver encrypts entire checkpoint records, including message
history, primitive channel values, metadata, parent linkage and pending-write
content. AES-256-GCM authenticates each envelope's key ID, type and storage
coordinates (scoped thread, namespace, checkpoint ID, record kind, task ID and
write index). Routing/index columns, ciphertext sizes, key IDs and counts remain
visible. The separate framework store is not used by the built-in graph and must
not hold confidential data without its own protection.

Each thread has a bounded, canonical digest of its complete ciphertext record
set in a separately credentialed anchor database. Every read/write verifies the
digest and serializes updates under the anchor's row lock. State commits before
the anchor is advanced: a crash, timeout or ambiguous commit between them
leaves the thread blocked, not silently rolled back. Restore the independently
verified matching state/anchor pair or reconcile offline; never reset the anchor
to the current state to unblock it. No automatic recovery or rebaselining is
provided. The prototype deliberately caps a thread at 10,000 records and 32 MiB
of ciphertext and scans its bounded manifest; this is not a high-scale
incremental Merkle-tree implementation. Retention/compaction requires controlled
migration, and automatic deletion is intentionally disabled.

The demo uses the existing separate operation-ledger database and role for the
anchor, with no new persistent service. This protects against rollback or
substitution of the checkpoint database alone, assuming the anchor and trusted
host remain uncompromised. It cannot detect coordinated rollback of the entire
PostgreSQL cluster, backup pair, anchor itself, or compromised trusted host.
For that threat model supply the anchor DSN in an independent trust/failure
domain and protect its freshness and backups independently. Do not restore old
anchors together with old state and call that rollback protection.

**Offline plaintext cutover:** stop all writers, reconcile unresolved tool
effects against the operation ledger, gateway and downstream system, and take
a verified protected backup. Create the new tables with schema-owner credentials
and restrict the runtime roles. Provide the existing source with a read-only
role via `PACA_LEGACY_READONLY_DATABASE_URL`; set the target state and anchor
DSNs and keyring path. In a trusted host environment run:

```bash
python -m agent.checkpoint_migrate --all --confirm-offline-reconciled
```

Or use repeated `--thread-id paca-lg-...` arguments instead of `--all`.
The command inventories and reserves all scoped legacy threads before import;
unimported ones are fenced. It copies complete checkpoints and pending writes
with their task paths and indexes, re-encrypts every record, anchors the
destination, and preserves the original plaintext source. An unscoped, mixed,
pickle-based, pre-v4, inconsistent, already imported, or over-budget source fails closed.
Only resume traffic after verifying the complete inventory, imported state,
pending effects, backup recovery and role separation. An interrupted
state/anchor commit requires offline reconciliation; do not rerun blindly.
Restrict legacy data access and schedule secure retention/deletion of legacy
copies and backups after evidence and recovery obligations are met. The command
does not erase or remotely migrate any existing data automatically.

For rotation, provision a new independent random key with a new ID, retain old
keys for reading, designate the new active ID, and restart all workers
consistently. Retire old keys only after retention and recovery obligations
are satisfied. Rotate well before random-nonce invocation limits. Keep keys
and anchors in protected recovery storage; no automated KMS integration is
provided. The trusted host can still access its own plaintext and keys.

The agent-facing demo proxy allows only authorization, execution, execution
status, token issuance and readiness routes; governance provisioning uses the
private API ingress network. The gateway remains responsible for authorization.
