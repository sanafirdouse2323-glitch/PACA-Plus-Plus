# Optional gateway HA and cross-component failover

For the packaged customer-owned database receiver and separate, non-mutating reconciliation endpoint, see [enterprise upstream integration](ENTERPRISE_UPSTREAM_INTEGRATION.md). The receiver shares the HA transaction gate and existing encrypted receipt schema, with an owner-pinned tenant and a narrowly registered business function.

For the opt-in four-domain multi-host topology, upstream effect receiver HA and network enforcement, see [multi-host HA](MULTI_HOST_HA.md). The upstream durability gate shares the gateway transaction mechanism but uses its own cluster, role and authority.

This source-level implementation is an opt-in profile, not a deployed HA
cluster, a benchmark, or a claim of zero data loss. The affordable single-node
prototype retains its existing configuration. No migration or failover may
be attempted against that prototype until separately authorized.

## Trust and deployment

* Use a dedicated gateway PostgreSQL cluster (different system identifier
  from the agent state/ledger and freshness witness clusters). A separately
  administered Patroni/etcd authority controls promotion. Require a quorum,
  independent failure domains, strict synchronous mode, timeline checks,
  no DCS failsafe or manual/forced promotion, and required watchdog/STONITH
  fencing on every candidate. The gateway does not promote nodes.
* Use the same bounded TLS-authenticated, linearizable DCS evidence protocol
  as the agent witness. The two independently packaged Python distributions
  carry byte-identical authority modules; the deferred CI drift test prevents
  accidental divergent changes. The gateway's DCS credentials are read-only
  for its own exact prefix, never available to the agent or effect backend.
* After taking and verifying a backup, apply the normal schema/runtime grants
  as the migration owner, then explicitly apply
  `production_service/ops/enable_gateway_ha.sql` as a trusted PostgreSQL
  administrator. It provisions only a fixed 128-slot WAL barrier, a narrow
  SECURITY DEFINER entry point, cluster identity introspection, and removes
  CREATE/TEMP privileges in the dedicated database. Do not apply on Railway
  or to a database shared with other applications without separate approval.
  Maintenance, audit export, backup, restoration and migration roles have
  independent credentials; run them through an operator-controlled current
  primary and reconcile their evidence. The API HA code does not manage those
  privileged jobs or replicate external object storage.
* Set `PACA_GATEWAY_HA_ENABLED=true`, `PACA_GATEWAY_HA_CLUSTER_ID` (actual
  PostgreSQL system identifier), `PACA_GATEWAY_HA_TIMELINE` (trusted initial
  hexadecimal timeline floor), and `PACA_GATEWAY_HA_CONFIG_FILE` (absolute
  protected JSON path; same schema as the Patroni config in WITNESS_FAILOVER.md).
  Pin a verify-full DSN with explicit database, paca_runtime identity and CA.
  The gateway will reject weak TLS, foreign cluster, wrong backend/role,
  primary mismatch, non-durable settings, insufficient barriers, and partial
  HA configuration. Reconcile floor and DCS evidence offline before any
  controlled restore or major upgrade. Do not solve an outage by disabling HA.
* Use root-owned immutable images and run gateway and application host as
  non-root, all capability sets empty, no-new-privileges, seccomp, read-only
  rootfs, bounded resources, no container-runtime sockets. Gateway needs only
  explicitly allowed ingress/egress to authenticated identity, policy, primary
  database, read-only DCS, and its narrowly scoped effect targets. Host-local
  mutable file adapters are forbidden in HA. Replicas need identical pinned
  identity, OPA policy revision, registry/inventory, immutable documents,
  encryption/context keys and adapter configuration. Separate secret stores
  and routes for agent state/ledger, witness, gateway and downstream systems.
* Keep agent network isolated; use owner-managed network/firewall rules
  independent of the application. The agent startup guard now refuses usable
  default IPv4/IPv6 routes in its isolated profile. Restrict access to exact
  approved peers; a missing default route alone does not prevent access to
  connected networks, DNS relays, malicious peers or host misconfiguration.
  Configure external load balancing to use /readyz/enforcement and fail closed
  when no healthy gateway or correctly revised OPA replica is available.

## Transaction and dispatch semantics

All normal gateway store operations use the same transaction gate when HA is
enabled, including readiness, tenant context, DPoP replay, permits, execution
claims, policy and governance transitions, and audit records. The gate checks
the exact SQL backend against the DCS leader, sets remote_apply, writes a
bounded sharded WAL barrier even for otherwise read-only transactions, and
checks the same backend and leadership epoch before and after commit. This avoids
returning previously visible but ambiguously acknowledged data without a
fresh replication acknowledgement. Only connection establishment may be
retried. No caller operation, claim or effect is automatically retried after
it has been admitted. Failed/unknown outcomes require reconciliation.

The original durable claim must still be executing on the authoritative
gateway primary with an unexpired permit immediately before dispatch; a lost or ambiguous claim is
not executable. Agent ledger and checkpoint witnesses remain independent of
gateway election. Reconnection does not mint a new execution key or permit
for an ambiguous dispatch. A new caller may retrieve an authorized replay
using the same permit/idempotency pair, not redispatch the effect. The gateway
and agent do not run a cross-cluster distributed transaction: external
adapters remain subject to their own idempotency/fencing requirements.
A failover between the last check and an external effect is still possible;
end-to-end exactly-once effects require a downstream contract. Never claim
that PostgreSQL HA alone is cryptographic rollback protection against
restoring or compromising the entire gateway cluster and its DCS.

## Deferred acceptance criteria

Run once after implementation is frozen: isolated real PostgreSQL/Patroni/etcd
test topology (including required fencing), primary loss during each
transaction/dispatch phase, quorum loss, stale leader and TLS/role mismatch,
ambiguous synchronous commit, replay/duplicate-effect prevention, restore
and audit/backup consistency; verify host network and mount boundaries from
the actual workload, and measure p50/p95/p99 latency, throughput, contention,
recovery time, and recovery-point evidence. Fail closed where the authority or
synchronous replica is unavailable. This deliberately spends replication and
DCS latency on security; no performance result is asserted before measurement.


## Bounded execution and capacity

The governance snapshot requests its transaction mode before any SQL
observation. In HA it uses REPEATABLE READ, READ WRITE so the fixed WAL barrier
can commit; the non-HA snapshot remains REPEATABLE READ, READ ONLY. Serialization
conflicts fail closed rather than silently returning an inconsistent snapshot.

The workload/policy/resource context is fetched in a single signed tenant
transaction per context construction. No security decision cache is
introduced: authorization, claim, dispatch and output checks remain fresh.
Data-protection evidence remains separately durable. The traced normal
enterprise path therefore saves six transactions, from 18 to 12 (20 to 14 with
DPoP), excluding adapter-specific queries and retries; this is source-path
arithmetic, not benchmark results.

The authority JSON accepts either the original `etcd_url` or an
`etcd_urls` list of one to three distinct HTTPS endpoints with the same
independently verified etcd cluster identity and trust CA. Connections are
reused with a bounded idle pool and bounded in-flight RPCs. Transport failure
can try another pinned endpoint; invalid authority evidence fails closed.
No cached lease or authorization verdict is used. An externally redundant
DCS/Patroni topology and watchdog fencing are still required.

Per gateway worker: `PACA_ADMISSION_EXECUTION_LIMIT` (default 24),
`PACA_ADMISSION_CONTROL_LIMIT` (8), and `PACA_ADMISSION_TENANT_LIMIT` (8)
limit admitted concurrent requests. Liveness and readiness have distinct
two-request budgets. The tenant cap applies only after authentication
(and DPoP verification when required). Excess traffic receives 503 or 429;
do not retry an uncertain protected effect with a different idempotency key.
These are local bulkheads, not global distributed rate quotas; provision
replica-wide limits at the trusted ingress. They do not reserve database
connections independently. The body-read budget is 15 seconds; there is no
unsafe cancellation of an effect once dispatched. Prometheus records local
admission rejection counts and database transaction time by profile/outcome.
Measure before increasing any limit.

Checkpoint history decoding now indexes verified records by checkpoint
instead of repeatedly scanning the entire thread for each item. Full manifest
verification and its existing retention limits are retained: incremental
cryptographic trees and authenticated pruning require a separate versioned
format/migration and adversarial evidence, not an unverified digest shortcut.


## Load isolation and downstream write contracts

The gateway boot path defaults to 8 simultaneous executing claims per tenant,
120 new permits per rolling minute per tenant, and two reporting connections
per process. Configure `PACA_DISTRIBUTED_TENANT_EXECUTION_LIMIT`,
`PACA_DISTRIBUTED_TENANT_PERMIT_RATE` and `PACA_REPORTING_POOL_SIZE` identically
across replicas. Admission uses bounded indexed queries and transaction-scoped
tenant/lane advisory locks at READ COMMITTED on the authoritative primary.
Contention and exhausted budgets return 429; retry with bounded jitter, never
retry an uncertain effect. This counts executing gateway claims, not external
effects already classified unknown. It is not a global tenant cost governor.
Reporting reads use a separate small pool on the same primary, not a potentially
stale replica. Size database and process limits for all replicas (12 enforcement
plus the reporting pool per worker); reserve administrative headroom.

For configured mutating HTTP routes, gateway HA requires a dedicated 32-byte
hex `PACA_API_EFFECT_KEY_HEX` shared only with the fixed upstream. The same
contract is optional outside HA for compatibility. The gateway sends a
versioned, short-lived HMAC-authenticated envelope bound to the execution UUID,
tenant, action, resource, method, raw path and canonical arguments digest.
The receiver checks the envelope against actual request data and returns
`X-PACA-Effect-Receipt` bound to that envelope, HTTP status and exact body.
Missing, invalid or inaccessible receipts and every non-2xx response in contract
mode are unknown outcomes, not automatic retry signals. GET must remain
semantically read-only. Keep normal service authentication and TLS; the HMAC
complements, not replaces, them. Do not expose the key to an agent host.

`paca_service.effect_receiver.local_effect_endpoint` builds a concrete
FastAPI endpoint on an explicitly registered, fixed method/path and trusted
tenant/action/resource tuple. Mount it in the upstream, not in the gateway.
Provide a real independently authenticated service-token verifier, dedicated
fresh connection factory and transaction-only handler. It bounds concurrency,
header/body size and body-read time and verifies the actual signed request
before database admission. It does not accept a dynamic caller-selected target
or forwarded identity. The local production-gateway demonstration wires an actual synthetic document mutation into this endpoint with a distinct local PostgreSQL instance, DB role, owner, volume and encrypted receipt. The demo removes shared database-instance coupling, but is not independent failure-domain HA. It is not deployed to Railway or customer systems. Configure `PACA_API_TLS_CA_FILE` for a private CA with HTTPS routes; hostname verification remains mandatory. The direct `execute_local_effect` helper and
`ops/effect_receiver_schema.sql` use the same transaction path. The reference
is for a downstream whose effect and receipt are both in one PostgreSQL transaction. Bind the handler to
its exact authorized route, tenant and resource using independently resolved
upstream identity and resource mapping. Enforce tenant isolation and use a
dedicated owner-separated receiver role. Never call a network service, commit,
or use another connection inside the handler. Verify the authenticated raw
request using raw header pairs, raw path and bounded body. Reject duplicate
security headers, ambiguous JSON and mismatched tenant/identity headers.
Successful receipt bodies are strict UTF-8 JSON, except 204/205 which are empty;
their interpretation does not depend on unsigned Content-Type values. Use
exact committed response bytes and disable response transforms. Internally,
`ReceiptCipher` stores only AES-256-GCM encrypted result data with row identity,
tenant, authenticated request digest, HTTP status and key ID bound as AAD.
Provision an independent keyring, distinct from the HMAC key, and retain old
keys for existing receipts; changing active keys must not delete old keys.
The owner-only schema forbids rewriting completed receipts and never grants
DELETE or TRUNCATE to the runtime. Earlier plaintext reference schemas are
rejected, not silently converted. Receipts must remain durable for the entire
possible replay/reconciliation horizon. The
reference is not installed into arbitrary third-party services and cannot
guarantee exactly-once external I/O. Production failover also needs downstream
storage with proven fencing and durability; do not enable a mutating route
until the receiver contract and crash behavior have been independently exercised.

## Checkpoint history retention

Runtime checkpoint keys and manifests remain v1 compatible. Each mutation
begins with independent full header/ciphertext-digest verification; normal typed
writes now verify changed rows via RETURNING, update the in-memory manifest and
avoid a redundant second full cipher scan. This is still linear in retained
history and is not a persistent authenticated tree.

For only linear root checkpoint histories, `python -m agent.checkpoint_retention`
provides explicit offline planning (`--plan OPAQUE_SCOPE --keep N`) and
applying a privately saved plan (`--apply FILE`). Both require
`--confirm-writers-stopped-and-effects-reconciled`. Quiesce *all* writers,
review the exact anchor generation/digest and export the plan with restrictive
permissions. Provision `paca_checkpoint_retention` separately with the same
necessary SELECT/INSERT/UPDATE and observation privileges as the state runtime
role, but no direct DELETE, and apply the optional owner migration
`agent/ops/checkpoint_retention.sql`. Supply its distinct
`PACA_CHECKPOINT_RETENTION_DATABASE_URL`; for HA set the offline
`PACA_DATA_STATE_ROLE` to that role. No permissions or secrets are added to the
agent runtime. Retention plans must be owner-held private regular files, not
symlinks, with bounded, duplicate-free JSON. Back up and verify recovery evidence before pruning. A stale plan,
nonlinear/subgraph/orphan history, unexpected row change, or uncertain commit
fails closed. Retain at least two checkpoints; prune complete old checkpoint
groups, re-root the retained boundary, and independently advance the witness.
Never use pruning to resolve an uncertain operation or to delete the effect
ledger. Historical IDs before the retained boundary are not valid write targets.
The plan cannot establish whether an application still needs old history;
operator review is mandatory. No automatic janitor or additional service.


The isolated agent build context is default-deny. Keep `agent/.dockerignore`
synchronized with explicit Dockerfile COPY inputs; do not reinclude directories
or runtime credentials wholesale. The owner-side Docker check denies gateway,
OPA, backup, migration and evidence credentials even if an operator mistakenly
adds them to the host environment allowlist. The in-container guard repeats
that name check before launching the app. Neither check replaces kernel network
policy or protects against a malicious trusted host/daemon.
