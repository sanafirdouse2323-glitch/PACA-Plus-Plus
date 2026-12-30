# Controlled distributed checkpoint witness failover

For independently fenced state, ledger, witness and upstream clusters, see [multi-host HA](MULTI_HOST_HA.md). Automatic state/ledger HA requires the owner-applied agent migration 0002-ha-barrier.sql. Read-only state transactions use an independent synchronous barrier before returning data.

The optional PACA multi-host profile uses a PostgreSQL witness that is independent
of the encrypted application state database. A physical PostgreSQL replica keeps
the same system identifier, so checking that identifier alone cannot detect a
promotion. The runtime now also pins the approved WAL timeline, checks actual
session advisory-lock ownership and refuses an unapproved timeline. A lost
witness session never permits automatic retry or local fallback.

## Required deployment contract

- Use authenticated TLS, independently administered state/witness credentials,
  and direct primary endpoints (no transaction-pooling proxy).
- Use synchronous replication with durable storage, `fsync=on`,
  `full_page_writes=on`, and a quorum whose promotion candidate is known to
  contain all acknowledged witness commits. PACA requests `remote_apply`.
- The infrastructure must fence the old primary before promoting a replica.
  PostgreSQL timelines are not an external consensus or fencing service.
- Do not use a stale backup, asynchronous replica, or a server on another
  timeline as a current witness. A runtime cannot establish the freshness
  of a witness that its own trusted administrators have rolled back.
- Pin `PACA_CHECKPOINT_WITNESS_TIMELINE` in trusted deployment configuration
  alongside the anchor and both cluster identifiers. Values are the eight
  uppercase hexadecimal digits at the start of the primary's current WAL
  filename. New bootstrap prints the initial pin. Upgrading an existing
  deployment requires independently establishing the previously approved pin.

## Planned promotion

1. Quiesce **all** trusted runtime hosts and migration/recovery jobs; drain and
   reconcile the operation ledger and pending checkpoint/store commits. Revoke or
   block runtime connections until the new primary has been approved.
2. From the offline witness owner environment, record a full witness inventory
   digest in a protected independent location. Set the existing owner DSN,
   anchor ID, witness cluster ID and approved timeline; use the pinned state
   cluster ID. For example:

   ~~~sh
   umask 077
   python -m agent.distributed_anchor --state-cluster-id "$PACA_CHECKPOINT_STATE_CLUSTER_ID" \
     --snapshot-failover-evidence > /secure-independent/witness-before.json
   ~~~

   The command refuses unresolved intentions or pending legacy imports. It
   streams an ordered digest: it does not dump checkpoint contents, recreate
   an anchor, or rewrite a generation.
3. Follow the infrastructure HA procedure to establish that the selected
   replica has received/applied all acknowledged commits, fence the old
   primary, promote, and restore the required synchronous replication
   configuration. Never allow both primaries to serve PACA traffic.
4. Point the owner's verified TLS DSN at the new primary, with runtime hosts
   still blocked. Compare against the independently stored pre-promotion
   evidence:

   ~~~sh
   python -m agent.distributed_anchor --state-cluster-id "$PACA_CHECKPOINT_STATE_CLUSTER_ID" \
     --verify-failover-evidence /secure-independent/witness-before.json
   ~~~

   The comparison requires an advanced WAL timeline, identical cluster and
   anchor identifiers, scope count, and inventory digest. It deliberately
   does not repin runtime configuration. A mismatch stops the operation;
   do not regenerate evidence from the promoted server to make it pass.
5. Independently verify fencing, TLS, replication and state/ledger consistency;
   review the new timeline and update the pin in every host's protected
   configuration as a single controlled rollout. Restart all hosts with the
   new pin, then enable traffic only after the consolidated acceptance gates.

## Automatic failover (optional Patroni/etcd profile)

For applications that require automatic witness failover, reuse an independently
administered Patroni deployment with an etcd v3 quorum and at least three
PostgreSQL witness members. Do not implement primary election in an application
worker. This is optional infrastructure, not a dependency of the existing
single-host or manually pinned distributed profile. PACA adopts an already
elected and fenced writable primary; Patroni performs the election/promotion.

### Infrastructure configuration

A starting point for the **Patroni dynamic DCS configuration** (review and apply
through the infrastructure owner, never from an application runtime):

~~~yaml
synchronous_mode: true
synchronous_mode_strict: true
synchronous_node_count: 1
check_timeline: true
maximum_lag_on_failover: 0
failsafe_mode: false
ttl: 30
loop_wait: 5
retry_timeout: 5
primary_start_timeout: 0
postgresql:
  parameters:
    fsync: 'on'
    full_page_writes: 'on'
    synchronous_commit: remote_apply
~~~

On **every** PostgreSQL member require a correctly configured hardware or VM
watchdog/fencing mechanism. For Patroni's supported watchdog mechanism configure:

~~~yaml
watchdog:
  mode: required
  device: /dev/watchdog
  safety_margin: -1
~~~

This snippet is not an installation recipe. The owner must configure the real
watchdog, etcd3 TLS and authenticated scope, replication, storage, node identity,
SQL hostnames/certificates, and recovery policy. Required watchdog is a
node-local control, not proven by DCS config; examine actual fencing evidence
before enabling this mode. Do not use a deployment where watchdog cannot fence
the old primary (including an ordinary unfenced container). Use classic
synchronous mode rather than quorum-commit mode in this initial implementation.
Do not force manual promotions, restore a stale DCS or witness, pause Patroni
or let another authority write the DCS scope. Restrict admin APIs and etcd
credentials away from the application. Loss of both a leader and its only
synchronous replica must stop service rather than elect an asynchronous replica.

### Application configuration

Set `PACA_CHECKPOINT_ANCHOR_BACKEND=postgres-ha` and all existing distributed
profile pins. `PACA_CHECKPOINT_WITNESS_TIMELINE` is the minimum independently
approved timeline in this opt-in mode. The witness DSN must specify direct
member hostnames (libpq multi-host DSN, with TLS verify-full) rather than a
transaction-pooling proxy. Each member must have a unique stable SQL address,
port and trusted TLS identity; all hosts have the same membership mapping.
The normal PostgreSQL primary selection is validated independently by PACA.

Set `PACA_CHECKPOINT_WITNESS_HA_CONFIG_FILE` to an owner-controlled read-only
JSON file. Example values below are **documentation-only placeholders**:

~~~json
{
  "etcd_url": "https://etcd-ha.example.invalid:2379",
  "etcd_cluster_id": "123456789",
  "prefix": "/service/paca_witness",
  "ca_file": "/run/paca-certs/dcs-ca.pem",
  "username": "paca_witness_reader",
  "password_file": "/run/paca-secrets/dcs-reader-password",
  "members": {
    "node1": {"address": "192.0.2.11", "port": 5432},
    "node2": {"address": "192.0.2.12", "port": 5432},
    "node3": {"address": "192.0.2.13", "port": 5432}
  }
}
~~~

Use an HA etcd endpoint, explicitly trusted CA, cluster ID independently
recorded at provisioning, exact Patroni namespace/scope prefix, and a separate
etcd account. Grant that account **read-only access to exactly** the
`initialize`, `leader`, `sync`, `config` and `failover` keys under the
configured prefix. Never grant access to put/delete/lease mutation, cluster
administration or other namespaces. The application uses the etcd JSON
gateway with TLS verification, no redirect or environment proxy, and a
dedicated scoped authentication token; the token is refreshed only when
necessary. Store the password exactly as UTF-8 (no trailing newline unless
part of the password), with restricted file permissions, and never log it.
The fixed keys are read in a single transaction with linearizable ranges,
not from an eventually consistent cache or replica. No DCS write is performed.

### Automatic behavior and security boundary

- Validate the pinned DCS and witness system identifiers, a current leased
  leader, exact known synchronous members, strict safety settings, and absence
  of a pending manual failover. Reject a SQL address/port or synchronous
  standby configuration that does not match this evidence.
- Verify the current WAL timeline and DCS revision against the process-local
  high-water mark. Recheck the original leadership epoch after each
  acknowledged commit; do not transfer a running transaction or advisory lock
  to another backend.
- Discard connections that fail establishment. The implementation may retry
  connection/authority establishment once, before any application operation;
  it never retries a possibly committed intent or downstream action.
- Apply a synchronous WAL barrier to read-only checkpoint/store operations to
  prevent exposing witness rows that were locally visible but not confirmed
  on an eligible replica. Mutation phases already call synchronous COMMIT.
  Read barriers generate WAL and can reduce maximum read throughput; measure
  the effect before scaling. Other scopes keep their independent locks and
  authority reads can run concurrently.
- When the controller has promoted a safe primary and restored the expected
  synchronous set, later clean-scope requests adopt it automatically.
  DCS outage, disagreement, old primary, insufficient replica safety or
  ambiguous scope intent fails closed. This profile never authorizes automatic
  re-execution of a possibly completed protected effect.
- The high-water mark is process-local; the independently governed, durable
  DCS and witness are the cross-host trust roots. Restoring/compromising both,
  administrative forced failover, or compromise of the runtime/application
  configuration is **outside** the guarantee. Prove actual watchdog fencing,
  loss of quorum, losing a primary during each commit phase, stale replica
  rejection, concurrent hosts and recovery before authorizing use.

## Application-state and operation-ledger HA

The automatic profile now requires a second, separate HA **data** PostgreSQL
cluster for application state and operation journal. Reuse that cluster for both
databases, with distinct runtime roles and no cross-database CONNECT grants.
Keep the already required independent witness cluster separate. Reuse the
existing Patroni/etcd authority implementation, not a second election protocol.
Use independently controlled DCS scopes/credentials; where the threat model
requires separate DCS failure domains, use separately administered quorums.
One shared data authority instance per process handles both connection pools.

Configure the data cluster using the same strict-synchronous, watchdog-fenced
requirements used by the witness. In addition to the witness profile variables,
set:

- `PACA_DATA_HA_CONFIG_FILE`: a protected configuration file with the data
  cluster's exact DCS prefix, cluster ID, TLS CA, read-only DCS account and
  stable SQL member address mapping; the DCS initialize key must match
  `PACA_CHECKPOINT_STATE_CLUSTER_ID`, never the witness system ID.
- `PACA_DATA_HA_TIMELINE`: independently approved minimum data WAL timeline.
- `PACA_DATA_STATE_DATABASE` and `PACA_DATA_LEDGER_DATABASE`: distinct
  database names on the data cluster.
- `PACA_DATA_STATE_ROLE` and `PACA_DATA_LEDGER_ROLE`: distinct restricted,
  non-owner runtime login roles matching the respective DSNs. Both DSNs
  must explicitly name their database and user and use authenticated TLS.
  Revoke default PUBLIC CONNECT and TEMP and grant only intended CONNECT.
  Neither role can have superuser, create-role/database, replication,
  BYPASSRLS, role memberships or cross-database CONNECT privileges. Use
  separate offline owner/migration credentials.

~~~python
from agent.distributed_anchor import anchor_from_env
from agent.data_ha import DataPlaneHA
from agent.secure_checkpoint import SecurePostgresSaver
from agent.operation_ledger import PostgresOperationLedger

anchor = anchor_from_env()
data_ha = DataPlaneHA.for_anchor(anchor)
# state_url, ledger_url, serializer are trusted host configuration.
ledger = PostgresOperationLedger(ledger_url, data_ha=data_ha, anchor=anchor)
ledger.open()
try:
    ledger.ping()
    with SecurePostgresSaver(state_url, anchor, serializer, data_ha=data_ha) as saver:
        # Build the graph with this saver, its SecureFrameworkStore and ledger.
        # Admit traffic only after all configured acceptance gates.
        pass
finally:
    ledger.close()
    if hasattr(anchor, "close"):
        anchor.close()
~~~

The graph builder refuses mixing an automatic HA saver with a non-HA or
differently configured ledger. The data transaction gate verifies the exact
database, SQL login, cluster system ID, TLS, writable timeline, committed
synchronous settings and leased leader before/after transactions. It rejects
ambiguous commit warnings and changed backends; only establishment may be
retried once. A state write must receive remote-apply acknowledgement and
post-commit authority evidence before the independent witness advances. If
that evidence is lost, the scope remains fenced for offline reconciliation.

The operation journal combines authorization preparation and permit refresh
in one guarded upsert, and combines lease claim with the irreversible dispatch
marker in one guarded update. A fresh protected operation uses three journal
transactions (prepare, claim/mark, receipt), instead of five (get,
save/refresh, claim, mark, receipt). Existing rows returned unchanged pass
a synchronous WAL barrier; no-op updates do not change logical journal
status or the permit of a dispatched operation. Lease checks use the current
database clock, and the host refuses late HA dispatch acknowledgement. Keep
clocks synchronized across data nodes and enforce bounded execution leases.
Use the gateway's original stable idempotency key and existing authorization
and replay checks; do not automatically replay a possibly committed
transaction or external effect.

## Operation-ledger independent rollback protection

All persistent graph profiles use the **same independent witness object** for
checkpoint/store and journal, but distinct, database-bound operation scopes.
A complete SHA-256 digest covers the journal coordinates, tool/action,
request fingerprint, permit, idempotency key, dispatch marker, terminal
receipt, execution ID, lease and persisted timestamps. No receipt or permit
body is copied into the witness. The hash projection uses PostgreSQL's JSONB
text and UTC epoch timestamp representation; validate digest compatibility
before switching PostgreSQL major versions. The database engine is trusted
to evaluate the fixed digest query; arbitrary engine compromise is outside
this contract.

For a changed journal row, PACA obtains the per-operation witness lock,
compares the previous row digest (including an explicit absent value), applies
journal SQL within an uncommitted transaction, then atomically persists the
witness intent and proposed digest **before** data COMMIT. It finalizes the
witness only after the data commit and its configured durability checks.
No external effect is sent until this boundary returns successfully.
An ambiguous outcome remains fenced; no rollback/rebaseline or automatic
effect replay is allowed. Unchanged reads in automatic HA use a synchronous
witness barrier. This avoids a separate intent commit before rollbackable SQL,
while preserving the before-commit fence. The witness stores per-operation
hashes, not a growing full-journal digest scan on every operation.

Local and manually pinned distributed profiles use the same protocol
(with local synchronous database durability); automatic HA additionally
requires the data-plane remote-apply/authority checks. The manually pinned
distributed profile uses the same physical data cluster for distinct state
and ledger databases, with TLS and the pinned system identity. Local
profiles trust the independent Linux host anchor. No profile may silently
switch to an unanchored ledger inside a persistent graph.

### Bootstrap or migration, before admitting traffic

Stop **every** old writer and reconcile all outstanding gateway effects and
leases. Preserve independently verified backups. An empty new ledger must
be explicitly initialized with the same anchor configuration used by the
saver:

~~~sh
python -m agent.ledger_migrate --bootstrap-empty --confirm-offline-reconciled
~~~

For an existing ledger, collect a complete snapshot from the independently
verified current source while all writers are stopped:

~~~sh
umask 077
python -m agent.ledger_migrate --snapshot --confirm-offline-reconciled \
  > /secure-independent/ledger-reviewed.json
~~~

Review against current gateway execution records and trusted backup evidence.
The manifest contains opaque row coordinates, digests, database and anchor
identity, not permit/receipt bodies. Retain it independently, prohibit
unauthorized edits, and only import the reviewed inventory:

~~~sh
python -m agent.ledger_migrate --import-manifest /secure-independent/ledger-reviewed.json \
  --confirm-offline-reconciled
~~~

The code requires the exact full current inventory, rejects oversized data,
unresolved leases, mismatched or duplicate entries and conflicting historical
anchors. The initial migration plan is immutable in the witness, including
during an interrupted import. A separate ready marker is published only
after all rows are bound and inventory rechecked. Import preserves existing
data and old dispatch markers; pre-identity-scoping rows remain blocked,
including if their anchored row is subsequently deleted. This is trust
establishment from reviewed evidence, not proof of freshness before the
initial cutover. Do not capture an unverified older backup and call it current.

A previous ambiguous write can be finalized offline only when the exact
pre-recorded proposed digest is present, not when the previous digest is
restored or the proposal is absent:

~~~sh
python -m agent.ledger_migrate --reconcile-committed THREAD_HASH CALL_HASH \
  --confirm-offline-reconciled
~~~

Do not clear a fence by deleting an anchor. If evidence cannot establish
freshness, keep that scope blocked. The offline inventory is bounded to
100,000 rows and 1 MiB serialized receipt per row; larger legacy journals
require a reviewed bounded migration extension, not truncation. The
runtime journal digest is per row and does not scan the inventory.
Administrative bypass of the trusted host/witness, simultaneous rollback
of both trust domains, gateway-database HA and gateway idempotency retention
remain separate assumptions. Identity-provider availability, disaster
recovery and traffic admission retain their own controls.

### Performance and deferred validation

A normal protected operation saves two journal data-transaction boundaries; this is a
40% reduction in journal data transaction count, not an end-to-end speed
measurement. Independent row anchoring adds up to two witness commits to each changed
journal row, and HA has synchronous replay and DCS verification overhead. Pool
sizes default to eight connections each for witness/state/ledger and
bounded waiting; tune the combined per-process and database connection
budget empirically. Measure p50/p95/p99 authorization, execute, journal,
checkpoint and end-to-end latency; throughput at increasing concurrency;
CPU, memory, WAL, DCS and pool saturation; failover recovery time and
rejection after quorum loss. Rehearse failures before/after the state
commit, dispatch marker and terminal receipt, with concurrent workers and
a gateway idempotency assertion. Do not infer an RPO, RTO or zero-downtime
guarantee without the actual deployed infrastructure and acceptance evidence.

## Unplanned loss

In the manually pinned profile, do not automatically repin a new primary.
In the automatic profile, a healthy fenced controller can adopt a proven clean
primary as above; never automatically clear ambiguous scope state. If the old
primary is lost before a
quiesced snapshot, a previous inventory is not evidence of the last acknowledged
state. Require independent infrastructure evidence of zero acknowledged
witness-commit loss, fencing of the old primary, reconciliation of ambiguous
writes and restoration of synchronous acknowledgements. If freshness cannot
be established, deny checkpoint/store operations and keep recovery offline.
Do not clear intents or reset anchors to regain availability.

The procedure protects against an inadvertently stale or unapproved promotion
under the stated trust contract. It delegates HA control to an established external controller in the opt-in
profile; it does not implement Byzantine consensus, trusted monotonic
hardware, or an automatic zero-downtime failover guarantee. Both planned and unplanned failover need deployment
validation. No extra service is required for the existing single-host profile.

The separately administered authorization gateway can use the optional [gateway HA profile](GATEWAY_HA.md). Do not share its database or DCS credentials with the agent. Cross-cluster effect reconciliation remains explicit.
