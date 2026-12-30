# Controlled distributed checkpoint witness failover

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

This profile only automates clean witness-primary adoption. Application-state
and operation-ledger HA, identity-provider availability, disaster recovery,
in-flight reconciliation, and traffic admission retain their own controls.
No zero-downtime or throughput claim is made without measured evidence.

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
