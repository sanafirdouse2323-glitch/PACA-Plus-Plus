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

## Unplanned loss

Do not automatically repin a new primary. If the old primary is lost before a
quiesced snapshot, a previous inventory is not evidence of the last acknowledged
state. Require independent infrastructure evidence of zero acknowledged
witness-commit loss, fencing of the old primary, reconciliation of ambiguous
writes and restoration of synchronous acknowledgements. If freshness cannot
be established, deny checkpoint/store operations and keep recovery offline.
Do not clear intents or reset anchors to regain availability.

The procedure protects against an inadvertently stale or unapproved promotion
under the stated trust contract. It does not implement an HA controller,
Byzantine consensus, trusted monotonic hardware, or an automatic zero-downtime
failover guarantee. Both planned and unplanned failover need deployment
validation. No extra service is required for the existing single-host profile.
