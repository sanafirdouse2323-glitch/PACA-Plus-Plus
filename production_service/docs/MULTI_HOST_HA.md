# Opt-in multi-host HA deployment and host enforcement

The optional [enterprise upstream receiver](ENTERPRISE_UPSTREAM_INTEGRATION.md) can use the same effect trust domain instead of the synthetic demo. The inventory must specify exactly one paca_effect_receiver database (the reviewed customer database), and owner-reviewed tenant binding and business functions are applied only to that database.

**Source implementation, not a provisioned or validated cluster.** The
existing Railway prototype stays single-node and unchanged. This profile
requires separately authorized private Linux infrastructure. Sample addresses
and zone labels are illustrative, not existing hosts.

## Topology

Three fenced PostgreSQL/etcd members per trust domain: gateway, state (two
isolated DB roles for checkpoint/store and operation ledger), witness
(freshness), and effect (transactional upstream). Use separate PostgreSQL
system IDs, separate etcd quorums, independent storage, CAs and administrative
credentials. The renderer requires twelve distinct node/VM identities across
the four domains and three distinct failure-domain labels per domain.
Placement, underlying failure domains, actual watchdog fencing and independent
administration must be verified by the owner; different IPs alone prove none
of these. Reuse one data cluster for state and ledger while isolating their
database roles. Do not run several Patroni clusters against one watchdog.

Run at least two replicas of the gateway, OPA, upstream receiver and trusted
application host on independent infrastructure; use redundant private ingress
and identity relay with fixed origins. Route traffic to /readyz/enforcement
ready gateway replicas only. Receiver readiness uses its own HA transaction
gate. A redundant identity issuer, backups and network remain prerequisites.
PACA does not promote nodes. Without valid synchronous replicas and live DCS
quorum it deliberately denies useful work.

## 1. Render offline

Use the [illustrative inventory](../ops/ha/inventory.example.json). Replace
every example address, host ID, role and failure domain with reviewed values.
Client addresses must be actual source addresses seen by the DB (including
NAT where applicable), not an ephemeral container address. Install signed
and version-reviewed PostgreSQL 18, Patroni (etcd3 support), etcd 3.6, and
Linux watchdog tooling on independently managed private nodes.

    umask 077
    python scripts/render_multi_host_ha.py /secure/real-inventory.json /secure/new-ha-bundle

The script writes per-node etcd and Patroni JSON configs, systemd units and
authority-input inventory to a **new** directory. No secrets, connections,
promotion, initialization or service start. JSON is a YAML subset.
Check compatibility against actual installed versions in the deferred gate.

## 2. Owner-controlled infrastructure bootstrap

Install each node's own configs at /etc/paca-ha/DOMAIN/etcd.json (etcd-readable)
and patroni.json (postgres-readable), and units as etcd.service and
patroni.service. Install root-owned binaries at the exact unit paths or review
the paths for your OS. Create dedicated data dirs
/var/lib/paca-ha/DOMAIN/etcd and postgresql, mode 0700 for their respective
owners; the postgres parent must allow Patroni to write pgpass. Use new
volumes, not an existing cluster. Never reinitialize a failed cluster.
Verify actual watchdog reboot/fencing and postgres access to /dev/watchdog.
Do not use a no-reboot simulation watchdog. One Patroni per watchdog.

Install separate node certs and keys at the generated paths. IP SANs must
match actual advertised addresses. etcd-client.crt is the etcd server leaf,
signed by etcd-server-ca.crt; etcd-client-ca.crt is the client-authentication
CA. etcd peer certificates use their separate peer CA; issue peer certs only
to authorized members. Patroni DCS client, REST server and REST client
certificates and PostgreSQL leaves must have appropriate distinct usages.
Do not mount owner or CA signing keys into runtimes. Restrict firewall rules:
2380 only among same-domain peers, 2379 only own Patroni/admin/reader sources,
5432 only exact inventory HBA sources, 8008 only cluster members and operator.
Apply network controls before starting services.

For each domain, start all three etcd members with only administrative
client certificates issued. Verify quorum and independently record the DCS
cluster ID (decimal representation). Bootstrap etcd auth over mTLS. Give
DOMAIN_patroni read/write scope only at /paca/DOMAIN/ (prefix/watch/lease
operations as required by the pinned Patroni version). Give DOMAIN_reader
read-only permissions on exactly the five individual keys under that
prefix: initialize, leader, sync, config, failover. No writes, lease, member
or administrative permissions. Enable etcd authentication before issuing
runtime reader certificates or starting Patroni. Separate admin, reader,
and Patroni passwords and certificates.

Install protected patroni.env on each node with exactly
PATRONI_ETCD3_PASSWORD, PATRONI_SUPERUSER_PASSWORD,
PATRONI_REPLICATION_PASSWORD, PATRONI_RESTAPI_PASSWORD.
Supply no additional Patroni environment overrides. Start Patroni, never
an independently started PostgreSQL process. Verify that watchdog is
actually armed, strict sync and timeline policies are effective, and only
the fenced current primary accepts writes. Bootstrap DCS settings affect
initialization; they do not safely modify an existing cluster.

Apply schema/bootstrap only using verified owner connections to the current
primary while workloads are offline:
- Gateway: normal schema, runtime grants and ops/enable_gateway_ha.sql.
- State: existing encrypted checkpoint/store setup, ledger schema, witness
  and ledger bootstrap/migration. In **each** data database apply
  agent/migrations/0002-ha-barrier.sql with
  psql -v ON_ERROR_STOP=1 -v runtime_role=EXACT_ROLE -f FILE as trusted
  administrator. Revoke cross-DB CONNECT, TEMP, schema CREATE and PUBLIC
  grants; grant only the intended table permissions.
- Witness: existing distributed anchor owner bootstrap, independent pinned
  identity, restricted runtime DML. No identity mutation, elevated role,
  database CREATE/TEMP, schema CREATE or delete/truncate.
- Effect: ops/effect_receiver_schema.sql, independently owned transactional
  application schema (ops/demo_effect_documents.sql for synthetic only),
  then ops/enable_effect_ha.sql.

## 3. Bind observed identities and deploy replicas

Independently record the PostgreSQL system identifier, eight-uppercase-hex
timeline, and decimal etcd cluster ID for each domain. An observed JSON file
contains exactly four domain keys, each with string fields system_id,
etcd_cluster_id and timeline. Do not infer identities from unverified or
stale restored clusters.

    python scripts/render_multi_host_ha.py /secure/real-inventory.json /secure/authority-bundle --observed-identities /secure/observed.json

This refuses repeated database or DCS identities and generates each
authority.json. Mount only relevant read-only configuration, CA, and reader
credential files at the declared /run/paca-ha-DOMAIN locations. The reader
key/password must be owned by the approved identity or root with restricted
group-readable permissions. Never mount CA keys or admin credentials.
Use direct multi-host TLS DSNs with the three member IPs, explicit database,
runtime user, absolute CA path, verify-full, protected passfile/secret, and
IP SAN certificates. No transaction-pooling proxy. Runtime validates the
actual backend, synchronous settings and DCS leadership.

Enable GatewayHA using GATEWAY_HA.md, and the state/ledger/witness using
WITNESS_FAILOVER.md. Disable mutable host-local gateway file effects.
For a **synthetic** HA upstream set PACA_EFFECT_RECEIVER_PROFILE to
isolated-synthetic-ha and configure PACA_EFFECT_RECEIVER_HA_CLUSTER_ID,
PACA_EFFECT_RECEIVER_HA_TIMELINE, PACA_EFFECT_RECEIVER_HA_CONFIG_FILE,
the receiver-specific multi-host TLS DSN, bearer, HMAC and receipt encryption
keys. The receiver signs the result only after the shared HA gate confirms
the commit. The local profile does not silently use HA. Other upstreams may
explicitly supply an HA transaction factory to local_effect_endpoint; the
handler must use that transaction only and must not commit or do external I/O.

Deploy matching immutable gateway and receiver images on independent runtime
hosts (nonroot, read-only, cap-drop ALL, no-new-privileges, seccomp, bounded
resources and tmpfs, no Docker socket). Reuse the existing fixed gateway/OPA
policy revision and same reviewed context/encryption keys across authorized
replicas. The owner configures redundant ingress and per-host network
firewall permitting exact required identity/OPA/DB/DCS/effect endpoints.
No direct access to the gateway administrative surfaces from the agent.

## 4. Kernel-enforced remote agent boundary

The existing isolated local bridge stays the default. For remote private
targets create one dedicated IPv4-only Docker NAT bridge with no other
container, no published ports, no DNS/host overrides or host-network/share
namespace options. Launch the existing guarded image with numeric nonroot
identity, dropped capabilities, readonly root, restricted /tmp tmpfs, fresh
owner startup gate and nonce. Set PACA_HOST_NETWORK_PROFILE=multi-host,
include it in the owner environment policy and use an empty list of network
peers. Add policy field egress containing exact private IPv4/TCP endpoint
objects, e.g. {"address":"10.50.20.100","port":443}. Use only reviewed
gateway/identity relay ingress, own state/witness SQL members and their
read-only DCS TLS endpoints. Do not include gateway DB, upstream DB/receiver,
OPA, internet, DNS, metadata, SSH or generic forwarding proxies.

Install nftables and util-linux nsenter on the actual trusted local Linux
Docker host. Create the existing owner policy with the additional egress
field and the fresh nonce. Run as the trusted root owner:

    python -m agent.host_boundary verify-docker /secure/host-policy.json --release-nonce "$nonce" --supervise --supervise-seconds 0

The owner verifies container identity, peers, mounts, environment and
fresh challenge. It enters the verified different network namespace via a
pinned descriptor, installs a default-drop input/output/forward nftables
table for exact IPv4 TCP endpoints, re-inspects the same process and verifies
the rule fingerprint before release. It never modifies host-wide firewall
chains. IPv6, DNS, loopback and unapproved traffic are denied: use stable
private IP SANs and fixed trusted origins, compatible MTU. No application
capabilities to change rules. Owner supervision detects inspected drift
and attempts to stop the workload; a failed stop is explicit. The kernel
rules survive a lost supervisor, but supervision must itself be governed
by the operator. This is not attestation of host root, kernel, Docker admin
or trusted relay; arbitrary untrusted Python still needs a separate sandbox.

The owner verifier requires a local Docker Unix socket and a matching local Docker container cgroup; remote daemon contexts and unsupported cgroup layouts fail closed. A trusted local socket must not proxy an unrelated host.

## 5. Consolidated acceptance (deferred)

On separately authorized actual infrastructure: verify quorum/fencing and
standby loss, primary failures before/during/after commit for all four
clusters, no stale-primary admission or duplicate/ambiguous upstream effect,
separate system IDs/read-only DCS identities, backup/restore, data/witness
rollback fencing, credential isolation and replica consistency. Test actual
namespace routes (including direct IP, DNS, IPv6 and alternate paths),
manual restart, drift and failed stop evidence. Measure latency/throughput/
recovery time and resource saturation under representative load.
Strict synchronous security trades availability for durability; never
disable the gate to recover. No RPO/RTO, performance, or guarantee about
customer infrastructure is inferred before evidence.
