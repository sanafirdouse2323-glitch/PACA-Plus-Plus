# Enterprise upstream integration (opt-in, not deployed)

There are two distinct modes. Neither adds a dependency or changes the
existing Railway deployment:

* **Customer-managed transactional upstream:** run the existing PACA image
  with the enterprise receiver application factory on the customer's trusted
  service tier. Its registered business function modifies the customer's
  existing PostgreSQL tables **in the same transaction** as PACA's encrypted,
  immutable receipt. No synthetic business table is created.
* **Native GitHub Enterprise read:** the existing HTTP adapter can read a
  fixed repository's issue status directly using a repository-scoped
  read credential. No custom receiver is needed. The adapter exposes only
  number, state and locked, not issue text or user identities.

These are source implementations. No real customer database, GitHub Enterprise
installation, cluster, credentials, hosted account or deployment has been
verified. Neither mode is production-certified.

## 1. Customer-managed transactional upstream

One receiver deployment is bound to one tenant, one fixed database name and
one observed PostgreSQL system identifier. The existing gateway has one
server-configured HTTP origin. Use separate deployment/DB trust domains for
different tenants requiring independently authenticated upstreams; do not
share this runtime role and receipt schema across tenants or unrelated
databases. The owner must independently verify the entire gateway/resource
registration, policy and customer-side business authorization. PACA does not
infer authorization from an arbitrary caller resource ID.

Use a dedicated PostgreSQL runtime LOGIN role named paca_effect_receiver
and a separate receipt/schema owner. Restrict CONNECT to only the reviewed database through pg_hba and explicit
CONNECT grants. The runtime must have no superuser,
replication, BYPASSRLS, CREATE/TEMP, role memberships, unrestricted business
table privileges or alternate executable application functions. Use a
dedicated NOLOGIN least-privilege owner per reviewed business function
(or a common restricted owner only where appropriate). Business functions
are not arbitrary SQL, network calls, autonomous transactions or proxies.

After reviewing backup and existing schema/permissions, with all writers
quiesced, run these owner-only SQL scripts on the actual intended database.
The placeholders below must be replaced with independently reviewed values.
No migration is applied automatically by the receiver.

    psql -v ON_ERROR_STOP=1 -f production_service/ops/effect_receiver_schema.sql
    psql -v ON_ERROR_STOP=1 -v expected_database=REVIEWED_DB -f production_service/ops/enable_effect_ha.sql
    psql -v ON_ERROR_STOP=1 -v expected_database=REVIEWED_DB -v expected_tenant=REVIEWED_TENANT -f production_service/ops/enterprise_effect_binding.sql

Use the DBA's authenticated connection and verify database identity before
each command. The second script also installs the durability barrier for the
single-primary profile. It revokes PUBLIC CREATE/TEMP and schema CREATE;
review application impact and restore necessary **explicit, narrow grants**
for unrelated legitimate roles before resuming traffic. The tenant script
refuses a different existing tenant and makes all receipts reference that
one tenant. Do not remove the constraint or rebind a database to another
tenant; migrate in a separately reviewed recovery procedure instead.

Register each real business function in schema paca_enterprise with exact
signature (uuid, text, text, jsonb), returning one object (jsonb). The
parameters are execution UUID, tenant, resource and bounded JSON arguments.
The function must be VOLATILE SECURITY DEFINER, have SET search_path =
pg_catalog, pg_temp and no PUBLIC EXECUTE. The owner must not be a member of
other roles, a LOGIN role or have elevated role attributes. Fully qualify
all data objects. Grant the runtime EXECUTE only for reviewed functions.
Use a customer-side tenant pin, resource existence/authorization, schema
validation and optimistic concurrency. The gateway policy/registry remains
mandatory. Restrict the receiver's DB credentials and prevent any agent
or other service from calling the functions directly.

The supplied [customer work-item approval template](../ops/enterprise/customer_work_item_approval.sql)
is a concrete conditional transition for an independently existing customer
table. It refuses to create the missing table. Adapt it to actual schema,
role ownership, unique tenant/resource constraint, business state machine,
RLS and operation audit ID. The DBA reviews triggers, foreign tables,
extensions, functions, grants and any external or nontransactional effects.
The receiver's catalog checks are not a proof of customer business logic,
RLS correctness or absence of all external I/O. No irreversible external
operation is allowed inside the handler.

### Configuration and hosting

Copy [receiver.config.example.json](../ops/enterprise/receiver.config.example.json)
outside the repository. It intentionally contains invalid placeholders.
Generate five independent 32-byte random secrets: mutation HMAC, mutation
bearer, lookup HMAC, lookup bearer, and receipt AES key. Use lowercase hex;
place them in secret mounts, not Git, logs or agent environment. Protect the
receiver file with root/operator ownership and read-only mounting (e.g.
0440 with the nonroot receiver's group). The existing receipt cipher
supports retained encryption keys for old receipts; keep old keys as long
as recovery requires. Rotate mutation/lookup credentials with traffic
quiesced and matching trusted clients; never reuse keys.

Configure the independently deployed receiver:

- PACA_EFFECT_RECEIVER_PROFILE = enterprise-transactional, or
  enterprise-transactional-ha for the independently fenced multi-host profile.
- PACA_EFFECT_RECEIVER_CONFIG_FILE = absolute protected config path.
- PACA_EFFECT_RECEIVER_DATABASE_URL = fixed PostgreSQL DSN with exact database,
  paca_effect_receiver user, password, sslmode=verify-full, absolute sslrootcert,
  and trusted host(s). No service, options, hostaddr or replication overrides.
  Use a distinct DB credential and prohibit ambient libpq overrides.

For HA also supply PACA_EFFECT_RECEIVER_DATABASE_NAME,
PACA_EFFECT_RECEIVER_HA_CLUSTER_ID, PACA_EFFECT_RECEIVER_HA_TIMELINE and
PACA_EFFECT_RECEIVER_HA_CONFIG_FILE. The cluster ID and database must match
the config file. Use the independent effect domain in
[multi-host HA](MULTI_HOST_HA.md) with its actual database in the inventory;
never reuse gateway/state/witness clusters. The non-HA profile is local
durability only and must not be used as the claimed HA upstream.

Reuse the same built and digest-pinned gateway image, with a separate command:

    uvicorn paca_service.enterprise_effect_receiver:create_receiver --factory --host 0.0.0.0 --port 8443 --workers 1 --no-access-log --ssl-certfile /run/paca/tls/receiver.crt --ssl-keyfile /run/paca/tls/receiver.key

Use a private service network and authenticated TLS; restrict ingress to
the gateway replicas, reconciliation operator and health checker. Apply
nonroot/group, read-only root, all capabilities dropped, no-new-privileges,
seccomp, bounded memory/CPU, no control sockets, and owner-managed firewall.
Allow receiver egress only to the reviewed DB and DCS endpoints. Protect
the private key. The app refuses startup without the effective Linux host
checks; ingress and host network policies remain the owner's responsibility.
Do not expose public documentation or debug endpoints. /readyz checks
database identity and acknowledged transaction capability. Use the existing
HA gate for HA; do not force promotion or degrade synchronous commit.
Resources are bounded per process by max_in_flight and a shared semaphore
across routes and lookup. Use one worker per replica and size the connection
budget across all replicas.

On the gateway set PACA_API_BASE_URL to the fixed receiver HTTPS origin,
PACA_API_TLS_CA_FILE to the absolute private CA file,
PACA_API_BEARER_TOKEN to the receiver mutation credential,
PACA_API_EFFECT_KEY_HEX to the receiver mutation HMAC,
and PACA_API_ROUTES_JSON to the reviewed
[transactional route map](../ops/enterprise/gateway.transactional-routes.example.json).
Register the action and customer resource in the ordinary resource/context
and OPA policy system. Protect the gateway and receiver secrets independently
from AI workloads. Use private networking and ensure only the gateway can
reach the receiver's mutation route. There is no client-selected host, method,
procedure or tenant. The terminal resource is compared against the raw wire
path and signed claim, and the customer function verifies it in SQL.
The transactional provider profile refuses startup without HTTPS, independent
32-byte HMAC and bearer credentials, the fixed registered path and JSON
mutation method, even when gateway HA is disabled. It cannot mix other
providers in the same configured origin.

### Unknown outcome reconciliation

Never retry a mutation under a fresh execution UUID to resolve uncertainty.
The original gateway status can remain unknown when a reply or its
finalization is lost. Installation includes a separate authenticated GET
/v1/paca/receipts/EXECUTION_UUID endpoint that authenticates the encrypted
receipt in its original tenant, returns only committed status, execution ID,
tenant, HTTP status and request digest, and issues a signed lookup proof **after**
the local commit barrier or HA acknowledgement. Expiry, a random nonce and
separate HMAC domain bind the proof to a particular query. The separate lookup
bearer and key cannot authorize a mutation. No result body is exposed.

An authorized reconciliation operator (not the agent) receives only a
protected JSON credential file with lookup_key_hex and lookup_bearer_hex.
Supply the fixed reviewed receiver origin, CA, exact original execution ID
from the gateway audit and exact pinned tenant:

    python -m paca_service.reconcile_effect --origin https://REVIEWED_RECEIVER --ca-file /secure/ca.crt --credential-file /secure/lookup.json --execution ORIGINAL_UUID --tenant REVIEWED_TENANT

Only a successfully authenticated, correlated commit is evidence of a receipt.
It does not disclose business output, independently prove the customer function
was correct, or automatically rewrite the gateway/agent ledger. The operator
must correlate with the original audit and customer records using the execution
ID. HTTP 404, 503, timeout, missing/invalid proof or absent receipt are
**inconclusive**, never evidence of no effect or permission to retry. HMAC is
shared-key authentication, not third-party nonrepudiation. Retain the receipt
and audit/recovery evidence over the full reconciliation horizon.

## 2. Actual GitHub Enterprise issue status API (read-only)

Use a separate gateway configuration with the
[GitHub read-only map](../ops/enterprise/gateway.github-read-routes.example.json).
Set PACA_API_BASE_URL to the reviewed GitHub Enterprise API origin (e.g.
https://HOST/api/v3 for Enterprise Server or the reviewed cloud API origin).
Replace repository owner/name, select the API version supported by your
installation, use a dedicated fine-grained repository-scoped read token with
Issues read access, and configure the trusted CA where needed. Do not supply
PACA_API_EFFECT_KEY_HEX or a token provider for this profile. The adapter
requires all routes in this origin configuration to be native issue reads.
The deployer is responsible for credential rotation; no GitHub token
acquisition is performed by PACA. Official API:
https://docs.github.com/en/rest/issues/issues#get-an-issue (also consult the
installation-specific Enterprise Server docs).

The gateway still enforces its identity, policy, action and resource boundary.
Issue resource ID must be the numeric issue number, with no request arguments.
GET selects the reviewed repository path, disables redirects, requires the
native response to match the requested issue number and schema, rejects PRs,
and returns only a bounded state projection. PACA tenant, execution and trace
identifiers are not forwarded. Do not use GitHub issue text as executable
instructions. No write route, generic API proxy or external idempotency
guarantee is offered by this profile.

## 3. Deferred consolidated acceptance

After owner approval and only once implementation is ready, validate offline
and in an isolated customer-compatible environment: wrong tenant/path/method
or signature, duplicate raw header, cross-tenant receipt/credential, altered
business function privileges, unregistered resource, concurrent compare-and-set
and receipt uniqueness, uncertain response/lookup and no re-execution,
encrypted result substitution, commit/failover fencing across real hosts,
receiver role alternate-access and host-network bypass, and native GitHub
response binding, redirect and PR rejection. Verify resource saturation,
latency, failover and recovery against agreed workload and RPO/RTO. Live
customer credential provisioning, schema adaptation and independently observed
deployment evidence are separate acceptance gates, not inferred from this
implementation. Arbitrary SaaS mutation APIs without atomic receipt support
remain outside this guarantee.
