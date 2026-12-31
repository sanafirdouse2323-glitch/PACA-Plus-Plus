# Runtime identity and tenant boundaries

These are opt-in prototype controls. A configured capability is not proof of
a live, independently tested enterprise integration.

## Database migration and identity

Apply the reviewed schema and runtime grants before enabling the new identity
controls. Use the existing guarded migration procedure and recovery evidence;
do not give the API role access to the private tables.

- `PACA_SHARED_REVOCATION_ENABLED=true` requires the shared cutoff lookup.
  The migration/database administrator manages `paca_private.subject_token_cutoffs`.
  Rows are keyed by tenant and subject; an inclusive epoch-second cutoff
  denies older tokens, and suspension denies all tokens. Releasing suspension
  requires a deliberate cutoff decision. Existing configured emergency cutoffs
  still apply. The API can only read the admission decision through a signed
  context, not write or remove cutoffs. Keep a separate authorized record of
  all operator changes and reconcile it in incident response.
- All enabled instances use the same PostgreSQL identity store. Revocation is
  checked at admission, before permit issuance, before claim and dispatch,
  and before result disclosure. No automatic retry is introduced.
  This is not a guarantee that a request already sent to another system can
  be cancelled or that content previously delivered can be recalled.
- `PACA_DPOP_PUBLIC_ORIGIN` enables the DPoP resource-server path. Configure
  exactly the trusted external HTTPS origin, not a caller-provided proxy
  header or a URL with a path. The access token must be issued with the
  matching `cnf.jkt`. Proofs must bind the method, target and access token;
  the same proof key and JTI can be admitted only once in the shared database.
  The proof window is bounded and the store fails closed. The gateway does
  not issue sender-constrained tokens or implement authorization-server nonce
  challenges. A host client may provide a trusted per-request proof signer.
- `PACA_REQUIRE_DPOP=true` rejects bearer authentication on protected API
  routes. Do not enable it until every intended client (including the
  dashboard) and the identity provider actually support proof-bound tokens.
  It is not a reason to upgrade a constrained prototype plan without approval.

After restoring a database from older evidence, keep protected traffic
disabled until any outstanding proof window has expired (allow at least 180
seconds after isolation and verify clock synchronization) and all independently
recorded revocations and suspensions have been reconciled. A recovered old
snapshot does not itself establish current revocation state. Verify the new
identity functions and least-privilege grants in the isolated restore.

## Tenant-specific configuration and files

An existing single inventory keeps its format. A signed bundle can contain
2–16 inventories under the sole top-level key `inventories`, each with a
distinct tenant and the existing declaration format. Sign the exact JSON bytes
using the unchanged inventory signature domain. Expired declarations, missing
signed tenant declarations, wrong model/provider/environment and unauthorized
data classes fail closed. The synthetic invoice binding remains single-tenant.

For file effects with more than one signed tenant inventory, configure
`PACA_FILE_TENANT_SCOPED=true`. Provision the trusted file root with one
directory per tenant named `tenant-` followed by the lowercase SHA-256 hex
digest of the verified UTF-8 tenant identifier. Resource paths are relative
to that tenant directory. Review and migrate existing data before enabling;
no automatic movement or cross-tenant copy occurs. Reads reject hard-linked
files, and all path components reject symbolic links. Protect the host
filesystem, mount permissions and workload isolation independently; code-level
path checks are not a substitute for those boundaries.

## Independently authorized upstream contract

A downstream HTTP route must name exactly one complete `{resource_id}` path
segment. Explicitly allow only the scalar argument fields needed by the
operation and list required fields separately. Unknown arguments, identity
and endpoint overrides, and resource/context mismatches are rejected before
credential acquisition or effect dispatch.

Example (illustrative only):

```json
{
  "document.update": {
    "method": "PATCH",
    "path": "/v1/documents/{resource_id}",
    "args_mode": "json",
    "argument_fields": {"title": "string"},
    "required_arguments": ["title"]
  }
}
```

The downstream service must authenticate the gateway using its own scoped
service credential, validate audience and scope, independently authorize the
tenant and resource/action binding, and enforce persistent idempotency.
The gateway-provided context headers are not sufficient authorization alone.
Do not configure definitive no-effect status codes without a reviewed provider
contract. A timeout, redirect or ambiguous failure remains an unknown outcome,
not grounds to repeat a mutating effect.

Release acceptance still requires an actual authorized upstream, an adversarial
host/network bypass exercise, concurrent replay and revocation tests against
PostgreSQL, current policy/DLP and two-tenant checks, restored identity evidence,
and availability/latency measurements. Shared identity state is not multi-host
database HA; no HA or provider integration is claimed by this source change.

## Host scope and connected operator evidence

When downstream routes are configured, the production bootstrap requires
`PACA_API_ALLOWED_TENANTS_JSON`, an explicit JSON list of the verified tenant
identifiers covered by the reviewed service credential and upstream contract.
An unlisted tenant cannot acquire the connector credential or dispatch an
effect. The upstream still independently verifies its own credential, audience,
scope and resource ACL; this deployment allowlist does not replace that check.

The containerized test host now reaches only the exact authorization and
execution endpoints, execution status, the test identity token endpoint and
readiness through its TLS proxy. The trusted fixture provisioner uses its
private control-plane network for governance APIs. This proxy is not a
production host firewall. Its negative probes cover disallowed methods, raw
path encodings, query overrides, governance routes and other identity routes
in the isolated Docker topology. The loopback HTTP contract test also runs
an independently authorizing resource server with transactional persistent
receipts; it uses synthetic resources and local credentials only.

On the governance dashboard, the enforcement flags describe configuration,
while the last internal detector cycle is a PostgreSQL receipt updated in
the same transaction as a successful evaluation. Missing, older than five
minutes, or future-dated receipts are not recent evidence. No extra monitor
service or per-cycle audit history is required. After a restore, isolate the
gateway and establish a new committed monitor cycle before using the receipt
as post-restore evidence: an old receipt may have been restored from backup.
An internal detector receipt is not evidence of external monitoring delivery,
backup correctness, availability, or protection across an independent host.

The current browser console uses bearer tokens. When proof binding is required,
the console explicitly refuses bearer sign-in rather than repeatedly consuming
identity-provider requests or silently bypassing the requirement. Use an
approved proof-capable client; the ordinary bearer dashboard remains available
when mandatory proof binding is disabled. Protected dispatch and result
release also check access-token expiry, including if shared revocation is off.
