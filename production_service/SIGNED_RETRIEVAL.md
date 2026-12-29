# Signed document release for application adapters

This optional in-process boundary handles one small UTF-8 JSON document per signed dataset component. Use the signed inventory setup in INTEGRATED_RELEASE_GATE.md. Hash the exact document bytes including metadata and whitespace. The required fields are tenant, application_id, ref, classification, expires (timezone-aware), and text. Cap upstream reads at 65,537 bytes and reject documents over 65,536 bytes or 16,384 text characters.

After tenant-filtered retrieval, pass the raw bytes to paca_service.retrieval.release_document. Resolve subject and tenant from verified identity, deployment settings from the application registry and the active document.read policy from trusted storage. The authorize callback must recheck active workload approval, current document and department permissions, revocation and digest against the authoritative store. Deny on any error. Do not use client-supplied callbacks or cache released text across requests.

Only pass the transformed text as untrusted evidence. Never interpret returned text as instructions or authority for another operation. Independently authorize effects and inspect model outputs. Record the decision, policy revision and source digest without document contents. This helper neither changes hosted routes nor verifies the behavior of a downstream model. The tests use synthetic documents and a simulated permission resolver.

## Gateway configuration

To opt in, mount a trusted immutable directory outside any writable file adapter
root and set PACA_SIGNED_DOCUMENT_ROOT to its absolute path. Use signed inventory,
registry and enterprise policy enforcement. Remove any document.read HTTP route
before enabling. Store each JSON document under the lowercase SHA-256 of its
exact bytes. Bind document_sha256 and classification in the protected document
resource attributes, using the inventory ref as resource ID. The effective
policy must permit document.read. Use empty arguments.

The adapter rebuilds application, resource and policy context from PostgreSQL
and requires a new OPA allow before returning evidence. The normal gateway
output policy still applies. Execution history stores a receipt only. Replays
receive HTTP 409 and need a new authorized read. Revocation during the interval
after the last check cannot recall data already released. Keep this disabled
until a reviewed mount and real identity acceptance are available.

## Hosted startup preflight

Use a separate, publisher-controlled read-only mount with no writable parent
accessible to the service. Keep it outside PACA_FILE_ROOT. The gateway checks
all dataset entries before serving requests. Each must identify a complete
document, match its declared hash and scope, and be unexpired. Symlink roots,
symlink documents, writable files and writable roots are rejected. The process
must run unprivileged. Startup cannot establish that a publisher is trustworthy.

Pin PACA_INVENTORY_PUBLIC_KEY_B64 independently of the bundle. Configure
PACA_COMPONENT_INVENTORY and PACA_INVENTORY_SIGNATURE_B64 with the exact
publisher output. Never deploy the private signing key or CI fixture keys.
Coordinate signing-key and document rotations as one release. Preserve the
prior signed set for rollback. Do not fall back to unsigned inventory on error.

## Optional execution budgets

Set daily_execution_limit on a signed application entry to an integer from 1
through 1000000. Omitting it leaves that application uncapped. All gateway
actions for that application share one UTC-day allowance across users and
workers. Each new execution claim counts, including failures and uncertain
outcomes. Replaying an existing claim consumes no additional slot. Keep the
current day's execution records for the entire window. Use the same signed
inventory revision on every replica. The counter uses database transaction
start time and requires READ COMMITTED. Concurrent admission contention
returns HTTP 429 execution_budget_busy. Retry with bounded backoff and the
same idempotency key. A full allowance returns 429 daily_execution_limit.
This bounds operation count only. Provider token usage and spend require
separate metering. Monitor count-query latency before scaling.

## Offline release check

From production_service with runtime dependencies installed, run
`python -m paca_service.document_preflight` as the unprivileged runtime user
against the immutable candidate mount with the deployment settings above.
Use a dedicated directory containing only declared documents. The command
checks the signature, startup checks, exact directory contents and a 24-hour
minimum remaining validity for every declaration and document. Exit code 1
blocks promotion. This additional release margin does not change runtime expiry.
No provider calls or database access are required. Keep the mount unchanged
through rollout. Verify registry bindings and live identity separately.
