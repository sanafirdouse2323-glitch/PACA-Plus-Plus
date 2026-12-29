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

## Railway image storage for public synthetic data

The API Dockerfile prepares /opt/paca/documents outside the writable file
tree. No persistent volume, bucket credentials or additional service is needed.
The directory ships empty. Leave PACA_SIGNED_DOCUMENT_ROOT unset until cutover.
Never commit private data, keys or real business documents. Anyone with image
access can extract every layer. Use an independently managed read-only mount
for sensitive data.

1. Reconcile the existing registry and every active inventory entry with the
   publisher. Do not substitute IDs from unrelated fixtures. Have the publisher
   sign the complete inventory offline. Pin its public key independently.
2. Place only reviewed public synthetic documents in trusted_documents under
   their exact SHA-256 names. Add one exact !trusted_documents/<digest> rule
   per file before the sensitive exclusions in .dockerignore. Remove obsolete
   rules and files together. The build checks names and sizes, not authenticity.
3. Run the offline preflight in the exact built image as paca with the proposed
   inventory, signature, public pin, file root and document root. Verify resource
   ownership, classification, digest and active policy separately. A directory
   mounted over the image path hides these files and invalidates this check.
4. After approval promote the image and matching configuration together.
   Roll back the image and full prior configuration as a pair on failure.
   Never remove a signature while leaving its inventory active.

## Synthetic invoice model

Run `python scripts/invoice_fixture.py` from production_service in a clean
scratch checkout. Compare the generated invoice-fixture-v1.json byte for byte
with scripts/invoice-fixture-v1.json and compare its SHA-256 to the signed
model component. The training digest covers the six rows serialized by encode.
Review the generator commit independently before trusting a publisher pin.

This offline nearest-centroid demonstration uses binary duplicate reference,
total mismatch, and unknown supplier indicators in that order. They must be
provided explicitly. It cannot extract features from text. Two held-out cases
are regression checks only. The fixture has no measured real-world accuracy,
no payment authority and no role in access decisions. It is outside the runtime
image. A reproducible artifact does not attest which model a remote service runs.

## Optional hosted invoice integrity check

For a dedicated single-application prototype only, stage PACA_INVOICE_MODEL_B64
(standard Base64 of the exact committed fixture including its final newline)
and PACA_INVOICE_POLICY_SHA256 (the canonical digest of the dashboard draft
definition) together with the signed inventory and separately verified key.
The gateway checks both pins against the release, requires registry and policy
enforcement and rejects mismatching active definitions before resource lookup.
Restart workers on changes. This checks artifact integrity only. It does not
run inference, create an active policy, approve the application or grant scopes.
An inventory with empty classes must continue to deny document reads. Do not
enable the document root with a model-only inventory. Roll back both invoice
variables together with the prior inventory configuration and image.

## Optional governed synthetic classification

Keep the existing read-only draft and model-only deployment unchanged pending review.
For a separate classification-only deployment, use schema 1 with allowed_actions
["invoice.classify"] and block both directions for email, phone, payment_card,
credential, pan, iban, ssn, cloud_key and private_key in that order. The definition
pin is 2849c028c6d2a40b4def4638279d062948fe2565472a3cdf75d476a59fabd0da.
The active application, policy and release pins must match. A read policy cannot
authorize classification. Keep the same artifact and require a signed daily limit.

Publish a separate signed dataset with ref invoice-features-v1. Its text is exactly
three binary digits in a compact JSON array such as [1,1,0], in duplicate_reference,
total_mismatch, unknown_supplier order. Never infer flags from prose. Bind a
classified, active owner resource to that digest, matching department and nonempty
data scopes. Require both document:read and invoice:classify on the verified caller.
Use the normal permit and execute flow with empty arguments. Only the synthetic
classification kind and label leave the adapter. The receipt omits features and
label. This educational fixture has no measured fraud detection accuracy.

Deploy the matching gateway, OPA and expected revision together under maintenance.
Before activation require independent review and immutable bundle preflight.
Revert the image pair, revision, inventory, document root and pins together on failure.
Never downgrade to a direct HTTP inference route.

### Release checks for classification

Use one internal-only signed declaration containing exactly the fixture model and
the feature dataset. The image must contain only that dataset in its immutable
root. Run python -m paca_service.document_preflight with the full proposed
environment, including the model and policy pins. Malformed vectors, mismatched
models or undeclared files block rollout. A policy change during scoring
withholds the output. No release can inherit approval from the read-only draft.

The application-level audit and alert flow remains internal. Verify alert
evaluation, alert history, triage and evidence IDs using an authorized operator.
An isolated CI exercise does not establish delivery in the hosted environment.
