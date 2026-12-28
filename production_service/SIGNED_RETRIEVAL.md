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
