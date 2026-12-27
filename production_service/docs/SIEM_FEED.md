# Tenant-specific security event feed

Use this optional offline converter on trusted, authenticated canonical audit objects. Verify source integrity and select one tenant in the authorized collection system before conversion. This utility does not authenticate the operator, verify object signatures or fetch objects.

Run from production_service with an isolated working directory restricted to the operator. Use a new temporary output for each batch.

```sh
umask 077
batch=$(mktemp ./paca-events.XXXXXX) || exit 1
if python -m paca_service.siem --tenant "$EXPECTED_TENANT" < verified.jsonl > "$batch"; then
    printf 'Ready for tenant-specific ingestion: %s\n' "$batch"
else
    rm -f -- "$batch"
    exit 1
fi
```

Ingest only completed batches into the configured tenant destination. Do not stream partial output into a live collector. Deduplicate on source deployment and event.id within that destination. An empty, mixed-tenant, oversized or malformed feed exits unsuccessfully without writing any projected records. Each batch is limited to 10,000 records, 64 MiB total input and 1 MiB per line (including newline). Only sanitized projections are staged in memory; split larger verified exports into bounded batches. Sink I/O failure can still leave partial output, so continue ingesting only after the command exits successfully. Unknown event types map to unclassified and should trigger a mapping review. Only UTC time, event ID, fixed dataset and allowlisted event action leave the converter. Keep the original evidence under separate access control.

This feed is a minimal JSON Lines projection. Verify collector delivery, permissions, retry handling and alert routing in an isolated environment before relying on notifications.
