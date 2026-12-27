# Compare observed AI usage with a declared inventory

Use this offline review when a permitted source can supply a minimized export.
Run from production_service with the service dependencies installed. Use a private,
read-only working directory containing regular files. Keep prompts, responses,
personal identifiers and credentials out of the export. No network connection,
database, scheduled collector or additional package is needed.

Use the component manifest described in [signed inventory](SIGNED_INVENTORY.md).
Verify it separately and obtain its approved SHA-256 independently of the export.
Pin the tenant, environment and source from the review scope. The source is a
case-sensitive handle for the exporter. A matching label cannot establish
authenticity. Preserve source provenance, timestamps and the original row order
in a restricted evidence store.

A synthetic input for a single application looks like this.

```json
{
  "observations": [
    {
      "event_id": "00000000-0000-4000-8000-000000000002",
      "tenant": "team-a",
      "environment": "test",
      "source": "approved-proxy",
      "application_id": "00000000-0000-4000-8000-000000000001",
      "provider": "example",
      "model": "sample",
      "classification": "internal"
    }
  ]
}
```

```sh
python -m paca_service.reconcile_usage \
  --manifest inventory.json --expected-sha256 "$APPROVED_INVENTORY_SHA256" \
  --usage usage.json --tenant team-a --environment test --source approved-proxy
```

Both files are limited to 1 MiB of UTF-8 JSON each. Supply 1–1000 observations
with distinct event UUIDs per export. Each observation must match the requested
scope. Every inventory entry must belong to the same environment.

| Exit | Meaning | Review action |
| --- | --- | --- |
| 0 | All supplied rows match current declarations | Retain the summary with the input references |
| 1 | One or more rows require review | Use the one-based row numbers in the original export to investigate |
| 2 | Invalid input, scope, file or revision | Correct the source or scope and rerun the entire batch |

The report counts each applicable reason. A single row may have multiple findings.
Missing entries, provider/model mismatches, expired reviews, disabled processing
and disallowed classifications require investigation. Expiry is checked at review
time. A mismatch does not prove a historical violation.

Coverage is limited to supplied observations. The command cannot discover activity
outside the export, verify the running model, check workload approval or authorize
an operation. It never registers applications or changes policy.
