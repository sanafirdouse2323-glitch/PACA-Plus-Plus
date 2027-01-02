# Rehearsing recovery of a retained archive

Use this before deciding whether to write missing recovery evidence. It applies to a single retained backup without an evidence sidecar. For archives with a sidecar, use the existing authenticated inventory audit.

## Preconditions

- Work on an isolated restore runner with PostgreSQL tools, temporary disk and no production database connection. Use a storage identity limited to listing the approved prefix and reading the selected object. Deny writes and deletes.
- Verify the object identity and ciphertext digest against a separately retained record. Obtain the original key through approved custody. If unavailable, keep recovery pending. Never supply a key in a command line, log, ticket or report.
- For the historical December 8 exercise, the expected object is `paca-prototype/postgres-20261208T064518Z.pacaenc`. The synthetic fixture uses a different prefix and cannot establish recovery of this object.

## Runner integration

Call the Python function in `production_service/scripts/railway_prototype_backup.py` with an existing read-only storage client and in-memory key. It does not require a scheduled runner or reconciliation mode.

```python
receipt = backup.rehearse_orphan_restore(
    read_only_client, bucket, original_key_bytes, verified_object_key, "paca-prototype"
)
```

The helper lists the namespace, authenticates the archive and restores into temporary local PostgreSQL. It returns a summary without writing a sidecar. Record the summary, revision, isolated run identifier and timestamps internally. Treat any exception as an incomplete rehearsal. Suppress raw exception text and subprocess diagnostics outside the isolated environment.

A version 1 archive can establish object inventory only. A version 2 integrity result requires per-database matching counts and logical fingerprints. Neither result proves scheduled backup freshness, independent approval or production failover. Keep the original encrypted object intact.
