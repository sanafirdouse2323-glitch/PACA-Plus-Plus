# Protected scope contract — production-service v1

**Status:** implementation boundary for the production-service bootstrap. This is not a production certification, complete agent sandbox, or claim that all effects in an organization are mediated.

## Purpose

The production service may issue an authorization permit only when the authenticated caller's tenant-scoped resource context resolves and the requested action maps to exactly one configured effect adapter. The bootstrap now uses `paca_service.scope.AdapterBoundContextProvider` to apply that check while constructing trusted authorization context. The same context provider is used by authorization and execution, so unsupported operations fail closed at both stages. An unsupported or ambiguous mapping is currently surfaced by the API as an unavailable authorization-context response; this is fail-closed but should be treated as a configuration/scope error in operations and monitoring.

## Included paths

The supported operation set is determined by the deployed adapter configuration, not by arbitrary model output:

- `file.read` and `file.create` only when `PACA_FILE_ROOT` is configured, the trusted resource is of kind `file`, and its administrator-provisioned `relative_path` is confined beneath that root by `SandboxedFileAdapter`.
- `tool.invoke` only when the tool name is registered in `ToolRegistryAdapter`; the checked-in bootstrap registers the bounded, read-only `text.word_count` example.
- HTTP actions only when an administrator configures the action in `PACA_API_ROUTES_JSON`, the trusted resource/context supports the adapter, and the OPA policy permits the exact operation. Remote destinations require HTTPS and a distinct service identity. The downstream service must enforce its own authorization and document idempotency/reconciliation behavior.

An action must be supported by exactly one adapter. Zero matches or ambiguous matches prevent context construction and therefore prevent permit issuance. Cross-tenant or absent resources remain not found.

## Explicit exclusions

This scope gate does **not**:

- prevent an agent host from using raw sockets, shell, a database driver, direct filesystem access, an alternate callback, or an unregistered framework path;
- provide an OS/container sandbox or egress allowlist;
- make OPA, identity-provider claims, resource provisioning, or adapters trustworthy by themselves;
- make external HTTP effects atomic with PostgreSQL or guarantee exactly-once execution;
- implement human approval for high-impact actions;
- integrate DPoP into the production API. `paca_service/dpop.py` is not wired into the production request path;
- establish an independently operated WORM audit destination.

## Required validation before sensitive deployment

1. Run unit and PostgreSQL/OPA/OIDC integration tests on the exact commit and record skipped tests.
2. Exercise unsupported action and ambiguous adapter cases and confirm no permit or downstream effect is created.
3. Test the actual agent host for direct network, filesystem, database, shell/subprocess, callback, restart, and retry bypasses.
4. Review the real identity claim mapping, secrets, database roles, migration process, network policy, backups, audit retention, monitoring, and incident recovery.
5. Independently assess the pinned deployment before making production-security or compliance claims.

## Evidence rule

A passing scope-gate test demonstrates only that the tested production bootstrap refuses operations without one configured adapter. It does not prove complete mediation of a deployed agent or protect paths outside the declared scope.
