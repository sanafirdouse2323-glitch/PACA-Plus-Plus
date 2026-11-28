# Protected scope contract — production-service v1

**Status:** implementation and test boundary for the production-service bootstrap. It is not a production certification or a complete agent sandbox.

## Scope gate behavior

The production bootstrap uses `AdapterBoundContextProvider` while building trusted authorization context. An operation is accepted only when its resource context resolves and exactly one configured execution adapter supports the action/context mapping.

Zero or multiple supporting adapters cause `ProtectedScopeViolation`. In `/v1/authorizations`, this fail-closed context error prevents permit issuance. In `/v1/executions`, the same provider rechecks context and scope before permit/execution claims proceed.

## Included paths

- `file.read` / `file.create`: only with `PACA_FILE_ROOT`, a trusted `file` resource, and a server-provisioned relative path confined by `SandboxedFileAdapter`.
- `tool.invoke`: only for registered `ToolRegistryAdapter` tool names. The checked-in bootstrap registers only `text.word_count`.
- HTTP routes: only for administrator-configed entries in `PACA_API_ROUTES_JSON`. Remote destinations require HTTPS and dedicated credentials under the current configuration validation rules.

## Exclusions

This control does not mediate direct host filesystem/network/database/shell callbacks, alternate executor implementations, raw Python socket use, container escape, cloud metadata access or process-substitution paths. Network isolation and downstream controls must exist outside this application class.

## Validation

- Unit tests cover unique, zero-match, ambiguous-match and cross-tenant resource behavior.
- API-level tests should prove no permit or effect is created for no-match or ambiguous-match operations.
- Deployment-specific bypass and downstream recovery tests remain required.
