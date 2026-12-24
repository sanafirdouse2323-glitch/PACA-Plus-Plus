# PACA++ enterprise AI security prototype delivery

Status: proposed delivery contract, based on the six-stage outcome supplied on 13 December 2026.

This plan describes a working prototype for enterprise AI applications across an organization. Agent-framework support remains an optional integration. Passing this plan does not make a feature implemented or production-ready. Record implementation, configuration, test, deployment, and independent-review evidence separately.

## Target architecture

- An OIDC provider authenticates enterprise users and registered AI applications.
- The API validates caller JWT issuer, audience, signature, expiry, and administrator-controlled tenant and role claims.
- The API authenticates to OPA over HTTPS using a dedicated OAuth 2.0 client-credentials identity. OPA validates its token and uses a reviewed default-deny policy.
- PostgreSQL stores tenant-scoped governance and audit records. Tenant isolation is enforced in the database and verified through real API paths.
- The migration runner has migration-only contents and credentials. The separate backup runner has backup-only contents and credentials.
- A matched release manifest records API commit, OPA policy revision, schema compatibility, runner images and recovery evidence.
- Operations include inventory, policy evaluation, audit, incident response, backup and tested restoration.

## Six delivery stages

### 1. Stabilize and govern the release

Verify reviewed source, complete CI, independent human review, effective branch rules, image contracts, configuration mapping, database compatibility evidence, backup restore evidence and rollback requirements. The currently staged Railway patch is not an approved release. Reconcile it before any production deployment.

**Completion evidence:** independent review and protected merge path; green checks for the exact candidate; reviewed database and dependency evidence; representative isolated restore; approved release manifest.

### 2. Verify enterprise identity and service authentication

Configure a real OIDC provider and verify caller claims. Configure a separate M2M client for API-to-OPA calls, TLS certificate SAN and trust chain, JWKS ownership and rotation, token audience, scope and lifetime. Keep secrets in Railway's secret store.

**Completion evidence:** invalid, expired, wrong issuer, wrong audience, wrong tenant and wrong role requests fail; valid calls succeed; unauthenticated and improperly scoped OPA requests fail; key rotation is exercised.

### 3. Verify PostgreSQL permissions and tenant isolation

Review exact live routine definitions against the matching preflight digest. Confirm external and offline consumers before changing legacy schemas. Test least privilege and cross-tenant denial through application routes. Apply migrations only after fresh backup, review acknowledgements and explicit change control.

**Completion evidence:** independent DBA and consumer review; database permission tests; tenant A cannot read or mutate tenant B data; migration and rollback rehearsal succeeds on representative data.

### 4. Separate backup and migration responsibilities

Provision a one-shot, private backup service with only backup credentials. Keep migration credentials and code on the migration service. Verify encryption key access, retention and restore procedures. Set an operational recovery objective and test it.

**Completion evidence:** service and variable inventories confirm separated permissions; backup restores into an isolated database; restored application data and integrity checks pass; recovery duration and retained evidence are recorded.

### 5. Reconcile and stage one matched release

Correct Railway configuration from the reviewed commit. API and OPA policy revision must match. Use the authenticated OPA image only after its required credentials and certificate are provisioned and tested. Migration and backup services use their dedicated images and one-shot commands. Keep production API in maintenance until the full candidate passes preproduction checks.

**Completion evidence:** exact commit, images, configuration and policy digest recorded; no unintended staged changes; preproduction health, identity and policy verification passes; rollback target is compatible with the database.

### 6. Authorized production verification and recovery

After the separately approved deployment, verify normal API startup and authenticated business transactions. Exercise allow, deny, tenant isolation, audit correlation, OPA transport authentication, database least privilege and recovery. Rehearse matched rollback and confirm service operation afterward.

**Completion evidence:** timestamped test results, deployment and image identifiers, correlated audit events, restored-data verification and successful rollback or documented approved rollback rehearsal.

## Prototype scope

The prototype is intended to demonstrate enterprise AI inventory, governance, identity, access, data protection, risk, monitoring, incident response, deployment and recovery. It must not claim organization-wide discovery unless authorized usage sources are actually integrated. DLP accuracy, monitoring coverage and provider integrations must be measured and bounded.

Agent-specific controls can integrate with this system where useful. They are one connector among enterprise AI applications, not the product's central identity.

## Current release-assurance snapshot — 24 December 2026

This snapshot supersedes the dated 13 December stage status below. The
current repository and production observations are recorded in issue
[#250](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/issues/250)
and the current Railway runbook.

- Main and all four production service deployment SHAs match at
  `b6c2e52c6a4d2921135882814e359f2b92276ee9`.
- Main's five workflow groups and 12 required contexts pass. The strict
  seven-image vulnerability/SBOM gate passes on current main.
- The tenant-context post-deployment log window is clean, but is not a
  long-duration reliability certification.
- OPA authenticated TLS/token source configuration is present; live
  Production token acceptance and Auth0 Production settings are not verified.
- Migration runner is in direct guarded runtime-audit mode and has no
  backup-storage variable-name prefixes. Dedicated migration principal
  evidence remains incomplete.
- Backup runner still uses the generic `DATABASE_URL` in normal backup
  mode. Dedicated `paca_backup` principal evidence is absent; draft PR
  [#259](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/pull/259)
  proposes a fail-closed source correction but requires DBA and authorized
  Railway configuration prerequisites before merge/deployment.
- The S3 backup bucket lists 45 encrypted archives and 44 encrypted
  evidence sidecars. The latest 23 December 20:33 UTC archive has a paired
  sidecar. The deployed code writes that sidecar only after isolated restore
  and snapshot-consistent logical-data fingerprint verification; the
  encrypted sidecar payload was not decrypted during this audit. One
  8 December archive remains without a sidecar and requires non-destructive
  reconciliation. PostgreSQL PITR and native scheduled volume backups are
  disabled/absent.
- Railway native monitors and project webhooks are absent. Alert delivery
  is not verified.
- Main ruleset requires 12 status checks but zero approving reviews.
  Independent security approval is not enforced.
- No independent external host-bypass assessment has been commissioned or
  completed. CI and local container demonstrations are not substitutes.

The product remains an engineering prototype. Do not claim production
acceptance, standards certification, universal host mediation, complete
prompt-injection prevention or comparative superiority from the current
evidence.

## Historical stage status — 13 December 2026 (superseded)

The supplied six-stage description is a target specification, not current state. On the checked 13 December 2026 snapshot, PR #171 had 17 successful checks and remained draft with no submitted reviews. Railway still had a 16-change staged patch. The API was in maintenance mode. The deployed OPA used an older unauthenticated HTTP configuration. The migration runner had completed a read-only preflight. An encrypted application-level backup restored successfully, but the captured databases contained zero and one rows respectively. The live routine and legacy-consumer reviews, production identity and OPA configuration, dedicated backup service, hosted business end-to-end verification and matched release remained incomplete.

Recheck GitHub and Railway before relying on this snapshot. No production service is considered complete solely because its deployment status is successful.
