# Integrated release gate (GitHub / Railway / Auth0)

This is a release checklist, not an attestation that live runtime controls passed. Do not deploy this candidate solely because GitHub checks are green.

## Blocking checks

1. Build all seven container images from the same candidate revision; critical findings and fixable high findings must fail CI. Retain the full vulnerability inventory and SBOM. Never bypass unavailable vendor fixes by installing packages from a different OS release or suppressing the scanner.
2. Verify Railway API, OPA, migration and backup service source revisions and intended entrypoints. Review every staged patch before applying. Do not mix control-plane revisions or allow an automatic migration. A successful platform deployment is not proof of database migration safety.
3. Before any production rollout, configure a separately provisioned production identity tenant, or explicitly classify the environment as a synthetic-data prototype. Verify issuer, JWKS, audience, claim namespace, exact client grants, token lifetimes and authentication profiles against the API and OPA runtime configuration. Never export secrets to CI artifacts.
4. Exercise real issued human and workload tokens against an isolated deployment: positive authorization, cross-tenant denial, revoked identity denial, wrong issuer and audience, missing claims, mismatched workload, missing/insufficient scope, and OPA authentication failure. Validate MFA for privileged humans, including enrollment and recovery; keep machine credentials separate. Do not enable sender-constraining until the HTTP resource server and clients verify bound proofs with shared atomic replay admission. A proof helper alone does not meet this gate.
5. Validate database access separation and backup-runner versus migration-runner credentials; verify a fresh encrypted backup restore in an isolated target, manifest integrity, RPO/RTO, and controlled rollback. No production database write as part of a read-only preflight audit.
6. Run synthetic adversarial evaluations (untrusted input, retrieved content, leakage, tool arguments, tenant and privilege inheritance), recording false positives and false negatives; run load, latency and failure tests against the same candidate image. Validate deployment portability on supported architectures/platforms rather than assuming it.
7. Verify alerts for identity failures, OPA failure, backup failure/stale restore evidence, database capacity and runtime availability. Require independent review and record evidence, exact revisions, time and rollback owner before release.

## Sequence

Candidate CI -> isolated Railway deploy with synthetic fixtures -> Auth0 compatibility tests -> adversarial and recovery checks -> independent approval -> controlled rollout -> health, revision and rollback verification. If any gate fails, retain the prior release and investigate; no weakening of auth, scanner, or migration guard to make a check green.
