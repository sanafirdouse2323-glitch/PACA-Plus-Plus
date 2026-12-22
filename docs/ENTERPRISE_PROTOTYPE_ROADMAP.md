# PACA++ Enterprise AI Security — Prototype Scope and Completion Roadmap

> **22 December 2026 · current reconciliation:** GitHub `main` is `1fd65857ed8b4e3970d4655be839b17b290412cf`; its seven latest workflow runs passed. PR #213's bounded DLP detector hardening and PRs #215–#218 are merged. The live Railway production services still run `03229380b301880464895a0cfde6f22119fe7c4c`, seven commits behind `main`; a five-field staged migration-runner patch adds backup-storage variables and must not be deployed as-is. See [22 December production evidence](PRODUCTION_EVIDENCE_2026-12-22.md). The seven core capabilities remain demonstrated only within the bounded prototype scope; the broader 14 composite enterprise gates remain 0/14 fully verified. Independent security review, production/main reconciliation and full enterprise acceptance are still open.


> **17 December 2026** — [Current verification record](ENTERPRISE_CONTROLS.md) supersedes older deployment snapshots. Release 658e20d demonstrated synthetic application registration, risk recording and populated recovery. Application approval remains pending.

> **16 December 2026 · Evidence baseline** — The production prototype at `4b9b2791a9f7b627cc4c975f36738885a5fe9d31` supersedes the deployment observations dated 15 December. The API and OPA were online. Backup and migration runner deployments succeeded. The latest migration preflight had writes disabled. Historical maintenance, failed OPA and pending patch references below describe earlier observations. See the [control matrix and verification record](ENTERPRISE_CONTROLS.md) for acceptance limits. Agent adapters remain optional.

> **Document status:** Target product specification and implementation roadmap. It describes the intended integrated prototype; it does not assert that every capability is implemented or tested today. Verify implementation from source code, runtime wiring and reproducible tests on a named commit.

**Historical evidence refresh (15 December 2026).** GitHub `main` was reviewed at `56b8a19f2ae0e5ab131483c943520cdaabb74bac`; its five push workflow groups passed. The connected Railway production API still runs `paca_service.maintenance`, the latest OPA deployment failed, and patch `6367146b-1492-4438-bb30-4c919892c18d` has 28 staged field changes across four services. These runtime facts do not promote any broader enterprise gate or establish a live authenticated protected-action path. The detailed capability assessments below retain their named historical baselines; see [the current security snapshot](SECURITY_AUDIT.md) for release evidence and outstanding gates.

## 1. Product vision

PACA++ aims to become a focused, demonstrable **Enterprise AI Security** prototype. It should help an organization understand which AI systems it uses, who owns them, what data and resources they can access, which policies govern them, what risks they present, and how security events are investigated and controlled.

**Discover AI systems → Register them → Assess risk → Approve them → Apply policies → Protect data → Enforce access → Monitor activity → Respond to incidents.**

The prototype must demonstrate this lifecycle as one connected system—not as disconnected screens or services.

Example synthetic enterprise environment:
- Customer Support AI for customer-service workflows.
- Fraud Detection AI for financial-risk workflows.
- Document Processing AI for internal operations.

The enterprise governance layer is intended to coordinate the existing PACA++ authorization and protected-action enforcement foundation. The gateway remains the enforcement core: registry and governance records must affect real authorization decisions, not merely populate a dashboard.

## 2. Existing foundation and implementation boundaries

The repository already contains a substantial security-engineering foundation, including a FastAPI authorization/execution gateway, OIDC/JWKS access-token validation, OPA/Rego decisions, PostgreSQL permit/execution storage and tenant RLS, request-bound short-lived permits, execution-time policy/context checks, configured protected-action adapters, audit events, and a separate LangGraph reference adapter with a PostgreSQL operation ledger.

Preserve and extend these components. Do not replace working authorization controls with a parallel, weaker implementation.

Important boundaries:
- The production gateway validates identities from its configured OIDC issuer/audience; it is not a complete enterprise IAM lifecycle product.
- Tenant RLS is a database isolation control, not a full organization/department/user authorization system.
- Existing OPA/Rego enforcement is not yet a complete enterprise policy administration, approval, assignment, testing and rollback console.
- Existing audit events are a foundation, not by themselves a centralized monitoring, alerting and incident-response system.
- Production-service, prototype, compiler and agent components have distinct stores, identity assumptions and test coverage. Do not transfer guarantees or test results between them.
- A local PostgreSQL transaction cannot atomically commit arbitrary remote effects. Exactly-once remote execution is not guaranteed without downstream idempotency and reconciliation support.
- Standalone utilities must not be described as active gateway controls unless wired into the runtime path and tested end to end.
- CI success proves only the tests that ran on the exact commit. It is not independent security assessment, formal verification, certification or production approval.

See [Architecture and scope](ARCHITECTURE_AND_SCOPE.md), [Security audit and evidence](SECURITY_AUDIT.md), [Production-service deployment](../production_service/DEPLOYMENT.md), and [Portfolio demonstration guide](PORTFOLIO_DEMO.md) for current implementation boundaries and evidence.

## 3. Broader enterprise capability target

The capability descriptions in this section define the broader enterprise target and its acceptance expectations. They are not a checklist that every sub-feature must satisfy before the bounded software prototype can be called functional. Use the separate prototype assessment in Section 9 to distinguish demonstrated prototype capabilities from broader enterprise extensions. A feature is claimed as implemented only when source code, runtime wiring and reproducible tests support the claim.

### A. Enterprise AI inventory and registration — Priority 1

Build a central registry for AI systems an organization uses. Each record should contain:
- Unique system ID and system name.
- Organization, department and accountable business owner.
- AI provider and model.
- Purpose and business use case.
- Data types and classifications processed.
- Deployment environment.
- Connected tools, APIs and data sources.
- Risk classification.
- Approval and lifecycle status.
- Assigned security policies.

Required lifecycle:

**Discovered → Registered → Under review → Approved / Rejected → Active → Suspended / Retired**

Manual registration is sufficient for the first prototype; automatic enterprise-wide discovery is out of scope.

**Acceptance tests**
1. Register Customer Support AI and Fraud Detection AI with owners, departments, providers/models, purpose, data classifications and approval states.
2. Register an additional unapproved or pending AI system.
3. Attempt a protected operation using that system through the integrated enforcement path; the gateway must deny it.
4. Confirm registry state is checked by server-side enforcement, not only displayed in the UI.

### B. Enterprise governance and approval workflow — Priority 1

Provide a workflow for authorized administrators and security reviewers:
- Review newly registered AI systems.
- Approve, reject or conditionally approve use.
- Suspend, revoke or restore approval subject to policy.
- Record reviewer identity, decision, timestamp, rationale and conditions.
- Require reassessment when provider, model, purpose, connected tools or data-access scope changes.
- Retain an auditable history of decisions.

For the prototype, administrator and security-reviewer roles are sufficient.

**Acceptance tests**
1. A pending system is denied protected access.
2. An authorized reviewer approves it.
3. The system can then perform only permitted operations.
4. Revoke or suspend approval and verify subsequent protected operations are denied.
5. An ordinary user cannot approve a system or alter approval history.

### C. Central enterprise policy management — Priority 1

**Current implementation status (8 December 2026): partial and merged.** PR #102 is merged on `main` as `db1d13809383815b08b496a1e674a69a0be1df4d`. It adds optional tenant-scoped assignments at application, department, environment and tenant scope, resolved in the order application > department > environment > tenant by the signed PostgreSQL policy-claim path. Scope values for departments/environments must already exist in the tenant's AI-application inventory. The resolver and assignment transitions use transaction-scoped advisory locks so a new inherited assignment cannot appear between policy resolution and its protected execution claim. A configured but inactive selected policy fails closed. This remains a bounded prototype: there is no organization-wide policy language, bulk assignment, rich what-if simulator, policy administration dashboard or external signed bundle promotion.

Extend OPA/Rego with a higher-level enterprise policy administration capability:
- Create and manage enterprise policies.
- Version policies and retain change history.
- Assign policies to AI systems, departments and deployment environments.
- Activate and deactivate reviewed policy versions.
- Test policies against representative requests before deployment.
- Support controlled rollback to a previously approved version.
- Record who authored, reviewed, tested, activated or rolled back a policy.
- Enforce the active policy revision through the existing gateway.

Example: Customer Support AI may access customer-support records but must not access payroll or financial-risk databases.

**Acceptance tests**
1. Create and assign a policy to a registered system.
2. Test allowed and denied requests before activation.
3. Activate a reviewed version and verify the gateway enforces that exact revision.
4. An unauthorized or unapproved policy change must not silently become active.
5. Roll back to a prior approved version and verify enforcement follows the restored revision.

### D. Enterprise data protection — Priority 1

**Current implementation status (8 December 2026): partial.** The deterministic policy-driven inspection path supports the five baseline detectors (email, phone, Luhn-valid payment-card candidates, labelled credentials and a fixed PAN-like pattern) and optional policy-selected detectors for checksum-validated IBANs, format-validated US SSNs, AWS access-key ID patterns and bounded PEM private-key blocks. Input/output allow, redact and block actions remain policy-specific and audit records contain detector/classification/action/count without matched values. A false-positive regression excludes phone/card submatches embedded in IBAN-shaped candidates. These are bounded format heuristics, not exhaustive classification or general-purpose DLP; they cannot understand semantic context and must not be the sole protection for regulated or sensitive production data.

Build a practical deterministic data-protection layer:
- Classifications: public, internal, confidential and restricted.
- Detection rules for synthetic personal identifiers, email addresses, financial identifiers and credentials.
- Policy-based access restrictions based on classification and application purpose.
- Field-level masking or redaction where permitted.
- Blocking of prohibited data access or transfer.
- Auditable decisions explaining whether data was allowed, redacted or blocked.

Deterministic rules are sufficient initially; a machine-learning DLP engine is not required.

**Acceptance tests**
1. Send synthetic confidential customer information through a registered AI application.
2. Demonstrate an allowed transfer under one policy.
3. Demonstrate masking/redaction under a second policy.
4. Demonstrate blocking under a third policy.
5. Verify each decision produces an audit event with the applicable rule/policy and outcome, without leaking protected values into logs.

### E. AI risk management — Priority 1

Maintain a risk register linked to AI-system records. Each risk should include:
- Risk ID and category.
- Description and affected AI system.
- Likelihood, impact and severity rating.
- Mitigation measures or tasks.
- Responsible owner.
- Review date.
- Current status.
- Residual risk after mitigation.

Example categories: unauthorized access to confidential information; excessive AI permissions; unapproved external model providers; prompt-injection-related tool misuse; inadequate logging/retention; inappropriate sensitive-data use.

**Current implementation status (8 December 2026): partial and merged.** PR #102 is merged on `main` as `db1d13809383815b08b496a1e674a69a0be1df4d`. The production service persists tenant-scoped risk records, versioned mitigation tasks and append-only history. It adds optional directory enforcement for active risk owners, mitigation owners and incident assignees, using a tenant-scoped manually administered PACA roster of OIDC subject strings; enabling enforcement requires pre-existing active assignments to be reconciled first, and roster/assignment writes are serialized. This is not an external enterprise directory, SCIM integration, group mapping or automated provisioning. Evidence metadata has a separate independent-review lifecycle. The merged implementation also includes an AES-256-GCM artifact API (1 MiB plaintext maximum) that stores ciphertext under tenant RLS, verifies uploaded bytes against the metadata digest and verifies integrity on retrieval. The digest does not prove source-system authenticity; there are no trusted provider connectors, external chain-of-custody guarantees or automated URL retrieval. Key rotation and automated reminders are not implemented. The snapshot is read-only. Authorized console exercises write through separate API routes.

**Acceptance tests**
1. Register a high-risk AI application and create a risk record — implemented and covered by API/PostgreSQL integration tests.
2. Assign a mitigation task and accountable owner — partially implemented: a tenant-scoped API creates versioned tasks with an accountable owner reference and optional due date; identity-directory validation and automatic reminders are not implemented.
3. Record and independently review evidence that mitigation was completed — partially implemented: the API stores an opaque evidence reference and SHA-256 digest, requires a different reviewer to accept/reject it, and retains append-only evidence history. PACA does not store/fetch the artefact or prove its external authenticity.
4. Reassess and update status/residual risk while preserving assessment history — implemented with optimistic version checks and append-only history.

### F. Centralized AI security monitoring — Priority 1

Aggregate security events from registered AI systems and enforcement services:
- Authorization approvals and denials.
- AI-system registration, approval, suspension and revocation changes.
- Policy changes and violations.
- Sensitive-data detection, redaction and blocking.
- Suspicious access patterns and repeated authorization failures.
- Risk changes and mitigation status.
- Administrative activity.

Add basic configurable alerts, such as repeated denials within a defined time window or a restricted-data transfer attempt. Alerts must reference supporting events and avoid exposing sensitive payloads.

**Acceptance tests**
1. Generate repeated unauthorized attempts from a registered test system.
2. Verify events appear in monitoring and trigger the configured alert.
3. Generate a sensitive-data policy violation and verify it is visible with its supporting audit record.
4. Verify event timestamps, system identity, outcome and correlation identifiers are consistent.

### G. Enterprise identity, organization and access administration — Priority 2

Extend OIDC with prototype-level organizational administration:
- Organization and department records.
- User records and trusted identity mapping.
- Administrator, security-reviewer, department-administrator and auditor roles.
- Department-level resource and administrative boundaries.
- Server-enforced role-based permissions for administrative operations.
- Auditable role and responsibility changes.

This is not a complete commercial IAM replacement. Preserve tenant isolation and do not confuse tenant boundaries with departments or organizational roles.

**Acceptance tests**
1. A department administrator can manage only permitted department records/resources.
2. A security administrator can review organization-wide security information.
3. An auditor can view permitted evidence without changing it.
4. An ordinary user cannot approve AI systems, activate policies or modify organization-wide settings.
5. Permissions are enforced by APIs, not merely by hiding interface controls.

### H. Central governance dashboard — Priority 2

Build a dashboard that displays actual database/API-backed values:
- Total registered AI systems.
- Approved, pending/unapproved, rejected and suspended systems.
- Systems by department and provider.
- Risk distribution and overdue mitigations.
- Policy violations and sensitive-data incidents.
- Authorization decisions.
- Recent security events and alerts.
- Pending approval requests.
- Open incidents and risk-mitigation tasks.

No hard-coded sample metrics or fabricated activity. Synthetic demo seed data must be clearly identified and loaded into the same persistent application data model used by the dashboard.

### I. Enterprise integration layer — Priority 2

Support a small, controlled integration set:
- One configured OIDC identity provider.
- Existing OPA authorization service.
- Existing PostgreSQL storage.
- Two or three simulated enterprise AI applications.
- One protected file/document service.
- One HTTP API integration.
- A centralized event/audit pipeline.

Every simulated application must have a distinct trusted identity and server-side registration/policy association. Protected operations must pass through PACA++; an application-supplied identity or self-declared approval state is not authoritative.

**Acceptance tests**
1. Connect the three simulated AI applications.
2. Demonstrate that each application is identified independently.
3. Verify assigned policies and resource permissions govern operations.
4. Verify no alternate direct path exists in the declared demo topology to protected resources.

### J. Incident management and response — Priority 2

Provide an auditable incident workflow:

**Detected → Investigating → Contained → Resolved → Closed**

Each incident should include:
- Incident ID and severity.
- Related AI system and triggering events.
- Assigned investigator.
- Investigation notes and timestamps.
- Containment actions.
- Resolution and closure history.

Example: repeated attempts to access restricted financial records create an incident. An authorized administrator can suspend the affected system and preserve supporting audit evidence.

**Acceptance tests**
1. Create an incident from a monitoring alert or qualifying event.
2. Assign an investigator and record investigation notes.
3. Contain the incident by suspending the affected system or revoking approval.
4. Verify protected operations are denied after containment.
5. Resolve and close the incident with complete history; preserve original events.

### K. Security reporting and governance evidence — Priority 2

Generate reports for:
- AI systems and approval status.
- Policies and assignments by system/department/environment.
- Risk assessments and outstanding mitigations.
- Sensitive-data incidents and policy violations.
- Access decisions and administrative changes.
- Incident lifecycle and response actions.
- Audit history.

Provide CSV or JSON export initially. Evidence may be organized with reference to the NIST AI Risk Management Framework, but a mapping or report does not establish compliance, certification or conformity.

## 4. Target architecture

This is the intended architecture, not a claim that every component already exists.

```text
PACA++ — Enterprise AI Security
|
+-- Central administration and governance interface
|   +-- AI System Inventory
|   +-- Approval and Governance
|   +-- Enterprise Policy Management
|   +-- Risk Management
|   +-- Data Protection
|   +-- Security Monitoring and Alerts
|   +-- Incident Management
|   +-- Reporting and Audit
|
+-- Enterprise Security Control Layer
|   +-- Identity and trusted system identity
|   +-- OPA / Rego policy decisions
|   +-- Authorization and permit lifecycle
|   +-- Data classification and protection controls
|   +-- Protected-action enforcement
|   +-- Security event collection
|
+-- Existing PACA++ foundation
|   +-- FastAPI
|   +-- PostgreSQL and tenant isolation
|   +-- OIDC / JWKS validation
|   +-- OPA
|   +-- Protected-action adapters
|   +-- Audit records
|
+-- Enterprise AI environment
    +-- AI applications and models
    +-- APIs and data sources
    +-- Departments and users
    +-- Protected enterprise resources
```

### Cross-cutting engineering requirements

- **Unified data model:** organizations, departments, users, trusted AI-system identities, AI systems, providers/models, policies, policy versions/assignments, approvals, data classifications, risks, mitigations, incidents, alerts and security events.
- **Consistent APIs:** modules use shared authentication, authorization, validation and audit mechanisms.
- **Safe migrations:** add tables and constraints without weakening authorization tables, tenant RLS, runtime DB privileges or signed tenant-context checks. Migrations must be reviewed, backup-first and tested against existing data.
- **Server-side administrative RBAC:** enforce every privileged action in API/service logic. UI visibility is not authorization.
- **Event consistency:** important state transitions create traceable events linked to actor, system, policy revision, timestamp and correlation ID.
- **Secrets and deployment:** protect secrets, restrict database privileges, use TLS for non-local traffic, and document backup/restore and recovery.
- **Fail-closed protected operations:** if required identity, approval, policy or data-protection checks are unavailable or inconsistent, deny the protected operation.
- **Registry-to-enforcement connection:** approval, suspension, system identity, assigned policy and relevant data scope must be checked on the real authorization path.
- **Change control:** provider/model/purpose/tool/data-scope changes invalidate or suspend prior approval until reassessment is completed.
- **Audit minimization:** do not log raw secrets, credentials or confidential payloads; record decision metadata and safe evidence references.

## 5. Recommended implementation order

Build in dependency order; do not develop independent modules that later need incompatible identity, data or event models.

| Phase | Development work | Completion objective |
|---|---|---|
| 1 | Enterprise database model and APIs | Consistent organization, identity, AI-system and event records; safe migrations |
| 2 | AI inventory and registration | Systems can be registered, owned, classified and lifecycle-managed |
| 3 | Approval and governance | Unapproved, suspended or revoked systems are denied by the real gateway |
| 4 | Enterprise policy management | Policies can be assigned, versioned, tested, activated, rolled back and enforced |
| 5 | Data classification and protection | Synthetic sensitive data can be allowed, masked or blocked with audit evidence |
| 6 | AI risk management | Risk register, owners, mitigation tasks and reassessment history work |
| 7 | Monitoring and incident management | Events aggregate, alerts trigger and incidents can contain systems |
| 8 | Governance dashboard and reporting | Live data-backed overview and CSV/JSON evidence exports |
| 9 | Integration and end-to-end hardening | All components work together in a reproducible integrated demonstration |

## 6. Broader integrated demonstration target

The 13-step sequence below is the broader end-to-end acceptance target for the enterprise capability roadmap. It is not the score used to decide whether the bounded prototype demonstrates working security controls. The current reproducible subset and its limitations are assessed separately in Section 9; the exact local test procedure is documented in [THREE_WORKLOAD_DEMO.md](THREE_WORKLOAD_DEMO.md).

The target scenario uses three synthetic enterprise AI applications:

| AI application | Example department | Example data scope | Initial approval |
|---|---|---|---|
| Customer Support AI | Customer Service | Customer-support records; synthetic customer PII | Approved |
| Fraud Detection AI | Financial Risk | Synthetic financial/risk records | Approved |
| Document Processing AI | Operations | Internal documents; selected confidential content | Pending |

These are demonstration fixtures, not real customers, real departments or live provider integrations. Provider/model values, owners and data scopes must be explicitly configured in demo seed data.

The demonstration must prove this connected sequence:

1. Register all three applications with owners, departments, providers/models, purposes and data classifications.
2. Assess risks and assign owners/mitigations.
3. Approve two systems and leave Document Processing AI pending.
4. Attempt a protected operation from the pending system; the gateway denies it because registered approval is not active.
5. Perform an allowed operation from an approved system.
6. Attempt cross-department access to restricted data; the gateway denies it.
7. Exercise data protection: allow one synthetic transfer, redact another and block a prohibited transfer.
8. Generate repeated unauthorized attempts and verify a monitoring alert with supporting audit events.
9. Create an incident, assign an investigator and suspend or revoke the affected AI system.
10. Verify subsequent protected operations are denied after containment.
11. Change or revoke an approval/policy and verify the new state/revision is enforced on subsequent operations.
12. Display actual inventory, approvals, policies, risks, events, alerts and incidents in the dashboard.
13. Export a report and verify it corresponds to persisted records.

All steps must use real application logic, persistent data and the integrated enforcement path. Do not simulate success by changing dashboard counters or hard-coding authorization outcomes. Use synthetic identities and data only.

**Current evidence (8 December 2026):** PR #101's merged test-Keycloak/PostgreSQL/OPA path connects the three workload identities; verifies pending-workload denial, allowed operations, tagged department/data-scope denial, allow/redact/block, repeated-denial alert triage, incident containment/suspension, post-containment denial, persisted application/alert/incident dashboard data and CSV export. PR #102 is merged as `db1d13809383815b08b496a1e674a69a0be1df4d`; its four post-merge `main` workflows passed (runs 48133136071, 48133136078, 48133135996 and 48133136059). The merged follow-through connects mitigation/evidence lifecycle and owner checks to the synthetic OIDC/PostgreSQL integration. PR #104 is also merged; the combined candidate on `27979d4fc08ad9edfa29bb6efa1ea48d3494f187` passed all four PR workflows (runs 48133387949, 48133387925, 48133387900 and 48133388034), including the backup helper tests, PostgreSQL migration/idempotency, OPA, Keycloak, containerized agent host and Compose checks. The local execution/cleanup procedure is documented in [THREE_WORKLOAD_DEMO.md](THREE_WORKLOAD_DEMO.md). The full demonstration acceptance remains **partially verified**: the governance console does not display policy authoring or policy-version detail, the integrated incident path does not demonstrate investigator assignment, the PACA-local roster is not an external enterprise directory or IdP/SCIM source, and the test environment is synthetic rather than an external enterprise deployment. The console displays bounded read-only mitigation/evidence metadata.

## 7. Explicitly out of scope for the first prototype

- Integrations with every commercial AI provider.
- Automatic discovery of every AI system in an enterprise.
- A complete commercial IAM replacement.
- A sophisticated machine-learning DLP engine.
- Every country's regulatory compliance framework.
- Kubernetes-scale distributed deployment.
- Replacement of an enterprise SIEM.
- Formal mathematical verification or certification.
- A production-ready commercial multi-customer SaaS offering.

These may be future extensions. Excluding them does not excuse incomplete security checks within the declared prototype scope.

## 8. Full-scope enterprise acceptance tracker

**Full-scope completion: 0/14 broader enterprise acceptance gates fully verified.** This is a conservative count of the 14 composite enterprise acceptance gates below. It is not a count of working components, a prototype-readiness score, or evidence that the bounded prototype has no functioning security capabilities. Each gate remains incomplete until every criterion in its definition is connected to the runtime and supported by reproducible evidence. A gate can therefore remain partial even when several of its underlying capabilities are implemented and tested.

PR #101 materially advanced the three-workload integration; PR #102 (merged) adds mitigation/evidence, optional policy inheritance and PACA-local assignment validation; PR #104 (merged) adds a separate one-shot backup/restore-verification helper. PR #121 (merged) strengthens migration preflight/postflight row-count and schema-shape preservation, and PR #122 (merged) preserves the legacy AI review sequence while rejecting shared consumers. These are migration-safety improvements, not new enterprise governance capabilities. The backup helper is ancillary and is not a prerequisite for the core prototype demonstration. Synthetic CI tests do not prove a live Railway backup/restore, external retention or independent key custody. Passing synthetic CI also does not establish full enterprise identity administration, complete dashboard coverage, external evidence authenticity or an independent security assessment.

**Interpretation rule:** retain `0/14` as the full-scope enterprise tracker. Do not convert it to `0% prototype completion` or use it as a verdict on whether the current software prototype demonstrates working controls.

| # | Work area | Completion evidence required | Status |
|---:|---|---|---|
| 1 | Enterprise foundation | Organization, department, user, trusted identity, AI-system and event data model; safe migrations | Partially implemented: tenant and AI-application records; no full organization/user directory |
| 2 | AI inventory | Registration, ownership, provider/model, purpose, data scope and lifecycle | Partially implemented: workload registry and lifecycle; no enterprise discovery or full tool/data classification |
| 3 | Governance | Approval, rejection, conditions, reassessment, suspension and revocation enforced | Partially implemented: reviewer lifecycle and CI enforcement tests; deployed enforcement setting still needs runtime verification |
| 4 | Policy management | Authoring, versioning, assignment, tests, activation, history and rollback | Partially implemented: versioned per-application policies and optional tenant/department/environment assignments with deterministic precedence; no full policy language, bulk administration or assignment UI |
| 5 | Data protection | Classification, deterministic detection, allow/redact/block and safe audit | Partially implemented: five baseline and four optional heuristic detectors with input/output actions and safe metadata audit; not comprehensive classification or general-purpose DLP |
| 6 | Risk management | Risk register, scoring, owner, mitigation, review and residual risk | Partially implemented: versioned risk/task records, optional manually administered local-roster owner checks, evidence review metadata and encrypted artifact API; no trusted source provenance, key rotation, reminders or risk-alert correlation |
| 7 | Identity administration | Administrative RBAC, trusted identity mapping and department boundaries | Partially implemented: optional tenant-scoped manual OIDC-subject roster used to validate risk/mitigation/incident assignments; no IdP/SCIM sync, group mapping, full user lifecycle or department administration |
| 8 | Monitoring | Central audit-event persistence/export, detection rules and configurable alerts | Partially implemented: tenant-scoped event feed and repeated-denial history and manual or optional single-tenant background checks. External notification delivery remains separate. |
| 9 | Incident management | Investigation, containment, resolution and closure history | Partially implemented: manual incidents and atomic application suspension/permit revocation; optional roster checks incident assignees; no alert-driven auto-creation or evidence workflow |
| 10 | Dashboard | Live database/API-backed inventory, approvals, policies, risks, events and incidents | Partially implemented: tenant-scoped console with limited synthetic exercises and repeatable-read metadata snapshot; no policy-assignment, directory-administration or artifact-transfer UI |
| 11 | Reporting | Audit/governance reports and CSV/JSON export | Partially implemented: JSON/CSV export includes bounded metadata and neutralizes CSV formula cells; no artifact package, source-authenticity attestation or comprehensive compliance reporting |
| 12 | Integration | Connected demo applications, protected resources and event pipeline | Partially implemented: three distinct Keycloak workloads, real OIDC/FastAPI/OPA/PostgreSQL enforcement, trusted resource tags, alert/incident flow, dashboard/export and isolated agent-host test; synthetic local topology only, no external enterprise identity/API integrations or live deployment |
| 13 | Security validation | Adversarial, authorization, isolation, failure-mode, migration and regression tests | Partially implemented: CI regression, migration and advisory-lock serialization tests; PR #102 merged as `db1d13809383815b08b496a1e674a69a0be1df4d`; combined PR #104 candidate passed all four workflows on `27979d4fc08ad9edfa29bb6efa1ea48d3494f187`; independent external security assessment remains outstanding |
| 14 | Demonstration | Complete reproducible three-application enterprise lifecycle | Partially implemented: three-workload synthetic backend and reviewer runbook; merged mitigation/policy/directory/evidence APIs and backup helper pass their exact candidate CI workflows, but independent review, console administration, automated monitoring, external integration and independent assessment remain outstanding |

**Merged status (8 December 2026):** PR #102 is merged as `db1d13809383815b08b496a1e674a69a0be1df4d`; all four post-merge `main` workflows passed (runs [48133136071](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/48133136071), [48133136078](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/48133136078), [48133135996](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/48133135996) and [48133136059](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/48133136059)). PR #104 is merged as `63c99a9e26da5de7aefca727c0a98119e534c416`. Its combined candidate head `27979d4fc08ad9edfa29bb6efa1ea48d3494f187` passed all four workflows: [production service](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/48133387949), [prototype/hardening](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/48133387925), [LangGraph adapter](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/48133387900) and [compiler regressions](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/48133388034). The combined production-service workflow reported 428 passed and 2 intentionally skipped in the general suite; dedicated authenticated remote-OPA and Keycloak OIDC stages passed, as did 45 backup-helper tests, backup image build, PostgreSQL migration/idempotency rehearsal, agent-host integration and Compose readiness/cleanup. Post-merge push workflows on `main` at `63c99a9e26da5de7aefca727c0a98119e534c416` also all passed: [production service run 48134012798](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/48134012798), [prototype/hardening run 48134012574](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/48134012574), [LangGraph adapter run 48134012650](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/48134012650), and [compiler regressions run 48134012817](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/48134012817). All this evidence uses disposable synthetic infrastructure; it is not a live deployment, live Railway backup/restore, independent security assessment or production approval. Continuous monitoring and alert-to-incident automation, full external directory administration, source-authenticated evidence, comprehensive compliance reporting and independent security assessment remain incomplete.

**Monitoring is partial.** Operators can evaluate repeated authorization denials on demand. An optional API worker runs independently of a browser session for one configured tenant. See [monitor scope and limits](../production_service/README.md#background-monitoring). Alerts retain supporting event IDs, severity, lifecycle state and history. Incident response remains human-directed.

**Current implementation status (6 December 2026): partial.** Incidents can be manually created and optionally linked to an alert and registered AI application. The workflow supports investigator assignment, investigation, containment, resolution and closure with append-only history and optimistic version checks. Containment is a single PostgreSQL transaction: an approved application is suspended through the existing reviewer transition, outstanding permits are revoked, and the incident is marked contained with audit/history records. If a protected execution is active, the transaction fails closed and leaves the incident and application unchanged. Integration tests cover the successful and blocked paths.

This is not a complete incident-response system. Incidents are not automatically created from alerts; there is no evidence-attachment/chain-of-custody workflow, external ticketing/SIEM/notification integration, external IdP/SCIM directory validation for assignees; opt-in checks use the PACA-local roster, or permanent-revocation option in the containment endpoint.
**Snapshot API: partial.** `GET /v1/governance/dashboard` and `GET /v1/governance/report?format=json|csv` read tenant-scoped application, risk, mitigation-task, evidence-review, alert, incident and audit-event metadata from one repeatable-read, read-only PostgreSQL snapshot. Access is restricted to governance read roles (`admin`, `security`, `auditor`); record lists are bounded per category while summary totals cover the full tenant. The snapshot and JSON/CSV export include bounded mitigation-task and evidence-review metadata, but omit full risk and task descriptions, evidence descriptions, mitigation plans, incident descriptions/resolution notes, source artefact contents and raw audit payloads. CSV text cells are neutralized against spreadsheet formula injection. API and PostgreSQL tests cover role denial, tenant isolation, snapshot contents, data minimization, export headers and formula neutralization.

The [governance console](../production_service/README.md#governance-access-and-monitoring) displays this snapshot and supports JSON and CSV exports. Authorized operators can also run synthetic workflows that change tenant data. The API authenticates each request, checks the role and scopes access to the tenant.

This is not a complete governance dashboard or compliance report. It does not include policy administration/assignments, DLP/classification results, department administration, a full incident evidence package or a standards-compliance attestation. The dashboard shows task/evidence metadata only; it does not fetch external artefacts or provide task/evidence write actions.
## 9. Prototype-scope assessment of the 14 work areas

This table answers a different question from Section 8: **what does the current bounded prototype demonstrate?** Each finding is limited to the documented source/runtime/test evidence on the named repository baseline. "Demonstrated" means demonstrated for the stated synthetic prototype scope; it does not mean the corresponding full enterprise gate is complete. No aggregate prototype percentage is calculated.

| # | Work area | Prototype-scope finding | Evidence and remaining boundary |
|---:|---|---|---|
| 1 | Enterprise foundation | **Partial; sufficient foundation for this demo** | Tenant-scoped persistence, verified OIDC principals, AI-application/resource records and persisted security events are present. A complete organization, department and user directory is not. Resource department/data-scope tags are not a directory or hierarchy. |
| 2 | AI inventory | **Demonstrated in bounded form** | The local integration registers three synthetic workloads with distinct trusted Keycloak workload identities and lifecycle states. Registration is manual; enterprise-wide discovery and exhaustive tool/data inventories are not included. |
| 3 | Governance | **Demonstrated in bounded form** | Registrar and reviewer identities are separate; two workloads are approved, the pending workload is denied by the gateway, and suspension/revocation invalidates outstanding permits so subsequent protected requests are denied. Conditional approval and automatic reassessment after model/provider/purpose changes are not part of the demonstrated slice. |
| 4 | Policy management | **Demonstrated in bounded form** | The integration tests versioned per-application policies through test/review/activation and real OPA enforcement; optional application/department/environment/tenant assignments use deterministic precedence. A rich policy-authoring console, bulk administration and enterprise what-if workflow are not present. |
| 5 | Data protection | **Demonstrated with bounded heuristics** | Policy-selected input/output checks exercise allow, redact and block, with audit metadata that avoids recording matched sensitive values. The detectors are format heuristics, not semantic or comprehensive DLP. |
| 6 | Risk management | **Demonstrated in bounded form** | The integration exercises risk registration, mitigation-task ownership, evidence submission by one actor, independent review by another, versioned history and guarded risk closure. A separate encrypted artifact API is implemented and tested; the three-workload runbook does not exercise artifact upload/retrieval. Source authenticity, external chain-of-custody and key rotation are not established. |
| 7 | Identity administration | **Partial; sufficient identity controls for this demo** | OIDC/JWKS authentication and server-side governance roles support distinct registrar/reviewer/workload identities and tenant scoping. The optional PACA-local subject roster is manually administered. Full user/department administration, group mapping and external IdP/SCIM lifecycle are not included. |
| 8 | Monitoring | **Demonstrated as a manually invoked workflow** | Persisted events support repeated-denial alert evaluation, supporting-event review and advisory triage. The demonstration invokes evaluation directly. Verify the optional API worker separately. |
| 9 | Incident management | **Partial; manual containment is demonstrated** | The synthetic path exercises a human-managed incident/containment flow, workload suspension, permit invalidation and denial of subsequent protected operations. Automatic alert-to-incident creation and a fully demonstrated investigator-assignment-to-closure workflow are not claimed by the runbook. |
| 10 | Dashboard | **Partial coverage** | The service provides a tenant-scoped persisted governance snapshot and CSV export, and the same-origin `/governance` console supports limited writes. The console is not a policy/directory/artifact administration UI; CI tests the dashboard API and does not perform a browser end-to-end test of the page. |
| 11 | Reporting | **Demonstrated in bounded form** | JSON/CSV governance exports use persisted records; CSV formula cells are neutralized. Comprehensive compliance reporting, signed source-authenticity attestations and a full evidence package are not included. |
| 12 | Integration | **Demonstrated in the declared synthetic topology** | Three separate Keycloak workloads traverse the real OIDC/FastAPI/OPA/PostgreSQL authorization path, with trusted resource tags, governance events and exports. The supplemental agent-host test covers one declared Docker topology only. External enterprise identity/API integrations and universal no-bypass claims are not established. |
| 13 | Security validation | **Automated prototype validation passed on the recorded implementation baseline** | All four repository workflows most recently passed on the migration-hardening baseline `b3e4327f38b57f71835b833cb1eafe2a1c67c4c9`: production service ([run 48384564471](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/48384564471)), prototype/hardening ([run 48384564422](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/48384564422)), LangGraph adapter ([run 48384564438](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/48384564438)) and compiler regressions ([run 48384564518](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/48384564518)). This latest validation includes the complete declared repository workflows; it is not an independent penetration test, formal verification, certification or production assessment. |
| 14 | Demonstration | **Reproducible backend demonstration is documented and CI-exercised** | The repository provides [THREE_WORKLOAD_DEMO.md](THREE_WORKLOAD_DEMO.md) and the command `bash scripts/run-local-oidc-demo.sh` for local synthetic Keycloak, OPA and PostgreSQL services; the corresponding backend integration path is exercised by CI. The agent model is deterministic, the API is exercised through its test client, and the browser console is not covered by browser E2E automation. This is not a live enterprise deployment or live-LLM evaluation. |

**Prototype verdict:** the repository has a functional, bounded backend prototype with selected governance and security controls connected to a repeatable three-workload synthetic integration. The evidence does not justify calling the complete enterprise target finished. The honest prototype-level gaps are the broader organization/department administration, richer policy and dashboard administration, continuous monitoring, a single end-to-end reviewer walkthrough of investigator assignment through incident closure, browser-level console verification and external integrations. The service has manual incident-management APIs; the narrower three-workload scenario demonstrates incident creation and containment, not every investigation state. These gaps do not turn the 0/14 full-scope count into a zero-functionality result.

**Optional backup helper:** the merged one-shot encrypted PostgreSQL backup/restore-verification helper is an ancillary capability. It is not required to demonstrate the core AI enterprise security controls and its synthetic restore rehearsal is not evidence of live Railway recovery.

## 10. Seven core prototype capabilities — acceptance assessment

This is the **prototype acceptance checklist** supplied for PACA++. It is separate from the 14 broader enterprise acceptance gates in Section 8 and the 14-work-area comparison in Section 9. The seven capabilities are assessed against the actual implementation and test coverage on `main` at `77e4d67207a38aadc431b537ec7b64ee6b1cc87d`.

The latest migration-safety change is PR #122, merged as `2241faf64dd7888443808057f4018d98e95217cd`. Its exact PR head `6064b3537992a384824fffbf9226636017b3f8ff` passed all four pull-request workflows: production service (48478623053), prototype/hardening (48478623135), LangGraph adapter (48478623070) and compiler regressions (48478623057). All four post-merge push workflows also passed on `2241faf64dd7888443808057f4018d98e95217cd`: production service (48479064814), prototype/hardening (48479064886), LangGraph adapter (48479064854) and compiler regressions (48479065050). The change preserves the archived review sequence/default dependency and rejects shared sequence consumers; it does not expand the seven capability claims or remove their stated limitations.

| # | Core capability | Finding | Implementation and evidence | Exact boundary to retain |
|---:|---|---|---|---|
| 1 | **AI application governance** — register, approve, suspend and revoke applications | **Demonstrated across the integrated workflow and focused regression tests** | The three-workload OIDC integration registers three applications, independently approves two and verifies that the pending workload is denied. Human incident containment suspends an approved workload and the next protected request is denied. `production_service/tests/test_service.py` covers reviewer transitions, terminal revocation and history; `production_service/tests/test_postgres_store.py` covers atomic invalidation of outstanding permits during suspension and revocation. | The current three-workload script demonstrates registration, approval, pending denial and suspension/containment. Terminal revocation and its outstanding-permit regression are covered by focused tests, not yet by that same single script sequence. A revoked application is terminal; suspension is not represented as cancellation of an already-dispatched external effect. |
| 2 | **Identity and access control** — OIDC authentication and OPA authorization | **Demonstrated in the synthetic integration** | `production_service/tests/test_oidc_integration.py` obtains tokens from the test Keycloak realm, reads OIDC discovery/JWKS metadata, validates signed access tokens and exercises the FastAPI gateway with real OPA decisions and PostgreSQL state. It checks wrong-audience and cross-tenant/ownership denials as well as an allowed operation. | Keycloak is a local test identity provider with synthetic service identities and claims. This is not an external enterprise directory or user-provisioning integration. |
| 3 | **Policy enforcement** — govern AI application and agent operations | **Demonstrated in bounded, connected paths** | The registered-application flow creates versioned policies, tests allow/redact/block cases, requires independent review and activation, and enforces the selected policy through the gateway. The LangGraph adapter exposes only host-configured PACA operations and routes tool calls through `PACAClient` authorization/execution endpoints. The OIDC integration now invokes a LangGraph tool after the synthetic Customer Support workload's enterprise policy has passed its test suite, been independently reviewed and activated. A recording `PACAClient` verifies that the actual authorization response from that tool call carries the same active policy ID, version and definition digest as the direct gateway authorization. The test also verifies input redaction before adapter dispatch, output redaction before the `ToolMessage` reaches the model, and successful PostgreSQL checkpoint/operation-ledger records. | This is a deterministic synthetic LangGraph model and one tested `file.read` operation in the declared Keycloak/OPA/PostgreSQL topology; it is not a live-LLM evaluation or proof for every model, tool or external side effect. The compiler experiment is not a standards-compliant policy compiler. |
| 4 | **Data protection** — bounded sensitive-data detection, redaction and blocking | **Demonstrated with bounded detectors** | The integrated application-policy path tests input/output policy behavior, including redaction and blocking; `production_service/tests/test_data_protection.py` covers detector behavior, policy actions, fail-closed payload limits and safe findings. The policy evaluation suite includes allow, redact and block outcomes. | These are deterministic format/field heuristics. They are not semantic understanding, exhaustive classification or comprehensive DLP. Audit findings omit matched sensitive values; false positives and unsupported formats remain possible. |
| 5 | **Risk and incident management** — risk records, mitigation, alerts and human-approved containment | **Demonstrated as a manual, auditable workflow** | The OIDC/PostgreSQL integration creates a risk, assigns a mitigation, submits evidence, obtains independent evidence review and closes the risk after requirements are met. It evaluates repeated-denial alerts, performs human-requested triage and creates/contains an incident through a reviewer identity; containment suspends the application and subsequent protected operations are denied. `production_service/tests/test_service.py` additionally covers assignment, investigation, resolution/closure and active-execution containment failure. | Alert evaluation is explicitly invoked; alerts do not run continuously and alert-to-incident creation is manual. Human review/containment is intentional. The advisory analyst has no autonomous response tools. |
| 6 | **Audit and evidence** — tenant-scoped records, evidence integrity and audit history | **Demonstrated with documented integrity boundaries** | PostgreSQL tests cover tenant RLS/isolation, runtime write fences and append-only audit/history behavior. Evidence metadata requires an independent reviewer and retains submission/verification history. `production_service/tests/test_evidence_vault.py` verifies authenticated encryption, tenant/risk/mitigation/evidence identity binding and tamper detection; `production_service/tests/test_service.py` covers artifact upload/download and digest verification; `production_service/tests/test_postgres_store.py` covers tenant-scoped artifact storage. | Encryption and digest verification protect stored bytes and their bound metadata; they do not authenticate the external source system or prove the evidence content is genuine. The local append-only protections are not immutable against a database owner/superuser. External chain-of-custody and automated key rotation are not claimed. |
| 7 | **Working demonstration** — synthetic workloads, PostgreSQL, OPA and Keycloak | **Reproducible backend integration is documented and CI-exercised** | From the repository root, run `bash scripts/run-local-oidc-demo.sh` following [THREE_WORKLOAD_DEMO.md](THREE_WORKLOAD_DEMO.md). It provisions an isolated test Keycloak realm, OPA and PostgreSQL, runs the three synthetic workloads through the actual FastAPI gateway, and checks the governance/policy/risk/alert/incident/export path. The deterministic LangGraph test uses PostgreSQL checkpoint/store and a separate operation ledger. | The FastAPI application is exercised through its test client while Keycloak, OPA and PostgreSQL run in disposable containers; the model is deterministic. This is not a live Railway deployment, external enterprise tenant, live-LLM evaluation or browser end-to-end test of the governance page. |

### Core-capability verdict

The repository has implementation and reproducible automated evidence for all seven requested capability areas **within the bounded prototype scope**. Evidence is intentionally split between the main three-workload integration and focused regression suites for terminal revocation, agent-adapter behavior, encrypted-artifact tampering and tenant isolation. The current runbook does not claim that every focused regression is performed in one continuous reviewer session.

For a reviewer-facing demonstration, lead with the local three-workload script; use the named focused test suites to substantiate the additional lifecycle and evidence-integrity checks. Keep the boundaries in the final column visible. This seven-item assessment does not change the 0/14 full-scope enterprise tracker and does not imply production readiness.

## 11. Bounded prototype definition of done

The bounded PACA++ prototype is functionally demonstrable when the following checks pass on a named commit:

1. A reviewer can clone the repository, install the documented local dependencies and run the synthetic three-workload integration using the supplied test-only Keycloak, OPA and PostgreSQL setup—without production credentials or live customer data.
2. The gateway authenticates distinct workload identities, applies tenant-scoped authorization and uses server-side registration state to allow approved workloads and deny a pending, suspended or revoked workload.
3. OPA/Rego enforces the declared application/resource policy and the tested resource-side department/data-scope restrictions; relevant failure cases deny rather than bypass the control.
4. The selected synthetic data-protection cases demonstrate policy-specific allow, redact and block behavior, with sensitive matched values excluded from audit metadata.
5. The backend demonstration persists risk/mitigation/evidence-review state, security events and governance records; human-invoked alert triage and incident containment can suspend a workload and prevent subsequent protected operations.
6. A tenant-scoped governance snapshot and JSON/CSV export read persisted application records rather than fabricated dashboard counters.
7. Existing gateway authorization, tenant isolation, permit binding, audit behavior, migration safety and relevant concurrency/fail-closed regressions remain covered by the repository's automated tests.
8. The runbook describes setup, execution, cleanup, expected outcomes and limitations, and the exact commit plus workflow evidence are recorded.

The implementation and migration-hardening baseline `2241faf64dd7888443808057f4018d98e95217cd` has passing evidence from all four repository push workflows (production service run 48479064814; prototype/hardening run 48479064886; LangGraph adapter run 48479064854; compiler regressions run 48479065050). The feature-by-feature scope assessment remains bounded by the specific source and test evidence described in Sections 9 and 10. The runbook provides local setup and execution instructions; this record does not claim a separate manual clean-clone walkthrough. API tests alone do not verify browser sign-in, writes or downloads.

This definition does **not** require every full-scope gate in Section 8. In particular, the first prototype does not need a complete enterprise directory or SCIM, department-administrator lifecycle, continuous SIEM-like monitoring, automatic alert-to-incident creation, a rich policy-administration console, comprehensive compliance reports, external evidence-source authentication, independent key custody, high availability, commercial disaster recovery, a live Railway deployment or independent certification.

The accurate release description is: **a functional, reproducible, bounded software prototype validated through synthetic integration and CI**. Do not describe it as production-ready, universally mediating, formally verified, independently assessed or certified without separate evidence.

## 12. Development principles

1. Preserve existing working PACA++ components and their security boundaries.
2. Extend the active repository only; do not mix it with the separate PACA-Plus-Plus-New repository.
3. Prefer small, coherent, reviewable changes over a large rewrite.
4. Do not label a feature implemented until source code and tests support that claim.
5. Do not weaken security tests, tenant isolation, fail-closed behavior or database privileges to make a demo pass.
6. Keep demo data synthetic, deterministic and reproducible.
7. Treat README as the entry point; this document is the detailed target specification, while architecture, threat-model and audit documents remain authoritative for current implementation boundaries and evidence.
