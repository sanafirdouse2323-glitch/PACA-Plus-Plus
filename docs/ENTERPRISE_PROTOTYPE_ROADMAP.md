# PACA++ Enterprise AI Security — Prototype Scope and Completion Roadmap

> **Document status:** Target product specification and implementation roadmap. It describes the intended integrated prototype; it does not assert that every capability is implemented or tested today. Verify implementation from source code, runtime wiring and reproducible tests on a named commit.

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

## 3. Capabilities required for the integrated prototype

The labels below describe the target. Unless implementation evidence is linked from the relevant module and tests, treat the capability as planned—not completed.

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

**Current implementation status (8 December 2026): partial and merged.** PR #102 is merged on `main` as `db1d13809383815b08b496a1e674a69a0be1df4d`. The production service persists tenant-scoped risk records, versioned mitigation tasks and append-only history. It adds optional directory enforcement for active risk owners, mitigation owners and incident assignees, using a tenant-scoped manually administered PACA roster of OIDC subject strings; enabling enforcement requires pre-existing active assignments to be reconciled first, and roster/assignment writes are serialized. This is not an external enterprise directory, SCIM integration, group mapping or automated provisioning. Evidence metadata has a separate independent-review lifecycle. The merged implementation also includes an AES-256-GCM artifact API (1 MiB plaintext maximum) that stores ciphertext under tenant RLS, verifies uploaded bytes against the metadata digest and verifies integrity on retrieval. The digest does not prove source-system authenticity; there are no trusted provider connectors, external chain-of-custody guarantees or automated URL retrieval. Key rotation and automated reminders are not implemented. The governance console remains read-only for risk/task/evidence metadata.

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

## 6. Required integrated demonstration

The completion target is one reproducible demonstration involving three synthetic enterprise AI applications:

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

## 8. Prototype completion checklist

**Overall completion: 0/14 acceptance gates fully verified.** This is a conservative full-scope gate count, not a component tally and not a claim that no working components exist. PR #101 materially advanced the three-workload integration; PR #102 (merged) adds mitigation/evidence, optional policy inheritance and PACA-local assignment validation; PR #104 (merged) adds a one-shot backup/restore-verification helper. Individual rows below record these partial capabilities. A gate is complete only when every criterion in its evidence definition is connected to the runtime path and supported by reproducible acceptance evidence. Passing synthetic CI does not by itself complete enterprise identity administration, dashboard coverage, external evidence authenticity, independent backup/key-custody validation or an independent security assessment.

| # | Work area | Completion evidence required | Status |
|---:|---|---|---|
| 1 | Enterprise foundation | Organization, department, user, trusted identity, AI-system and event data model; safe migrations | Partially implemented: tenant and AI-application records; no full organization/user directory |
| 2 | AI inventory | Registration, ownership, provider/model, purpose, data scope and lifecycle | Partially implemented: workload registry and lifecycle; no enterprise discovery or full tool/data classification |
| 3 | Governance | Approval, rejection, conditions, reassessment, suspension and revocation enforced | Partially implemented: reviewer lifecycle and CI enforcement tests; deployed enforcement setting still needs runtime verification |
| 4 | Policy management | Authoring, versioning, assignment, tests, activation, history and rollback | Partially implemented: versioned per-application policies and optional tenant/department/environment assignments with deterministic precedence; no full policy language, bulk administration or assignment UI |
| 5 | Data protection | Classification, deterministic detection, allow/redact/block and safe audit | Partially implemented: five baseline and four optional heuristic detectors with input/output actions and safe metadata audit; not comprehensive classification or general-purpose DLP |
| 6 | Risk management | Risk register, scoring, owner, mitigation, review and residual risk | Partially implemented: versioned risk/task records, optional manually administered local-roster owner checks, evidence review metadata and encrypted artifact API; no trusted source provenance, key rotation, reminders or risk-alert correlation |
| 7 | Identity administration | Administrative RBAC, trusted identity mapping and department boundaries | Partially implemented: optional tenant-scoped manual OIDC-subject roster used to validate risk/mitigation/incident assignments; no IdP/SCIM sync, group mapping, full user lifecycle or department administration |
| 8 | Monitoring | Central audit-event persistence/export, detection rules and configurable alerts | Partially implemented: tenant-scoped event feed and manual repeated-denial alert evaluation/history; no scheduler, SIEM or notifications |
| 9 | Incident management | Investigation, containment, resolution and closure history | Partially implemented: manual incidents and atomic application suspension/permit revocation; optional roster checks incident assignees; no alert-driven auto-creation or evidence workflow |
| 10 | Dashboard | Live database/API-backed inventory, approvals, policies, risks, events and incidents | Partially implemented: tenant-scoped read-only console and repeatable-read metadata snapshot; no policy-assignment, directory-administration or artifact-transfer UI |
| 11 | Reporting | Audit/governance reports and CSV/JSON export | Partially implemented: JSON/CSV export includes bounded metadata and neutralizes CSV formula cells; no artifact package, source-authenticity attestation or comprehensive compliance reporting |
| 12 | Integration | Connected demo applications, protected resources and event pipeline | Partially implemented: three distinct Keycloak workloads, real OIDC/FastAPI/OPA/PostgreSQL enforcement, trusted resource tags, alert/incident flow, dashboard/export and isolated agent-host test; synthetic local topology only, no external enterprise identity/API integrations or live deployment |
| 13 | Security validation | Adversarial, authorization, isolation, failure-mode, migration and regression tests | Partially implemented: CI regression, migration and advisory-lock serialization tests; PR #102 merged as `db1d13809383815b08b496a1e674a69a0be1df4d`; combined PR #104 candidate passed all four workflows on `27979d4fc08ad9edfa29bb6efa1ea48d3494f187`; independent external security assessment remains outstanding |
| 14 | Demonstration | Complete reproducible three-application enterprise lifecycle | Partially implemented: three-workload synthetic backend and reviewer runbook; merged mitigation/policy/directory/evidence APIs and backup helper pass their exact candidate CI workflows, but independent review, console administration, automated monitoring, external integration and independent assessment remain outstanding |

**Merged status (8 December 2026):** PR #102 is merged as `db1d13809383815b08b496a1e674a69a0be1df4d`; all four post-merge `main` workflows passed (runs [48133136071](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/48133136071), [48133136078](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/48133136078), [48133135996](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/48133135996) and [48133136059](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/48133136059)). PR #104 is merged as `63c99a9e26da5de7aefca727c0a98119e534c416`. Its combined candidate head `27979d4fc08ad9edfa29bb6efa1ea48d3494f187` passed all four workflows: [production service](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/48133387949), [prototype/hardening](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/48133387925), [LangGraph adapter](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/48133387900) and [compiler regressions](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/48133388034). The combined production-service workflow reported 428 passed and 2 intentionally skipped in the general suite; dedicated authenticated remote-OPA and Keycloak OIDC stages passed, as did 45 backup-helper tests, backup image build, PostgreSQL migration/idempotency rehearsal, agent-host integration and Compose readiness/cleanup. Post-merge push workflows on `main` at `63c99a9e26da5de7aefca727c0a98119e534c416` also all passed: [production service run 48134012798](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/48134012798), [prototype/hardening run 48134012574](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/48134012574), [LangGraph adapter run 48134012650](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/48134012650), and [compiler regressions run 48134012817](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/actions/runs/48134012817). All this evidence uses disposable synthetic infrastructure; it is not a live deployment, live Railway backup/restore, independent security assessment or production approval. Continuous monitoring and alert-to-incident automation, full external directory administration, source-authenticated evidence, comprehensive compliance reporting and independent security assessment remain incomplete.

**Current implementation status (6 December 2026): partial.** The production service now exposes a tenant-scoped audit event feed and a persisted repeated-authorization-denial alert rule. Authorized operators explicitly invoke evaluation with a bounded threshold/window; alerts retain supporting event IDs, severity, acknowledgement/resolution state and append-only history. PostgreSQL integration tests cover tenant isolation and least-privilege writes. This is not continuous monitoring: there is no scheduled evaluator, SIEM integration, external notification channel or broad anomaly-detection engine.

**Current implementation status (6 December 2026): partial.** Incidents can be manually created and optionally linked to an alert and registered AI application. The workflow supports investigator assignment, investigation, containment, resolution and closure with append-only history and optimistic version checks. Containment is a single PostgreSQL transaction: an approved application is suspended through the existing reviewer transition, outstanding permits are revoked, and the incident is marked contained with audit/history records. If a protected execution is active, the transaction fails closed and leaves the incident and application unchanged. Integration tests cover the successful and blocked paths.

This is not a complete incident-response system. Incidents are not automatically created from alerts; there is no evidence-attachment/chain-of-custody workflow, external ticketing/SIEM/notification integration, external IdP/SCIM directory validation for assignees; opt-in checks use the PACA-local roster, or permanent-revocation option in the containment endpoint.
**Current implementation status (6 December 2026): partial.** `GET /v1/governance/dashboard` and `GET /v1/governance/report?format=json|csv` read tenant-scoped application, risk, mitigation-task, evidence-review, alert, incident and audit-event metadata from one repeatable-read, read-only PostgreSQL snapshot. Access is restricted to governance read roles (`admin`, `security`, `auditor`); record lists are bounded per category while summary totals cover the full tenant. The snapshot and JSON/CSV export include bounded mitigation-task and evidence-review metadata, but omit full risk and task descriptions, evidence descriptions, mitigation plans, incident descriptions/resolution notes, source artefact contents and raw audit payloads. CSV text cells are neutralized against spreadsheet formula injection. API and PostgreSQL tests cover role denial, tenant isolation, snapshot contents, data minimization, export headers and formula neutralization.

A same-origin read-only browser console is served at `/governance`. It consumes only the authenticated snapshot/report APIs, keeps the operator-pasted short-lived access token in page memory, uses a per-response CSP nonce with no third-party script/style dependencies, and renders API values using DOM text nodes. The HTML route itself exposes no tenant data; every data request still passes through backend authentication, governance-role checks and tenant isolation. The console displays application, risk, mitigation-task, evidence-review, alert, incident and event metadata and supports JSON/CSV export. It does not provide write actions or interactive OIDC login; task/evidence mutations remain authenticated API operations.

This is not a complete governance dashboard or compliance report. It does not include policy administration/assignments, DLP/classification results, department administration, a full incident evidence package or a standards-compliance attestation. The dashboard shows task/evidence metadata only; it does not fetch external artefacts or provide task/evidence write actions.
## 9. Definition of done

PACA++ meets this prototype target only when:
- The enterprise data model and APIs are coherent and persist state.
- Inventory, approval, policy, data-protection and identity decisions are connected to actual server-side enforcement.
- Administrative permissions and department boundaries are enforced by APIs.
- Monitoring and incidents are driven by real security events.
- Dashboard values and exports derive from persisted application records.
- The three-application demonstration passes end to end using synthetic data.
- Security-relevant failure cases deny protected operations rather than bypassing checks.
- Existing gateway authorization, tenant isolation, permit binding and audit behavior remain covered by regression tests.
- Documentation separates implemented, tested, planned, externally configured and out-of-scope capabilities.
- The exact commit and test evidence are recorded. No claim of independent assessment, formal proof, certification or production readiness is made without corresponding evidence.

## 10. Development principles

1. Preserve existing working PACA++ components and their security boundaries.
2. Extend the active repository only; do not mix it with the separate PACA-Plus-Plus-New repository.
3. Prefer small, coherent, reviewable changes over a large rewrite.
4. Do not label a feature implemented until source code and tests support that claim.
5. Do not weaken security tests, tenant isolation, fail-closed behavior or database privileges to make a demo pass.
6. Keep demo data synthetic, deterministic and reproducible.
7. Treat README as the entry point; this document is the detailed target specification, while architecture, threat-model and audit documents remain authoritative for current implementation boundaries and evidence.
