# Enterprise AI security controls and evidence

Scope is sanafirdouse2323-glitch/PACA-Plus-Plus, Railway paca-plus-plus-prototype, production. The gateway enforces OPA decisions. Applications and workloads are the core scope. Agent adapters are optional. The eight domains below group responsibilities within the existing six stages.

## 22 December 2026 · live production evidence

The read-only live reconciliation is recorded in [Production evidence — 22 December 2026](PRODUCTION_EVIDENCE_2026-12-22.md). It supersedes earlier dated Railway snapshots for the live state observed on 22 December. It does not approve deployment, migration, backup namespace changes or sensitive production use.

## 17 December 2026 · deployment reconciliation

After the treatment exercise, the saved Railway pins and successful deployments for the API, OPA, migration runner and backup runner matched `ff45b71b88e2ee07589c45ee9e8b7734ae1d02d6`. The API passed enforcement readiness. Pre-deployment checks exercised synthetic two-way database isolation with rollback and OPA denial. The migration runner reported migrations disabled. These checks do not establish live isolation between two independently authenticated tenants or revocation for an approved workload.

The same release previously restored 29 rows in isolation. Redeploying a scheduled runner does not prove a new restore. The 8 December archive failed authentication with the configured key. Preserve it and exclude it from verified recovery points until authenticated and restored. Independent application approval and evidence review remain pending.

## 17 December 2026 · baseline before the treatment exercise

Release 658e20d6b35d45d10de4564f9c0f6e9137f4ffe0 matched the four production GitHub services. The five applicable CI workflows passed. The prototype uses a development Auth0 tenant. The dashboard login action uses verified email, a fixed client and audience, and protected tenant metadata. The security identity is additionally bound to one subject and tenant. The auditor received HTTP 403 on registration. The security user registered one synthetic invoice fixture and an open medium risk. Independent approval remains pending. Neither an actual model transaction nor a second live tenant was demonstrated.

Audit events 18 and 19 captured registration and risk creation. Export events 21 and 22 correspond to the saved JSON and CSV reports. Recovery passed on 17 December at 06:22 UTC with 15 application database rows and 44 objects. This is historical evidence, not a recovery guarantee. Source release alone cannot attest to identity configuration.

### Operational verification

- Use the pending, synthetic invoice fixture only. The exercise sets a proposed 30-day review deadline if missing, opens an isolation task and submits an observation. Writes are separate. Refresh after failure and inspect existing records before resuming. Avoid concurrent exercise sessions.
- Hash the UTF-8 bytes of the stored observation description without a trailing newline. Compare with the evidence digest. This records declared registry fields, not network isolation, external provider behavior or approval. The task and evidence require independent review.
- Internal checks use the existing tenant evaluator for authorization denial bursts. Repeating checks are opt-in for an active dashboard session. Closing the tab, losing sign-in or browser throttling can interrupt them. No external routing. Zero matches cannot demonstrate delivery or incident containment.
- For release review record the Auth0 action version, subject binding change ticket, client, audience, test results and rollback version in restricted change records. Keep keys, credentials and personal identifiers out of this repository. Verify both read and write behavior after changes. A dashboard login does not verify immediate token revocation.
- For live acceptance use independently provisioned test identities and tenant fixtures. Verify scoped workload decisions against downstream effects, expiry and revocation before accepting runtime enforcement. No automated self-approval. Keep recovery keys available to authorized operators for historical verification.

## Historical evidence at 16 December 2026

Baseline [4b9b279](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/commit/4b9b2791a9f7b627cc4c975f36738885a5fe9d31). Five push suites passed. API, OPA and both runners matched this commit. The governance JSON and CSV downloads correlated to events 10 and 11. The snapshot had zero applications, risks, mitigations, mitigation evidence, alerts and incidents. No live lifecycle claim follows. The new record coverage counts use full tenant totals and exclude audit events. Missing totals are unknown. These counts measure neither control effectiveness nor certification.

Railway recorded a backup restore pass at 14:59:30 UTC. Historical key continuity is open. Standalone Postgres had PITR disabled. No Railway monitors or project webhooks were present. The runtime role audit reported no elevated attributes or memberships. On 15 December at 18:17:38 UTC, the migration runner emitted PACA_SCHEMA_MIGRATION_PASS with migration_count 9 after earlier failures. The later preflight reported MIGRATION_DISABLED. The historical success does not attest to current schema equality. The 16 December inventory of paca-prototype/ had 21 archives and 20 matching evidence sidecars. The 8 December archive lacked a sidecar. Preserve it for isolated verification. The separate paca-plus-plus/postgres/ prefix uses a different manifest layout. Reconcile the current schema with the reviewed bundle and historical failures before any migration. Retain both overlapping indexes pending query and dependency evidence.

## Control crosswalk

[CSA AICM v1.1 scope register](AICM_V1_1_SCOPE.csv) inventories 247 control IDs from the [CSA implementation guidelines](https://cloudsecurityalliance.org/artifacts/aicmv1-1-implementation-guidelines-for-cloud-service-providers-csp). The links below route evidence requests to related PACA++ objectives. They are thematic, many-to-one and do not convey compliance. Scope review depends on provider responsibility, deployment or optional capability. For physical facilities and endpoints, B3 is the infrastructure evidence contact. No row is exempt by default. The owner must determine applicability for the specific deployment, compare the full requirement with evidence, document exceptions and obtain independent sign-off before changing assessment.

### Operating boundaries, 17 December 2026

The Railway migration service now runs a read-only role audit using paca_runtime over verified TLS. Both administrative URL slots were cleared. It has no standing authority through those slots to apply DDL. Provision time-limited privileges separately for authorized maintenance. The runtime login is shared with the API and still needs isolation. The historical archive from 8 December 06:45 UTC failed authentication with the configured key. Preserve the ciphertext. Recover the original key via approved custody or obtain a known-good copy, then reconcile in isolation. A new backup passing does not close that exception.

The matrix contains 39 project objectives. Map each to a specific external requirement before asserting coverage. Reference editions are NIST AI RMF 1.0, SP 800-218A, ISO/IEC 42001:2023, 27001:2022, 23894:2023, CSA AICM v1.1, OWASP LLM 2026 and agent controls where applicable. MITRE ATLAS provides threat scenarios. The stage column refers to the original six implementation stages.

Record each run in a private evidence store with control ID, applicability rationale, accountable person, environment, commit, policy revision, artifact digest, UTC timestamp, expected and observed results, risk, exception expiry, remediation owner and deadline, reviewer and decision history. A missing result remains open. Never publish tenant records or tokens in the repository.

### 17 December 2026 check against c21f9826

The four services matched main. The synthetic application and scope evidence remained pending. Export requests at 07:20 UTC returned 200 and anonymous requests returned 401. A1 covers only these requests. B2 restored 25 rows and 44 objects with integrity checks at 07:06 UTC. B5 found 27 archives and 26 companion filenames. The 8 December 06:45:18 UTC archive lacked a companion. Pair counts do not prove key continuity. No archives were deleted. Managed failover and point-in-time recovery were disabled. O2 and O4 require destination approval before any external test.

Registry review links only the rows returned in a tenant snapshot. The SHA-256 input is the registry_record object serialized with Python json.dumps, sorted keys, compact separators and default ASCII escaping, encoded as UTF-8. It excludes raw scopes and purpose. A matching digest cannot prove model content, lineage or approval. Missing links in a limited page require further review.

Selected objectives only. References are thematic, with no claim of exhaustive CSA coverage or ISO certification. Owners are proposed functions. Partial means there is some implementation evidence and an open acceptance test. Observed applies only to the named check. Open means evidence is required. External means a provider or independent party must contribute evidence.

|ID|Stage|Domain and objective|Reference|Owner|Baseline|Evidence and next acceptance test|
|---|---|---|---|---|---|---|
|G1|2|Governance · inventory and approvals|AI RMF Map, ISO 42001|AI owner|Partial|Registry in store.py. Demonstrate named owner, purpose, independent approval, material change review and retirement with a controlled workload.|
|G2|6|Governance · impact|ISO 23894, AI RMF Measure|Risk owner|Open|Document affected groups, fairness, reliability and residual risk thresholds with expiry and reviewer.|
|I1|1|Identity · user and workload authentication|ISO 27001, CSA IAM|IAM team|Partial|auth.py and signed OIDC tests. Verify production issuer, audience, expiry, rotation and service identity using dedicated test principals.|
|I2|1|Identity · revocation|CSA IAM|IAM team|Partial|Subject cutoffs require rollout. Record before and after decisions for an isolated principal and unaffected control. Measure delay.|
|I3|3|Identity · tenant boundaries|CSA IAM|Database owner|Partial|Role preflight and isolation tests. Verify two populated test tenants with separate identities and expected results.|
|R1|2|Runtime · consequential actions|AI RMF Manage, OWASP LLM|Gateway team|Partial|app.py and OPA. Correlate approved, suspended and revoked application decisions with actual downstream effects. Include policy unavailability in isolated CI.|
|R2|2|Runtime · optional adapters|OWASP ACS, MITRE ATLAS|Integration owner|Open|For each enabled adapter document mediated operations, restricted host permissions and approval boundaries. Record exclusions.|
|D1|2|Data · sensitive content|CSA DSP, OWASP LLM|Privacy owner|Partial|Evaluate heuristic controls on labeled synthetic inputs and outputs. Record false positives, misses and provider routing decisions.|
|D2|3|Data · context and retention|CSA DSP|Data owner|Open|Verify provenance, retrieval scope, retention, deletion, key ownership and permitted regions per data source.|
|S1|5|Supply chain · AI inventory|NIST SP 800-218A, CSA STA|Release owner|Open|Link each application to model provider, version, dataset, embedding, prompt, connector, image digest and SBOM. Reassess on changes.|
|S2|5|Supply chain · release alignment|ISO 27001|Release owner|Observed|Four deployment SHAs matched the baseline. Repeat after release and verify policy digest and rollback in isolation.|
|O1|6|Risk operations · oversight|AI RMF Govern, ISO 42001|Risk owner|Partial|Record risk, mitigation, accepted evidence, residual risk, deadline and independent reviewer. Verify overdue escalation.|
|O2|6|Risk operations · incident handling|AI RMF Manage, CSA SEF|Operations|Open|Route synthetic alert to approved destination, confirm delivery, acknowledge, contain, recover and close. Preserve timestamps.|
|A1|6|Audit · report correlation|ISO 27001, CSA LOG|Audit owner|Observed|Events 10 and 11 matched baseline exports. Repeat with populated records. Verify request ID, format and policy revision. Authorization alone does not prove receipt.|
|A2|6|Audit · tracing|CSA LOG|Operations|Open|Trace a sanitized request across gateway, policy and storage. Confirm no secrets or prompt content in telemetry. Verify retention and integrity.|
|B1|3|Resilience · schema|ISO 27001|Database owner|Partial|Compare schema, grants, routine owners, RLS, migration hashes and expected versions against an isolated restore. Require review of differences before DDL.|
|B2|4|Resilience · recovery|CSA BCR|Operations|Partial|Match each archive to key ID and manifest. Restore in isolation, validate integrity and tenant checks. Record elapsed time and data age against approved RTO and RPO.|
|B3|4|Resilience · platform recovery|CSA BCR|Cloud owner|External|Confirm provider plan, retention, PITR, failover and costs. Exercise recovery before claiming availability.|
|B4|6|Resilience · independent assurance|MITRE ATLAS, ISO 42001|Independent reviewer|External|Obtain scoped assessment, exceptions, remediation and retest evidence before external claims.|
|G3|6|Material change review|AI RMF Map|AI owner|Partial|Registry digest covers selected fields. Change the model and confirm digest changes. Require owner review before release.|
|G4|6|Retirement and exceptions|ISO 42001|Risk owner|Open|Expire exceptions, retire a fixture and confirm new access stops with an audit entry.|
|I4|1|Joiner and leaver lifecycle|CSA IAM|IAM team|External|Connect an approved directory. Disable a test user and measure time to rejection across sessions.|
|I5|1|Credential rollover|CSA IAM|IAM team|Partial|Use test issuer keys to verify rotation, audience rejection and removal of stale trust.|
|R3|2|Policy outage|AI RMF Manage|Gateway team|Partial|Run isolated policy outage and confirm zero downstream effects. Restore the matching revision.|
|R4|2|High-impact review|ISO 42001|Business owner|Open|Require separate review for consequential operations and reject replay after material input changes.|
|D3|2|Classification and egress|CSA DSP|Privacy owner|Partial|data_protection.py maps detected fields. Verify destinations and owner labels for public, internal, confidential, restricted and regulated data.|
|D4|3|Retrieval and memory integrity|MITRE ATLAS|Data owner|Open|Bind approved sources to tenant and version. Reject stale or untrusted context before retrieval.|
|D5|2|Indirect prompt injection|OWASP LLM|Gateway team|Open|Confirm untrusted retrieved instructions cannot expand access or initiate effects outside policy.|
|S3|5|Model and dataset integrity|CSA STA|Release owner|Open|Bind signed model artifacts and approved dataset manifests to the inventory. Reject unverified substitutions.|
|S4|5|Software dependencies|NIST SP 800-218A|Release owner|Partial|Inspect security workflow SBOM, unresolved findings, image signatures and expiry of exceptions on each release.|
|S5|5|Connector and prompt changes|AI RMF Map|Integration owner|Open|Inventory tool permissions, prompt versions and dependencies. Require review for expanded authority.|
|O3|6|Internal monitor failure|CSA LOG|Operations|Partial|monitor.py logs a stall after 90 seconds and degradation after three failed cycles. Exercise failure and recovery in isolation. External outage detection remains open.|
|O4|6|External escalation|CSA SEF|Operations|External|Internal only by instruction. Require approved destination and delivery receipt before claiming SIEM coverage.|
|A3|6|Report integrity|ISO 27001|Audit owner|Partial|Compare registry digests across JSON and CSV for unchanged metadata. Independently authenticate the evidence before reliance.|
|A4|6|Regulatory scope|ISO 42001|Compliance owner|External|Record role, jurisdiction, intended use, risk class and applicable dates with counsel. Review after material changes.|
|B5|4|Archive reconciliation|CSA BCR|Operations|Partial|Reconcile object and evidence pairs with retained keys. Verify isolated restoration before closing each historical exception.|
|B6|4|Recovery objectives|CSA BCR|Continuity owner|Open|Approve recovery time and data loss limits. Measure elapsed time and latest recovered transaction in a timed drill.|
|B7|4|Point-in-time recovery|CSA BCR|Cloud owner|External|Obtain cost approval, restore to isolated target before a synthetic change and compare data.|
|B8|4|High availability|CSA BCR|Cloud owner|External|Obtain cost approval and rehearse primary loss in isolation. Verify reconnection and transaction consistency.|

## Evidence rules

Record control ID, named owner, environment, release SHA, policy revision, configuration fingerprint excluding secrets, UTC time, expected and observed outcome, protected artifact reference and digest, reviewer, exception and next review. Expire evidence after relevant changes. Mark inherited controls only with provider evidence and exclusions only with approved rationale. Maintain separate organizational applicability and legal reviews.

References: [NIST AI RMF](https://www.nist.gov/itl/ai-risk-management-framework), [CSA AICM v1.1](https://cloudsecurityalliance.org/artifacts/ai-controls-matrix-v1-1), [ISO 42001](https://www.iso.org/standard/42001), [ISO 27001](https://www.iso.org/standard/27001), [ISO 23894](https://www.iso.org/standard/77304.html), [OWASP GenAI](https://genai.owasp.org/), [MITRE ATLAS](https://atlas.mitre.org/).

## Single-container internal monitoring and inventory review

Set PACA_INTERNAL_MONITOR_TENANT on the API only to one approved tenant ID. For multiple tenants set only `PACA_INTERNAL_MONITOR_TENANTS` to 1–8 distinct comma-separated IDs without spaces. Both settings empty disables monitoring. Supplying both fails startup. The worker checks tenants sequentially with separate failure counts. Slot numbers start at zero in configuration order. A stalled query delays later tenants. Check one heartbeat per configured tenant per round. This setting does not provision identities or grant access. Run one always-on Linux replica. A file lock elects one worker inside that replica. Separate containers have independent locks, so rolling deployments can briefly overlap. Check internal_monitor_ok after each evaluation and investigate internal_monitor_failed or missing heartbeats. No backfill beyond the rolling five-minute window. The browser timer is optional. Unset the variable and restart to roll back. No external notifications.

Inventory scope counts and review flags come from declared registry data. No declared scopes does not establish absence of access. Classification required means an owner must determine sensitivity before approval. Registry origin and creation time do not establish training data or model lineage.

Before live acceptance use an independently provisioned tenant pair and a separately approved synthetic workload. Record tenant-bound reads and blocked cross-tenant reads, allowed authorization, suspension before effect, revoked permit rejection and audit correlation. Keep the pending invoice application isolated. Require an independent evidence reviewer. Test point-in-time recovery on an isolated destination and measure failover before claiming continuity.

The existing enterprise payment-card rule also covers numeric values under explicit card-number keys. This intentionally treats numeric placeholders in those fields as restricted. Generic identifiers and amounts retain their original type. This does not cover every possible field alias or supply semantic classification.

## Deployment-owned component inventory

PACA_COMPONENT_INVENTORY is optional JSON for one specific tenant. When enabled, missing entries in that tenant are denied. Other tenants retain existing registry and enterprise policy controls. The built-in context provider checks both authorization and execution against the trusted resource classification and registered provider, model and environment. No caller field can replace these inputs. Independent approval and OPA remain mandatory in the Railway profile. This does not intercept traffic outside the gateway.

Use the schema in production_service/paca_service/inventory.py. Supply tenant and entries with application_id, provider, model, environment, expires (UTC), classes and components. Allowed labels are public, internal, confidential, restricted and regulated. Empty classes deny processing. Declare upstream nodes first, each with ref, kind, source handle, version, sha256 and depends_on. Only use non-secret handles visible to governance readers. Require a matching model node for any nonempty processing rule. Declarations are supplied by operators, not proof of artifact origin. Verify hashes and signatures separately. Roll out changes by reviewed restart. Recheck the graph after material changes and review open risks before expiry. Never invent a model digest for a fixture.

Policy decision logs include outcome, duration and available request/trace context. No input payload or token is logged. Forward only to an approved receiver. No external SIEM or directory is configured by this change.
