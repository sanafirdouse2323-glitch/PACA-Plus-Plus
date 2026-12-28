# PACA++ AI security controls and assurance plan

**Review date:** 22 December 2026  
**Repository scope:** `PACA-Plus-Plus` enterprise policy-enforcement gateway. This document does not describe the separate `PACA-Plus-Plus-New` agent-lifecycle repository.

## Executive assessment

PACA++ already contains a meaningful set of technical controls: OIDC identity validation, OPA/Rego authorization, tenant-bound PostgreSQL RLS, permit-bound execution, a LangGraph adapter, a component inventory, and a policy-selected deterministic input/output data-protection layer. The data-protection module is not a complete DLP or semantic prompt-injection system. The production gateway is an authorization/effect service, not a foundation model, vector database, general-purpose retrieval engine, or universal agent runtime.

The next security objective is to preserve this distinction while making every trust transition explicit and testable:

1. identify the tenant, principal, workload and approved source before data retrieval;
2. preserve source identity, version, classification and trust state through retrieval and context assembly;
3. keep retrieved text, tool results, memory and inter-agent messages as untrusted data;
4. authorize every protected effect outside the model, using current server-side facts;
5. inspect outputs for the destination and data policy before release or downstream use;
6. retain evidence without logging matched secrets or unnecessary prompt/response content;
7. test the actual host and downstream routes for alternate, unmediated execution paths.

A passing deterministic test proves only the exact code path and inputs executed. It does not prove that every prompt injection, vector poisoning attempt, host bypass, or data disclosure route is prevented.

## What is already implemented

| Capability | Current implementation evidence | Exact limitation |
|---|---|---|
| Caller identity | OIDC/JWKS validation, exact issuer/audience and trusted claims in `production_service/`. | Bearer-token replay and immediate revocation are not solved by the gateway alone. |
| Policy decision | OPA/Rego, default deny and expected policy revision checks. | Remote OPA server-side authentication must be enabled and verified independently of the client credential configuration. |
| Tenant separation | PostgreSQL RLS with signed tenant context bound to tenant, principal, backend PID and transaction. | Not a defence against API/HMAC-key, database-owner, host or superuser compromise. |
| Permit and effect boundary | Short-lived permit binds the request, identity, trusted context and policy revision; execution rechecks and records ambiguous remote outcomes. | A local database claim is not a distributed transaction with an arbitrary downstream effect; downstream idempotency and authorization remain necessary. |
| Agent integration | Host-configured LangGraph tool allowlist and PostgreSQL-backed operation ledger. | Does not prove all arbitrary nodes, plugins, shell commands, SDKs, network routes or custom tools are mediated. |
| Component inventory | Tenant-bound declarations include model/dataset/retrieval/connector/prompt/tool/framework references, versions, SHA-256 digests, dependency ordering and allowed data classes. | A declaration digest is not proof of source authenticity, build provenance, signed model lineage or actual runtime use. The assurance report still flags unverified model lineage and data classification. |
| Input/output data protection | `production_service/paca_service/data_protection.py` applies policy-selected allow/redact/block actions to bounded pattern-based detectors on input and output. Input redaction is applied before OPA/adapter dispatch; output inspection happens before result persistence/release. | Pattern/format heuristics are not semantic DLP, exhaustive classification, multimodal inspection or general prompt-injection detection. |
| Reference prototype content/agent boundaries | The repository's non-production `prototype/` package contains HMAC-authenticated source provenance, retrieval-time trust/budget filtering, an output boundary, allowlisted tool-call schemas and an inter-agent message boundary that marks accepted messages untrusted. | These are deterministic reference components, not an integrated production RAG/vector service. Retrieval filtering acts on supplied document objects; it does not prove tenant filtering inside a vector database before ranking. Inter-agent transport authentication is supplied by the host, replay tracking is in-memory per boundary instance, and a trust label does not itself enforce instruction/data separation. No semantic prompt-injection guarantee exists. |

## Merged bounded DLP detector hardening

PR [#213](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/pull/213), merged on 20 December 2026 as `fffba4dbf1e6df2c47547e237043c5b218cce4c3`, incorporates the bounded detector-hardening work from `security/ai-data-boundary-hardening-20261219` (exact PR head `7af28bbbb26abbb371e29532b7ea65dc3df0f8b4`). The merged changes:

- Build a separate NFKC-normalized detection view and remove selected invisible formatting controls for matching, while mapping detected spans back to original source offsets and preserving benign values.
- Normalize JSON property names for credential-field and structured numeric-field detection without rewriting returned property spelling.
- Handle numeric phone and SSN values using named server-defined fields, with validation and without coercing unrelated numeric identifiers.
- Enforce one 500-finding ceiling across the complete nested JSON payload, including values, keys and structured numeric fields.
- Add regression cases for zero-width email and credential-field obfuscation, compatibility-form digits, numeric phone/SSN values, malformed numeric SSNs and nested-payload budget exhaustion.

The PR record reports all five repository workflow groups and all 12 required main checks passing on the exact PR head. This is evidence for the specified tests only. No independent approving review was recorded; the active ruleset still requires zero approvals, and governance issue [#207](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus/issues/207) remains open. The merged work improves selected detector robustness; it is not comprehensive DLP, semantic or multimodal prompt-injection detection, or independent security assurance.

## AI-specific threat model and control plan

### 1. Prompt injection and goal hijack

**Relevant risks:** OWASP LLM01:2026 Prompt Injection; OWASP Agentic ASI01 Goal Hijack and ASI02 Tool Misuse.

Retrieved pages, tool output, memory, user prompts, images/audio/video and inter-agent messages can all influence model behavior. Models do not have a hard architectural separation between instructions and data. Labelling content as untrusted is useful metadata but not a security boundary by itself.

**Required controls:**

- Keep system/developer policy and user instructions separate from retrieved/tool content in the host's typed context representation. Never promote content-originated text into trusted role instructions.
- Bind every callable tool to a host-owned allowlist, schema, operation identifier, resource scope, tenant and authenticated workload. The model must not choose an arbitrary URL, connector, callback, filesystem root, SQL string or credential.
- Authorize each effect in application code using the current identity, resource ownership, policy and data-protection context. Do not rely on the model's refusal, chain-of-thought, a prompt delimiter, or an LLM-as-judge as the authority.
- Require a separate approval workflow for consequential or irreversible operations. Bind approval to the precise action, arguments digest, target resource, principal, policy revision and expiry.
- Test indirect injection through retrieved documents, HTML/PDF hidden text, tool responses, OCR/transcribed media, memory summaries and inter-agent messages. Measure unauthorized effects and benign false denials separately.

**Acceptance evidence:** exact-host attack cases show that untrusted instructions cannot widen tool privileges or change protected arguments; direct alternate routes are blocked; all denials are durable and tenant-scoped. Semantic injection tests must use declared models/versions and report the detection and miss rate; no universal prevention claim is permitted.

### 2. Sensitive information disclosure and DLP

**Relevant risks:** OWASP LLM02:2026 Sensitive Information Disclosure; LLM08:2026 Hidden Context Exposure; ASVS output/secret-handling controls.

The DLP module currently detects selected patterns and field names. Sensitive information can also leave through tool-call arguments, retrieved chunks, memory, embeddings, model output, logs, metrics, traces, caches, error messages, download links and timing/length side channels.

**Required controls:**

- Create a data-flow inventory for prompt inputs, retrieved context, tool arguments/results, model output, logs, audit records, telemetry, caches, exports, vector embeddings and backups.
- Apply a policy at each egress boundary, not only at the final user response. Record safe detector/action/count metadata; do not log matched values, raw tokens, authorization headers, private keys or unnecessary prompt/response bodies.
- Keep classification and allowed destinations tied to trusted tenant/resource metadata. Caller- or model-supplied labels do not establish classification.
- Add secret detection and structured-field tests for the actual JSON schemas used by integrations; include normalization, invisible controls, Unicode compatibility forms, nested payloads and numeric values.
- Treat embeddings, vector indexes and their backups at least as sensitive as source data when inversion or membership inference is plausible.
- Use sink-specific output validation and encoding; a DLP redaction is not HTML/JavaScript/SQL/shell output encoding.

**Acceptance evidence:** source and output channels have policy-bound tests; all raw sensitive values are absent from persisted results/audit/telemetry; false positives and misses are measured; every output destination has a named encoding/validation contract.

### 3. Retrieval, memory and vector-store isolation

**Relevant risks:** OWASP LLM09:2026 Vector and Embedding Weaknesses; Agentic ASI06 Memory & Context Poisoning.

The main production gateway does not implement a general vector database or a universal RAG ingestion/retrieval service. The component inventory can declare retrieval components, but this is not proof that a real retrieval corpus is tenant-isolated or provenance-verified.

**Required controls before adding a retrieval integration:**

- Enforce tenant, principal, resource, classification and trust-zone filters inside the vector/database query **before similarity search or ranking**, not as a post-retrieval filter.
- Use physically separate indexes for tenants or trust zones where the data sensitivity and backend capabilities warrant it. Never expose raw similarity scores, distances or result-count oracles to untrusted clients.
- Bind each chunk to immutable source ID, tenant, source owner, source URL/connector identity, source version, content digest, ingestion timestamp, extraction pipeline version, classification, trust tier and expiry/revocation state.
- Verify source authenticity at ingestion. Reject unknown or expired provenance; preserve a quarantine path for externally sourced or unreviewed documents.
- Track the exact retrieval manifest (IDs, versions, digests and trusted ACL decisions) in the authorization/context evidence. Recheck deletion, revocation and policy changes before a downstream effect.
- Treat retrieved chunks, conversation summaries and memory as untrusted data. Store explicit provenance and expiry; separate memory writes from memory reads; protect memory update tools with their own authorization and evidence.
- Reconcile source deletion with chunks, embeddings, caches, derived summaries and backups. Re-embed or segregate indexes when the embedding model changes; never silently mix incompatible vector spaces.
- Test cross-tenant inference, poisoned retrieval ranking, query probing, membership inference, embedding inversion, poisoned memory, expired-source replay and deletion propagation.

**Acceptance evidence:** backend query plans/logs demonstrate pre-search tenant filters; tests prove no cross-tenant result IDs/scores/timing side-channel oracle; source provenance and revocation are rechecked; poisoned and expired records are rejected before context assembly.

### 4. Model, dataset, prompt and tool supply chain

**Relevant risks:** OWASP LLM04:2026 Supply Chain and LLM05:2026 Data and Model Poisoning; Agentic ASI04 Agentic Supply Chain Vulnerabilities.

**Required controls:**

- Record model provider/name/version, immutable artifact digest where available, serving endpoint, deployment revision, tokenizer/adapter/fine-tune identity and data lineage for each workload.
- Require signed manifests/attestations for models, adapters, retrieval pipelines, tool packages, connector builds, prompt templates and policy bundles. An unsigned name/version field is not provenance.
- Bind the effective artifact manifest to workload approval and the active policy; reject changes that are not reviewed or whose digest no longer matches.
- Scan and pin software/container dependencies; retain SBOMs, scan findings and signed build provenance. Separate code, data, model and tool trust decisions.
- Keep model credentials and tool credentials outside prompts and model context; use just-in-time, scope-restricted workload credentials.

**Acceptance evidence:** reproducible manifest and artifact digests; signature verification; provenance chain from approved source to deployed runtime; substitution/tampering tests fail closed.

### 5. Excessive agency, output handling and action safety

**Relevant risks:** OWASP LLM03:2026 Excessive Agency; LLM10:2026 Improper Output Handling; Agentic ASI03 Identity & Privilege Abuse, ASI05 Unexpected Code Execution and ASI10 Rogue Agents.

**Required controls:**

- Give each workload the minimum resource/action scopes and a distinct non-human identity. Avoid sharing the same credentials across API, OPA, migration, backup, retrieval and agent runtimes.
- Use short-lived capabilities bound to tenant, principal, action, target, arguments digest, data context, policy version and expiry.
- Keep command execution, shell, dynamic SQL, raw HTTP destinations and filesystem paths outside model-controlled parameters unless an explicitly sandboxed, reviewed capability is provided.
- Validate downstream outputs by their destination type: parameterized SQL, safe HTML/Markdown rendering, safe file path resolution, safe terminal output, bounded parsers and schema validation.
- Apply per-user/workload request, token, concurrency, tool-call, time and cost budgets; add circuit breakers and stop conditions for agent loops.
- Human approval must be independent of the agent and bound to the exact operation. A completed approval cannot authorize a changed argument set.
- Reconcile remote timeouts and crash-after-effect cases with the downstream system; unknown outcomes must not be retried blindly.

**Acceptance evidence:** privilege-drift and tool substitution tests, host bypass tests, output-to-shell/SQL/browser/terminal sink tests, budget exhaustion tests, safe unknown-outcome handling and approval-bound replay tests.

### 6. Inter-agent communication and cascading failure

**Relevant risks:** OWASP Agentic ASI07 Insecure Inter-Agent Communication, ASI08 Cascading Failures and ASI09 Human-Agent Trust Exploitation.

**Required controls:**

- Authenticate both sending and receiving non-human identities; use transport encryption, message integrity, per-recipient authorization, nonce/timestamp and replay protection.
- Bind every message to the sender identity, audience/recipient, task/thread, tenant, schema/version, timestamp, expiry, provenance and content digest.
- Separate data messages from authority-bearing control messages. A message cannot grant a role, approve an operation, expand a capability or change source trust merely because another agent sent it.
- Use durable/distributed replay state for multi-process deployments; the current in-memory reference boundary is not sufficient for that topology.
- Bound fan-out, recursion, retries, delegation depth, message size, tool-call budgets and blast radius. Apply circuit breakers and pause/containment controls.
- Preserve origin and delegation lineage for each effect so investigators can identify the message, policy, agent and human approval that caused it.
- Design human approval UX to show evidence, target and consequence; do not make natural-language confidence a substitute for verified state.

**Acceptance evidence:** spoofed, replayed, downgraded, tampered, cross-tenant and wrong-audience messages are rejected; poison propagation is bounded; a compromised worker can be contained without cascading effects.

## Priority work packages

| Priority | Work package | Deliverable | Exit condition |
|---|---|---|---|
| P0 | Runtime credential separation | Migration service has no backup-only AWS/S3/encryption/escrow variables; backup service has only required backup credentials. | Live variable-name inventories prove separation; read-only migration audit and backup+isolated restore both succeed. |
| P0 | Independent release governance | Active `main` ruleset currently requires 0 approving reviews, does not require CODEOWNER review, does not dismiss stale approvals, and does not require review-thread resolution; all 12 status checks are required. | A repository administrator adds an eligible independent reviewer/team, requires at least one approval, stale-review dismissal and resolved threads, then independently verifies the active ruleset; all 12 existing status checks remain required. |
| P0 | Recovery objective and drill | Owner-approved RPO/RTO, retention, key-recovery and restore runbook. | Controlled restore exercise measures actual RTO; all retained archives have verified sidecars or documented exceptions; PITR decision is recorded. |
| P1 | Operational detection | Monitors and tested alert delivery for API, OPA, PostgreSQL, backup freshness and restore evidence. | Synthetic failures trigger correctly routed alerts with runbook, owner, acknowledgement and escalation. |
| P1 | DLP hardening | Unicode/obfuscation, structured-field and global resource-budget controls. | Exact-head CI passes, independent code review, no matched-value leakage from audit/telemetry. |
| P1 | Retrieval integrity | Tenant-filtered retrieval API, source manifest, trust tier, expiry and deletion propagation. | Cross-tenant pre-search isolation and poisoning/replay tests pass against the real selected retrieval backend. |
| P1 | Agent trust boundaries | Authenticated inter-agent messages, durable replay control, bounded fan-out, source/context binding. | Tests pass across process restart and concurrent workers; host bypass paths are enumerated and closed or explicitly excluded. |
| P2 | Independent security assessment | Signed scope, report, severity-ranked findings and retest. | External assessor completes the host-level bypass and production-equivalent scope; remediation and retesting close or formally accept findings. |
| P2 | Comparative effectiveness study | Frozen preregistration, equivalent arms, repeated trials and raw evidence. | Benchmark plan is frozen before confirmatory collection; results report denominators, confidence intervals, utility, latency and recovery without unsupported superiority claims. |

## Recovery and availability decisions

The application-managed PostgreSQL backup has demonstrated encrypted upload/download, authenticated decryption, isolated restore and data fingerprint verification for both the `postgres` and `railway` databases. The 18 and 19 December 2026 executions emitted structured `PACA_PROTOTYPE_BACKUP_RESTORE_PASS` evidence, and the corresponding encrypted archive/evidence objects were present in the production bucket when checked. This is positive logical-backup evidence; it is not point-in-time recovery or a native Railway volume backup schedule.

**Provisional prototype recovery objectives (not yet measured):**
- **RPO ≤24 hours**, conditional on a fresh successful logical backup and its independently verified restore evidence at least once per 24 hours.
- **RTO ≤4 hours**, measured from recovery decision to a restored PostgreSQL service passing schema/application/integrity checks. This target is not yet proven; a timed restore drill remains required.
- Retain the existing encrypted logical-backup workflow and its evidence sidecars. Do not delete the 8 December legacy archive without a separately verified reconciliation.

**PITR decision for this prototype: keep it disabled.** The live PostgreSQL service is standalone, has a 500 MB volume, no recurring Railway volume-backup schedule, and PITR is currently off. Railway's current documentation describes PostgreSQL PITR as continuous WAL archiving plus a rolling base-backup chain with approximately four weeks of recovery history; restoring produces a new sibling service and does not replace the source. Railway states there is no separate PITR fee, but bucket storage and service upload egress are billed. The current Backups documentation says template databases on Pro or Enterprise receive default scheduled volume-backup schedules; it does not establish a Pro-only eligibility requirement for PITR itself. Do not conflate the two features. This prototype has not approved a recovery objective below the 24-hour logical-backup target, and no plan upgrade or additional storage/egress cost has been authorised in this work. Therefore no PITR enablement, plan upgrade, topology change or database redeploy is made. Reassess only if the RPO requirement tightens, the required plan/cost is explicitly available and approved, and a new PITR restore drill is planned.

Do not rotate encryption keys or delete historical backups until the recovery path for every retained archive has been tested. The 8 December legacy v1 archive has no current evidence sidecar and must remain preserved; the legacy verification path may only provide inventory-level information and must not be represented as a snapshot-consistent data fingerprint restore.

## Framework mapping and currency

This repository uses the frameworks below as complementary reference sources. A mapping is a scope/assessment aid, not proof that a control is implemented, effective, or certified.

- **ISO/IEC 27001:2022 (including Amendment 1:2024) and ISO/IEC 27002:2022:** use 27001 as the organization-level ISMS requirements baseline and 27002 as the control guidance catalogue for the underlying information-security programme. Map identity, asset management, supplier security, access control, logging, incident response, continuity and secure operations to the applicable PACA control boundaries. PACA++ can provide technical controls and evidence; it cannot establish an organization's ISMS, Statement of Applicability, risk acceptance or certification by itself. [ISO/IEC 27001:2022](https://www.iso.org/standard/27001) · [ISO/IEC 27002:2022](https://www.iso.org/standard/75652.html).
- **ISO/IEC 23894:2023:** use this AI-specific risk-management guidance to structure AI risk identification, analysis, evaluation, treatment, communication and monitoring across the lifecycle. Keep it distinct from ISO/IEC 42001's AI management-system requirements and NIST AI RMF's voluntary outcome framework. [ISO/IEC 23894:2023](https://www.iso.org/standard/77304.html).
- **NIST SP 800-207 and SP 800-218:** use Zero Trust Architecture principles for resource-centric, continuously evaluated access rather than implicit trust from network location; use the Secure Software Development Framework (SSDF) for secure development, provenance, dependency and release practices. These are supporting enterprise cybersecurity references, not AI-specific certification schemes. [SP 800-207](https://csrc.nist.gov/pubs/sp/800/207/final) · [SP 800-218](https://csrc.nist.gov/pubs/sp/800/218/final).
- **MITRE ATLAS:** use its living, evidence-based AI adversary tactics, techniques, mitigations and case studies to derive reproducible red-team scenarios for prompt injection, retrieval poisoning, model/data supply chain, agent tool invocation, credential access and exfiltration. Map each scenario to PACA's actual trust boundary and record whether it is implemented, tested, unsupported or out of scope. ATLAS is a threat knowledge base, not a control standard or certification. [MITRE ATLAS](https://atlas.mitre.org/).
- **OWASP Agent Control Standard (ACS):** track this as an emerging agent-runtime control/interoperability reference alongside the OWASP Top 10 for Agentic Applications. Evaluate applicable hooks for inspectability, traceability and runtime control only for supported agent integrations. Do not claim ACS conformance until the relevant runtime hooks are implemented and independently tested. [OWASP Agent Control Standard](https://genai.owasp.org/resource/agent-control-standard-acs/).
- **CSA AI Controls Matrix (AICM) v1.1:** released 22 June 2026; 247 control objectives across 18 security domains, with control type, ownership/applicability, architectural relevance, LLM-lifecycle relevance and threat-category mappings. Use AICM v1.1 as the primary vendor-neutral AI/cloud control catalogue for the enterprise control register. For each objective, determine whether PACA++ acts as an orchestrated service provider, application provider, AI customer, or only a security-tool provider; record customer, model-provider and cloud-provider shared responsibilities separately. Do not mark a control implemented because a related feature or framework mapping exists. [CSA AICM v1.1](https://cloudsecurityalliance.org/artifacts/ai-controls-matrix-v1-1).
- **ISO/IEC 27090:2026:** published in October 2026; AI-specific cybersecurity guidance for identifying, detecting and mitigating threats/compromises across the AI lifecycle, including risks to training data, models, model updates and intellectual property. Use it to extend threat modelling, model/data supply-chain controls, update/change assurance, detection and incident response. PACA++ currently governs enterprise AI application/workload access; it does not operate model training or own every upstream model provider's controls. Mark those upstream obligations as customer/provider/shared responsibility, not as PACA implementation. [ISO/IEC 27090:2026](https://www.iso.org/standard/27090).
- **ISO/IEC 42001:2023:** the AI management-system requirements standard. Map organizational governance, leadership, roles, impact/risk assessment, objectives, operational controls, performance evaluation and continual improvement to the enterprise assurance workflow. PACA++ can provide technical enforcement and evidence capabilities; a software deployment cannot by itself establish that an organization has implemented an AIMS or achieved certification. [ISO/IEC 42001:2023](https://www.iso.org/standard/42001).
- **NIST AI RMF 1.0 and NIST AI 600-1 GenAI Profile:** continue to use the published 1.0 framework and GenAI profile as voluntary risk-management references. **Currency note (23 December 2026):** NIST released the initial public draft of SI RMF 2.0 on 9 December 2026 as the first update to AI RMF 1.0; the comment period runs to 8 February 2027. It is a draft, not a final replacement. Track it in a separate change log and do not silently remap or claim conformance to the draft. Reassess the crosswalk after final publication. [NIST AI RMF](https://www.nist.gov/itl/ai-risk-management-framework) · [NIST AI 600-1](https://www.nist.gov/publications/artificial-intelligence-risk-management-framework-generative-artificial-intelligence) · [NIST SI RMF 2.0 development and draft status](https://www.nist.gov/itl/si-risk-management-framework/si-ai-rmf-development).
- **OWASP GenAI LLM Top 10 2026:** use the current 2026 application-risk taxonomy to structure application threat scenarios and security tests. Map each relevant risk to an actual product boundary (identity, inventory, authorization, data egress, model/provider integration, logging or incident workflow) and record unsupported attack paths. [OWASP GenAI LLM Top 10 2026 announcement and resource](https://genai.owasp.org/2026/09/01/owasp-genai-security-project-unveils-2026-top-10-for-llm-applications-new-agent-control-standard-and-sponsors-as-community-tops-30000-members/).
- **OWASP Top 10 for Agentic Applications 2026:** use ASI01–ASI10 only where a deployed customer integration actually includes agents, tool execution, memory or inter-agent communication. These are optional integration risks; they do not expand PACA++'s core scope into a separate agent-lifecycle platform. [OWASP Agentic Applications 2026](https://genai.owasp.org/top-10-for-agentic-applications-2026/).
- **OWASP AISVS 1.01:** the OWASP GitHub project/release identifies 1.01 as the latest stable release (213 active chapter requirements plus 69 Appendix C requirements); 1.02 is active development. The repository's `docs/OWASP_REVIEW.csv` crosswalk has been updated to AISVS 1.01; see `docs/AISVS_1.01_CROSSWALK_CHANGELOG.md` for the pinned upstream source manifest, requirement inventory and validation controls. The 23 new chapter requirements and 69 Appendix C requirements remain `scope review`; preserved prior dispositions are not evidence of implementation or conformance. Revalidate applicability and repository evidence before changing any row to implemented or tested. Do not relabel every row 1.0 → 1.01: 1.01 contains additions, removals and modified requirements.
- **OWASP ASVS 5.0.0:** use for inherited web/API controls such as authentication, authorization, session, input/output handling, logging, data protection and configuration. AISVS and ASVS are complementary.
- **India deployment scope review:** for deployments processing Indian data or operated by entities within scope, assess the CERT-In AI Security Auditing Guidelines v1.0 (November 2026), applicable CERT-In Directions and the Digital Personal Data Protection Act/Rules obligations against the actual controller/processor roles, data flows, incident duties and hosting boundaries. This is an applicability and legal-review work item, not a claim that PACA++ is compliant or certified. Record the exact applicable instruments, effective dates, accountable legal/security owner, customer/provider shared responsibilities and evidence; obtain qualified India legal review before making a compliance statement.

### Evidence and status rules

Every framework/control row must record: source framework and version; control identifier; applicability and rationale; accountable owner (PACA++, enterprise customer, model/provider, cloud provider, or shared); implementation boundary; status; exact source commit and build/image digest where applicable; environment/configuration revision; test method and result; evidence location and date; residual risk and accepted exception.

Use separate evidence states rather than one ambiguous `implemented` label:

1. **Mapped / in scope:** a framework requirement has been identified and applicability reviewed. This is not implementation.
2. **Designed:** a control design and owner exist, but code or live enforcement is not yet demonstrated.
3. **Code-tested:** the relevant source and test pass on the exact commit; this proves only the tested paths and fixtures.
4. **Deployment-verified:** the exact image/source/configuration is running and the control has been exercised against the intended live boundary using synthetic or approved test data.
5. **Operationally evidenced:** expected monitoring, incident, revocation, backup/restore or governance workflow has produced durable evidence under an exercised operational scenario.
6. **Independently assessed:** an appropriately independent reviewer/assessor has examined the defined scope, recorded findings and verified remediation or residual-risk acceptance.

Do not combine these states into an overall compliance score without documented applicability, weighting, evidence quality and treatment of shared responsibility. No framework mapping in this document establishes certification or regulatory compliance.

## Assurance and non-claims

The work described above is a security-engineering plan and the current branch is an implementation candidate. It does not establish:
- universal prompt-injection prevention;
- comprehensive or regulatory-grade DLP;
- verified provenance for every model, dataset, retrieval source or prompt;
- tenant isolation for a vector store that is not currently part of the production gateway;
- non-bypassability of arbitrary third-party agent hosts;
- independent security assessment, formal verification, SOC 2, ISO/IEC 27001 or OWASP certification;
- production approval for sensitive workloads.

The independent assessment plan in `docs/INDEPENDENT_ASSESSMENT_AND_BENCHMARK_PLAN.md` remains the source for formal assessor scope, attack matrix, preregistration and comparative benchmark methodology. Keep the exact candidate commit and environment in the report, preserve failed/unsupported scenarios, and retest the same scope after remediation.
