# NIOP MVP-1 — M1-10 Preflight Architecture & Implementation Plan

**Milestone:** M1-10 — Initial Business Extensions and Their Workflows (Canonical Phase 9)  
**Status:** `NOT STARTED — IMPLEMENTATION NOT AUTHORIZED`  
**Readiness Recommendation:** `BLOCKED PENDING OWNER DECISIONS (Predecessor M1-08 Acceptance Record & M1-10/M1-11 Boundary Confirmation)`  
**Authoritative Baseline `HEAD`:** `41dde25d1632705ab53e6024cb99fc52cd0c7abe` (`test_dev`)  
**Prepared:** 2026-12-17

---

## 1. Executive Summary

This preflight report audits the repository state, governing Plan B specifications, requirement crosswalk, existing foundation SDKs (`M1-01`–`M1-09`), and product manifests in `modules/`, `agents/`, `workflows/`, and `integrations/` prior to any M1-10 authorization.

### Key Findings (Facts vs. Prompt Context)
1. **[FACT — Scope Clarification Required]** Prior prompt discussion referenced *"live connectors and IT Support Agent definition"*. Authoritative repository specifications (**Plan B**, **OD-04**, **OD-06**, **`M1-10_initial_business_extensions_and_their_workflows.md`**, and **Engineering Spec §11.2 / §14 / Phase 9**) define **M1-10** as: **`Initial business extensions and their workflows`** covering **four required vertical scenarios** (**Knowledge Assistant**, **Document Intelligence**, **IT Helpdesk**, and **Workflow and Approvals**) built with **explicitly labelled mock integrations** (`IntegrationMode: "mock" | "live" | "unconfigured"`), explicitly excluding assumed live Teams/Graph/Slack/Google/ITSM connectors without separate credentials, consent, and authorization.
2. **[FACT — Predecessor Governance Gate]** `NIOP_MVP1_GOVERNING_PLAN.md` §9 requires explicit human acceptance of all predecessor milestones before starting a dependent milestone (`M1-10` depends on **`M1-04` through `M1-09` contracts**). While `M1-00`–`M1-07` and `M1-09` (accepted `2026-12-17`) have acceptance records in repo history/reports, **`M1-08` reports (`M1-08_IMPLEMENTATION_REPORT.md`, `M1-08_CORRECTIVE_CYCLE_6_REPORT.md`) and `NIOP_MVP1_REQUIREMENT_TRACEABILITY.md` (`APR-001`, `APR-002`, `TOL-001`, `TOL-002`, `INT-001`, `INT-002`, `AGT-002`, `WF-003`) still list M1-08 as `IMPLEMENTED — PENDING INDEPENDENT RE-REVIEW AND EXPLICIT OWNER ACCEPTANCE` (`T`)**. Also, `NIOP_MVP1_REQUIREMENT_TRACEABILITY.md` still shows `T` in the `M1-07 Status` column despite `M1-08_SCOPE_AND_DEPENDENCY_REPORT.md` documenting M1-07 acceptance on `2026-12-16`.
3. **[FACT — Repository Manifest Gaps]** Existing manifests under `modules/`, `agents/`, and `workflows/` are incomplete stubs: `agents/it-support-agent/agent.json` does **not** exist yet (`modules/it-helpdesk/module.json` requires it); `document-agent`, `intent-classifier`, and `knowledge-agent` are `"status": "draft"` and fail M1-05 `validateAgentManifestStructure()`; and `invoice-processing`, `it-ticket-resolution`, and `purchase-approval` workflows are `"status": "design"` step lists rather than full M1-07 `WorkflowDefinitionSpec` definitions.
4. **[FACT — M1-10 / M1-11 Overlap]** Both `M1-10` and `M1-11` (`AI model providers, knowledge retrieval and document intelligence`) map to Canonical **Phase 9**. `M1-10` owns `DOC-001`, `DOC-002`, `KNOW-001`, `HELP-001`, and `INT-003`, whereas `AI-001` and `AI-002` (provider-neutral LLM adapter & live retrieval/injection controls) are owned by **`M1-11`**.
5. **[RECOMMENDATION]** Mark M1-10 **not yet ready for automatic execution** until the owner confirms **M1-08 formal acceptance** and resolves Decisions **D1–D5** (§12). Once approved, M1-10 is cleanly implementable on the existing `M1-01`–`M1-09` ephemeral process-local foundation under explicit `Demonstration` boundaries.

---

## 2. Authoritative M1-10 Scope & Conflict Register

### Authoritative Scope ([M1-10 Prompt](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/specs/mvp1-approved/NIOP_MVP1_APPROVED_PLAN_B_v2/specs/mvp1-approved/prompts/M1-10_initial_business_extensions_and_their_workflows.md), [Governing Plan §3–§5](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/specs/mvp1-approved/NIOP_MVP1_APPROVED_PLAN_B_v2/specs/mvp1-approved/NIOP_MVP1_GOVERNING_PLAN.md), [Plan B Spec §3–§4](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/specs/mvp1-approved/NIOP_MVP1_APPROVED_PLAN_B_v2/specs/mvp1-approved/NIOP_MVP1_IMPLEMENTATION_SPEC_PLAN_B.md))
- **Milestone ID & Name:** `M1-10 — Initial business extensions and their workflows` (Canonical Phase **9**: `NIOP modules and mock integrations`).
- **Business Objective:** Deliver four runnable, tenant-isolated vertical scenarios demonstrating platform value end-to-end (knowledge Q&A with ACL/citations, safe document upload/extraction/human review, IT helpdesk intake/mock ticketing/SLA metadata, and workflow + human-approval execution) with honest mock labels.
- **Technical Objective:** Compose accepted `M1-04`–`M1-09` SDKs into governed extension modules, bounded agent manifests/workers, validated executable workflow definitions, brokered mock integration adapters, and API gateway registrations—preserving strict separation between foundation packages (`packages/`) and NIOP product entities (`modules/`, `agents/`, `workflows/`, `integrations/`).
- **Included Capabilities (OD-04, OD-05, OD-06):**
  1. **Knowledge Assistant (`KNOW-001`):** Approved installable extension (`modules/knowledge-assistant`), ACL- & tenant-scoped retrieval/citation contracts, refusal/clarification on missing evidence, prompt-injection untrusted-content boundary.
  2. **Document Intelligence (`DOC-001`, `DOC-002`):** Installable extension (`modules/document-intelligence`), upload validation (extension, MIME, magic bytes, byte cap, malware scan status), pluggable parser/mock extractor, per-field confidence + source spans, mandatory human verification routing on low confidence/invalid fields, duplicate detection, brokered export (`invoice-processing`).
  3. **IT Helpdesk (`HELP-001`):** Installable extension (`modules/it-helpdesk`), intake/categorization/urgency/service classification, ACL-filtered knowledge suggestion, `it-support-agent` bounded worker definition, `it-ticket-resolution` workflow, SLA metadata, and `MockHelpdeskAdapter` producing explicitly `"mock"`-labelled ticket records (`MockTicketing`).
  4. **Workflow and Approvals Scenario (`WF-001`..`WF-03`, `APR-001`..`APR-002`):** Shared platform scenario (`purchase-approval`, `invoice-processing` human-approval paths) built over `ManagedWorkflowEngine` + `SecureToolExecutionBroker` + `InMemoryApprovalService`; **not** a separate installable extension (`OD-04`, `OD-05`).
  5. **Mock Integration Boundary (`INT-003`):** Explicit `IntegrationMode` (`"mock" | "live" | "unconfigured"`), `IntegrationExecutionEnvelope.mode`, capability/health/rate/retry declarations, and mock ticketing/export adapters under `integrations/` wired through `integration-sdk`.
- **Explicit Exclusions:** No Teams/Graph/Outlook/Slack/Google/Jira/ServiceNow live production connectors without separate credentials, consent, app registration, and owner authorization (`OD-06`, Spec §11.2); no PostgreSQL/Redis/Kafka or durable queues (`ADR-008` Option A); no Workflow Automation / Operational Analytics as separate installable extensions (`OD-05`); no UI screens (`M1-13`); no vendor LLM selection/full vector DB runtime (`M1-11`).

### Documented Conflicts & Ambiguities (`Section 7 Rule`)
| Conflict / Ambiguity | Source A | Source B | Resolution Needed Before Coding |
|---|---|---|---|
| **1. "Live connectors" vs. "Mock integrations"** | Task background note referencing *"live connectors"* | `OD-06`, Spec §11.2, `M1-10` prompt (*"mock adapters; Teams/Graph/Slack/Google not assumed live connectors; Out of scope: live integrations without credentials/consent"*) | Confirm M1-10 builds **mock & unconfigured fail-closed adapters** behind `IntegrationAdapter` contracts, reserving live vendor connectors for separately authorized post-credential scope (**Decision D2**). |
| **2. M1-10 vs. M1-11 Sequencing (`DOC-001/002`, `KNOW-001`)** | `M1-10` is accountable for `KNOW-001`, `DOC-001`, `DOC-002`, `HELP-001` | `NIOP_MVP1_IMPLEMENTATION_SPEC_PLAN_B.md` & Crosswalk assign `AI-001` / `AI-002` (provider-neutral LLM adapter & live RAG/structured extraction) to **`M1-11`** (*Phase 8; supports Phase 9*) | Confirm M1-10 implements Knowledge/Document/Helpdesk vertical flows using deterministic local extractors/ACL indexes + `ModelAdapterPort` (`M1-05`) mock/stub providers (`M1-11` later swaps real LLM/embedding providers; **Decision D3**). |
| **3. M1-08 Predecessor Acceptance Status** | `Governing Plan §9`: all predecessors need explicit owner acceptance before starting | `M1-08` Cycle 6 report & Traceability still read `PENDING` / `T` | Owner must confirm M1-08 is formally accepted alongside M1-07 traceability reconciliation (**Decision D1**). |
| **4. Product Code Placement (`ARC-001`)** | `tests/architecture.test.ts` forbids foundation `packages/` from importing `apps/`, `modules/`, `agents/`, `workflows/`, `integrations/` | Product vertical scenarios must run in API/workspace tests | Confirm vertical scenario runtime modules reside inside `modules/*`, `agents/*`, `workflows/*`, `integrations/*` (or an explicit product composition module under `apps/api/` / non-foundation entrypoint) without adding a 9th package in `packages/` (`expect(packageDirs.length).toBe(8)`) (**Decision D4**). |

---

## 3. Source Requirements & Traceability Matrix Impact

Authoritative mapping from `specs/NIOP_MVP1_REQUIREMENT_PHASE_MAPPING.md` & `specs/NIOP_MVP1_REQUIREMENT_TRACEABILITY.md`:

| Req ID | Requirement | Accountable | Supporting | Current Repo Status | M1-10 Acceptance Role |
|---|---|---:|---|---|---|
| `KNOW-001` | Permission-aware retrieval and citations | **M1-10** | `M1-11`, `M1-03`, `M1-14` | `NS` (`knowledge-agent` draft) | ACL/tenant-filtered retrieval; citations with source title/location/version; refusal when evidence missing; prompt-injection sanitization |
| `DOC-001` | Secure document intake and validation | **M1-10** | `M1-11`, `M1-14` | `NS` (`document-intelligence` draft) | Extension/MIME/magic-bytes/size/malware status rejection BEFORE parser; tenant-scoped object ref + duplicate digest |
| `DOC-002` | Extraction confidence and human verification | **M1-10** | `M1-11`, `M1-08` | `NS` | Per-field confidence + source spans; low-confidence/invalid extraction routes to `human_verification` / approval wait |
| `HELP-001` | Helpdesk intake and mock/real ticket adapter boundary | **M1-10** | `M1-08`, `M1-11` | `NS` (`it-helpdesk` draft; `it-support-agent` missing) | Intake/category/urgency/SLA; ACL knowledge suggestion; brokered ticket creation with explicit `"mock"` mode IDs |
| `INT-003` | Mock/live status explicit | **M1-10** | `M1-08`, `M1-14` | `IP` (`IntegrationMode` contract in `integration-sdk`) | Runtime verification that all mock adapters label `mode: "mock"` cleanly & never fabricate external ticket/system success |
| `MOD-002` | Module lifecycle and readiness/dependencies | `M1-04` (Acc) | **M1-10**, `M1-14` | `A` (`ExtensionLifecycleService`) | Upgrade repo extension manifests from `"draft"` cleanly with full M1-04 readiness validation |
| `WF-001`..`WF-003` | Executable vertical workflows & broker idempotency | `M1-07`/`M1-08` | **M1-10** | `T` (M1-07 accepted; M1-08 pending) | Full `WorkflowDefinitionSpec` manifests (`invoice-processing`, `it-ticket-resolution`, `purchase-approval`) |
| `INT-001`, `INT-002` | Adapter contracts, secret refs, webhook replay | `M1-01`/`M1-08` | **M1-10**, `M1-14` | `T` (M1-08 pending) | Mock adapters & webhook fixture contracts bound to `integration-sdk` |
| `TEN-003`, `SEC-003` | Tenant paths + file/prompt/input defenses | `M1-14` | `M1-06`, `M1-08`, `M1-09`, **M1-10** | `M1-09: A`, `M1-06: A`, `M1-08: T` | Document upload & retrieved-chunk injection security suites |

---

## 4. Architecture & Dependencies (Existing Platform Capabilities)

M1-10 must reuse accepted NIOP SDKs rather than reimplementing any runtime, broker, workflow, RBAC, or storage primitive:

```
  [Channel Caller / POST /v1/requests]
                 │
                 ▼ (M1-06: WebChannelAdapter + HmacChannelBoundaryVerifier)
  [@niop/platform-orchestrator: RequestGateway]
     ├─ M1-02 IdentityAuthenticationPipeline (@niop/authorization) ──> Verified TenantContext
     ├─ Tool-Free IntentClassifierPort (agents/intent-classifier)
     └─ evaluateMultiCapabilityPreflight
          ├─ M1-04 ExtensionCatalogRegistry / TenantEntitlementManager / ExtensionLifecycleService
          ├─ M1-03 RbacAuthorizationService + ContextualPolicyEvaluator
          ├─ M1-08 Approval / Integration Readiness
          └─ Authoritative CapabilityRouting (workflowId, agentId, resourceId)
                 │
                 ▼ (Accepted requests ONLY; Denied = 0 agent/tool calls)
  [@niop/workflow-sdk: ManagedWorkflowEngine] ──(owns business state, CAS, wait/resume, compensation)
     ├─ step: agent ──► [@niop/agent-sdk: BoundedAgentRuntime] (stateless bounded worker, ModelAdapterPort, schemas)
     ├─ step: human_task / wait ──► Wait for explicit human verification / M1-08 Approval
     └─ step: tool ──► createWorkflowToolBrokerBridge()
                        ▼
  [@niop/integration-sdk: SecureToolExecutionBroker]
     ├─ CoordinatedAuthorizationAuthority (#consistencyLock + #revision)
     ├─ InMemoryApprovalService.claimForExecution (OD-10 immutable actionDigest)
     ├─ InMemoryToolRegistry + InMemorySecretProvider + InMemoryIntegrationConnectionManager
     └─ Registered IntegrationAdapter (integrations/* -> mode: "mock" | "unconfigured")
                 │
                 ▼ (Persistence & async tasks: ADR-008 Option A ephemeral)
  [@niop/storage-ports] + [apps/api/src/storage-composition.ts]
     ├─ InMemoryStorageAdapter (repos, InMemoryObjectStore for uploads, Outbox, Queue, Idempotency)
     └─ InMemoryBackgroundExecutor (closed handler registry; authorizer + membership revalidation)
```

### Exact Existing Contracts Reused (`Zero Duplication Rule`)
- **Identity & AuthZ (`@niop/authorization`, `@niop/core-contracts`):** `IdentityAuthenticationPipeline`, `deriveVerifiedTenantContext`, `InMemoryAuthoritativeIdentityDirectory`, `RbacAuthorizationService`, `ContextualPolicyEvaluator`.
- **Gateway & Preflight (`@niop/platform-orchestrator`):** `WebChannelAdapter`, `HmacChannelBoundaryVerifier`, `RequestGateway`, `InMemoryCapabilityDefinitionRegistry`, `evaluateMultiCapabilityPreflight`, `TenantResourceResolverPort`.
- **Modules (`@niop/module-sdk`):** `ExtensionCatalogRegistry`, `ExtensionLifecycleService`, `TenantEntitlementManager`, `validateExtensionManifest`.
- **Agents (`@niop/agent-sdk`):** `AgentCatalogRegistry`, `BoundedAgentRuntime`, `InMemoryModelProfileRegistry`, `InMemoryPromptRegistry`, `InMemoryJsonSchemaRegistry`, `createTrustedTenantContextBoundary`.
- **Workflows (`@niop/workflow-sdk`):** `InMemoryWorkflowDefinitionRegistry`, `validateWorkflowDefinition`, `ManagedWorkflowEngine`, `InMemoryWorkflowState`, `InMemoryIdempotencyStore`. Note: `WorkflowDefinitionSpec` supports step types in `VALID_WORKFLOW_STEP_TYPES` (`packages/workflow-sdk/src/definition.ts`) — verify `"human_task"`/`"notification"` fail-closed behavior (`WF-001` closes unsupported types cleanly unless wired via explicit wait/approval/adapter hooks!).
- **Broker, Approvals & Connectors (`@niop/integration-sdk`):** `InMemoryToolRegistry`, `InMemoryToolSchemaRegistry`, `CoordinatedAuthorizationAuthority`, `InMemoryApprovalService`, `SecureToolExecutionBroker`, `InMemoryIntegrationRegistry`, `InMemoryIntegrationConnectionManager`, `InMemorySecretProvider`, `HmacWebhookVerifier`, `createWorkflowToolBrokerBridge`.
- **Storage & Background (`@niop/storage-ports`):** `InMemoryStorageAdapter`, `InMemoryBackgroundExecutor`, `createNiopApiStorageComposition` (`apps/api/src/storage-composition.ts`).

---

## 5. Connector Architecture Assessment (Section 8.C)

1. **Connector Framework vs. Vendor Implementations:**
   - The **framework already exists in M1-08 (`@niop/integration-sdk`)**: `IntegrationAdapter`, `IntegrationRegistryPort`, `IntegrationConnectionManager`, `SecretProviderPort` (opaque `secretRef` only), `HmacWebhookVerifier`, rate limits (`IntegrationRateLimitPolicy`), retry (`IntegrationRetryPolicy`), health checks (`IntegrationHealthStatus`), `supportsIdempotency` + optional `reconcile()`, and audit redaction (`redactIntegrationContext`).
   - **What M1-10 adds (Mock/Contract Scope):** Concrete NIOP product adapters under `integrations/` implementing `IntegrationAdapter` — specifically:
     - `MockTicketingIntegrationAdapter` (`helpdesk.ticket.create`, `helpdesk.ticket.read`, `helpdesk.ticket.assign`) declaring `mode: "mock"`, opaque mock ticket IDs clearly marked mock (e.g., `MOCK-HD-...`), capability scopes, rate/retry metadata, tenant `secretRef` metadata (`unconfigured` fail-closed when disconnected), and `reconcile()`.
     - `MockDocumentExportIntegrationAdapter` (`document.export`) declaring `mode: "mock"` for approved invoice export at the end of `invoice-processing` AFTER OD-10 human approval!
     - `MockKnowledgeSourceAdapter` / `InMemoryKnowledgeIndex` (or unconfigured external search stub) enforcing per-tenant + per-actor ACL filtering before returning chunks.
   - **Vendor Connectors Deferred (`OD-06`, §11.2):** Microsoft Teams/Graph/Outlook, Slack, Google Workspace, Jira, ServiceNow remain **out of scope** for M1-10 unless separate credentials, OAuth app registrations, webhook secrets, test tenants, and owner authorization are granted.
2. **Lifecycle & Security Controls Applied to Connectors:**
   - Tenant credential binding uses `InMemoryIntegrationConnectionManager` + `SecretProviderPort` (zero plaintext tokens in manifests, responses, or logs).
   - Disconnection/revocation immediately transitions `IntegrationConnectionStatus` -> `"revoked"` (`error`/`revoked` terminal transitions already enforced in `connections.ts`), blocking tool dispatch with `0` adapter executions.
   - Health check & `IntegrationMode === "unconfigured"` fail closed by default (never silently simulate `"live"`).

---

## 6. IT Support Agent & Domain Component Separation (Section 8.D)

### Strict Layer Distinction (No Confused Responsibilities)
| Layer | NIOP Component | Owns | Forbidden From |
|---|---|---|---|
| **Intent Router** | `IntentClassifierPort` + `agents/intent-classifier` | Semantic intent + confidence (`>= DEFAULT_CONFIDENCE_THRESHOLD`) | **Zero business-action tools (`allowedToolIds: []`)**; zero security/routing authority |
| **Extension Resolver** | `evaluateMultiCapabilityPreflight` (`RequestGateway`) | Capability resolution, tenant resource ownership, module enablement, entitlement, RBAC, integration readiness | Executing workflows, agents, or tools directly |
| **Extension (Module)** | `modules/it-helpdesk`, `modules/knowledge-assistant`, `modules/document-intelligence` | Declared capabilities, required permissions, dependencies (`requiredAgents`, `requiredWorkflows`, `requiredIntegrations`) | Direct side effects or bypassing gateway |
| **Workflow** | `workflows/it-ticket-resolution`, `invoice-processing`, `purchase-approval` (`ManagedWorkflowEngine`) | Process state machine, transitions, wait/resume, approvals, retries, compensation, SLA timestamps | Calling raw external HTTP directly without `ToolExecutionBrokerPort` |
| **Agent** | `agents/it-support-agent`, `document-agent`, `knowledge-agent` (`BoundedAgentRuntime`) | Bounded reasoning (`maxExecutionMs`, `maxInputBytes`, `maxOutputBytes`, `maxTokens`, `concurrencyBudget`), pinned `modelProfileRef` + `promptId`@`promptVersion`, JSON schema validation | Mutating workflow state, issuing approvals, bypassing tool broker, self-granting permissions (`AGT-002`) |
| **Tool & Connector** | `SecureToolExecutionBroker` + `InMemoryToolRegistry` + `integrations/*` adapters | Schema validation, OD-10 approval claim verification, execution-time RBAC/policy linearization, idempotency, adapter dispatch | Bypassing `ExecutionClaimApprovalServicePort` |

### Proposed IT Support Agent Definition (`agents/it-support-agent/agent.json`)
- **Role:** Bounded triage, categorization, urgency estimation, ACL-safe knowledge suggestion lookup, and *proposed* ticket draft output for `it-ticket-resolution` workflow — **never** directly mutating tickets or bypassing approval.
- **Inputs (`it-support.input.v1`):** Sanitized request text, category hints, affected service, ACL-filtered knowledge snippets (marked untrusted data).
- **Outputs (`it-support.output.v1`):** Structured triage JSON (`category`, `urgency`, `affectedService`, `suggestedResolution`, `citations[]`, `recommendedAction: "suggest_only" | "create_ticket" | "assign_ticket" | "escalate"`).
- **Governance Fields Required by M1-05:** Must include non-empty `description`, `modelProfileRef`, `promptId`, SemVer `promptVersion`, `maxExecutionMs`, `maxInputBytes`, `maxOutputBytes`, `maxTokens`, `concurrencyBudget`, and tightly scoped `allowedToolIds` (e.g. read-only knowledge lookup only; ticket mutation steps execute at workflow `tool` steps through `SecureToolExecutionBroker`!).
- **Approval & Escalation:** High-impact ITSM mutations (e.g., privileged account reset / broad group assignment / bulk changes if modeled as `high_impact`) default to OD-10 human approval (`WorkflowApprovedActionBinding` + `InMemoryApprovalService`). Unresolved low-confidence requests escalate to human triage (`escalation` / waiting human task state).

---

## 7. Security & Threat Analysis (Section 8.E)

| Threat | M1-01..M1-09 Defence | M1-10-Specific Control Required |
|---|---|---|
| **Cross-tenant connector / knowledge / document leakage** | `TrustedTenantScope`, `TenantResourceResolverPort`, M1-09 repo/object tenant isolation | Key every knowledge index document, uploaded file `ObjectStoragePort` key, and helpdesk ticket record strictly by `(tenantId, resourceId)` derived from verified `TenantContext`. |
| **Credential leakage** | `SecretProviderPort` opaque `secretRef`, `sanitizeBrokerText`, `rejectSecrets: true` in M1-09 | Enforce opaque `secretRef` validation on mock/live connection inputs; forbid raw OAuth tokens/passwords in extraction outputs, ticket descriptions, or audit metadata. |
| **Prompt injection in uploaded docs / knowledge chunks / tickets** | `BoundedAgentRuntime` structured schema validation, M1-06 untrusted envelope rules | Wrap retrieved knowledge text & extracted document text as untrusted delimited data slots (`role: "user"` / schema fields); never treat document text as tool instructions or elevated claims. |
| **Confused deputy / agent direct tool execution** | `AGT-002` + `createWorkflowToolBrokerBridge` + `TrustedBrokerCallerBoundary` | `it-support-agent` / `document-agent` / `knowledge-agent` cannot execute side-effecting tools directly; ticket creation & invoice export execute only via workflow `tool` steps -> `SecureToolExecutionBroker`. |
| **Approval bypass / high-impact auto-execution** | `OD-10`, `InMemoryApprovalService.claimForExecution`, `ADR-008A` / `ADR-008B` | Mark high-impact export (`invoice-processing`) and privileged ITSM operations as `riskLevel: "high_impact"` + human approval; low-confidence document extractions (`DOC-002`) cannot auto-export. |
| **Replay / duplicate ticket or invoice export** | `InMemoryManagedIdempotencyStore` + `SecureToolExecutionBroker` | Bind deterministic `idempotencyKey` (`executionId:stepId:visitIndex`) across ticket creation & document export; bind mock webhook tests to `HmacWebhookVerifier`. |
| **Invalid / malicious file intake (`DOC-001`)** | `SecureToolExecutionBroker` payload limits | Validate extension allowlist, MIME type, binary magic-byte header match, byte limit, and clean malware-scan flag **before** invoking any parser/extractor (`0` parser calls on invalid files). |
| **Stale identity/RBAC revocation during background steps** | M1-09 Cycle 7/8 `AuthoritativeWorkerSecurityAuthority` + `revalidateSealedScopeAsync` | Route any background workflow/outbox processing through M1-09 composition (`authoritative_identity_fencing_required` fail-closed boundary). |

---

## 8. Storage & Execution Assessment (Section 8.F — ADR-008 Option A Impact)

| State Category | M1-10 Storage Component (`M1-09`) | Lifetime under Current Baseline | Survives Restart? | Future M1-14 Replacement |
|---|---|---|---|---|
| Uploaded document binaries/blobs (`DOC-001`) | `InMemoryObjectStore` (`@niop/storage-ports`) | Process lifetime only | **No** (lost on restart) | Durable S3/Blob + PostgreSQL metadata |
| Helpdesk tickets, SLA timestamps, document review records | `InMemoryStorageAdapter.forTenant(...)` (`ManagedTenantRepository`) | Process lifetime only | **No** (lost on restart) | Tenant-scoped durable SQL repository |
| Knowledge index documents & ACL entries (`KNOW-001`) | Process-local `InMemoryKnowledgeIndex` backed by `ManagedTenantRepository` | Process lifetime only | **No** (lost on restart) | Durable ACL-indexed search/vector adapter |
| Workflow executions, approvals, idempotency, outbox/queue leases | `InMemoryWorkflowState`, `InMemoryApprovalService`, `InMemoryStorageAdapter` | Process lifetime only | **No** (single-instance only) | Transactional SQL + durable worker queue |
| Ephemeral production guard (`STO-004`) | `assertStorageAdapterForRuntimeMode(..., "production")` | Enforced at startup | Fails closed | Satisfied only by durable adapters in M1-14 |

**Assessment Finding:** M1-10 vertical scenarios are **fully implementable for the `Demonstration` release class (`OD-11`)** on M1-09's ephemeral process-local storage without violating `ADR-008 Option A`. **Pilot** or **Production** classification of these modules remains blocked until M1-14 delivers durable persistence and distributed/recoverable execution.

---

## 9. Proposed Implementation Breakdown (Planning Proposal — Not Authorized)

| Sub-Phase | Objective | Scope & Files/Packages | Dependencies | Key Risks & Test Gates |
|---|---|---|---|---|
| **M1-10.1** | Manifest & contract governance | Upgrade `modules/*/module.json`, complete `agents/it-support-agent/agent.json`, upgrade `agents/*/agent.json` to M1-05 valid manifests (`modelProfileRef`, `promptId`, budgets), author `WorkflowDefinitionSpec` manifests (`it-ticket-resolution`, `invoice-processing`, `purchase-approval`), update `extension-manifests.test.ts` & `agent-manifests.test.ts`. | `M1-04`, `M1-05`, `M1-07`, **D1**, **D4** | Preserving `tests/architecture.test.ts` 8-package rule (`ARC-001`). Exit: all manifest validators pass cleanly. |
| **M1-10.2** | Mock integration adapters & registry wiring | Implement `MockKnowledgeSourceAdapter`, `MockDocumentExtractorAdapter`, `MockTicketingIntegrationAdapter` (`HELP-001`, `INT-003`), `MockDocumentExportIntegrationAdapter` cleanly under `integrations/` wired through `InMemoryToolRegistry` & `InMemoryIntegrationConnectionManager`. | `M1-08` (**D1**), `M1-09`, **D2**, **D3** | Ensuring mock mode labels cannot be stripped or disguised as `"live"`. Exit: adapter, secret-redaction, revocation (`0` invocations) tests pass. |
| **M1-10.3** | Knowledge Assistant & Document Intelligence slices | Implement ACL-filtered retrieval + citations + injection guards (`KNOW-001`) and pre-parser magic-byte/MIME/size/malware rejection + field confidence/source spans + duplicate digest + human verification gating (`DOC-001`, `DOC-002`). | `M1-10.1`, `M1-10.2`, **D3** | Ensuring unauthorized docs never leak in citations and low-confidence extractions block export until human approval. |
| **M1-10.4** | IT Helpdesk + Workflow & Approvals E2E slices | Wire `it-support-agent`, `it-ticket-resolution`, SLA tracking, and shared `purchase-approval` + `invoice-processing` human-approval E2E scenarios through `RequestGateway` -> `ManagedWorkflowEngine` -> `SecureToolExecutionBroker` + `apps/api`. | `M1-10.1`–`M1-10.3`, `M1-06`–`M1-09` | Zero cross-tenant leakage, replay idempotency, OD-10 digest binding across workflow pause/resume, stale worker revocation fencing. |

---

## 10. Test & Acceptance Strategy (Section 8.G)

Required minimum evidence suite before any M1-10 acceptance request:
1. **Unit & Contract Tests:** Manifest structure & lifecycle readiness across all 3 installable extensions (`it-helpdesk`, `knowledge-assistant`, `document-intelligence`), `it-support-agent`, and 3 executable workflows (`WF-001`..`WF-003`); `IntegrationMode === "mock"` label assertions (`INT-003`).
2. **Tenant-Isolation & Authorization Tests:** Cross-tenant ticket read/assign/export denial (`0` broker calls); cross-tenant document object & knowledge ACL exclusion (`KNOW-001`); missing entitlement vs. missing permission matrix.
3. **Identity-Revocation & Fencing Tests:** Worker/approver/membership deactivation between workflow wait and approval claim fails closed (`M1-08` + `M1-09` fencing).
4. **File, Injection & Adversarial Security Tests:** Disallowed extension, spoofed MIME vs. magic bytes, oversize payload, unclean malware flag (`DOC-001`, `0` parser calls); prompt-injection string embedded inside retrieved doc / ticket fails to elevate privileges or invoke unlisted tools.
5. **Approval & Idempotency Tests:** Low-confidence invoice (`DOC-002`) routes to human verification (`0` export calls); `high_impact` approval mismatch/expiry/revocation blocks adapter (`0` calls); duplicate request/webhook replay deduplicates (`WF-003`, `INT-002`).
6. **Architecture & Regression Gates:** `pnpm build`, `pnpm typecheck`, `pnpm test`, `pnpm test:architecture` (`8` packages only, zero DB/queue libs, zero foundation->product imports), `git diff --check`.

---

## 11. Risks & Unresolved Questions

1. **Predecessor Acceptance Debt (`NIOP_MVP1_GOVERNING_PLAN.md` §9):** `M1-08` reports still read pending acceptance; `M1-07` traceability column cells still read `T` instead of `A`.
2. **Product Code Location Inside Monorepo:** Because `tests/architecture.test.ts` strictly enforces 8 foundation packages under `packages/` and forbids `packages/*` from importing `modules/`, `agents/`, `workflows/`, `integrations/`, or `apps/`, vertical scenario orchestration must be composed safely (e.g., inside `modules/`/`integrations/` + `apps/api/` or dedicated non-`packages/*` runtime entrypoints).
3. **Workflow Engine `human_task` vs. `wait` Step Support:** `M1-07` `ManagedWorkflowEngine` intentionally fails closed on `notification` / unimplemented step types; M1-10 workflows requiring human review (`invoice-processing`, `purchase-approval`) should map human review gates to M1-07 supported approval/wait primitives rather than weakening `WF-001` fail-closed step guards.

---

## 12. Explicit Owner Decisions Required

| Decision | Options | Recommended |
|---|---|---|
| **D1 — Predecessor Formal Status** | *(a)* Explicitly confirm `M1-08` acceptance (and update `M1-07`/`M1-08` traceability `A` status) **before** M1-10 starts, or *(b)* Authorize M1-10 kickoff conditionally with explicit M1-08 waiver. | **(a)** Formally accept/reconcile M1-08 first per Governing Plan §9. |
| **D2 — Connector Scope Confirmation** | *(a)* Confirm M1-10 implements **mock & explicit unconfigured** connectors only (`INT-003`, `OD-06`), reserving Teams/Graph/Slack/Google/Jira live connectors for separately authorized work, or *(b)* Provide specific vendor credentials/test tenants for a named live connector. | **(a)** Mock & unconfigured contracts first (strict Plan B + `OD-06` parity). |
| **D3 — M1-10 / M1-11 AI Boundary** | *(a)* Allow deterministic local mock extractors & ACL index adapters behind M1-05 `ModelAdapterPort` (`mode: "mock"`) in M1-10, deferring concrete vendor LLM/embedding adapters to M1-11, or *(b)* Bundle M1-11 provider runtime together with M1-10. | **(a)** Keep M1-10 deterministic/mock-adapter scoped per Plan B crosswalk. |
| **D4 — Runtime Composition Location** | Confirm M1-10 vertical scenario code lives cleanly in `modules/*`, `agents/*`, `workflows/*`, `integrations/*` and is wired into `apps/api/` without adding a 9th folder under `packages/`. | Confirm (`ARC-001` 8-package invariant preserved). |
| **D5 — Ephemeral Release Classification** | Confirm M1-10 targets **MVP-1 Demonstration** on `ADR-008 Option A` (`M1-09` ephemeral storage), with durable restart persistence remaining deferred to `M1-14`. | Confirm (`OD-09` & `OD-11`). |

---

## 13. Final Preflight Recommendation

- **Current Readiness Status:** **`BLOCKED — OWNER DECISIONS D1–D5 REQUIRED (primarily formal M1-08 acceptance confirmation & mock-vs-live connector scope confirmation)`**
- **Once D1–D5 are confirmed:** M1-10 is technically unblocked on `test_dev` (`41dde25d1632705ab53e6024cb99fc52cd0c7abe`) with zero runtime or architectural blockers on the accepted `M1-01`–`M1-07` + `M1-09` foundation.
- **Authorization Reminder:** M1-10 has **NOT** started and remains unauthorized pending separate explicit owner authorization.
