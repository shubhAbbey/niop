# NIOP MVP-1 — M1-10 Preflight Architecture & Implementation Plan

**Milestone:** M1-10 — Initial Business Extensions and Their Workflows (Canonical Phase 9)  
**Status:** `NOT STARTED — IMPLEMENTATION NOT AUTHORIZED`
**Owner Decisions (`D1–D5`):** `RESOLVED BY OWNER (2026-12-17)` — Scope & architecture approved; awaiting separate explicit M1-10 implementation authorization
**Readiness Recommendation:** `READY FOR EXPLICIT OWNER IMPLEMENTATION AUTHORIZATION` (see finalized specification: [M1-10_FINAL_IMPLEMENTATION_SPECIFICATION.md](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/specs/reports/M1-10_FINAL_IMPLEMENTATION_SPECIFICATION.md))
**Authoritative Baseline `HEAD`:** `00a40a01e18972ef70e276bbd967d908d889e1de` (`test_dev`, M1-09 closure commit atop `41dde25d1632705ab53e6024cb99fc52cd0c7abe`)
**Prepared:** 2026-12-17

---

## 1. Executive Summary

This preflight report audits the repository state, governing Plan B specifications, requirement crosswalk, existing foundation SDKs (`M1-01`–`M1-09`), and product manifests in `modules/`, `agents/`, `workflows/`, and `integrations/` prior to any M1-10 authorization.

### Key Findings (Facts vs. Prompt Context)
1. **[FACT — Scope Clarification Required]** Prior prompt discussion referenced *"live connectors and IT Support Agent definition"*. Authoritative repository specifications (**Plan B**, **OD-04**, **OD-06**, **`M1-10_initial_business_extensions_and_their_workflows.md`**, and **Engineering Spec §11.2 / §14 / Phase 9**) define **M1-10** as: **`Initial business extensions and their workflows`** covering **four required vertical scenarios** (**Knowledge Assistant**, **Document Intelligence**, **IT Helpdesk**, and **Workflow and Approvals**) built with **explicitly labelled `"mock"` and fail-closed `"unconfigured"` integration adapters** (while the platform `IntegrationMode` contract supports `"live" | "mock" | "unconfigured"`, **M1-10 authorizes `"mock"` and `"unconfigured"` only** and excludes live Teams/Graph/Slack/Google/ITSM connectors absent separate credentials, consent, and owner authorization per **D2** / **OD-06**).
2. **[FACT — Predecessor Governance Gate (`RESOLVED 2026-12-17 per D1`)]** `NIOP_MVP1_GOVERNING_PLAN.md` §9 requires explicit human acceptance of all predecessor milestones before starting a dependent milestone (`M1-10` depends on **`M1-04` through `M1-09` contracts**). Prior to Owner Decision **D1** (`2026-12-17`), `M1-08` reports (`M1-08_IMPLEMENTATION_REPORT.md`, `M1-08_CORRECTIVE_CYCLE_6_REPORT.md`) and `NIOP_MVP1_REQUIREMENT_TRACEABILITY.md` retained pre-acceptance `T` / pending entries despite `M1-07` acceptance (`2026-12-16` per `M1-08_SCOPE_AND_DEPENDENCY_REPORT.md`) and `M1-08` Cycle 6 acceptance. Under **D1**, `M1-00` through `M1-09` are **all formally accepted** (`M1-07` `2026-12-16`, `M1-08` Cycle 6, `M1-09` `2026-12-17`), and `NIOP_MVP1_REQUIREMENT_TRACEABILITY.md` (`A`), `M1-08_IMPLEMENTATION_REPORT.md`, and `M1-08_CORRECTIVE_CYCLE_6_REPORT.md` have been reconciled cleanly.
3. **[FACT — Repository Manifest Gaps]** Existing manifests under `modules/`, `agents/`, and `workflows/` are incomplete stubs: `agents/it-support-agent/agent.json` does **not** exist yet (`modules/it-helpdesk/module.json` requires it); `document-agent`, `intent-classifier`, and `knowledge-agent` are `"status": "draft"` and fail M1-05 `validateAgentManifestStructure()`; and `invoice-processing`, `it-ticket-resolution`, and `purchase-approval` workflows are `"status": "design"` step lists rather than full M1-07 `WorkflowDefinitionSpec` definitions.
4. **[FACT — M1-10 / M1-11 Overlap]** Both `M1-10` and `M1-11` (`AI model providers, knowledge retrieval and document intelligence`) map to Canonical **Phase 9**. `M1-10` owns `DOC-001`, `DOC-002`, `KNOW-001`, `HELP-001`, and `INT-003`, whereas `AI-001` and `AI-002` (provider-neutral LLM adapter & live retrieval/injection controls) are owned by **`M1-11`**.
5. **[RECOMMENDATION — Updated per `D1–D5` & `C1–C5`]** With Owner Decisions **D1–D5** resolved (`M1-00`–`M1-09` formally accepted) and technical clarifications **C1–C5** finalized in `M1-10_FINAL_IMPLEMENTATION_SPECIFICATION.md`, M1-10 **scope and design are ready for explicit owner implementation authorization** (implementation has **not** started and must wait for separate explicit authorization). Once authorized, M1-10 is cleanly implementable on the existing `M1-01`–`M1-09` ephemeral process-local foundation under explicit `Demonstration` boundaries.

---

## 2. Authoritative M1-10 Scope & Conflict Register

### Authoritative Scope ([M1-10 Prompt](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/specs/mvp1-approved/NIOP_MVP1_APPROVED_PLAN_B_v2/specs/mvp1-approved/prompts/M1-10_initial_business_extensions_and_their_workflows.md), [Governing Plan §3–§5](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/specs/mvp1-approved/NIOP_MVP1_APPROVED_PLAN_B_v2/specs/mvp1-approved/NIOP_MVP1_GOVERNING_PLAN.md), [Plan B Spec §3–§4](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/specs/mvp1-approved/NIOP_MVP1_APPROVED_PLAN_B_v2/specs/mvp1-approved/NIOP_MVP1_IMPLEMENTATION_SPEC_PLAN_B.md))
- **Milestone ID & Name:** `M1-10 — Initial business extensions and their workflows` (Canonical Phase **9**: `NIOP modules and mock integrations`).
- **Business Objective:** Deliver four runnable, tenant-isolated vertical scenarios demonstrating platform value end-to-end (knowledge Q&A with ACL/citations, safe document upload/extraction/human review, IT helpdesk intake/mock ticketing/SLA metadata, and workflow + human-approval execution) with honest mock labels.
- **Technical Objective:** Compose accepted `M1-04`–`M1-09` SDKs into governed extension modules, bounded agent manifests/workers, validated executable workflow definitions, brokered mock integration adapters, and API gateway registrations—preserving strict separation between foundation packages (`packages/`) and NIOP product entities (`modules/`, `agents/`, `workflows/`, `integrations/`).
- **Included Capabilities (OD-04, OD-05, OD-06):**
  1. **Knowledge Assistant (`KNOW-001`):** Approved installable extension (`modules/knowledge-assistant`), ACL- & tenant-scoped retrieval/citation contracts, refusal/clarification on missing evidence, prompt-injection untrusted-content boundary.
  2. **Document Intelligence (`DOC-001`, `DOC-002`):** Installable extension (`modules/document-intelligence`), upload validation (extension, MIME, magic bytes, byte cap, trusted server-side `DocumentMalwareScannerPort` demonstration/test boundary with no real AV protection claimed), local deterministic extractor (`DeterministicDocumentExtractor` + `DocumentIntakeService`), per-field confidence + source spans, mandatory `"waiting_external"` human verification routing on low confidence/missing fields (`step.type === "wait"` / `resumeFromWait()`, distinct from formal approval), duplicate detection, brokered export (`invoice-processing` `"waiting_approval"` + `InMemoryApprovalService.claimForExecution()`).
  3. **IT Helpdesk (`HELP-001`):** Installable extension (`modules/it-helpdesk`), intake/categorization/urgency/service classification, ACL-filtered knowledge suggestion, `it-support-agent` bounded worker definition, `it-ticket-resolution` workflow, SLA metadata, and `MockTicketingIntegrationAdapter` (`integrations/mock-ticketing/`, `mode: "mock"`) producing explicitly `"mock"`-labelled ticket records (`MOCK-HD-*`).
  4. **Workflow and Approvals Scenario (`WF-001`..`WF-03`, `APR-001`..`APR-002`):** Shared platform scenario (`purchase-approval`, `invoice-processing` human-approval paths) built over `ManagedWorkflowEngine` + `SecureToolExecutionBroker` + `InMemoryApprovalService`; **not** a separate installable extension (`OD-04`, `OD-05`).
  5. **Mock Integration Boundary (`INT-003`):** While the shared platform contract type `IntegrationMode` is `"live" | "mock" | "unconfigured"`, **M1-10 authorizes only `"mock"` and fail-closed `"unconfigured"` adapters** under `integrations/` wired through `@niop/integration-sdk` (`IntegrationExecutionEnvelope.mode`, capability/health/rate/retry declarations), keeping `"live"` vendor connectors out of M1-10 unless separately authorized (**D2**, **OD-06**).
- **Explicit Exclusions:** No Teams/Graph/Outlook/Slack/Google/Jira/ServiceNow live production connectors without separate credentials, consent, app registration, and owner authorization (`OD-06`, Spec §11.2); no PostgreSQL/Redis/Kafka or durable queues (`ADR-008` Option A); no Workflow Automation / Operational Analytics as separate installable extensions (`OD-05`); no UI screens (`M1-13`); no vendor LLM selection/full vector DB runtime (`M1-11`).

### Documented Conflicts & Ambiguities (`Section 7 Rule`)
| Conflict / Ambiguity | Source A | Source B | Resolution Needed Before Coding |
|---|---|---|---|
| **1. "Live connectors" vs. "Mock integrations"** | Task background note referencing *"live connectors"* | `OD-06`, Spec §11.2, `M1-10` prompt (*"mock adapters; Teams/Graph/Slack/Google not assumed live connectors; Out of scope: live integrations without credentials/consent"*) | Confirm M1-10 builds **mock & unconfigured fail-closed adapters** behind `IntegrationAdapter` contracts, reserving live vendor connectors for separately authorized post-credential scope (**Decision D2**). |
| **2. M1-10 vs. M1-11 Sequencing (`DOC-001/002`, `KNOW-001`)** | `M1-10` is accountable for `KNOW-001`, `DOC-001`, `DOC-002`, `HELP-001` | `NIOP_MVP1_IMPLEMENTATION_SPEC_PLAN_B.md` & Crosswalk assign `AI-001` / `AI-002` (provider-neutral LLM adapter & live RAG/structured extraction) to **`M1-11`** (*Phase 8; supports Phase 9*) | Confirm M1-10 implements Knowledge/Document/Helpdesk vertical flows using deterministic local extractors/ACL indexes + `ModelAdapterPort` (`M1-05`) mock/stub providers (`M1-11` later swaps real LLM/embedding providers; **Decision D3**). |
| **3. M1-08 Predecessor Acceptance Status (`[RESOLVED 2026-12-17 per D1]`)** | `Governing Plan §9`: all predecessors need explicit owner acceptance before starting | Historical pre-decision discrepancy: `M1-08` reports & Traceability previously read `PENDING` / `T` | **Resolved by Owner Decision D1 (`2026-12-17`):** M1-08 formal acceptance following Cycle 6 confirmed alongside M1-07 (`2026-12-16`) and M1-09 (`2026-12-17`); reports & `NIOP_MVP1_REQUIREMENT_TRACEABILITY.md` (`A`) reconciled (`M1-00`–`M1-09` accepted). |
| **4. Product Code Placement (`ARC-001`)** | `tests/architecture.test.ts` forbids foundation `packages/` from importing `apps/`, `modules/`, `agents/`, `workflows/`, `integrations/` | Product vertical scenarios must run in API/workspace tests | Confirm vertical scenario runtime modules reside inside `modules/*`, `agents/*`, `workflows/*`, `integrations/*` (or an explicit product composition module under `apps/api/` / non-foundation entrypoint) without adding a 9th package in `packages/` (`expect(packageDirs.length).toBe(8)`) (**Decision D4**). |

---

## 3. Source Requirements & Traceability Matrix Impact

Authoritative mapping from `specs/NIOP_MVP1_REQUIREMENT_PHASE_MAPPING.md` & `specs/NIOP_MVP1_REQUIREMENT_TRACEABILITY.md`:

| Req ID | Requirement | Accountable | Supporting | Requirement Slice Status (Traceability Matrix) | Predecessor Milestone Acceptance | M1-10 Acceptance Role |
|---|---|---:|---|---|---|---|
| `KNOW-001` | Permission-aware retrieval and citations | **M1-10** | `M1-11`, `M1-03`, `M1-14` | `NS` (spec finalized; `knowledge-agent` draft) | `M1-03` Accepted (supporting foundation); `M1-10` **NOT STARTED** | ACL/tenant-filtered retrieval; citations with source title/location/version; refusal when evidence missing; prompt-injection sanitization |
| `DOC-001` | Secure document intake and validation | **M1-10** | `M1-11`, `M1-14` | `NS` (spec finalized; `document-intelligence` draft) | `M1-09` Accepted (storage foundation); `M1-10` **NOT STARTED** | Extension/MIME/magic-bytes/size/malware status rejection BEFORE parser; tenant-scoped object ref + duplicate digest |
| `DOC-002` | Extraction confidence and human verification | **M1-10** | `M1-11`, `M1-08` | `NS` (spec finalized) | `M1-08` Accepted (Cycle 6 / **D1**); `M1-10` **NOT STARTED** | Per-field confidence + source spans; low-confidence/invalid extraction routes to `"waiting_external"` human verification (`step.type === "wait"` / `resumeFromWait()`, blocking export) distinct from formal `"waiting_approval"` (`WF-002` / `OD-10`) |
| `HELP-001` | Helpdesk intake and mock/real ticket adapter boundary | **M1-10** | `M1-08`, `M1-11` | `NS` (spec finalized; `it-helpdesk` draft; `it-support-agent` missing) | `M1-08` Accepted (Cycle 6 / **D1**); `M1-10` **NOT STARTED** | Intake/category/urgency/SLA; ACL knowledge suggestion; brokered ticket creation with explicit `"mock"` mode IDs (`MockTicketingIntegrationAdapter`) |
| `INT-003` | Mock/live status explicit | **M1-10** | `M1-08`, `M1-14` | `M1-01`/`M1-02`/`M1-08`: `IP` (`IntegrationMode` contract + `MockIntegrationAdapter`) | `M1-01`, `M1-02`, `M1-08` Accepted (**D1**); `M1-10` **NOT STARTED** | Runtime verification that M1-10 adapters declare `"mock"` or `"unconfigured"` cleanly & never fabricate external success (`"live"` excluded per **D2**) |
| `MOD-002` | Module lifecycle and readiness/dependencies | `M1-04` | **M1-10**, `M1-14` | `M1-04`: `T` (platform SDK tested; product manifests `M1-10` & `M1-14` pending) | **`M1-04` Owner-Accepted `2026-12-10`** | Upgrade repo extension manifests from `"draft"` cleanly with full M1-04 readiness validation |
| `WF-001`..`WF-003` | Executable vertical workflows & broker idempotency | `M1-07` | `M1-01`, `M1-08`, `M1-09`, **M1-10**, `M1-14` | `M1-01` (`WF-001`): `IP`; `M1-07`: `A`; `M1-08` (`WF-003`): `A`; `M1-09` (`WF-002`/`WF-003`): `A` | **`M1-01`, `M1-07`, `M1-08` (**D1**), `M1-09` All Accepted** | Full `WorkflowDefinitionSpec` manifests (`invoice-processing`, `it-ticket-resolution`, `purchase-approval`) |
| `INT-001`, `INT-002` | Adapter contracts, secret refs, webhook replay | `M1-01` (`INT-001`), `M1-08` (`INT-002`) | `M1-08` (`INT-001`), **M1-10**, `M1-14` | `M1-01` (`INT-001`): `T`; `M1-08` (`INT-001`/`INT-002`): `A` | **`M1-01` & `M1-08` (**D1**) Accepted** | Mock adapters & webhook fixture contracts bound to `@niop/integration-sdk` |
| `TEN-003`, `SEC-003` | Tenant paths + file/prompt/input defenses | `M1-14` | `M1-05`, `M1-06`, `M1-08`, `M1-09`, **M1-10**, `M1-11` | `TEN-003`: `M1-09` `A`; `SEC-003`: `M1-05` `IP`, `M1-06` `A`, `M1-08` `IP` | **`M1-05`, `M1-06`, `M1-08` (**D1**), `M1-09` All Accepted**; `M1-10`/`M1-11`/`M1-14` **NOT STARTED** | Document upload & retrieved-chunk injection security suites |

> **Traceability Distinction Note (`RESOLVED — Zero Predecessor Debt`):** Per `NIOP_MVP1_REQUIREMENT_TRACEABILITY.md` (`Status vocabulary: NS | IP | I | T | A | D`) and `NIOP_MVP1_REQUIREMENT_PHASE_MAPPING.md`, each per-milestone column tracks **that milestone's requirement-slice verification/completion status**, not overall milestone acceptance. Thus: (1) `MOD-002` remains `T` in `M1-04 Status` because product manifests (`M1-10`) and final hardening (`M1-14`) remain pending, even though **`M1-04` itself was owner-accepted on `2026-12-10`** (`NIOP_MVP1_REQUIREMENT_TRACEABILITY.md` Evidence); (2) `INT-001` retains its historical `M1-01 Status: T` cell alongside `M1-08 Status: A` (both `M1-01` and `M1-08` are accepted); and (3) `SEC-003` carries `M1-05: IP`, `M1-06: A`, and `M1-08: IP` because full cross-platform security coverage spans unstarted `M1-10`/`M1-11`/`M1-14` deliverables even though `M1-05`, `M1-06`, and `M1-08` are all accepted. None of these requirement statuses contradict **D1** (`M1-00`–`M1-09` accepted).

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
     ├─ step: wait / approval ──► External human verification ("waiting_external") or OD-10 approval ("waiting_approval")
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
- **Core Contracts (`@niop/core-contracts`):** `RiskLevel` (`"read" | "reversible_write" | "high_impact"`), `ToolDefinition` (`id`, `version`, `permission`, `risk`, `requiresApproval`, `sideEffectClass?`, `approvalPolicy?`), `ApprovalPolicyPort`, `ApprovalServicePort`, `ToolExecutionBrokerPort`.
- **Workflows (`@niop/workflow-sdk`):** `InMemoryWorkflowDefinitionRegistry`, `validateWorkflowDefinition`, `WorkflowStepSpec` (`requiresApproval?: boolean`), `ManagedWorkflowEngine`, `WorkflowApprovalVerifierPort`, `resumeAfterApproval()`, `resumeFromWait()`, `ResumeWaitEvent` (`{ readonly eventId: string; readonly waitToken?: string; readonly payload?: Readonly<Record<string, unknown>> }` — `eventId` required, `waitToken?` and `payload?` optional in TypeScript; at runtime `resumeFromWait()` validates plain object + canonical `eventId` + SHA-256 idempotency + `"waiting_external"` state + safe `clonePlainSafe` payload cloning + **exact `event.waitToken === current.waitToken`** whenever `current.waitToken` is present, which `step.type === "wait"` always generates), `WorkflowPendingApprovalMetadata` (`WorkflowExecution.pendingApprovalMetadata`), `WorkflowApprovedActionBinding` (`WorkflowExecution.approvedActionBinding`), `InMemoryWorkflowState`, `InMemoryIdempotencyStore`. **Approval & unsupported step semantics:** `ManagedWorkflowEngine` intentionally fails closed on `"human_task"` and `"notification"` steps; while `advanceStep()` checks `(step.type === "approval" || step.requiresApproval === true)` on initial step entry, `assertApprovedActionBindingMatches()` only validates binding on `"approval"` and `"tool"` steps, so all M1-10 formal approval gates MUST use explicit `step.type === "approval"` steps (`requiresApproval: true` declared only alongside `type: "approval"`, never as a standalone alternative on non-`"approval"` steps), and M1-10 vertical workflows exclusively use supported M1-07 step types (`"approval"`, `"wait"` -> `"waiting_external"`, `"condition"`, `"transform"`, `"agent"`, `"tool"`, `"end"`).
- **Broker, Approvals & Connectors (`@niop/integration-sdk`):** `InMemoryToolRegistry`, `InMemoryToolSchemaRegistry`, `CoordinatedAuthorizationAuthority`, `DefaultApprovalPolicyEvaluator`, `ExecutionClaimApprovalServicePort` (`claimForExecution`), `InMemoryApprovalService` (`claimForExecution`, `toWorkflowApprovalVerifier`), `SecureToolExecutionBroker`, `InMemoryIntegrationRegistry`, `InMemoryIntegrationConnectionManager`, `InMemorySecretProvider`, `HmacWebhookVerifier`, `createWorkflowToolBrokerBridge`.
- **Storage & Background (`@niop/storage-ports`):** `InMemoryStorageAdapter`, `InMemoryBackgroundExecutor`, `createNiopApiStorageComposition` (`apps/api/src/storage-composition.ts`).

---

## 5. Connector Architecture Assessment (Section 8.C)

1. **Connector Framework vs. Vendor Implementations:**
   - The **framework already exists in M1-08 (`@niop/integration-sdk`)**: `IntegrationAdapter`, `IntegrationRegistryPort`, `IntegrationConnectionManager`, `SecretProviderPort` (opaque `secretRef` only), `HmacWebhookVerifier`, rate limits (`IntegrationRateLimitPolicy`), retry (`IntegrationRetryPolicy`), health checks (`IntegrationHealthStatus`), `supportsIdempotency` + optional `reconcile()`, and audit redaction (`redactIntegrationContext`).
   - **What M1-10 adds (Mock/Contract Scope):** Concrete NIOP mock/unconfigured `IntegrationAdapter` implementations under `integrations/` plus local demonstration fixtures:
     - `MockTicketingIntegrationAdapter` (`integrations/mock-ticketing/`, capabilities `helpdesk.ticket.create`, `helpdesk.ticket.read`, `helpdesk.ticket.assign`) declaring `mode: "mock"`, opaque mock ticket IDs clearly marked mock (`MOCK-HD-...`), capability scopes, rate/retry metadata, tenant `secretRef` metadata (`unconfigured` fail-closed via `UnconfiguredConnectorAdapter`), and `reconcile()`.
     - `MockDocumentExportIntegrationAdapter` (`integrations/mock-document-exporter/`, `document.export`) declaring `mode: "mock"` for approved invoice export at the end of `invoice-processing` AFTER OD-10 human approval (`"waiting_approval"` + `InMemoryApprovalService` + `SecureToolExecutionBroker`).
     - Knowledge ingestion & retrieval stays cleanly inside `modules/knowledge-assistant/src/` (`KnowledgeIngestionService` + `InMemoryKnowledgeIndex` backed by `ManagedTenantRepository` enforcing tenant/ACL filtering before agent/citation generation; optional `MockKnowledgeSourceAdapter` serves strictly as a demonstration ingestion-seed fixture, not an external `IntegrationAdapter` or vector DB).
     - Document intake validation & extraction stays cleanly inside `modules/document-intelligence/src/` (`DocumentIntakeService` + trusted `DocumentMalwareScannerPort` boundary + `DeterministicDocumentExtractor` with M1-05 `ModelAdapterPort` `"mock"`, not an external `IntegrationAdapter`).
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
- **Approval & Escalation (Clarified per C1/C4):** Read-only category/urgency triage has zero side effects. Ordinary reversible ticket create/assign actions execute only via workflow `tool` steps -> `SecureToolExecutionBroker` (`ToolDefinition.risk`: `"reversible_write"` by default unless coordinated tenant `PolicyRule` entries with `effect: "require_approval"` escalate approval through `DefaultApprovalPolicyEvaluator` + `ContextualPolicyEvaluator` without weakening `deny` rules). Human triage escalation enters `"waiting_external"` (`step.type === "wait"`, resumed via authenticated/authorized `resumeFromWait()` passing `ResumeWaitEvent` `{ eventId, waitToken?, payload? }` with `waitToken` matching engine-generated `current.waitToken`, never treated as formal approval). Privileged/high-impact ITSM actions (`ToolDefinition.risk`: `"high_impact"`, classified per `ToolDefinition`) MUST pause at an explicit `step.type === "approval"` gate (`WorkflowStepSpec.requiresApproval` declared alongside `type: "approval"`) for formal OD-10 human approval (`"waiting_approval"` + `InMemoryApprovalService.toWorkflowApprovalVerifier()` (`WorkflowApprovalVerifierPort`) + `ManagedWorkflowEngine.resumeAfterApproval()` -> downstream `tool` step -> `SecureToolExecutionBroker` calling `ExecutionClaimApprovalServicePort.claimForExecution()`).

---

## 7. Security & Threat Analysis (Section 8.E)

| Threat | M1-01..M1-09 Defence | M1-10-Specific Control Required |
|---|---|---|
| **Cross-tenant connector / knowledge / document leakage** | `TrustedTenantScope`, `TenantResourceResolverPort`, M1-09 repo/object tenant isolation | Key every knowledge index document, uploaded file `ObjectStoragePort` key, and helpdesk ticket record strictly by `(tenantId, resourceId)` derived from verified `TenantContext`. |
| **Credential leakage** | `SecretProviderPort` opaque `secretRef`, `sanitizeBrokerText`, `rejectSecrets: true` in M1-09 | Enforce opaque `secretRef` validation on mock and unconfigured connection inputs (preserving the contract for any future separately authorized live connectors); forbid raw OAuth tokens/passwords in extraction outputs, ticket descriptions, or audit metadata. |
| **Prompt injection in uploaded docs / knowledge chunks / tickets** | `BoundedAgentRuntime` structured schema validation, M1-06 untrusted envelope rules | Wrap retrieved knowledge text & extracted document text as untrusted delimited data slots (`role: "user"` / schema fields); never treat document text as tool instructions or elevated claims. |
| **Confused deputy / agent direct tool execution** | `AGT-002` + `createWorkflowToolBrokerBridge` + `TrustedBrokerCallerBoundary` | `it-support-agent` / `document-agent` / `knowledge-agent` cannot execute side-effecting tools directly; ticket creation & invoice export execute only via workflow `tool` steps -> `SecureToolExecutionBroker`. |
| **Approval bypass / high-impact auto-execution** | `OD-10`, `InMemoryApprovalService.claimForExecution`, `ADR-008A` / `ADR-008B` | Mark high-impact export (`invoice-processing`) and privileged ITSM operations with `ToolDefinition.risk: "high_impact"` + `step.type === "approval"` human approval; low-confidence document extractions (`DOC-002`) cannot auto-export. |
| **Replay / duplicate ticket or invoice export** | `InMemoryManagedIdempotencyStore` + `SecureToolExecutionBroker` | Bind deterministic `idempotencyKey` (`executionId:stepId:visitIndex`) across ticket creation & document export; bind mock webhook tests to `HmacWebhookVerifier`. |
| **Invalid / malicious file intake (`DOC-001`)** | `SecureToolExecutionBroker` payload limits | Validate extension allowlist, MIME type, binary magic-byte header match, byte cap, and trusted `"clean"` scan verdict from server-side `DocumentMalwareScannerPort` (stripping caller-supplied `"clean"` strings as untrusted; missing/pending/infected fails closed with `0` parser/extractor calls). M1-10 provides only a deterministic demonstration/test scanner fixture claiming **no real AV protection**; production malware scanning remains deferred (`Engineering Spec` §21, not automatically assigned to `M1-14`) requiring separate scope allocation & owner authorization. |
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
| **M1-10.2** | Mock integration adapters & registry wiring | Implement `MockTicketingIntegrationAdapter`, `MockDocumentExportIntegrationAdapter`, and fail-closed `UnconfiguredConnectorAdapter` cleanly under `integrations/` wired through `InMemoryToolRegistry`, `InMemoryIntegrationRegistry`, & `InMemoryIntegrationConnectionManager`. | `M1-08` (**D1**), `M1-09`, **D2**, **D3** | Ensuring mock/unconfigured mode labels cannot be stripped or disguised as `"live"`. Exit: adapter, secret-redaction, revocation (`0` invocations) tests pass. |
| **M1-10.3** | Knowledge Assistant & Document Intelligence slices | Implement `KnowledgeIngestionService` + ACL `InMemoryKnowledgeIndex` (+ `MockKnowledgeSourceAdapter` demo fixture) + citations + injection guards (`KNOW-001`) and `DocumentIntakeService` (pre-parser magic-byte/MIME/size + demonstration/test `DocumentMalwareScannerPort` fixture; no real AV claimed) + `DeterministicDocumentExtractor` + `"waiting_external"` review vs. `"waiting_approval"` export gating (`DOC-001`, `DOC-002`). | `M1-10.1`, `M1-10.2`, **D3** | Ensuring unauthorized docs never leak in citations and low-confidence extractions block export until human verification & formal approval. |
| **M1-10.4** | IT Helpdesk + Workflow & Approvals E2E slices | Wire `it-support-agent`, `it-ticket-resolution`, SLA tracking, and shared `purchase-approval` + `invoice-processing` human-approval E2E scenarios through `RequestGateway` -> `ManagedWorkflowEngine` -> `SecureToolExecutionBroker` + `apps/api`. | `M1-10.1`–`M1-10.3`, `M1-06`–`M1-09` | Zero cross-tenant leakage, replay idempotency, OD-10 digest binding across workflow pause/resume, stale worker revocation fencing. |

---

## 10. Test & Acceptance Strategy (Section 8.G)

Required minimum evidence suite before any M1-10 acceptance request:
1. **Unit & Contract Tests:** Manifest structure & lifecycle readiness across all 3 installable extensions (`it-helpdesk`, `knowledge-assistant`, `document-intelligence`), `it-support-agent`, and 3 executable workflows (`WF-001`..`WF-003`); `IntegrationMode === "mock"` label assertions (`INT-003`).
2. **Tenant-Isolation & Authorization Tests:** Cross-tenant ticket read/assign/export denial (`0` broker calls); cross-tenant document object & knowledge ACL exclusion (`KNOW-001`); missing entitlement vs. missing permission matrix.
3. **Identity-Revocation & Fencing Tests:** Worker/approver/membership deactivation between workflow wait and approval claim fails closed (`M1-08` + `M1-09` fencing).
4. **File, Injection & Adversarial Security Tests:** Disallowed extension, spoofed MIME vs. magic bytes, oversize payload, unclean malware flag (`DOC-001`, `0` parser calls); prompt-injection string embedded inside retrieved doc / ticket fails to elevate privileges or invoke unlisted tools.
5. **Approval & Idempotency Tests:** Low-confidence invoice (`DOC-002`) routes to `"waiting_external"` human verification (`0` export calls; `resumeFromWait()` never implies formal approval); `high_impact` approval mismatch/expiry/revocation blocks adapter (`0` calls); duplicate request/webhook replay deduplicates (`WF-003`, `INT-002`).
6. **Architecture & Regression Gates:** `pnpm build`, `pnpm typecheck`, `pnpm test`, `pnpm test:architecture` (`8` packages only, zero DB/queue libs, zero foundation->product imports), `git diff --check`.

---

## 11. Risks & Unresolved Questions

1. **Predecessor Acceptance Debt (`NIOP_MVP1_GOVERNING_PLAN.md` §9) — `[RESOLVED 2026-12-17 per D1]`:** Historical pre-decision mismatch (`M1-08` Cycle 6 reports & `M1-07`/`M1-08` traceability cells previously reading pending/`T`) has been resolved by Owner Decision **D1**: `M1-00`–`M1-09` are all formally accepted (`M1-07` `2026-12-16`, `M1-08` Cycle 6, `M1-09` `2026-12-17`), and `NIOP_MVP1_REQUIREMENT_TRACEABILITY.md` (`A`), `M1-08_IMPLEMENTATION_REPORT.md`, and `M1-08_CORRECTIVE_CYCLE_6_REPORT.md` have been reconciled cleanly.
2. **Product Code Location Inside Monorepo:** Because `tests/architecture.test.ts` strictly enforces 8 foundation packages under `packages/` and forbids `packages/*` from importing `modules/`, `agents/`, `workflows/`, `integrations/`, or `apps/`, vertical scenario orchestration must be composed safely inside `modules/`, `agents/`, `workflows/`, `integrations/`, and `apps/api/` (confirmed by **D4**).
3. **Workflow Engine `human_task` & `notification` Fail-Closed Behavior:** `M1-07` `ManagedWorkflowEngine` intentionally fails closed on `"human_task"` and `"notification"` steps; M1-10 vertical workflows map human review and approval gates to M1-07 supported `"wait"` (`"waiting_external"` / `resumeFromWait()`) and `"approval"` (`"waiting_approval"` / `resumeAfterApproval()`) primitives without weakening `WF-001` fail-closed step guards.

---

## 12. Owner Decisions — Resolved (2026-12-17)

| Decision | Owner Resolution (2026-12-17) | Binding Scope Impact |
|---|---|---|
| **D1 — Predecessor M1-08 Acceptance** | Confirmed accepted following Cycle 6; stale reports and traceability reconciled without reopening M1-08. | Predecessors `M1-00`–`M1-09` are all accepted. |
| **D2 — Connector Scope** | **Mock integration adapters and fail-closed unconfigured connector behavior only**; live Teams/Graph/Outlook/Slack/Google/Jira/ServiceNow excluded. | Implements `INT-003` with explicit `mode: "mock"` / `"unconfigured"`. |
| **D3 — AI & Extraction** | Deterministic local extraction, ACL-scoped indexes, and existing mock `ModelAdapterPort` capabilities only; real external AI providers deferred to `M1-11`. | Clear boundary between `M1-10` (vertical flows) and `M1-11` (real LLM/vector runtime). |
| **D4 — Code Organization** | Business scenarios kept strictly outside foundation `packages/` inside `modules/`, `agents/`, `workflows/`, `integrations/`, and `apps/api/`. | Preserves `tests/architecture.test.ts` `ARC-001` 8-package invariant. |
| **D5 — Demonstration Target** | `MVP-1 Demonstration` on `ADR-008 Option A` ephemeral process-local storage; restart/durability/production limits documented explicitly. | Durable persistence & multi-instance recovery remain deferred (`M1-14`). |

---

## 13. Updated Preflight Recommendation

- **Current Readiness Status:** **`SCOPE APPROVED (`D1–D5`) & CLARIFIED (`C1–C5`) — READY FOR EXPLICIT OWNER IMPLEMENTATION AUTHORIZATION`**
- **Authoritative Finalized Specification:** [M1-10_FINAL_IMPLEMENTATION_SPECIFICATION.md](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/specs/reports/M1-10_FINAL_IMPLEMENTATION_SPECIFICATION.md) (**C1–C5** clarifications resolved; if any wording differs between this preflight report and `M1-10_FINAL_IMPLEMENTATION_SPECIFICATION.md`, **`M1-10_FINAL_IMPLEMENTATION_SPECIFICATION.md` is authoritative**).
- **Authorization Reminder:** M1-10 has **NOT** started and must not be coded until explicit implementation authorization is issued.
