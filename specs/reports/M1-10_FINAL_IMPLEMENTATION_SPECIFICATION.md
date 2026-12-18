# NIOP MVP-1 — M1-10 Final Implementation Specification
## Initial Business Extensions and Their Workflows (Canonical Phase 9)

**Specification Status:** `FINALIZED SCOPE & DESIGN — NOT STARTED / IMPLEMENTATION NOT AUTHORIZED`  
**Milestone:** M1-10 — Initial business extensions and their workflows  
**Canonical Phase:** Phase 9 (`NIOP modules and mock integrations`)  
**Release Classification Target:** `MVP-1 Demonstration` (`OD-11`) under `ADR-008 Option A` (`D5`)  
**Baseline `HEAD`:** `00a40a01e18972ef70e276bbd967d908d889e1de` (`test_dev`, M1-09 closure commit atop `41dde25d1632705ab53e6024cb99fc52cd0c7abe`)  
**Binding Owner Decisions:** `D1–D5` (confirmed `2026-12-17`) + `OD-01–OD-11`  
**Accepted Predecessor Baseline:** `M1-00` through `M1-09` (all formally accepted; zero modifications permitted to M1-01–M1-09 runtime invariants)

---

## 1. Governing Boundaries (Decisions D1–D5)

1. **D1 — Predecessor Baseline:** `M1-00`–`M1-09` (including `M1-07` accepted `2026-12-16`, `M1-08` accepted after Cycle 6 and reconciled `2026-12-17`, and `M1-09` accepted `2026-12-17`) are treated as settled accepted foundations.
2. **D2 — Connector Boundary:** M1-10 implements **mock integration adapters** (`IntegrationMode: "mock"`) and **fail-closed unconfigured connector adapters** (`IntegrationMode: "unconfigured"`) exclusively. Live Microsoft Teams, Graph, Outlook, Slack, Google, Jira, and ServiceNow vendor integrations are excluded; no external vendor credentials or network connections may be requested or established.
3. **D3 — Deterministic Local AI / Extraction Boundary:** Knowledge retrieval (`KNOW-001`) and Document extraction (`DOC-001`, `DOC-002`) use deterministic local parsers/extractors, ACL-scoped in-memory indexes, and existing M1-05 `ModelAdapterPort` mock capabilities (`mode: "mock"`). Real external LLM/embedding/vector providers belong strictly to `M1-11`.
4. **D4 — Package & Repository Layout (`ARC-001`):** Strictly `8` foundation packages remain inside `packages/*`. All NIOP business logic lives outside `packages/*` inside `modules/`, `agents/`, `workflows/`, `integrations/`, and composition inside `apps/api/`. Zero duplicate agent runtimes or workflow engines may be created.
5. **D5 — Storage & Release Target:** Process-local in-memory ephemeral storage (`@niop/storage-ports`) under `ADR-008 Option A`. State does not survive restarts and cannot execute across multiple worker processes. Production mode remains fail-closed (`STO-004`).

---

## 2. Requirements Traceability Specification

### Accountable & Directly Advanced Requirements
| Req ID | Requirement | Target Artifact Paths | Reused Foundation Contracts | Required Test Evidence |
|---|---|---|---|---|
| `KNOW-001` | Permission-aware retrieval and citations | `modules/knowledge-assistant/**`, `agents/knowledge-agent/agent.json`, `integrations/mock-knowledge/**` | `@niop/module-sdk`, `@niop/agent-sdk`, `@niop/authorization`, `@niop/storage-ports` | `KNOW-T1..T5` (cross-tenant exclusion, doc-level ACL exclusion, citations format, insufficient-evidence refusal, retrieved-chunk injection defense) |
| `DOC-001` | Secure document intake and validation | `modules/document-intelligence/**`, `integrations/mock-document-exporter/**` | `@niop/storage-ports` (`InMemoryObjectStore`), `@niop/module-sdk`, `@niop/core-contracts` | `DOC-T1..T5` (extension/MIME/magic-bytes mismatch/oversize/infected scan rejected with `0` extractor invocations; SHA-256 tenant-scoped duplicate detection) |
| `DOC-002` | Extraction confidence and human verification | `modules/document-intelligence/**`, `agents/document-agent/agent.json`, `workflows/invoice-processing/workflow.json` | `@niop/agent-sdk` (`BoundedAgentRuntime`), `@niop/workflow-sdk` (`ManagedWorkflowEngine`), `@niop/integration-sdk` (`InMemoryApprovalService`) | `DOC-T6..T8` (per-field confidence & spans emitted; missing fields never fabricated; low-confidence routes to human verification with `0` broker export calls; high-confidence/approved routes cleanly through `SecureToolExecutionBroker`) |
| `HELP-001` | Helpdesk intake and mock/real ticket adapter boundary | `modules/it-helpdesk/**`, `agents/it-support-agent/agent.json`, `workflows/it-ticket-resolution/workflow.json`, `integrations/mock-ticketing/**` | `@niop/agent-sdk`, `@niop/workflow-sdk`, `@niop/integration-sdk` (`SecureToolExecutionBroker`, `IntegrationRegistryPort`) | `HELP-T1..T6` (intake/category/urgency/SLA metadata, ACL-filtered knowledge suggestion, `it-support-agent` bounded execution with `0` direct ticket calls, explicit `MOCK-HD-*` / `mode: "mock"` label, `"unconfigured"` fail-closed adapter test, escalation path) |
| `INT-003` | Mock/live status explicit (`"mock"` and `"unconfigured"` only in M1-10; `"live"` excluded per **D2**/`OD-06`) | `integrations/README.md`, `integrations/mock-*/**`, `modules/it-helpdesk/**`, `modules/document-intelligence/**` | `@niop/integration-sdk` (`IntegrationMode: "live" \| "mock" \| "unconfigured"`, `IntegrationExecutionEnvelope`) | `INT-T1..T3` (`mode: "mock"` always surfaced on mock outputs & `WorkflowExecution.mockNotices`; `"unconfigured"` fails closed; `"live"` connectors excluded in M1-10) |

### Supporting Platform Requirements Exercised End-to-End
- `MOD-002`: Upgrading repo extension manifests (`modules/{document-intelligence,it-helpdesk,knowledge-assistant}/module.json`) and passing `ExtensionLifecycleService` + `TenantEntitlementManager` readiness (`apps/api/src/extension-manifests.test.ts`).
- `AGT-001`, `AGT-002`: Upgrading `agents/{document-agent,intent-classifier,knowledge-agent}/agent.json` + adding `agents/it-support-agent/agent.json` passing M1-05 `validateAgentManifestStructure` (`apps/api/src/agent-manifests.test.ts`), enforcing `it-support-agent` zero direct ticket/export tool invocation.
- `WF-001`, `WF-002`, `WF-003`: Upgrading `workflows/{it-ticket-resolution,invoice-processing,purchase-approval}/workflow.json` to full SemVer M1-07 `WorkflowDefinitionSpec` definitions (`WorkflowValidationError` clean, atomic CAS, pause/resume/approval/compensation).
- `APR-001`, `APR-002`, `TOL-001`, `TOL-002`, `INT-001`, `INT-002`: `SecureToolExecutionBroker` + `InMemoryApprovalService` + opaque `secretRef` + `InMemoryIntegrationConnectionManager` + `HmacWebhookVerifier` idempotency across `invoice-processing` export, `purchase-approval`, and `it-ticket-resolution`.
- `TEN-003`, `SEC-003`: Cross-tenant `ObjectStoragePort`/repository/knowledge-index isolation and file/prompt injection tests.

---

## 3. Target Repository Layout (Zero Foundation Changes)

All M1-10 code stays strictly outside `packages/`:
```text
modules/
  knowledge-assistant/
    module.json                  # approved manifest + capabilities + permissions
    src/                         # KnowledgeIngestionService, InMemoryKnowledgeIndex (ACL/tenant storage), retrieval service, and MockKnowledgeSourceAdapter (demo ingestion fixture)
  document-intelligence/
    module.json                  # approved manifest cleanly referencing document-agent + invoice-processing
    src/                         # DocumentIntakeService, trusted DocumentMalwareScannerPort boundary, and DeterministicDocumentExtractor (plus M1-05 ModelAdapterPort mock boundary)
  it-helpdesk/
    module.json                  # approved manifest cleanly referencing it-support-agent + it-ticket-resolution
    src/                         # intake normalizer, SLA tracker, bounded helpdesk coordinator
agents/
  intent-classifier/agent.json   # upgraded to full M1-05 schema (allowedToolIds: [])
  knowledge-agent/agent.json     # upgraded to full M1-05 schema
  document-agent/agent.json      # upgraded to full M1-05 schema
  it-support-agent/agent.json    # NEW bounded agent manifest for IT Helpdesk
workflows/
  invoice-processing/workflow.json    # full M1-07 WorkflowDefinitionSpec
  it-ticket-resolution/workflow.json  # full M1-07 WorkflowDefinitionSpec
  purchase-approval/workflow.json     # full M1-07 WorkflowDefinitionSpec (shared capability scenario)
integrations/
  mock-ticketing/                # MockTicketingIntegrationAdapter + UnconfiguredConnectorAdapter (IntegrationAdapter, mode: "mock" / "unconfigured")
  mock-document-exporter/        # MockDocumentExportIntegrationAdapter + UnconfiguredConnectorAdapter (IntegrationAdapter, mode: "mock" / "unconfigured")
apps/api/src/
  m10-composition.ts             # wires M1-10 modules, agents, workflows & mock adapters via RequestGateway + M1-08/M1-09
  extension-manifests.test.ts    # updated for complete valid repo manifests + readiness
  agent-manifests.test.ts        # updated for all 4 valid M1-05 agent manifests
  m10-vertical-scenarios.test.ts # end-to-end Knowledge, Document, Helpdesk & Workflow/Approval scenario + attack tests
```

*(Note: Package TypeScript path/tsconfig references in `apps/api` or scenario workspace files must respect `tests/architecture.test.ts` — `packages/*` NEVER imports from `modules/`, `agents/`, `workflows/`, `integrations/`, or `apps/`.)*

---

## 4. Technical Design & Remaining Architectural Conflicts

### 4.1 Remaining Architectural Conflicts Identified (Section 4 Check)

| Conflict / Interface Constraint | Exact Source Fact | Required M1-10 Resolution Without Altering Accepted Code |
|---|---|---|
| **C-01: M1-07 Fail-Closed `human_task` & `notification` Step Types (`WF-001`)** | `packages/workflow-sdk/src/definition.ts` includes `"human_task"` and `"notification"` in `VALID_WORKFLOW_STEP_TYPES`, **but `ManagedWorkflowEngine` intentionally fails closed** on `"human_task"` and `"notification"` step execution (`WF-001` — no fabricated step completion!). | M1-10 vertical `WorkflowDefinitionSpec` manifests (`invoice-processing`, `it-ticket-resolution`, `purchase-approval`) MUST represent human review, human verification (`DOC-002`), escalation, and approval pauses exclusively using supported M1-07 step types (`"approval"` paired with `WorkflowApprovalVerifierPort`/`InMemoryApprovalService`, `"wait"` paired with `resumeFromWait()`, `"condition"`, `"transform"`, `"agent"`, `"tool"`, `"end"`)—never emitting unimplemented `"human_task"` or `"notification"` steps. Notifications (`BRD-001`) remain deferred to `M1-12`. |
| **C-02: Existing Manifest Negative Tests (`extension-manifests.test.ts` & `agent-manifests.test.ts`)** | Current `apps/api/src/agent-manifests.test.ts:59-74` asserts that `agents/` has only `3` directories and that all `agent.json` files currently **fail** `validateAgentManifestStructure` (`status: "draft"`). | Upgrading `agents/*/agent.json`, adding `agents/it-support-agent/agent.json`, and approving module manifests intentionally resolves those pre-M1-10 baseline assertions; existing test files must update to assert full valid M1-04/M1-05 conformance **plus** dedicated negative tests proving invalid/tampered synthetic manifests still fail closed. |
| **C-03: TypeScript Module Resolution for `modules/`, `agents/`, `workflows/`, `integrations/`** | Root workspace (`pnpm-workspace.yaml`) lists `apps/*` and `packages/*`; `modules/*` and `integrations/*` do not have package manifests in `packages/*`. | Keep `modules/*/src` and `integrations/*/src` compiled/imported cleanly through `apps/api` (`tsconfig.json`) or ESM paths within the monorepo **without** adding packages under `packages/*` (`tests/architecture.test.ts` strictly enforces `packageDirs.length === 8`). |

### 4.2 Detailed Vertical Scenario Specifications

1. **Knowledge Assistant (`KNOW-001` — see C2):**
   - **Ingestion & Seed Boundary:** `KnowledgeIngestionService` validates source metadata (`sourceId`, `tenantId`, `title`, `location`, `version`), normalizes text chunks, preserves source ACL metadata (`allowedPrincipals`, `allowedRoles`, `tenantId`), and writes into tenant-scoped `ManagedTenantRepository` via `InMemoryKnowledgeIndex`. Optional `MockKnowledgeSourceAdapter` serves strictly as a **demonstration ingestion-seed fixture** (not a vector DB, external search engine, or security authority).
   - **Retrieval & Citations:** Retrieval queries `InMemoryKnowledgeIndex` using server-derived `TenantContext` (`tenantId`, `actorId`, verified `roles`) and filters unauthorized chunks **before** agent invocation or citation formatting. Returned citations `{ sourceId, title, version, location, excerpt }` expose zero unauthorized sources.
   - **Safety:** `knowledge-agent` treats retrieved snippets strictly as untrusted data within delimited prompt/schema slots and emits `insufficient_evidence` whenever ACL-filtered snippets are empty (`0` fabricated citations).

2. **Document Intelligence (`DOC-001`, `DOC-002` — see C1, C3, C5):**
   - **Trusted Pre-Parser Intake Gate (`DOC-001`):** `DocumentIntakeService` (local module service) enforces (a) allowlisted extension (`pdf`, `txt`, `json`), (b) MIME matching extension, (c) leading magic-byte signature verification, (d) byte cap (`<= maxUploadBytes`), and (e) trusted scan status `"clean"` returned strictly from an injected server-side `DocumentMalwareScannerPort` boundary (caller-supplied `"clean"` claims are stripped/untrusted; missing, `"pending"`, `"infected"`, `"unknown"`, or error results fail closed). Invalid/untrusted uploads reject **before any parser or extractor call (`extractorCalls === 0`)**.
   - **Deduplication & Storage:** Computes SHA-256 content hash scoped by `(tenantId, contentHash)` in `InMemoryObjectStore` (`ManagedStorageAdapter`).
   - **Deterministic Extraction (`C5`):** Performed locally inside `modules/document-intelligence/src/` by `DeterministicDocumentExtractor` (plus optional bounded `document-agent` structured formatting through M1-05 `ModelAdapterPort` `mode: "mock"` — **not** an external `IntegrationAdapter`). Returns per-field `confidence` (`[0, 1]`) and `sourceSpan` (`startOffset`, `endOffset`, `text`); missing fields are omitted (`null`/absent), never fabricated.
   - **Human Verification vs. Formal Approval & Export (`C1`, `C5`):** Any missing required field or below-threshold confidence routes into M1-07 `"waiting_external"` (`step.type === "wait"`, resumed via `resumeFromWait()`), completely blocking external export (`exportBrokerCalls === 0`). Only the external ERP/AP export side effect runs as an `IntegrationAdapter` (`MockDocumentExportIntegrationAdapter`, `mode: "mock"`) inside a workflow `tool` step gated by `SecureToolExecutionBroker`, formal OD-10 human approval (`"waiting_approval"` + `InMemoryApprovalService` + `WorkflowApprovalVerifierPort`/`resumeAfterApproval()`), and immutable `toolActionDigest` pinning.

3. **IT Helpdesk (`HELP-001`) & IT Support Agent (`C4`):**
   - **`agents/it-support-agent/agent.json`:** Bounded manifest (`capabilities: ["helpdesk.ticket.triage"]`, `requiredPermissions: ["helpdesk.ticket.read"]`, `allowedToolIds: []` or read-only ACL knowledge suggestion lookup only; strict byte/token/latency/concurrency budgets; valid M1-05 `modelProfileRef` + `promptId` + SemVer `promptVersion`). **Never creates, assigns, or mutates tickets directly (`AGT-002`).**
   - **Scenario Flow & Action Classification (`C4`):**
     - Categorization, priority/urgency scoring, and ACL knowledge suggestion run inside bounded read-only triage (`0` ticket side effects).
     - Human triage escalation (low-confidence or manual IT triage needed before ticketing) enters `"waiting_external"` (`step.type === "wait"`, resumed via authenticated/authorized `resumeFromWait()`), which is **not** formal approval.
     - Ordinary ticket creation (`helpdesk.ticket.create`) and ticket assignment (`helpdesk.ticket.assign`) run ONLY as workflow `tool` steps -> `SecureToolExecutionBroker` -> `MockTicketingIntegrationAdapter` (`mode: "mock"`, `ToolDefinition.risk`: `"reversible_write"` by default unless tenant policy rules escalate via `DefaultApprovalPolicyEvaluator` + `ContextualPolicyEvaluator` without bypassing deny rules, with explicit `MOCK-HD-*` IDs and SLA metadata). Privileged/high-impact ITSM actions (`RiskLevel`: `"high_impact"` / `ToolDefinition.risk: "high_impact"`) MUST pause at an explicit `step.type === "approval"` gate (`"waiting_approval"` -> `InMemoryApprovalService.toWorkflowApprovalVerifier()` (`WorkflowApprovalVerifierPort`) + `ManagedWorkflowEngine.resumeAfterApproval()` -> downstream `tool` step -> `SecureToolExecutionBroker` calling `ExecutionClaimApprovalServicePort.claimForExecution()`).
   - **Unconfigured Vendor Connectors (`INT-003`):** `UnconfiguredConnectorAdapter` (`mode: "unconfigured"`) fails closed without fabricating external tickets.

4. **Workflow & Approvals Shared Scenario (`OD-04`, `OD-05`):**
   - `workflows/purchase-approval/workflow.json` + `workflows/invoice-processing/workflow.json` execute cleanly through shared `ManagedWorkflowEngine` + `SecureToolExecutionBroker` + `InMemoryApprovalService`, proving multi-approver / SoD / digest-pinning (`APR-001`), revoked approver/permission blocking (`APR-002`), and compensation hooks cleanly without introducing an installable `"Workflow Automation"` extension (`OD-05`).

---

## 5. Clarifications Resolved Before Implementation (`C1–C5`)

### C1 — Human Verification, Approval, and Workflow Resumption Boundaries
| Mechanism | Contract & Owner | Security Invariants & Existing-Contract Limit |
|---|---|---|
| **Low-Confidence Extraction Human Verification (`DOC-002`) / Triage Wait** | `step.type === "wait"` -> `"waiting_external"` -> `ManagedWorkflowEngine.resumeFromWait(tenantId, executionId, event)` where `event: ResumeWaitEvent` = `{ readonly eventId: string; readonly waitToken?: string; readonly payload?: Readonly<Record<string, unknown>> }` | Blocks export (`0` broker calls). **TypeScript vs. Runtime Contract:** In `ResumeWaitEvent`, `eventId` is required while `waitToken?` and `payload?` are optional TypeScript fields; **at runtime**, `resumeFromWait()` enforces plain-record validation (`inspectPlainRecord`), mandatory canonical `eventId` + SHA-256 idempotency, `"waiting_external"` status, safe cloning of optional `payload` (`clonePlainSafe`), and **exact equality `event.waitToken === current.waitToken`** whenever `current.waitToken` is set (which `ManagedWorkflowEngine` always generates for `step.type === "wait"`). `resumeFromWait()` does **not** run caller RBAC/actor checks or set `approvedActionBinding`; M1-10's API/gateway layer MUST verify M1-02 `TenantContext` + M1-03 permission (e.g., `documents.review` / `helpdesk.ticket.triage`) and record attributable reviewer identity before invoking `resumeFromWait()`, and a wait resumption **never implies approval**. |
| **Formal High-Impact Approval (`OD-10`, `APR-001`, `APR-002`)** | Explicit **`step.type === "approval"`** gate step (`WorkflowStepSpec.requiresApproval?: boolean` declared only alongside `type: "approval"`, **not** used on non-`"approval"` steps as an alternative gate) -> `"waiting_approval"` -> `InMemoryApprovalService.toWorkflowApprovalVerifier()` (`WorkflowApprovalVerifierPort`) + `ManagedWorkflowEngine.resumeAfterApproval(tenantId, executionId, approvalId, approved, approvalProof?)` (returns `WorkflowExecutionRecord`) -> downstream `tool` step -> `SecureToolExecutionBroker` -> `ExecutionClaimApprovalServicePort.claimForExecution()` (`InMemoryApprovalService`) | **Exact Engine Semantics:** `advanceStep()` checks `(step.type === "approval" \|\| step.requiresApproval === true)` on initial entry to enter `"waiting_approval"`, but post-resume binding verification (`assertApprovedActionBindingMatches()`) only executes for `"approval"` and `"tool"` steps (`"end"` exits early; `"human_task"`/`"notification"` fail closed); therefore M1-10 workflows MUST model every formal approval gate as an explicit `step.type === "approval"` step. `WorkflowPendingApprovalMetadata` (`WorkflowExecution.pendingApprovalMetadata`) pins `tenantId`, `executionId`, `workflowId`, `workflowVersion`, `definitionDigest`, `stepId`, optional `toolId`/`resourceId`, `payloadDigest`, `actionDigest`, `requiresHumanApproval`, and `requestedAt`. `resumeAfterApproval` fails closed via `WorkflowApprovalVerifierPort` and sets `approvedActionBinding: WorkflowApprovedActionBinding`. Before tool dispatch, `SecureToolExecutionBroker` pins M1-08 `ToolActionBindingSpec` (`toolVersion`, `resourceType`, `risk`, `sideEffectClass`, `payloadDigest`, `toolActionDigest`) and calls `InMemoryApprovalService.claimForExecution()` inside `CoordinatedAuthorizationAuthority` (`#consistencyLock` + `#revision`) to re-verify digests, SoD, approver active status, live RBAC/policy, tenant membership, and M1-09 fencing. |
| **Agent Non-Approval Invariant (`AGT-002`)** | `BoundedAgentRuntime` + `ManagedWorkflowEngine` + `SecureToolExecutionBroker` | Agents remain stateless workers (`agent_state_mutation_forbidden`) and can never approve their own outputs or mutate workflow state outside engine contracts. |

### C2 — Knowledge-Source Ingestion vs. Retrieval & `MockKnowledgeSourceAdapter` Role
- **Knowledge Ingestion (`KnowledgeIngestionService`):** Validates/normalizes raw documents & source ACL metadata into tenant-keyed storage (`ManagedTenantRepository`).
- **`MockKnowledgeSourceAdapter`:** Strictly a **demonstration ingestion-seed fixture** providing labelled `"mock"` tenant documents/chunks to ingestion for local tests/demos; **not** a vector DB, external search API, `IntegrationAdapter` external call, or ACL decision point.
- **`InMemoryKnowledgeIndex`:** Authoritative process-local tenant- & ACL-scoped index backed by M1-09 `ManagedTenantRepository`. Performs `tenantId` + principal/role intersection **before** returning snippets to any caller or agent.
- **Retrieval & Citations (`knowledge-agent`):** Receives only pre-filtered ACL-authorized chunks marked as untrusted data; produces citations from those chunks only; returns `insufficient_evidence` when empty (`0` unauthorized sources ever reach the agent or citations). Real vector/embedding providers remain deferred to `M1-11`.

### C3 — Trusted Malware-Scan Status Boundary (`DOC-001`)
- Caller-supplied `malwareScanStatus: "clean"` claims in untrusted request/JSON inputs are **never trusted** and are rejected/stripped cleanly.
- Scan verdicts MUST originate from a dedicated server-side **`DocumentMalwareScannerPort`** boundary evaluated during `DocumentIntakeService` intake **strictly before** parsing or extraction (`0` parser/extractor calls on any missing, `"pending"`, `"infected"`, `"unknown"`, or failing scan).
- **Demonstration/Test Boundary Limitation:** No real external antivirus engine or binary scanning service is in scope for M1-10. M1-10 injects only a deterministic **demonstration/test `DocumentMalwareScannerPort` fixture**, and **no real antivirus or malware protection is claimed for M1-10**. Production malware scanning remains **deferred** (`NIOP_MVP1_ENGINEERING_SPEC_AGY.md` §21 records the malware scanning provider as an unresolved pre-production decision without milestone allocation) and requires separate scope allocation and explicit owner authorization before Pilot or Production release; **`M1-14` is not automatically responsible for implementing production antivirus scanning**.

### C4 — IT Helpdesk Escalation & Approval Semantics
- **Triage & Classification (`it-support-agent`):** Categorization, urgency/priority classification, and ACL knowledge suggestion execute without write side effects.
- **Ordinary Ticket Operations (`helpdesk.ticket.create`, `helpdesk.ticket.assign`):** Execute strictly as workflow `tool` steps through `SecureToolExecutionBroker` -> `MockTicketingIntegrationAdapter` (`ToolDefinition.risk`: `"reversible_write"` by default unless coordinated tenant `PolicyRule` entries with `effect: "require_approval"` escalate approval through `DefaultApprovalPolicyEvaluator` + `ContextualPolicyEvaluator` without weakening `deny` rules; never executed directly by an agent).
- **Human Triage Escalation (`step.type === "wait"` / `"waiting_external"`):** Pauses for human triage decision via authenticated server-side `resumeFromWait()` (`ResumeWaitEvent`); does **not** grant approval (`C1`).
- **Privileged / High-Impact ITSM Actions (`ToolDefinition.risk`: `"high_impact"`):** Require an explicit `step.type === "approval"` gate and formal OD-10 human approval (`"waiting_approval"` + `WorkflowApprovalVerifierPort` / `resumeAfterApproval()` + `ExecutionClaimApprovalServicePort.claimForExecution()` via `SecureToolExecutionBroker`). Specific `"high_impact"` vs. `"reversible_write"` classification of individual ITSM operations beyond ordinary read and reversible ticket create/assign is marked as a **design-time per-tool classification table (`ToolDefinition`) requiring owner confirmation**, rather than assuming all escalations or ticket creations are uniformly `"high_impact"`.

### C5 — Document Validation, Deterministic Extraction & Mock Export Naming Reconciliation
- **Intake Validation & Content Parsing:** `DocumentIntakeService` (local module service in `modules/document-intelligence/src/`) validates extension, MIME, magic bytes, byte cap, and trusted `DocumentMalwareScannerPort` verdict before parsing text/JSON.
- **Deterministic Field Extraction:** `DeterministicDocumentExtractor` (local module service inside `modules/document-intelligence/src/`, plus bounded `document-agent` schema structuring via existing M1-05 `ModelAdapterPort` `"mock"`) — **not** a separate `IntegrationAdapter` under `integrations/` (the earlier preflight draft name `MockDocumentExtractorAdapter` is retired cleanly).
- **External Export Side Effect:** `MockDocumentExportIntegrationAdapter` (`integrations/mock-document-exporter/`, implementing `IntegrationAdapter`, `mode: "mock"`) represents the mock external ERP/AP export side effect and **must** execute solely via `SecureToolExecutionBroker`.

---

## 6. Proposed Sub-Phases & Exit Criteria (`Not Authorized`)

| Sub-Phase | Objective & Scope | Exit Criteria |
|---|---|---|
| **M1-10.1** | Manifest, workflow schema & readiness completion (`modules/`, `agents/`, `workflows/`, `extension-manifests.test.ts`, `agent-manifests.test.ts`) | All 3 extensions & 4 agents pass `ExtensionCatalogRegistry` / `AgentCatalogRegistry` validation (`0` errors); all 3 workflows pass `validateWorkflowDefinition` using supported M1-07 step types (`C-01`); negative malformed/unready tests remain green. |
| **M1-10.2** | Mock & unconfigured integration adapters (`integrations/mock-ticketing`, `integrations/mock-document-exporter`) wired through `InMemoryIntegrationRegistry`, `InMemoryIntegrationConnectionManager`, `InMemorySecretProvider`, and `InMemoryToolRegistry` | `INT-003` (`mode: "mock"` / `"unconfigured"`) verified; revoked connection/secret & secret-in-payload tests block with `0` adapter executions. |
| **M1-10.3** | Knowledge Assistant & Document Intelligence modules (`KnowledgeIngestionService`, `InMemoryKnowledgeIndex`, `MockKnowledgeSourceAdapter` fixture, `DocumentIntakeService`, `DocumentMalwareScannerPort`, `DeterministicDocumentExtractor`) | `KNOW-T1..T5` and `DOC-T1..T8` pass deterministically with cross-tenant isolation, `0` parser calls on invalid/untrusted files, `0` export calls on low-confidence docs, attributable review before `resumeFromWait`, and citation/injection verification. |
| **M1-10.4** | IT Helpdesk (`HELP-001`, `it-support-agent`) + Workflow/Approvals E2E & `apps/api` wiring (`RequestGateway` -> `ManagedWorkflowEngine` -> `SecureToolExecutionBroker` -> `M1-09` storage) | `HELP-T1..T6` + shared `purchase-approval`/`invoice-processing` E2E + revocation/idempotency tests pass; `pnpm build`, `pnpm typecheck`, `pnpm test`, `pnpm test:architecture`, `git diff --check` exit `0`. |

---

## 7. Verification & Acceptance Strategy

Required post-implementation verification gates (minimum):
1. **Unit & Contract:** Schema/manifest validation, workflow state validation, mock mode labeling (`INT-003`), untrusted caller scan/approval claim rejection.
2. **Tenant Isolation & Access Matrix:** Cross-tenant document/knowledge/ticket isolation; separate entitlement (`ENT-001`) vs. RBAC permission vs. connection active vs. human verification vs. formal human approval (`0` downstream calls on any denial).
3. **Adversarial Security:** Magic-byte spoofing, caller-spoofed `malwareScanStatus: "clean"`, oversize files, retrieved-chunk/ticket prompt injection, forged agent `bypassBroker` / `approved` claims, wait-resumption attempt bypassing `"waiting_approval"`, modified approval payload digest, replay/duplicate requests.
4. **Live Revocation & Fencing:** Mid-workflow membership/permission/connection revocation cleanly blocks tool/worker execution (`M1-08` + `M1-09` fencing preserved).
5. **Global Workspace Gates:** `pnpm build`, `pnpm typecheck`, `pnpm test`, `pnpm test:architecture` (`8` packages unchanged, zero DB/queue deps), `git diff --check`.
6. **Release Classification:** `M1-10` report must explicitly classify the delivered integration as **`MVP-1 Demonstration`** (`ADR-008 Option A` ephemeral in-memory state, mock adapters, demonstration scanner fixture with zero real AV protection claimed, local simulator/dev auth) — explicitly noting **Pilot** and **Production** remain blocked until durable storage/queues & production hardening (`M1-14`), separately scoped & owner-authorized production malware scanning (`NIOP_MVP1_ENGINEERING_SPEC_AGY.md` §21; not automatically assigned to `M1-14`), live vendor connectors (`OD-06`), real AI providers (`M1-11`), notifications/audit (`M1-12`), and web UIs (`M1-13`).

---

## 8. Next Action Required

M1-10 implementation has **not** started. Execution awaits explicit owner authorization of **M1-10** against this finalized and clarified specification (`M1-10.1`–`M1-10.4`).
