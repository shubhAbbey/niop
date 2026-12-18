# NIOP MVP-1 — M1-10 Corrective Cycle 2 Implementation Report
## Closing Direct Adapter Exposure (`B1`) & Routing All Compensations Through Tool Broker (`G5`)

- **Status:** **`M1-10 CORRECTIVE CYCLE 2 — IMPLEMENTED, PENDING INDEPENDENT REVIEW AND EXPLICIT OWNER ACCEPTANCE.`**
- **Milestone:** `M1-10 — Initial Business Extensions and Their Workflows` (Corrective Cycle 2)
- **Repository Root:** `C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1`
- **Branch:** `test_dev`
- **Committed Base `HEAD`:** `00a40a01e18972ef70e276bbd967d908d889e1de` (unmodified; zero Git-mutating commands executed)
- **Release Classification:** **`MVP-1 Demonstration`** (`OD-11`, `ADR-008 Option A` process-local ephemeral memory, mock/unconfigured connectors, deterministic extraction)
- **Preserved Prior Review Artifacts:** [M1-10-IMPLEMENTATION-REVIEW.zip](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/artifacts/reviews/M1-10-IMPLEMENTATION-REVIEW.zip), [M1-10-CORRECTIVE-CYCLE-1-REVIEW.zip](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/artifacts/reviews/M1-10-CORRECTIVE-CYCLE-1-REVIEW.zip), all prior M1-07/M1-08/M1-09 archives, [M1-06-cycle2.patch](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/M1-06-cycle2.patch), and all protected paths (`packages/*`, `docs/adr/*`, `apps/api/src/main.ts`, `apps/api/src/storage-composition.ts`).

---

## 1. Before / After Architecture Maps (`B1` & `G5`)

### 1.1 Application Composition Exposure Map (`apps/api/src/m10-composition.ts`)

| Composition Property | Cycle 1 (Before) | Cycle 2 (After) | Security Property Achieved |
|---|---|---|---|
| `exportAdapter` | Exposed raw `MockDocumentExportIntegrationAdapter` instance (`m10.exportAdapter.execute(...)` callable directly) | **Removed**; replaced with frozen read-only `exportReadView` (`listExportsForTenant`, `getExportForTenant` ONLY at `L1997`) | Eliminates direct application-level export & export-revert bypasses |
| `ticketingAdapter` | Exposed raw `MockTicketingIntegrationAdapter` instance (`m10.ticketingAdapter.execute(...)`) | **Removed**; replaced with frozen read-only `ticketingReadView` (`getTicketForTenant`, `listTicketsForTenant` ONLY at `L2002`) | Eliminates direct ticket mutation/closure bypass outside broker |
| `purchaseAdapter` | Exposed raw `MockPurchaseIntegrationAdapter` instance (`m10.purchaseAdapter.execute(...)`) | **Removed**; replaced with frozen read-only `purchaseReadView` (`listOrdersForTenant`, `getOrderForTenant` ONLY at `L2007`) | Eliminates direct ERP submission/cancellation bypass outside broker |
| Internal Adapter Instances | Registered in `integrations` and also returned publicly | Wrapped inside private `wrapObservedAdapter` (`L867`) & registered strictly in private `integrations` (`InMemoryIntegrationRegistry`, `L903–L905`) | Reachable **solely** through `SecureToolExecutionBroker` |
| Observability | Tests used `vi.spyOn(m10.*Adapter, "execute")` | Read-only integer counter snapshot `getAdapterDispatchStats()` (`L2012`) + `auditSink` | Enables strict `0`-dispatch assertions without exposing adapter methods |

### 1.2 Before / After Document Export Dispatch Flow (`B1`)

- **Cycle 1 (Before):**
  - Authorized path: `Caller / Workflow -> SecureToolExecutionBroker -> IntegrationRegistry -> MockDocumentExportIntegrationAdapter.execute()`
  - Bypass path: `Caller -> m10.exportAdapter.execute("document.export", ...)` (skipped M1-08 broker approval, SoD, policy, RBAC, and audit).
- **Cycle 2 (After):**
  - `Caller / Workflow -> SecureToolExecutionBroker (caller provenance -> tool registry -> tenant/resource check -> module entitlement -> live RBAC reauth -> payload schema & claim rejection -> approval policy -> atomic approval claimForExecution -> connection/secret/health -> idempotency) -> IntegrationRegistry -> MockDocumentExportIntegrationAdapter.execute() (AuthoritativeDocumentExportValidator -> DocumentLifecycleService)` -> `DocumentLifecycleService.markExported()`.
  - Direct `m10.exportAdapter` no longer exists on the returned composition.

### 1.3 Before / After Compensation Dispatch Flow (`G5`)

- **Cycle 1 (Before):**
  - `compensationCoordinator -> manual authService.authorize() -> direct exportAdapter.execute() / ticketingAdapter.execute() / purchaseAdapter.execute()` (compensation tools not in `toolDefs` / bypassed broker approvals, policy, connection/secret checks, and broker audit/idempotency).
- **Cycle 2 (After):**
  - `workflowEngine` cancellation (`compensationPlan`) or failure (`stepExecutions` reverse completion order) -> `compensationCoordinator.executeCompensationPlan()` / `executeCompensationRef()` -> checks authenticated `IdentityAuthenticationResult`, workflow execution existence (`workflowState.get`), execution-target ownership (`assertExecutionTargetBinding`), and document-export cross-reference -> **`broker.execute(ExtendedToolExecutionRequest)`** against registered broker tools:
    1. `document.export.revert` (`risk: "high_impact"`, `requiresApproval: true`, `permission: "documents.export.revert"`, `requiredCapability: "document.export.revert"`, `adapterRef: "mock-document-exporter"`)
    2. `helpdesk.ticket.close` (`risk: "reversible_write"`, `requiresApproval: false` unless policy requires, `permission: "helpdesk.ticket.close"`, `requiredCapability: "helpdesk.ticket.close"`, `adapterRef: "mock-ticketing"`)
    3. `purchase.request.cancel` (`risk: "high_impact"`, `requiresApproval: true`, `permission: "purchase.request.cancel"`, `requiredCapability: "purchase.request.cancel"`, `adapterRef: "mock-erp"`)
  - `docLifecycle.revertExport()` executes **strictly after** `brokerRes.status === "succeeded"`.

---

## 2. Cycle 2 Closure Matrix (`B1` & `G5`)

| Blocker | Source Evidence | Verification Tests (`apps/api/src/m10-vertical-scenarios.test.ts` & `workflow-manifests.test.ts`) | Outcome |
|---|---|---|---|
| **B1** | [m10-composition.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/apps/api/src/m10-composition.ts#L867-L905), [`L1997–L2012`](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/apps/api/src/m10-composition.ts#L1997-L2012); [mock-document-exporter/src/index.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/integrations/mock-document-exporter/src/index.ts#L125-L140) | `Scenario 2 (B1)` & `Cycle 2 — Scenario 5 (B1)`: verifies absence of raw `exportAdapter`/`ticketingAdapter`/`purchaseAdapter` on composition, zero `.execute` methods on any read view/returned side-effect object, blocks unapproved/`isApproved` forgery/forged approval ID/expired/wrong-tool/wrong-document/digest-mismatch/cross-tenant/policy-denied/revoked-permission exports (`0` adapter calls), enforces single-use approval claim replay protection (`1` dispatch total), records audit events, and completes end-to-end verified brokered export (`MOCK-EXP-0001`). | **Passed** |
| **G5** | [m10-composition.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/apps/api/src/m10-composition.ts#L175-L178), [`L935–L1021`](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/apps/api/src/m10-composition.ts#L935-L1021), [`L1409–L1720`](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/apps/api/src/m10-composition.ts#L1409-L1720); [mock-document-exporter/src/index.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/integrations/mock-document-exporter/src/index.ts#L125-L140) | `workflow-manifests.test.ts` (`unresolved_compensation_hook` fails closed), `Scenario 4 (G5 + SoD/Revocation)`, & `Cycle 2 — Scenario 6 (G5)`: verifies all 3 tools registered in `m10.tools`, static source guard confirming zero `adapter.execute(` calls in `compensationHandlers`/`compensationCoordinator`, real workflow downstream failure -> `executeCompensationPlan` (`close_mock_ticket` with concurrent same-key idempotency `1` adapter dispatch), real workflow cancellation -> `revert_invoice_export` & `cancel_purchase_request` via `broker.execute` with M1-08 approvals, cross-execution target mismatch rejection, cross-tenant rejection, unauthorized actor & capability-substitution rejection, policy deny & live permission revocation, nonexistent target failure (`MOCK-HD-9999`), and broker audit attribution (`actorId`, `tenantId`, `executionId`, `resourceId`). | **Passed** |

---

## 3. Preservation of Cycle 1 Corrections (`B2`–`B4`, `G1`–`G4`, `G6`) & Changed File Inventory

All Cycle 1 fixes and tests remain completely preserved and unmodified in behavior:
- **B2:** Trusted live RBAC role resolver (`AuthoritativeRoleResolverPort`) with zero caller-supplied role trust (`Scenario 1`, `m10-knowledge-and-documents.test.ts`).
- **B3:** Bounded `knowledge-agent` wired into `workflows/knowledge-query/workflow.json` & `RequestGateway` (`Scenario 1`, `workflow-manifests.test.ts`).
- **B4:** Complete prompt-injection neutralization (`sanitizeUntrustedSnippetText` & `wrapUntrustedKnowledgeContent`) (`m10-knowledge-and-documents.test.ts`, `Scenario 1`, `Scenario 3`).
- **G1–G3:** Helpdesk `human_triage_wait` flow, ACL-filtered bounded `it-support-agent` suggestions, and guarded `workflowApp.resumeHumanWait` application boundary (`Scenario 2`, `Scenario 3`).
- **G4:** Concurrent `BaseMockIntegrationAdapter` idempotency with `inFlightByKey` coalescing and failure cleanup (`m10-integrations.test.ts`).

**Cycle 2 Modified / Added Files (Delta on top of Cycle 1 Working Tree):**
- Modified:
  - [apps/api/src/m10-composition.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/apps/api/src/m10-composition.ts)
  - [apps/api/src/m10-vertical-scenarios.test.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/apps/api/src/m10-vertical-scenarios.test.ts)
  - [integrations/mock-document-exporter/src/index.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/integrations/mock-document-exporter/src/index.ts)
  - [specs/NIOP_MVP1_REQUIREMENT_TRACEABILITY.md](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/specs/NIOP_MVP1_REQUIREMENT_TRACEABILITY.md)
- Added:
  - [specs/reports/M1-10-CORRECTIVE-CYCLE-2-IMPLEMENTATION-REPORT.md](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/specs/reports/M1-10-CORRECTIVE-CYCLE-2-IMPLEMENTATION-REPORT.md) (this report)
  - [M1-10-CORRECTIVE-CYCLE-2-REVIEW.zip](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/artifacts/reviews/M1-10-CORRECTIVE-CYCLE-2-REVIEW.zip) (new Cycle 2 review archive; prior archives preserved)
- Deleted: None (`0`).

---

## 4. Verification Summary & Remaining Limitations

Full post-edit raw build/test output is archived inside `M1-10-CORRECTIVE-CYCLE-2-VERIFICATION-LOGS.txt` in `artifacts/reviews/M1-10-CORRECTIVE-CYCLE-2-REVIEW.zip`:

| Exact Command | Exit Code | Observed Result |
|---|---|---|
| `pnpm build` | `0` | `9/9` workspace projects built (`core-contracts`, `authorization`, `module-sdk`, `platform-orchestrator`, `agent-sdk`, `storage-ports`, `workflow-sdk`, `integration-sdk`, `apps/api`) |
| `pnpm typecheck` | `0` | `9/9` workspace projects typechecked cleanly (`tsc --noEmit -p tsconfig.json`) |
| `pnpm test` | `0` | **288/288 passed**, `0` failed, `0` skipped (`core-contracts`: 4; `authorization`: 34; `module-sdk`: 12; `platform-orchestrator`: 23; `agent-sdk`: 16; `storage-ports`: 55; `workflow-sdk`: 33; `integration-sdk`: 56; `apps/api`: 52 across 11 files; `tests/architecture.test.ts`: 3) |
| `pnpm test:architecture` | `0` | `3/3` passed (`8` foundation packages & dependency constraints verified) |
| `git diff --check` | `0` | Clean (`0` formatting/conflict errors; Windows LF-to-CRLF autocrlf advisory warnings only) |

**Remaining Limitations (`MVP-1 Demonstration`):** Process-local ephemeral memory (`ADR-008 Option A`, `M1-14`), mock/unconfigured connectors (`D2`, `OD-06`), deterministic local AI / mock model adapter (`D3`, `M1-11`), and deterministic demonstration malware scanner fixture without real AV protection (`C3`).

**M1-10 CORRECTIVE CYCLE 2 — IMPLEMENTED, PENDING INDEPENDENT REVIEW AND EXPLICIT OWNER ACCEPTANCE.**
