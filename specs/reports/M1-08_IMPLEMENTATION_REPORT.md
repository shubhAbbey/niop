# NIOP MVP-1 — M1-08 Implementation Report (Tool Broker, Integrations and Approval Engine)

- **Date:** 2026-12-16 (Acceptance Reconciled 2026-12-17 under Owner Decision D1)
- **Milestone:** M1-08 — Tool Broker, Integrations and Approval Engine (Canonical Phase 6)
- **Repository:** `shubhAbbey/niop` (`C:\Users\Shubham\OneDrive\Desktop\NIOP\niop-mvp1`)
- **Branch:** `test_dev`
- **Base Committed `HEAD`:** `42ef9472255b3ef9117600c3338be6beef784b66` (reconciled without code changes at `41dde25d1632705ab53e6024cb99fc52cd0c7abe`)
- **Upstream Dependencies:** M1-00–M1-06 and M1-07 (accepted 2026-12-16) preserved byte-for-byte without modification.
- **Status:** **ACCEPTED (Following Corrective Cycle 6 — Reconciled 2026-12-17 per Owner Decision D1; historical M1-08 code/tests preserved untouched)**

---

## 1. Architecture & Contract Decisions

- **No New Packages or Forbidden Dependencies ([architecture.test.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/tests/architecture.test.ts)):** Implemented inside `@niop/integration-sdk` with runtime dependencies strictly on `@niop/core-contracts`, `@niop/storage-ports`, and `@niop/authorization` (plus dev/test integration dependencies on `@niop/workflow-sdk` and `@niop/module-sdk`), keeping the 8-package foundation boundary and dependency DAG strictly acyclic.
- **ADR-008 Option A Compliance ([ADR-008-storage-abstraction.md](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/docs/adr/ADR-008-storage-abstraction.md)):** All concrete stores (`InMemoryToolRegistry`, `InMemoryApprovalService`, `InMemorySecretProvider`, `InMemoryIntegrationConnectionManager`, `InMemoryIdempotencyStore`) remain explicitly process-local and ephemeral (`durability: "ephemeral"`). Zero database or message-queue dependencies introduced.
- **Frozen M1-07 Integration Without Weakening Caller Security:** `createWorkflowToolBrokerBridge()` binds `ManagedWorkflowEngine` calls to `WorkflowStatePort` active execution records (`status === "running"`, active `"started"` step claim) and server-tracked initiating actor identity inside a private `WeakMap`, ensuring plain unsealed `TenantContext` objects always fail closed at `SecureToolExecutionBroker`.

---

## 2. Changed & Added M1-08 Files

### Production Implementation & Package Configuration
1. [packages/integration-sdk/package.json](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/integration-sdk/package.json) — added workspace dependencies (`@niop/core-contracts`, `@niop/storage-ports`, `@niop/authorization`) and dev/test deps (`@niop/workflow-sdk`, `@niop/module-sdk`).
2. [pnpm-lock.yaml](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/pnpm-lock.yaml) — updated lockfile for offline workspace linking.
3. [packages/integration-sdk/src/tool-registry.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/integration-sdk/src/tool-registry.ts) — SemVer-versioned `InMemoryToolRegistry` (`ToolRegistryPort`), `InMemoryToolSchemaRegistry`, lifecycle state machine, OD-10 mandatory human-approval invariant for `high_impact`/`irreversible` tools, strict schema/byte/cycle/accessor/Proxy/secret validation.
4. [packages/integration-sdk/src/approvals.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/integration-sdk/src/approvals.ts) — `CoordinatedAuthorizationAuthority` (`#private` RBAC, approver-status, `CoordinatedPolicyRule`, and `ExceptionalSelfApprovalPolicy` state, `createBootstrap()`/`fromBootstrapSeed()`, frozen WeakMap-verified read-only views including `getPolicyEvaluator()`, coordinated runtime policy/RBAC/status mutators, joint `approval.decide` + bound tool-permission/resource reauthorization inside `#evaluateAuthorityInsideLock()`, `executeAuthorizedDispatchHandoff` synchronous linearization for no-approval dispatch, Option A `#consistencyLock` + Option B `#revision` fencing + single-use tokens), `buildToolExecutionAuthorizationContext` / `validateToolExecutionAuthorizationContext`, `ExecutionClaimApprovalServicePort` (`claimConsistencyCapabilities`, `claimAttestation` binding `toolActionDigest` & `toolAuthDigest`), mandatory `ApproverActiveStatusResult.tenantId` & `validateApproverActiveStatusLookup`, `DefaultApprovalPolicyEvaluator` separating `allowed: false` denials from `requiresApproval`, `InMemoryApprovalService`, and M1-07 `toWorkflowApprovalVerifier()`.
5. [packages/integration-sdk/src/connections.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/integration-sdk/src/connections.ts) — `InMemoryIntegrationRegistry`, `InMemorySecretProvider`, `InMemoryIntegrationConnectionManager`, constant-time `HmacWebhookVerifier` with replay window & `IdempotencyStore` deduplication, and explicit `MockIntegrationAdapter`.
6. [packages/integration-sdk/src/broker.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/integration-sdk/src/broker.ts) — `SecureToolExecutionBroker` (`ToolExecutionBrokerPort`), WeakMap-sealed `ToolExecutionAuthorizationContext` validation across `claimForExecution` & `executeAuthorizedDispatchHandoff`, explicit Step 8 denial vs. escalation handling, `createTrustedBrokerCallerBoundary`, `createWeakMapCallerContextVerifier`, `createCompositeCallerContextVerifier`, and `createWorkflowToolBrokerBridge`.
7. [packages/integration-sdk/src/index.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/integration-sdk/src/index.ts) — root exports for M1-08 modules.
8. [packages/integration-sdk/README.md](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/integration-sdk/README.md) — updated M1-08 package & ephemeral boundary documentation.

### Tests & Documentation
9. [packages/integration-sdk/src/tool-registry-and-connections.test.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/integration-sdk/src/tool-registry-and-connections.test.ts) (3 tests)
10. [packages/integration-sdk/src/tool-broker-and-approvals.test.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/integration-sdk/src/tool-broker-and-approvals.test.ts) (6 tests)
11. [packages/integration-sdk/src/cycle1-security-regressions.test.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/integration-sdk/src/cycle1-security-regressions.test.ts) (4 tests — Findings 1–4 regressions)
12. [packages/integration-sdk/src/cycle2-security-regressions.test.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/integration-sdk/src/cycle2-security-regressions.test.ts) (6 tests — Corrective Cycle 2 Tests A–J)
13. [packages/integration-sdk/src/cycle3-security-regressions.test.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/integration-sdk/src/cycle3-security-regressions.test.ts) (8 tests — Corrective Cycle 3 Tests A–D, F–L)
14. [packages/integration-sdk/src/cycle4-security-regressions.test.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/integration-sdk/src/cycle4-security-regressions.test.ts) (9 tests — Corrective Cycle 4 Tests A–P)
15. [packages/integration-sdk/src/cycle5-security-regressions.test.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/integration-sdk/src/cycle5-security-regressions.test.ts) (9 tests — Corrective Cycle 5 Tests A–I)
16. [packages/integration-sdk/src/cycle6-security-regressions.test.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/integration-sdk/src/cycle6-security-regressions.test.ts) (8 tests — Corrective Cycle 6 Tests A–H)
17. [docs/adr/ADR-008A-coordinated-policy-consistency.md](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/docs/adr/ADR-008A-coordinated-policy-consistency.md) (narrowly scoped policy consistency decision record)
18. [docs/adr/ADR-008B-final-tool-dispatch-linearization.md](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/docs/adr/ADR-008B-final-tool-dispatch-linearization.md) (narrowly scoped final tool authorization & dispatch linearization decision record)
19. [specs/reports/M1-08_SCOPE_AND_DEPENDENCY_REPORT.md](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/specs/reports/M1-08_SCOPE_AND_DEPENDENCY_REPORT.md)
20. [specs/NIOP_MVP1_REQUIREMENT_TRACEABILITY.md](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/specs/NIOP_MVP1_REQUIREMENT_TRACEABILITY.md)
21. [specs/reports/M1-08_IMPLEMENTATION_REPORT.md](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/specs/reports/M1-08_IMPLEMENTATION_REPORT.md)
22. [specs/reports/M1-08_CORRECTIVE_CYCLE_1_REPORT.md](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/specs/reports/M1-08_CORRECTIVE_CYCLE_1_REPORT.md)
23. [specs/reports/M1-08_CORRECTIVE_CYCLE_2_REPORT.md](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/specs/reports/M1-08_CORRECTIVE_CYCLE_2_REPORT.md)
24. [specs/reports/M1-08_CORRECTIVE_CYCLE_3_REPORT.md](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/specs/reports/M1-08_CORRECTIVE_CYCLE_3_REPORT.md)
25. [specs/reports/M1-08_CORRECTIVE_CYCLE_4_REPORT.md](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/specs/reports/M1-08_CORRECTIVE_CYCLE_4_REPORT.md)
26. [specs/reports/M1-08_CORRECTIVE_CYCLE_5_REPORT.md](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/specs/reports/M1-08_CORRECTIVE_CYCLE_5_REPORT.md)
27. [specs/reports/M1-08_CORRECTIVE_CYCLE_6_REPORT.md](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/specs/reports/M1-08_CORRECTIVE_CYCLE_6_REPORT.md)

---

## 3. Security, Negative-Path & Tenant-Isolation Verification Summary

- **Zero Adapter Invocations on Every Denied Path (`executeSpy` / `adapter.execute` === `0`):**
  - Forged plain `TenantContext`, spread-cloned contexts, revoked Proxies, accessor traps, `authorized: true` / `isApproved: true` / `verifiedWorkflowBinding` injection.
  - Missing entitlement (`capability_not_enabled`), revoked RBAC permission after planning/approval (`permission_denied`), cross-tenant actor (`tenant_acme` vs `tenant_other`), cross-tenant resource (`cross_tenant_resource_denied`), suspended/draft/deprecated tool (`tool_not_enabled`).
  - Missing approval on `high_impact` (`approval_required`), pending approval, rejected approval (`approval_rejected`), revoked approval (`approval_revoked`), expired approval or exceeded `maxApprovalAgeSeconds` (`approval_expired`), deactivated approver (`approver_inactive_or_revoked`), payload/tool/resource tampering (`approval_action_digest_mismatch`).
  - Separation of duties: requester self-approval blocked (`self_approval_forbidden`), caller `allowSelfApproval` / `approverId` overrides rejected (`caller_decision_override_forbidden`), unassigned approver rejected (`approver_not_assigned`).
  - Concurrent duplicate key serialization -> single adapter invocation (`1`), mutated payload rejected (`idempotency_conflict`), pre-execution audit sink write failure blocks side-effect dispatch (`audit_write_failed`), rate/concurrency limits reject excess traffic (`rate_limited`).
  - Revoked secrets, disconnected connections, invalid HMAC signatures, skewed webhook timestamps, and replayed webhook events all rejected fail-closed.
  - Error messages and audit events redact raw secrets (`[REDACTED]` / opaque `secretRef`).

---

## 4. Mock / Live Integration Inventory

- **Live Vendor Connectors Included:** **None** (per OD-06 & M1-08 scope: Teams, Graph/Outlook, Slack, Google, Jira, etc. remain deferred and unconfigured without external credentials/consent).
- **Explicit Mock Adapters (`mode: "mock"`):** `MockIntegrationAdapter` cleanly surfaces `mode: "mock"` in `ToolExecutionResult` and M1-07 `WorkflowExecution.mockNotices`, never fabricating `"live"` execution results.

---

## 5. Verification Results

| Command | Exit Code | Observed Result |
|---|---:|---|
| `pnpm --dir niop-mvp1 build` | `0` | Built all 9 TypeScript workspace projects cleanly |
| `pnpm --dir niop-mvp1 typecheck` | `0` | Strict `tsc --noEmit` passed across all 9 projects |
| `pnpm --dir niop-mvp1 test` | `0` | **26 test files (25 workspace + `tests/architecture.test.ts`), 208 tests passed, 0 failed, 0 skipped** |
| `pnpm --dir niop-mvp1 --filter @niop/integration-sdk test` | `0` | **9 test files (`index.test.ts`: 3, `tool-registry-and-connections.test.ts`: 3, `tool-broker-and-approvals.test.ts`: 6, `cycle1-security-regressions.test.ts`: 4, `cycle2-security-regressions.test.ts`: 6, `cycle3-security-regressions.test.ts`: 8, `cycle4-security-regressions.test.ts`: 9, `cycle5-security-regressions.test.ts`: 9, `cycle6-security-regressions.test.ts`: 8), 56 passed, 0 failed, 0 skipped** |
| `pnpm --dir niop-mvp1 --filter @niop/workflow-sdk test` | `0` | **2 test files, 33 passed, 0 failed, 0 skipped** |
| `pnpm --dir niop-mvp1 test:architecture` | `0` | **1 test file (`tests/architecture.test.ts`), 3 passed, 0 failed, 0 skipped** |
| `git -C niop-mvp1 diff --check` | `0` | Clean (0 whitespace errors or conflict markers) |

---

## 6. Remaining Limitations, Risks & Deferred Capabilities

- **Ephemeral In-Memory Persistence (ADR-008 Option A):** Tool definitions, approvals, connections, secret refs, rate windows, and idempotency records are process-local (`durability: "ephemeral"`). Durable relational persistence and distributed locks/queues remain deferred to M1-09+.
- **No Production External Connectors:** Only mock adapters and generic contracts (`WebhookVerifierPort`, `SecretProviderPort`, `IntegrationAdapter`) are provided; production SaaS/ERP integrations require explicit credentials, consent, and M1-10+ scope authorization.
- **No HTTP Endpoints / Approval Inbox UI in M1-08:** API routes and Employee Portal / Approval Inbox UIs remain scheduled for M1-10–M1-13.

**Acceptance Status:** **ACCEPTED following Corrective Cycle 6 (`M1-08_CORRECTIVE_CYCLE_6_REPORT.md` / `M1-08-CORRECTIVE-CYCLE-6-REVIEW.zip`, SHA-256 `8C552ABC422A4FA8624CF4C89B4DEB61F22E2FEE87774DD87F27ADBCB7F1C175`) — reconciled `2026-12-17` per Owner Decision D1 without reopening M1-08 implementation.**
