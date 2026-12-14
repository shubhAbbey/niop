# M1-06 Implementation & Security Remediation Report — Request Gateway and Platform Orchestration

- **Date:** 2026-12-14
- **Project:** NAVOSYS Intelligent Operations Platform (NIOP)
- **Repository:** `shubhAbbey/niop` (`C:\Users\Shubham\OneDrive\Desktop\NIOP\niop-mvp1`)
- **Branch:** `test_dev`
- **Parent Accepted Baseline Commit:** `90ee0190723d966ff89911a6d457c79c6bb527bc`
- **Current Starting & Local `HEAD` Commit:** `66b9d392ec9a696a66341d43ea80d80cb4af8c13` (matches `origin/test_dev`)
- **Milestone:** M1-06 — Request Gateway and Platform Orchestration (Canonical Phase 5)
- **Accepted Dependencies:** M1-00, M1-01, M1-02, M1-03, M1-04, and M1-05 (M1-05 owner-accepted 2026-12-10; recorded without code changes in [M1-05_IMPLEMENTATION_REPORT.md](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/specs/reports/M1-05_IMPLEMENTATION_REPORT.md) and [NIOP_MVP1_REQUIREMENT_TRACEABILITY.md](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/specs/NIOP_MVP1_REQUIREMENT_TRACEABILITY.md))
- **Status:** **Final Security Correction Cycle Complete & Locally Verified — Pending Independent Review and Explicit Owner Acceptance (Not Self-Accepted)**

---

## 1. Repository State, Scope Control & Git Confirmations
- **Git State:** `test_dev` at `HEAD = 66b9d392ec9a696a66341d43ea80d80cb4af8c13` (parent accepted M1-05 baseline `90ee0190723d966ff89911a6d457c79c6bb527bc`). All Final Security Correction Cycle changes remain local and uncommitted on `test_dev`.
- **No Unauthorized Git Operations:** Zero `commit`, `amend`, `push`, `pull`, `fetch`, `merge`, `rebase`, `reset`, `clean`, `stash`, or branch operations were executed.
- **No Predecessor Source Modifications & No Out-of-Scope Work:** Accepted M1-01–M1-05 source code remains untouched. No M1-07 workflow engine, M1-08 tool broker or approval persistence, M1-09 durable PostgreSQL/Redis adapters (`ADR-008` Option A preserved), live external connectors (Teams/Slack/Graph/Google), concrete AI providers (M1-11), or UI consoles (M1-13) were implemented.

---

## 2. Preserved Prior Remediation Controls (Cycles 1 & 2)
1. **Non-Executable Approval Gate ([preflight.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/platform-orchestrator/src/preflight.ts), [gateway.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/platform-orchestrator/src/gateway.ts), [main.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/apps/api/src/main.ts)):** Any approval-required capability or policy obligation halts prior to execution with `status: "approval_required"`, `httpStatus: 403`, and `0` execution invocations.
2. **Mandatory Authentication Provenance ([gateway.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/platform-orchestrator/src/gateway.ts), [main.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/apps/api/src/main.ts)):** `GatewayIdentityAuthenticatorPort.verifyProvenance(proof, context)` is mandatory and backed by M1-02 `WeakMap`-sealed `deriveVerifiedTenantContext(authResult)`.
3. **Authoritative Capability Registry & Deep Preflight Immutability ([preflight.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/platform-orchestrator/src/preflight.ts)):** All capabilities resolve from trusted `CapabilityDefinitionRegistryPort` definitions with deep `Object.freeze` snapshots and zero classifier privilege/permission/integration downgrades.
4. **Fail-Closed Entitlement Configuration ([main.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/apps/api/src/main.ts)):** Entitlements never infer from `AuthorizationServicePort` or `grants`, requiring explicit `entitlementService` or `entitledTenants` outside uncustomized dev fixtures.

---

## 3. Final Security Correction Cycle Remediations (5 Findings)

### Finding 1 — Cryptographic Binding Between Signed Body and Normalized Envelope
- **Files:** [channel.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/platform-orchestrator/src/channel.ts), [gateway.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/platform-orchestrator/src/gateway.ts), [index.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/platform-orchestrator/src/index.ts), [main.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/apps/api/src/main.ts)
- **Remediation:**
  - `apps/api/src/main.ts` reads only raw UTF-8 wire bytes via `readRawBodyText(req)` without pre-parsing caller JSON and hands `{ rawBodyText, headers, requestId, correlationId, ... }` to `RequestGateway.processRawEvent()`.
  - `WebChannelAdapter.verifyAndNormalize` executes HMAC verification strictly on the exact `rawBodyText` first, then parses JSON exclusively from the verified `rawBodyText`, compares canonical JSON (`canonicalJsonStringify`) against `body` if both were supplied (failing closed with `signed_body_mismatch` on mismatch), and constructs the sealed `RequestEnvelope` from verified wire bytes.
  - Added `canonicalizeRequestEnvelope` and `createNormalizedEnvelopeSignatureHeaders` binding every canonical `RequestEnvelope` field (`requestId`, `channel`, `externalActorRef`, `installationRef`, `text`, `receivedAt`, `correlationId`, `attachmentRefs`, `locale`, `replyRef`, `clientRequestId`).
  - `RequestGateway.processEnvelope()` sets `isEnvelopeVerification: true` and runs descriptor-safe `inspectPlainOwnRecord` on `channelEvidence` (rejecting non-plain objects, accessors, and revoked Proxies as `invalid_channel_evidence`). `HmacChannelBoundaryVerifier.verify()` refuses `rawBodyText`-only substitution when `isEnvelopeVerification === true` and checks `requestId`/`correlationId` identity binding (`channel_evidence_identity_mismatch`).

### Finding 2 — Tenant-Scoped Module Activation & Integration Readiness
- **File:** [main.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/apps/api/src/main.ts)
- **Remediation:**
  - Added explicit tenant-scoped lifecycle configuration (`moduleLifecycleService` / `activeModulesByTenant?: ReadonlyMap<string, ReadonlySet<string>>` + `tenantResourceResolver`) to `NiopApiOptions`.
  - Separated module catalog presence/approval, tenant-scoped activation, tenant entitlement, integration readiness, and RBAC permission checks: `readiness.isModuleEnabled()` evaluates `moduleLifecycleService.checkReadiness()` when configured, else checks `options.activeModulesByTenant` (both respecting module approval/suspension/capability membership), else restricts the in-memory dev demo fixture strictly to `!isProduction && tenantId === "org_demo" && moduleId === "knowledge-assistant"`. Production tenants, non-demo tenants, and non-demo modules (such as `it-helpdesk`) fail closed (`module_suspended` / `module_disabled`) unless explicitly activated.
  - Removed the hardcoded `integrationId === "knowledge.query"` shortcut in `readiness.isIntegrationReady()`: whenever `integrationReadiness` is absent or throws, required integrations fail closed (`false` -> `dependency_unavailable`).

### Finding 3 — Authoritative Workflow, Agent, Read-Only & Resource Routing
- **Files:** [preflight.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/platform-orchestrator/src/preflight.ts), [gateway.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/platform-orchestrator/src/gateway.ts), [main.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/apps/api/src/main.ts)
- **Remediation:**
  - `TrustedCapabilityDefinition` carries authoritative `workflowId` (required at both `InMemoryCapabilityDefinitionRegistry` registration and `evaluateMultiCapabilityPreflight` runtime, else `"routing_unavailable"` -> `dependency_unavailable`) and optional `agentId`. `createDefaultCapabilityRegistry()` assigns explicit `workflowId`/`agentId` values while classifier output contains zero routing hints (`workflowId`, `agentId`, `readOnly`).
  - `evaluateMultiCapabilityPreflight` produces a deeply frozen `preflight.routing: TrustedRoutingSnapshot` (`workflowId`, `agentId`, `readOnly` derived exclusively from every capability having `riskLevel === "read"`). `RequestGateway.createAuthoritativeIntentSnapshot` and `apps/api/src/main.ts` read routing and API `agent` fields strictly from `preflight.routing` — never from classifier properties.
  - Introduced `TenantResourceResolverPort`: fixed `trustedDef.resourceId` values are validated via `tenantResourceResolver` when supplied, and classifier-proposed `resourceId` hints require `tenantResourceResolver.resolveResource()` confirmation matching `tenantContext.tenantId` (failing closed with `untrusted_resource_reference` / `cross_tenant_resource_denied` otherwise).

### Finding 4 — Replay Cache Capacity Exhaustion Fail-Closed Behavior
- **File:** [channel.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/platform-orchestrator/src/channel.ts)
- **Remediation:**
  - `HmacChannelBoundaryVerifier` constructor validates positive integer bounds for `maxClockSkewMs` (`1..86_400_000`) and `maxReplayEntries` (`1..1_000_000`), throwing explicit errors on non-integers, `<= 0`, `NaN`/`Infinity`, or out-of-range limits.
  - Ephemeral replay tracking (`seenNonces: Map<string, number>`) prunes expired entries before capacity checks, validates HMAC and timestamp skew before recording a nonce, rejects duplicate nonces with `channel_replay_detected`, and fails closed with `channel_replay_capacity_exceeded` whenever unexpired entries reach `maxReplayEntries` — never evicting unexpired nonces.

### Finding 5 — Safe Execution & Audit Failure Containment
- **Files:** [gateway.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/platform-orchestrator/src/gateway.ts), [main.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/apps/api/src/main.ts)
- **Remediation:**
  - `RequestGateway` wraps preflight, brand resolution, pre/post audit persistence, and downstream execution in non-leaking fail-closed boundaries. `recordAudit()` returns `Promise<boolean>` cleanly and never throws or recurses.
  - If a configured `AuditSinkPort` fails during pre-execution `gateway.request.authorized` recording, execution does **not** run (`0` executions) and the gateway returns `{ status: "denied", httpStatus: 500, reasonCode: "internal_error", reason: "audit_recording_failed", errorEnvelope }`.
  - Async rejections or synchronous throws inside `executionPort.execute()` return `{ status: "denied", httpStatus: 500, reasonCode: "internal_error", reason: "execution_failed", errorEnvelope }` without exposing exception text/stack traces or fabricating an `executionId`.
  - Post-execution audit failures (`gateway.request.accepted`) preserve `status: "accepted"` with honest `auditRecorded: false`.
  - `apps/api/src/main.ts` wraps `handleRequest` in a top-level `try/catch` returning sanitized `500` `ApiErrorEnvelope` (`internal_error`) and sanitizes body-stream failure details (`request_body_too_large` / `invalid_body`) so internal error messages never leak.

---

## 4. Modified Files Inventory
- [channel.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/platform-orchestrator/src/channel.ts)
- [preflight.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/platform-orchestrator/src/preflight.ts)
- [gateway.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/platform-orchestrator/src/gateway.ts)
- [index.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/platform-orchestrator/src/index.ts)
- [index.test.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/platform-orchestrator/src/index.test.ts)
- [README.md](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/platform-orchestrator/README.md)
- [main.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/apps/api/src/main.ts)
- [main.test.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/apps/api/src/main.test.ts)
- [NIOP_MVP1_REQUIREMENT_TRACEABILITY.md](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/specs/NIOP_MVP1_REQUIREMENT_TRACEABILITY.md)
- [M1-06_IMPLEMENTATION_REPORT.md](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/specs/reports/M1-06_IMPLEMENTATION_REPORT.md)

---

## 5. Regression Tests Added & Verified Coverage
- `@niop/platform-orchestrator` (`packages/platform-orchestrator/src/index.test.ts` — 21 tests):
  - `cryptographically binds signed raw bytes to normalized RequestEnvelope fields and blocks envelope tampering or rawBodyText substitution (Final Cycle Finding 1)`
  - `enforces fail-closed non-evicting replay protection and strict capacity limits (Final Cycle Finding 4)`
  - `ignores classifier workflow/agent/readOnly/resourceId hints and enforces authoritative registry & tenant resource binding (Final Cycle Finding 3)`
  - `contains execution throws, pre/post audit failures, and never leaks internal error details or fabricates executionId (Final Cycle Finding 5)`
  - Preserved tests for canonical pipeline ordering, channel failure short-circuiting, approval gate refusal, mandatory provenance verification, WeakMap envelope seal / unsealed rejection, and deep preflight immutability.
- `@niop/api` (`apps/api/src/main.test.ts` — 22 tests; 26 total across `@niop/api`):
  - `enforces fail-closed tenant-scoped module activation and removes hardcoded integration shortcuts (Final Cycle Finding 2)`
  - `enforces raw-byte HMAC binding, authoritative API routing, and safe error/audit containment (Final Cycle Findings 1, 3, 5)`
  - Updated legacy production tenant fixtures (`org_a`/`org_b`, `org_acme`, `org_injected`) and multi-capability fixtures to supply explicit `activeModulesByTenant` under strict tenant-scoped activation, and added `workflowId` to test registry definitions.

---

## 6. Verification Command Results

| Command | Exit Code | Actual Result |
|---|---:|---|
| `pnpm --dir niop-mvp1 build` | `0` | Built all 9 TypeScript workspace projects (`packages/*` + `apps/api`). |
| `pnpm --dir niop-mvp1 typecheck` | `0` | Strict `tsc --noEmit` passed across all 9 TypeScript projects. |
| `pnpm --dir niop-mvp1 test` | `0` | **16 test files, 122 tests passed, 0 failed, 0 skipped** (`@niop/core-contracts`: 4, `@niop/storage-ports`: 3, `@niop/integration-sdk`: 3, `@niop/workflow-sdk`: 3, `@niop/authorization`: 31 across 4 files, `@niop/platform-orchestrator`: **21**, `@niop/module-sdk`: 12 across 2 files, `@niop/agent-sdk`: 16 across 2 files, `@niop/api`: **26** across 3 files, `tests/architecture.test.ts`: 3). |
| `pnpm --dir niop-mvp1 test:architecture` | `0` | 1 test file, 3 passed, 0 failed, 0 skipped. |
| `pnpm --dir niop-mvp1 --filter @niop/platform-orchestrator test` | `0` | 1 test file, 21 passed, 0 failed, 0 skipped. |
| `pnpm --dir niop-mvp1 --filter @niop/api test` | `0` | 3 test files, 26 passed, 0 failed, 0 skipped. |
| `git -C niop-mvp1 diff --check` | `0` | Clean (zero whitespace errors or conflict markers). |

---

## 7. Constraints, Limitations & Release Classification
- **ADR-008 Option A Preserved:** Storage and replay/lifecycle caches remain strictly process-local, in-memory, and explicitly ephemeral; `/v1/health` continues to report `persistence: "in-memory"` and `durability: "ephemeral"`.
- **Execution Environment Limits:** HTTP API tests invoke `app.handleRequest` in-process without live network socket binding; Python `apps/ai-service` tests are outside M1-06 scope. Live external channel connectors, M1-07 workflow runtime, M1-08 tool broker & approval engine, M1-09 durable PostgreSQL/Redis adapters, M1-11 live LLMs, and M1-13 UI consoles remain out of scope.
- **Release Classification:** Development / M1-06 corrective baseline only — not Demonstration, Pilot, or Production ready.
- **Acceptance Status:** **Pending Independent Review and Explicit Owner Acceptance (Not Self-Accepted).**
