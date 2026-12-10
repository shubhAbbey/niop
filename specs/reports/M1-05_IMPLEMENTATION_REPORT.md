# M1-05 Implementation & Corrective Review Report — Agent Registry, SDK and Bounded Agent Runtime

**Date:** 2026-12-10
**Project:** NAVOSYS Intelligent Operations Platform (NIOP)
**Repository:** `shubhAbbey/niop` (`C:\Users\Shubham\OneDrive\Desktop\NIOP\niop-mvp1`)
**Target Branch:** `test_dev`
**Initial M1-04 Baseline SHA:** `8e2b6d908096224e132f30bcc862f1e0ede5b337`
**Reviewed M1-05 Baseline Commit (`test_dev` HEAD):** `b7c326fae9ec9f26412c4d93b0f11fc57531c356`
**Current Corrective Working Tree:** Uncommitted corrective changes on top of `b7c326fae9ec9f26412c4d93b0f11fc57531c356` (ending HEAD remains `b7c326fae9ec9f26412c4d93b0f11fc57531c356`; no commit, push, branch change, or merge performed)
**Milestone:** M1-05 — Agent registry, SDK and bounded agent runtime (Canonical Phases 4 & 8)
**Accepted Dependencies:** M1-00, M1-01, M1-02, M1-03, and M1-04 (explicitly owner-accepted 2026-12-10)
**Status:** **Corrective Pass Complete & Test-Verified — Ready for Independent Review (Pending Owner Acceptance; Not Self-Accepted)**

---

## 1. Repository, Git History Reconciliation & Working-Tree State
- **Branch:** `test_dev`
- **Git History Reconciliation:** The initial M1-05 report recorded no commit beyond `8e2b6d908096224e132f30bcc862f1e0ede5b337`. That initial M1-05 report statement is stale relative to git history because M1-05 was subsequently committed on `test_dev` at `b7c326fae9ec9f26412c4d93b0f11fc57531c356` (the reviewed baseline). This corrective pass started cleanly from `test_dev` HEAD `b7c326fae9ec9f26412c4d93b0f11fc57531c356`, leaves ending HEAD unchanged at `b7c326fae9ec9f26412c4d93b0f11fc57531c356`, and retains all corrective changes uncommitted in the working tree for independent review.
- **No Unrelated Work:** Only M1-05 files inside `packages/agent-sdk`, `apps/api/src/agent-manifests.test.ts`, `specs/NIOP_MVP1_REQUIREMENT_TRACEABILITY.md`, and `specs/reports/M1-05_IMPLEMENTATION_REPORT.md` were added/modified; M1-04 report (`specs/reports/M1-04_IMPLEMENTATION_REPORT.md`) was untouched.

---

## 2. Corrective Review Findings & Implemented Fixes

### Finding 1 — Tenant-Context Provenance & Trust Boundary ([trusted-context.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/agent-sdk/src/trusted-context.ts), [runtime.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/agent-sdk/src/runtime.ts))
- **Root Cause:** `BoundedAgentRuntime.invoke()` previously accepted any structurally valid plain `TenantContext` object literal from `AgentInvocationRequest` without verifying server-side authentication/tenant-resolution provenance.
- **Correction:**
  - Added `createTrustedTenantContextBoundary()` and `TrustedTenantContextVerifier` backed by a boundary-private `WeakMap<object, VerifiedTenantInvocationSnapshot>`.
  - `BoundedAgentRuntimeOptions` now **requires** `trustedContextVerifier` (constructor fails closed with `trusted_context_verifier_required` when absent or invalid).
  - `invoke()` verifies `request.tenantContext` via `trustedContextVerifier.verify()` **first** (before forbidden-field checks, catalog readiness, authorization, entitlement checks, or model invocation), failing closed with `untrusted_tenant_context` for missing, plain object, spread/cloned, or cross-boundary handles, and reads `tenantId`/`actorId`/`roles`/`channel`/`correlationId` exclusively from the immutable `WeakMap` snapshot.
  - Added `issueFromAuthenticationResult()` supporting upstream M1-02/M1-03 verification hooks (`deriveAssignRoleActorContext`), demonstrated end-to-end with `IdentityAuthenticationPipeline` in `apps/api/src/agent-manifests.test.ts`.

### Finding 2 — Concurrency Accounting When Adapters Ignore `AbortSignal` ([runtime.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/agent-sdk/src/runtime.ts))
- **Root Cause:** `BoundedAgentRuntime.invoke()` previously released concurrency slots unconditionally inside `finally` when `Promise.race()` returned on timeout or cancellation, allowing in-flight promises from adapters that ignore `AbortSignal` to keep running uncounted and exceed `concurrencyBudget`.
- **Correction:**
  - Introduced synchronized dual-latch release gating (`adapterSettled && postProcessingDone` when `adapterStarted` is `true`), paired with an idempotent `releaseSlots()` guard.
  - Attached settlement tracking (`rawAdapterPromise.then(...)`) plus `.catch(() => {})` and synchronous exception protection so uncooperative adapter promises keep their per-agent, per-(tenant, agent), and per-tenant concurrency slots occupied until the underlying promise actually resolves or rejects, without unhandled promise rejections.
  - Added read-only `getActiveConcurrencySnapshot()` for deterministic verification.
  - **Residual consequence (explicit):** JavaScript cannot forcibly terminate an uncooperative in-process promise that never settles and ignores `AbortSignal`; if an adapter hangs forever without settling, its slot remains fail-closed occupied rather than silently allowing unbounded concurrency.

### Finding 3 — Model-Version Integrity ([runtime.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/agent-sdk/src/runtime.ts))
- **Root Cause:** `BoundedAgentRuntime.invoke()` verified `providerId` and `mode` but ignored `response.modelVersion` relative to `modelProfile.modelVersion`.
- **Correction:**
  - Added pre-call provider verification (`modelAdapter.providerId !== modelProfile.providerId` -> `model_provider_mismatch`).
  - Added explicit post-call validation of `response.modelVersion`: blank/missing fails closed with `missing_model_version` and mismatch against `modelProfile.modelVersion` fails closed with `model_version_mismatch` **before** emitting usage events or returning `completed`. Failed audit records set `modelIdentityVerified: false` without exposing secrets or credentials.
  - Under the current `ModelProfileDefinition` / `ModelCompletionResponse` contract, exact version equality is enforced (aliases are not silently substituted).

### Finding 4 — Cycle-Safe Recursive Security-Claim & Payload Scanning ([runtime.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/agent-sdk/src/runtime.ts), [manifest-validator.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/agent-sdk/src/manifest-validator.ts), [prompts.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/agent-sdk/src/prompts.ts), [catalog.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/agent-sdk/src/catalog.ts), [evaluation.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/agent-sdk/src/evaluation.ts))
- **Root Cause:** `findNestedForbiddenSecurityClaims()` in `runtime.ts` (and `scanSensitiveKeysAndValues()` / `canonicalizeForDigest()` / `deepFreeze()` helpers) lacked cycle and recursion-depth guards, causing stack overflow (`RangeError`) on cyclic graphs before `JSON.stringify` could catch them.
- **Correction:**
  - Replaced `findNestedForbiddenSecurityClaims()` with DFS ancestor-tracking `inspectUntrustedPayload()` (`WeakSet` active ancestors, `MAX_PAYLOAD_SCAN_DEPTH = 64`, `MAX_PAYLOAD_SCAN_NODES = 10_000`) covering `request.input`, `request.untrustedContext`, and `response.structuredOutput`: cyclic inputs/contexts fail closed pre-adapter (`cyclic_input_forbidden` / `input_depth_limit_exceeded`), cyclic/deep outputs fail closed post-adapter (`cyclic_model_output` / `output_depth_limit_exceeded`), while valid non-cyclic shared DAG references still pass and nested forbidden claims remain blocked.
  - Added ancestor cycle and depth bounds (`MAX_MANIFEST_SCAN_DEPTH = 32`) to `scanSensitiveKeysAndValues()`, `canonicalizeForDigest()`, `InMemoryJsonSchemaRegistry.validateValueAgainstRule()`, and `deepFreeze()` across `manifest-validator.ts`, `prompts.ts`, `catalog.ts`, and `evaluation.ts`.

---

## 3. Files Added & Modified (Corrective Diff on `test_dev` vs. `b7c326fae9ec9f26412c4d93b0f11fc57531c356`)
- **Added:**
  - `packages/agent-sdk/src/trusted-context.ts`
- **Modified:**
  - `packages/agent-sdk/src/index.ts`
  - `packages/agent-sdk/src/runtime.ts`
  - `packages/agent-sdk/src/manifest-validator.ts`
  - `packages/agent-sdk/src/prompts.ts`
  - `packages/agent-sdk/src/catalog.ts`
  - `packages/agent-sdk/src/evaluation.ts`
  - `packages/agent-sdk/README.md`
  - `packages/agent-sdk/src/agent-runtime.test.ts` (9 test suites total, including Finding 1–4 regression suites)
  - `apps/api/src/agent-manifests.test.ts` (wired to real M1-02 `IdentityAuthenticationPipeline` + `deriveAssignRoleActorContext` + `createTrustedTenantContextBoundary`)
  - `specs/NIOP_MVP1_REQUIREMENT_TRACEABILITY.md`
  - `specs/reports/M1-05_IMPLEMENTATION_REPORT.md`
- **Deleted:** None.

---

## 4. Regression Tests & Outcomes
- **Finding 1 (`enforces tenant-context provenance and rejects missing, plain, cloned, cross-boundary, or forged contexts (Finding 1)` in [agent-runtime.test.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/agent-sdk/src/agent-runtime.test.ts)):** Passed — verified constructor fails without `trustedContextVerifier`; missing, plain object, spread clone, cross-boundary handle, and cross-tenant calls fail closed with 0 model calls; valid sealed handle succeeds. Also verified with real M1-02 pipeline in [agent-manifests.test.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/apps/api/src/agent-manifests.test.ts).
- **Finding 2 (`keeps concurrency slots occupied after timeout or cancellation when adapters ignore AbortSignal until settlement (Finding 2)` in [agent-runtime.test.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/agent-sdk/src/agent-runtime.test.ts)):** Passed — verified uncooperative adapters ignoring `AbortSignal` time out (`execution_timeout`) / cancel (`execution_cancelled`), retain `activeByAgent` cap=1 blocking subsequent invocations (`concurrency_limit_exceeded`), produce zero unhandled rejections on late failure, and release slots idempotently upon settlement so subsequent calls proceed.
- **Finding 3 (`enforces exact modelVersion identity between approved profile and adapter response (Finding 3)` in [agent-runtime.test.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/agent-sdk/src/agent-runtime.test.ts)):** Passed — verified exact match completes with `modelIdentityVerified: true`, while mismatched (`model_version_mismatch`) and missing/blank (`missing_model_version`) fail closed with 0 usage events and `modelIdentityVerified: false` in audit metadata.
- **Finding 4 (`handles cyclic and deeply nested untrusted payloads safely without stack overflow (Finding 4)` in [agent-runtime.test.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/agent-sdk/src/agent-runtime.test.ts)):** Passed — verified circular `input` (`cyclic_input_forbidden`), circular `untrustedContext` (`cyclic_input_forbidden`), deep >64 input (`input_depth_limit_exceeded`), circular manifest (`cyclic_manifest_structure`), nested security claim (`untrusted_security_field_in_input`), and circular model output (`cyclic_model_output`) fail closed without stack overflow while non-cyclic shared DAG input completes normally.

---

## 5. Verification Commands, Exit Codes & Stage Distinction

| Command | Exit Code | Actual Outcome |
|---|---:|---|
| `pnpm build` | `0` | Built all 9 TypeScript workspace projects (`packages/*` + `apps/api`). |
| `pnpm typecheck` | `0` | Strict `tsc --noEmit -p tsconfig.json` passed across all 9 TypeScript projects. |
| `pnpm test` (`pnpm -r test && pnpm test:architecture`) | `0` | **17 test files, 95 tests passed, 0 failed, 0 skipped:**<br/>- `packages/core-contracts`: 4 passed<br/>- `packages/storage-ports`: 3 passed<br/>- `packages/integration-sdk`: 3 passed<br/>- `packages/agent-sdk`: **12 passed** (`index.test.ts` 3, `agent-runtime.test.ts` 9)<br/>- `packages/platform-orchestrator`: 7 passed<br/>- `packages/authorization`: 30 passed (`identity.test.ts` 10, `index.test.ts` 5, `policy.test.ts` 4, `rbac.test.ts` 11)<br/>- `packages/module-sdk`: 12 passed (`index.test.ts` 3, `extension-lifecycle.test.ts` 9)<br/>- `packages/workflow-sdk`: 3 passed<br/>- `apps/api`: **18 passed** (`main.test.ts` 14, `extension-manifests.test.ts` 2, `agent-manifests.test.ts` 2)<br/>- `tests/architecture.test.ts`: 3 passed |
| `pnpm test:architecture` | `0` | **1 test file, 3 tests passed** (acyclic workspace deps; zero product/DB/framework imports). |
| `git diff --check` | `0` | Zero whitespace errors or conflict markers. |

### Evidence & Stage Distinction
- **Implemented:** All M1-05 core modules and Finding 1–4 corrections are implemented in `packages/agent-sdk`.
- **Unit Tested:** All `@niop/agent-sdk` unit/security/regression cases (12 tests in `index.test.ts` and `agent-runtime.test.ts`).
- **Contract Tested:** Architecture boundary test (`tests/architecture.test.ts`, 3 tests) and `@niop/api` cross-milestone integration (`agent-manifests.test.ts`, 2 tests wiring M1-02 `IdentityAuthenticationPipeline`, M1-03 RBAC, M1-04 entitlements, and M1-05 runtime).
- **Runtime Verified:** In-process deterministic Vitest execution of `BoundedAgentRuntime`, `AgentCatalogRegistry`, `AgentEvaluationHarness`, and `IdentityAuthenticationPipeline` using explicit `mode: "mock"` adapters.
- **Not Verified:** Live HTTP server binding/network calls (blocked by Windows sandbox loopback TCP `EACCES`; `main.test.ts` invokes `handleRequest` directly); `apps/ai-service` Python tests (outside M1-05 scope); live third-party LLM provider calls.
- **Deferred:** Tool execution broker & approval engine (M1-08), durable persistence (M1-09 / ADR-008 Option A), concrete LLM provider adapters & full retrieval/injection corpus (M1-11), completion of NIOP draft manifests in `agents/*/agent.json` (M1-10/M1-11), and formal owner acceptance.

---

## 6. Governance, Limitations & Recommendation
- **Known Limitations:**
  - Uncooperative adapters that ignore `AbortSignal` and never settle keep their concurrency slot occupied fail-closed in-process.
  - Post-call `outputTokens` checking depends on optional `ModelCompletionResponse.outputTokens` (`tokenUsageVerified`, with opt-in `requireTokenUsage: true`); `maxInputBytes`/`maxOutputBytes` are always enforced.
  - Repository draft files `agents/*/agent.json` remain incomplete drafts without M1-05 governance fields (verified failing closed until M1-10/M1-11).
  - Process-local in-memory state under ADR-008 Option A only (ephemeral across restarts/instances).
- **Scope & Git Confirmations:** No commit, push, merge, pull request, branch switch, M1-06+ implementation, broker bypass, or accepted-milestone modification occurred.
- **Recommendation:** **Ready for independent review** — M1-05 remains **pending explicit owner acceptance** (not self-accepted).
