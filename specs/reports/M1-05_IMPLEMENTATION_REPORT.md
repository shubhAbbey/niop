# M1-05 Implementation & Corrective Review Report — Agent Registry, SDK and Bounded Agent Runtime

**Date:** 2026-12-10
**Project:** NAVOSYS Intelligent Operations Platform (NIOP)
**Repository:** `shubhAbbey/niop` (`C:\Users\Shubham\OneDrive\Desktop\NIOP\niop-mvp1`)
**Target Branch:** `test_dev`
**Initial M1-04 Baseline SHA:** `8e2b6d908096224e132f30bcc862f1e0ede5b337`
**Reviewed M1-05 Baseline Commit (`test_dev` HEAD):** `5d51c15f03a997098342f760efda2a6c35500be4`
**Current Corrective Working Tree:** Uncommitted final corrective changes on top of `5d51c15f03a997098342f760efda2a6c35500be4` (ending HEAD remains `5d51c15f03a997098342f760efda2a6c35500be4`; no commit, push, branch change, or merge performed)
**Milestone:** M1-05 — Agent registry, SDK and bounded agent runtime (Canonical Phases 4 & 8)
**Accepted Dependencies:** M1-00, M1-01, M1-02, M1-03, and M1-04 (explicitly owner-accepted 2026-12-10)
**Status:** **Final Corrective Review Complete & Test-Verified — Pending Independent Review & Explicit Owner Acceptance (Not Self-Accepted)**

---

## 1. Repository, Git History Reconciliation & Working-Tree State
- **Branch:** `test_dev`
- **Git History Reconciliation:** Earlier M1-05 work and prior corrective changes (`8e2b6d908096224e132f30bcc862f1e0ede5b337` -> `b7c326fae9ec9f26412c4d93b0f11fc57531c356` -> `5d51c15f03a997098342f760efda2a6c35500be4`) are now committed on `test_dev` at reviewed baseline `5d51c15f03a997098342f760efda2a6c35500be4`. This final corrective pass started cleanly from `test_dev` HEAD `5d51c15f03a997098342f760efda2a6c35500be4`, leaves ending HEAD unchanged at `5d51c15f03a997098342f760efda2a6c35500be4`, and retains all corrective changes uncommitted in the working tree for independent review.
- **No Unrelated Work:** Only M1-05 corrective files inside `packages/authorization/src/identity.ts` (+ `identity.test.ts`, narrow backward-compatible extension of the M1-02 `VerifiedAuthenticationSnapshot` inside `verifiedAuthenticationResults` to seal complete runtime fields without modifying accepted behavior or package export boundaries), `packages/agent-sdk`, `pnpm-lock.yaml` (linking workspace `@niop/authorization` into `@niop/agent-sdk`), `apps/api/src/agent-manifests.test.ts`, `specs/NIOP_MVP1_REQUIREMENT_TRACEABILITY.md`, and `specs/reports/M1-05_IMPLEMENTATION_REPORT.md` were modified. Existing untracked `M1-05-final-corrections.patch`, `@niop/authorization`'s `package.json` `exports` map, and M1-04 reports/code remain untouched.

---

## 2. Corrective Review Findings & Implemented Fixes

### Finding 1 & Finding A — Complete Sealed M1-02 Snapshot Provenance ([identity.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/authorization/src/identity.ts), [trusted-context.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/agent-sdk/src/trusted-context.ts), [runtime.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/agent-sdk/src/runtime.ts), [package.json](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/agent-sdk/package.json))
- **Root Cause:** Although `issueFromAuthenticationResult()` checked `deriveAssignRoleActorContext(authResult)` for `WeakMap` membership, the M1-02 snapshot only sealed `actorId` and `tenantId` while `trusted-context.ts` still read `roles`, `channel`, and `correlationId` from mutable properties on `authResult.tenantContext` after authentication.
- **Correction (Narrow Backward-Compatible M1-02 Extension + M1-05 Issuance):**
  - Extended `VerifiedAuthenticationSnapshot` and `sealVerifiedAuthenticationResult()` inside `packages/authorization/src/identity.ts` at the exact point `IdentityAuthenticationPipeline.authenticate()` completes to freeze and seal **all** security-relevant fields: `actorId`, `tenantId`, frozen `roles`, `channel`, `correlationId`, `provider`, `subject`, `externalIdentityId`, `tenantInstallationId`, and `mfaStatus`.
  - Added and exported `deriveVerifiedTenantContext(authResult)` in `@niop/authorization` without changing `@niop/authorization`'s strict `package.json` `"exports"` (`"."` only) or exposing internal registrars / WeakMaps. `deriveVerifiedTenantContext()` rejects unsealed, cloned, failed, or post-auth mutated results (`roles`, `actorId`, `tenantId`, `channel`, `correlationId`, `principal`, `externalIdentity`, `mfaStatus`) and constructs the immutable `VerifiedRuntimeTenantContext` **exclusively from the sealed WeakMap snapshot**.
  - Updated `createTrustedTenantContextBoundary().issueFromAuthenticationResult()` in `packages/agent-sdk/src/trusted-context.ts` to derive the context exclusively from `deriveVerifiedTenantContext(authResult)` + `deriveAssignRoleActorContext(authResult)` (never reading mutable properties from `authResult`), retain optional `assertUpstreamAuthentication` only as an extra post-provenance restriction, remove `issueTrustedContext()`, and seal handles in the boundary's private `WeakMap`.
  - Updated `BoundedAgentRuntime` (`runtime.ts`) to freeze `trustedContext.roles` as well.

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

### Finding 4 & Finding B — Immutable Payload Snapshot Pipeline & TOCTOU Elimination ([runtime.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/agent-sdk/src/runtime.ts), [manifest-validator.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/agent-sdk/src/manifest-validator.ts), [prompts.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/agent-sdk/src/prompts.ts), [catalog.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/agent-sdk/src/catalog.ts), [evaluation.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/agent-sdk/src/evaluation.ts))
- **Root Cause:** `BoundedAgentRuntime.invoke()` previously inspected caller references and then performed async readiness/authorization/entitlement/schema work before serializing or validating those same mutable references, and relied on property enumeration that could omit descriptor-level accessor guards.
- **Correction:**
  - Replaced scan-then-reuse with `snapshotAndInspectUntrustedPayload()` + `readSafeOwnOrProtoDataProperty()` in `runtime.ts`: inspection, security-claim/secret scanning, and recursive `Object.freeze`d JSON-compatible snapshot cloning run together in one bounded iterative DFS pass.
  - Request `input`, `untrustedContext`, and `allowedToolIds` are read via `Object.getOwnPropertyDescriptor` (never invoking getters/setters) and snapshotted **before** any async catalog readiness, authorization, entitlement, prompt/model lookup, serialization, byte-size, or schema validation. After snapshot creation, the runtime **never references original caller objects**.
  - Immediately upon model completion, `response` metadata (`providerId`, `modelVersion`, `mode`, `inputTokens`, `outputTokens`) is captured into local primitives via descriptor reads and both `response.structuredOutput` and `response.proposedToolCalls` are snapshotted into immutable frozen graphs before output byte checks, secret/claim scanning, schema validation, dual-proposal consistency checks (`malformed_tool_proposals`), usage metering, or audit recording.
  - Strictly enforces supported JSON-compatible types (`null`, `boolean`, finite `number`, `string`, dense `Array.prototype` arrays without extra/symbol properties, enumerable `Object.prototype`/`null` objects without symbol keys) and exported complexity limits (`MAX_PAYLOAD_SCAN_NODES = 10_000`, `MAX_PAYLOAD_SCAN_DEPTH = 64`, `MAX_PAYLOAD_ARRAY_ITEMS = 1_000`, `MAX_PAYLOAD_OBJECT_PROPERTIES = 256`), with distinct non-sensitive reason codes (`cyclic_*`, `*_depth_limit_exceeded`, `*_complexity_limit_exceeded`, `*_collection_limit_exceeded`, `unsupported_*_object`, `*_accessor_property_forbidden`, `invalid_*_snapshot`, `uninspectable_*`).
  - **Object-width & Proxy limitations (explicit):** In pure JavaScript without native engine hooks, `Reflect.ownKeys()` materializes an object's own-key array before `MAX_PAYLOAD_OBJECT_PROPERTIES` can be checked; hostile Proxies whose reflection traps throw are caught and fail closed (`uninspectable_*`) rather than guaranteeing pre-trap identification.

---

## 3. Files Modified on `test_dev` vs. `5d51c15f03a997098342f760efda2a6c35500be4` (Uncommitted)
- **Modified:**
  - `packages/authorization/src/identity.ts` (narrow backward-compatible M1-02 `VerifiedAuthenticationSnapshot` expansion + `deriveVerifiedTenantContext`)
  - `packages/authorization/src/identity.test.ts` (unit & post-auth mutation tests for `deriveVerifiedTenantContext`)
  - `packages/agent-sdk/package.json` (added `@niop/authorization` workspace dependency)
  - `pnpm-lock.yaml` (linked `@niop/authorization` workspace dependency for `packages/agent-sdk`)
  - `packages/agent-sdk/src/trusted-context.ts` (exclusive `deriveVerifiedTenantContext` provenance, removed `issueTrustedContext`)
  - `packages/agent-sdk/src/runtime.ts` (immutable descriptor-safe TOCTOU-free request & model-output snapshotting, frozen `trustedContext.roles`)
  - `packages/agent-sdk/README.md`
  - `packages/agent-sdk/src/agent-runtime.test.ts` (post-auth mutation matrix, no-invoke getter/accessor, Proxy, unsupported types, request TOCTOU, model-output TOCTOU, complexity & DAG bomb regressions)
  - `apps/api/src/agent-manifests.test.ts` (verified default zero-option boundary enforces M1-02 provenance)
  - `specs/NIOP_MVP1_REQUIREMENT_TRACEABILITY.md`
  - `specs/reports/M1-05_IMPLEMENTATION_REPORT.md`
- **Untouched Pre-existing Untracked User File:** `M1-05-final-corrections.patch` (preserved without modification)
- **Deleted:** None.

---

## 4. Regression Tests & Outcomes
- **Finding 1 & Finding A (`enforces tenant-context provenance...` in [agent-runtime.test.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/agent-sdk/src/agent-runtime.test.ts), [identity.test.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/authorization/src/identity.test.ts) & [agent-manifests.test.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/apps/api/src/agent-manifests.test.ts)):** Passed — verified `deriveVerifiedTenantContext` returns sealed frozen M1-02 context including server-assigned `roles`; constructor fails without `trustedContextVerifier`; `issueTrustedContext` is absent; missing, plain object, spread clone, fabricated `IdentityAuthenticationResult`, cloned/mutated sealed auth results (post-auth mutations to `roles`, `actorId`, `tenantId`, `channel`, `correlationId`, `principal`, `externalIdentity`), failed auth, inactive principal, revoked external identity, missing/inactive membership, actor mismatch, installation mismatch, cross-boundary handle, and cross-tenant calls fail closed with 0 model calls and 0 usage events.
- **Finding 2 (`keeps concurrency slots occupied...` in [agent-runtime.test.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/agent-sdk/src/agent-runtime.test.ts)):** Passed — verified uncooperative adapters ignoring `AbortSignal` time out (`execution_timeout`) / cancel (`execution_cancelled`), retain `activeByAgent` cap=1 blocking subsequent invocations (`concurrency_limit_exceeded`), produce zero unhandled rejections on late failure, and release slots idempotently upon settlement so subsequent calls proceed.
- **Finding 3 (`enforces exact modelVersion identity...` in [agent-runtime.test.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/agent-sdk/src/agent-runtime.test.ts)):** Passed — verified exact match completes with `modelIdentityVerified: true`, while mismatched (`model_version_mismatch`) and missing/blank (`missing_model_version`) fail closed with 0 usage events and `modelIdentityVerified: false` in audit metadata.
- **Finding 4 & Finding B (`handles cyclic and deeply nested untrusted payloads...` & `eliminates TOCTOU mutations on request payloads and model outputs via immutable snapshots (Finding B)` in [agent-runtime.test.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/agent-sdk/src/agent-runtime.test.ts)):** Passed — verified async request mutation (`input`, `untrustedContext`, `allowedToolIds`) and async output mutation (`structuredOutput`, `proposedToolCalls`) cannot affect frozen snapshots (`Object.isFrozen` verified); dual mismatched `proposedToolCalls` fails with `malformed_tool_proposals`; getter/accessor properties on request or response never invoke getters (0 spy calls, `*_accessor_property_forbidden`); hostile Proxy reflection fails with `uninspectable_*`; unsupported types (`Date`, sparse arrays, Symbol keys, non-enumerable properties, `NaN`) fail with `unsupported_input_object` / `invalid_input_snapshot`; wide/deep/cyclic/DAG-bomb inputs and outputs fail closed with 0 unauthorized adapter calls / 0 usage events.

---

## 5. Verification Commands, Exit Codes & Stage Distinction

| Command | Exit Code | Actual Outcome |
|---|---:|---|
| `pnpm build` | `0` | Built all 9 TypeScript workspace projects (`packages/*` + `apps/api`). |
| `pnpm typecheck` | `0` | Strict `tsc --noEmit -p tsconfig.json` passed across all 9 TypeScript projects. |
| `pnpm test` (`pnpm -r test && pnpm test:architecture`) | `0` | **17 test files, 97 tests passed, 0 failed, 0 skipped:**<br/>- `packages/core-contracts`: 4 passed<br/>- `packages/storage-ports`: 3 passed<br/>- `packages/integration-sdk`: 3 passed<br/>- `packages/platform-orchestrator`: 7 passed<br/>- `packages/workflow-sdk`: 3 passed<br/>- `packages/authorization`: **31 passed** (`identity.test.ts` 11, `index.test.ts` 5, `policy.test.ts` 4, `rbac.test.ts` 11)<br/>- `packages/module-sdk`: 12 passed (`index.test.ts` 3, `extension-lifecycle.test.ts` 9)<br/>- `packages/agent-sdk`: **13 passed** (`index.test.ts` 3, `agent-runtime.test.ts` 10)<br/>- `apps/api`: **18 passed** (`main.test.ts` 14, `extension-manifests.test.ts` 2, `agent-manifests.test.ts` 2)<br/>- `tests/architecture.test.ts`: 3 passed |
| `pnpm test:architecture` | `0` | **1 test file, 3 tests passed** (acyclic workspace deps; zero product/DB/framework imports). |
| `git diff --check` | `0` | Zero whitespace errors or conflict markers. |

### Evidence & Stage Distinction
- **Implemented:** All M1-05 core modules, M1-02 complete sealed snapshot support (`identity.ts`), and Finding A/B TOCTOU & provenance fixes (`trusted-context.ts`, `runtime.ts`).
- **Unit Tested:** All `@niop/authorization` (31 tests) and `@niop/agent-sdk` (13 tests) unit/security/regression cases.
- **Contract Tested:** Architecture boundary test (`tests/architecture.test.ts`, 3 tests) and `@niop/api` cross-milestone integration (`agent-manifests.test.ts`, 2 tests wiring M1-02 `IdentityAuthenticationPipeline`, M1-03 RBAC, M1-04 entitlements, and M1-05 runtime).
- **Runtime Verified:** In-process deterministic Vitest execution of `BoundedAgentRuntime`, `AgentCatalogRegistry`, `AgentEvaluationHarness`, and `IdentityAuthenticationPipeline` using explicit `mode: "mock"` adapters.
- **Not Verified:** Live HTTP server binding/network calls (blocked by Windows sandbox loopback TCP `EACCES`; `main.test.ts` invokes `handleRequest` directly); `apps/ai-service` Python tests (outside M1-05 scope); live third-party LLM provider calls.
- **Deferred:** Tool execution broker & approval engine (M1-08), durable persistence (M1-09 / ADR-008 Option A), concrete LLM provider adapters & full retrieval/injection corpus (M1-11), completion of NIOP draft manifests in `agents/*/agent.json` (M1-10/M1-11), and formal owner acceptance.

---

## 6. Governance, Limitations & Recommendation
- **Known Limitations:**
  - Uncooperative adapters that ignore `AbortSignal` and never settle keep their concurrency slot occupied fail-closed in-process.
  - Pure JavaScript `Reflect.ownKeys()` materializes an object's key array before `MAX_PAYLOAD_OBJECT_PROPERTIES` can be enforced, and arbitrary hostile Proxy traps cannot always be identified prior to invoking a reflection trap (trap exceptions are caught and fail closed as `uninspectable_*`).
  - Post-call `outputTokens` checking depends on optional `ModelCompletionResponse.outputTokens` (`tokenUsageVerified`, with opt-in `requireTokenUsage: true`); `maxInputBytes`/`maxOutputBytes` are always enforced.
  - Repository draft files `agents/*/agent.json` remain incomplete drafts without M1-05 governance fields (verified failing closed until M1-10/M1-11).
  - Process-local in-memory state under ADR-008 Option A only (ephemeral across restarts/instances).
- **Scope & Git Confirmations:** No commit, push, merge, pull request, branch switch, M1-06+ implementation, broker bypass, or accepted-milestone modification occurred.
- **Recommendation:** **Ready for independent review** — M1-05 remains **open and pending independent review and owner acceptance** (not self-accepted).
