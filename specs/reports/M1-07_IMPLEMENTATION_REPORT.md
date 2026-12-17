# M1-07 Implementation Report — Workflow Engine and Execution Lifecycle (Corrective Cycle 5)

- **Date:** 2026-12-16
- **Milestone:** M1-07 — Workflow Engine and Execution Lifecycle (Canonical Phase 7)
- **Repository:** `shubhAbbey/niop` (`C:\Users\Shubham\OneDrive\Desktop\NIOP\niop-mvp1`)
- **Branch:** `test_dev`
- **Base Committed `HEAD`:** `42ef9472255b3ef9117600c3338be6beef784b66`
- **Current `HEAD`:** `42ef9472255b3ef9117600c3338be6beef784b66` (zero commits, amends, pushes, or Git history mutations performed)
- **Dependency Closeout:** Accepted M1-06 owner acceptance (14 December 2026) preserved byte-for-byte across all M1-06 source/test files, `M1-06-cycle2.patch`, and [M1-06_IMPLEMENTATION_REPORT.md](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/specs/reports/M1-06_IMPLEMENTATION_REPORT.md). Previous Cycle 1, Cycle 2, Cycle 3, and Cycle 4 review archives (`M1-07-CORRECTIVE-CYCLE-1-REVIEW.zip`, `M1-07-CORRECTIVE-CYCLE-2-REVIEW.zip`, `M1-07-CORRECTIVE-CYCLE-3-REVIEW.zip`, `M1-07-CORRECTIVE-CYCLE-4-REVIEW.zip`) preserved unchanged.
- **Status:** **IMPLEMENTED — PENDING INDEPENDENT RE-REVIEW AND EXPLICIT OWNER ACCEPTANCE**

---

## Corrective Cycle 5 — Recalculate Remaining Deadline After CAS

### Root Cause & Correction Design
1. **Stale Pre-CAS `remainingMs` (`startAsyncExternalPlan` & `persistTransition` in [engine.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/workflow-sdk/src/engine.ts)):**
   - *Root Cause:* `startAsyncExternalPlan()` computed `remainingMs = effectiveDeadlineMs - nowMs` prior to awaiting `this.persistTransition(..., "running", ..., "step_execution_started")`. Although post-CAS revalidation checked whether the deadline had already passed, it returned the stale pre-CAS `remainingMs` in `AsyncStepPlan`, causing Phase 2 to schedule its timeout with the full pre-CAS budget instead of subtracting CAS latency while keeping `effectiveDeadlineMs` fixed. Additionally, `persistTransition()` inspected `Object.entries(safePatch)` instead of `Object.entries(patch)` after `clonePlainSafe()` stripped `undefined` keys, preventing `{ stepDeadlineAt: undefined }` from clearing `stepDeadlineAt` on expiry.
   - *Correction:*
     - Recalculate `postClaimRemainingMs = effectiveDeadlineMs - postClaimNowMs` after `persistTransition()` resolves and authoritative `postClaimState` is loaded, keeping the original `effectiveDeadlineMs` fixed (never shifting the deadline for CAS latency).
     - When `postClaimRemainingMs <= 0` or `!Number.isFinite(postClaimRemainingMs)`, fail closed without dispatching any worker or broker, transition `postClaimState` cleanly through `persistTransition(..., "expired", { stepExecutions: timedSteps, stepDeadlineAt: undefined, waitDeadlineAt: undefined }, "step_timeout_expired")`, and remove the controller strictly via `activeControl.token`.
     - Return `remainingMs: postClaimRemainingMs` in `AsyncStepPlan` so Phase 2 schedules `setTimeout` strictly for the remaining post-CAS budget.
     - Iterate `Object.entries(patch)` for `undefined` field deletion in `persistTransition()` so `{ stepDeadlineAt: undefined, waitDeadlineAt: undefined }` clears deadline fields atomically.
2. **Deterministic Regression Suite (`workflow-engine.test.ts`):**
   - Added `M1-07 Corrective Cycle 5: Post-CAS Remaining Deadline Recalculation` in [workflow-engine.test.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/workflow-sdk/src/workflow-engine.test.ts) covering **Test A** (partial CAS latency: 3s consumed of 5s leaves 2s timer budget for both agent and tool steps, expiring deterministically at +5s total), **Test B** (deadline fully consumed at `0` and `-1500`ms expires fail-closed with 0 dispatches, cleared `stepDeadlineAt`, and terminal-state protection), **Test C** (preserved cancellation-during-CAS), and **Test D** (normal full-budget 5s timeout behavior and cleanup).

---

## Claim-to-Registration Race & Synchronous Cleanup Hardening (Post-Cycle-3 Correction)

### Root Cause & Correction Design
1. **Claim-to-Registration Window (`startAsyncExternalPlan` in [engine.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/workflow-sdk/src/engine.ts)):**
   - *Root Cause:* Registering `ActiveExecutionController` after `await persistTransition(..., "running")` left a race window when an asynchronous `WorkflowStatePort.compareAndSwapUpdate()` committed `entered -> started` in the backing store and paused before resolving to Engine A. If Engine B called `cancel()` or `enforceTimeout()` during that pause, Engine A previously registered the controller post-resolution and dispatched `agentWorker.executeStep` or `toolBroker.execute` despite terminal `"cancelled"` / `"expired"` state.
   - *Correction:* Changed `SHARED_STATE_ACTIVE_CONTROLLERS` to bucket per `(tenantId, executionId)` by `Map<symbol, ActiveExecutionController>` (`token` per claim attempt), registered `activeControl` **before** `await persistTransition(...)`, removed strictly on exact `token` match if CAS fails, and re-verified authoritative `loadExecution(...)` + `activeControl.controller.signal.aborted` + deadline **after** CAS resolves prior to invoking any worker/broker. Any concurrent cancel/timeout during the CAS window deterministically blocks worker/broker dispatch and cleans up `activeControl` cleanly.
2. **Timer & Controller Cleanup Tests on Sync Exceptions ([workflow-engine.test.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/workflow-sdk/src/workflow-engine.test.ts)):**
   - Added deterministic barriers (`Test A`–`Test D`) and explicit timer (`setTimeout`/`clearTimeout` handle spy verification) plus shared-registry controller leak probes (`Test E & Sync Cleanup Verification`) proving zero timers or controllers leak on synchronous agent or broker exceptions.

---

## Corrective Cycle 3 — Final Concurrency, Cancellation and Cleanup Corrections

### 1. Root Causes & Designs for the Three Blocking Issues

1. **Cycle 3 Finding 1 — Duplicate Agent/Tool Execution Prevention (Atomic CAS Execution Claim):**
   - **Root Cause:** `ensureCurrentStepExecution()` previously allowed `state === "started"` and `state === "failed"` records to be re-entered in `advanceStep()`, enabling a second concurrent `advanceStep()` (same engine or second competing engine sharing `WorkflowStatePort`) to re-claim an already in-flight step or re-execute a failed step without a retry transition.
   - **Execution-Claim Design:** Added explicit `"step_already_in_progress"` `WorkflowEngineErrorCode` and atomic CAS claim semantics in [engine.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/workflow-sdk/src/engine.ts):
     - `ensureCurrentStepExecution()` fails closed with `step_already_in_progress` if the active `WorkflowStepExecutionRecord` is already `"started"`, and fails closed with `retry_not_eligible` if the record is `"failed"` without `allowRetryReset === true` (authorized solely by `resumeRetry()` upon `retry_scheduled -> running`).
     - `startAsyncExternalPlan()` requires `activeRecord.state === "entered"` and commits `"entered" -> "started"` via `WorkflowStatePort.compareAndSwapUpdate` inside Phase 1 before dropping the lock or calling external workers/brokers. Competing engines claiming version `V` serialize on atomic CAS: one acquires `"started"` (`V+1`), and competitors receive `version_conflict` or `step_already_in_progress` without invoking external adapters.

2. **Cycle 3 Finding 2 — Cross-Engine Active Cancellation Coordination:**
   - **Root Cause:** `activeExecutionControllers` was private to each `ManagedWorkflowEngine` instance, preventing Engine B from aborting an active `AbortController` launched by Engine A against a shared in-process `WorkflowStatePort`.
   - **Cross-Engine Controller Design:** Replaced instance-local maps with `SHARED_STATE_ACTIVE_CONTROLLERS` (`WeakMap<WorkflowStatePort, Map<string, ActiveExecutionController>>`) in [engine.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/workflow-sdk/src/engine.ts). Keys are strictly scoped by `${tenantId}\0${executionId}` plus `tenantId`/`executionId` match validation and unique `Symbol` cleanup tokens. Engines sharing the same `WorkflowStatePort` locate and abort each other's active controllers on `cancel()` and `enforceTimeout()`, engines on separate `WorkflowStatePort` instances stay isolated, stale `finally` cleanup cannot remove newer controllers, and `WorkflowStatePort` remains the sole authoritative execution store.

3. **Cycle 3 Finding 3 — Synchronous Worker/Broker Exception Containment & Cleanup:**
   - **Root Cause:** Calling `agentWorker.executeStep()` / `toolBroker.execute()` and setting up timers occurred before the Phase 2 `try / catch / finally` block, allowing synchronous exceptions to bypass timer clearing, controller removal, failure sanitization, and state transition.
   - **Synchronous Exception Handling Design:** Moved timer setup, `AbortSignal` check, and both `agentWorker.executeStep()` / `toolBroker.execute()` invocations inside the single protected Phase 2 `try / catch / finally` boundary (`Promise.resolve(...)` with defensive `.catch(() => undefined)` on both racing branches). Synchronous throws normalize into `workerError`, clear `timerHandle` and token-matched active controller in `finally`, and enter Phase 3 CAS to sanitize `sanitizedFailure` via `sanitizeMessageText()` and transition to `"failed"` without overwriting concurrent `"cancelled"` or `"expired"` states.

---

### 2. Cycle 3 Modified Files & Regression Tests

- **Modified M1-07 Files:**
  - [packages/workflow-sdk/src/engine.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/workflow-sdk/src/engine.ts)
  - [packages/workflow-sdk/src/workflow-engine.test.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/workflow-sdk/src/workflow-engine.test.ts)
  - [packages/workflow-sdk/README.md](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/workflow-sdk/README.md)
  - [specs/NIOP_MVP1_REQUIREMENT_TRACEABILITY.md](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/specs/NIOP_MVP1_REQUIREMENT_TRACEABILITY.md)
  - [specs/reports/M1-07_IMPLEMENTATION_REPORT.md](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/specs/reports/M1-07_IMPLEMENTATION_REPORT.md)
- **Cycle 3 Regression Test Cases in `workflow-engine.test.ts` (all 4 suites / 23 tests in file passed):**
  - `Cycle 3 Finding 1 Test A & B`: prevents duplicate execution of an already-started agent or tool step within one engine and across competing engines (`step_already_in_progress`, worker/broker count `=== 1`).
  - `Cycle 3 Finding 1 Test C & D`: enforces authorized `recordStepFailure -> resumeRetry` transition (`retry_not_eligible` bypass refusal, preserved logical idempotency key) and synchronized CAS claim race (`version_conflict`, single worker call).
  - `Cycle 3 Finding 2 Tests A-F`: cross-engine abort propagation, late worker resolution & late rejection preservation of `cancelled`, cross-tenant isolation, separate-adapter isolation, and stale cleanup token safety across engines.
  - `Cycle 3 Finding 3 Tests A-E`: synchronous agent throw, asynchronous agent reject, synchronous broker throw, asynchronous broker reject (failure persistence, secret redaction, controller & timer cleanup), and synchronous throw vs cancellation CAS race.

---

### 3. Preserved Cycle 1 & Cycle 2 Remediations (Verified Intact)

- **Cycle 1 (Findings 1–6):** Fail-closed `WorkflowApprovalVerifierPort`, retry-stable `${executionId}:${stepId}:${visitIndex}` tool keys, `computeCanonicalActionDigest` + `WorkflowApprovedActionBinding`, `stepDeadlineAt`/`waitDeadlineAt`/`timeoutAt` + non-blocking CAS, single authoritative `WorkflowStatePort`, and completed-side-effect reverse `compensationPlan`.
- **Cycle 2 (Findings 1–4):** Missing `agentWorker` fails closed (`agent_worker_not_configured`), `notification`/`human_task`/unknown steps refuse execution (`unsupported_step_execution`), mandatory `compareAndSwapUpdate`/`findByIdempotencyKey` on `WorkflowStatePort`, and active worker abort on cancellation/timeout.

---

### 4. Verification Results & M1-06 Preservation Audit

*(Full verification suite executed after all source, test, and documentation edits.)*

| Command | Exit Code | Observed Result |
|---|---:|---|
| `pnpm --dir niop-mvp1 build` | `0` | Built all 9 TypeScript workspace projects cleanly. |
| `pnpm --dir niop-mvp1 typecheck` | `0` | Strict `tsc --noEmit` passed across all 9 projects. |
| `pnpm --dir niop-mvp1 test` | `0` | **18 test files (17 workspace + `tests/architecture.test.ts`), 155 tests passed, 0 failed, 0 skipped**. |
| `pnpm --dir niop-mvp1 --filter @niop/workflow-sdk test` | `0` | **2 test files, 33 passed (`index.test.ts`: 3, `workflow-engine.test.ts`: 30), 0 failed, 0 skipped**. |
| `pnpm --dir niop-mvp1 --filter @niop/storage-ports test` | `0` | **1 test file, 3 passed, 0 failed, 0 skipped**. |
| `pnpm --dir niop-mvp1 --filter @niop/authorization test` | `0` | **4 test files, 31 passed, 0 failed, 0 skipped**. |
| `pnpm --dir niop-mvp1 --filter @niop/platform-orchestrator test` | `0` | **1 test file, 23 passed, 0 failed, 0 skipped**. |
| `pnpm --dir niop-mvp1 test:architecture` | `0` | **1 test file (`tests/architecture.test.ts`), 3 passed, 0 failed, 0 skipped**. |
| `git -C niop-mvp1 diff --check` | `0` | Clean (0 whitespace errors or conflict markers). |

All ten accepted M1-06 protected files plus `M1-06-cycle2.patch` (and Cycle 1–4 review ZIPs) match their baseline SHA-256 digests bit-for-bit. Zero Git history, index, or branch mutations occurred (`HEAD` unchanged at `42ef9472255b3ef9117600c3338be6beef784b66` on `test_dev`).

---

### 5. Remaining Limitations & ADR-008 Option A

- **Physical Async Cancellation:** Cooperative workers observe `AbortSignal` cleanly across engines sharing one `WorkflowStatePort`, while non-cooperative promises cannot be forcibly terminated mid-flight in JS; Phase 3 CAS blocks late settlements from altering cancelled/expired state.
- **ADR-008 Option A & Deferrals:** `InMemoryWorkflowState` and `InMemoryIdempotencyStore` remain explicitly process-local and ephemeral (`durability: "ephemeral"`, `sharedAcrossInstances: false` across OS processes). M1-08 (`ToolExecutionBrokerPort`, approval workflows, notification/human-task providers, physical compensation execution) and M1-09+ durable adapters remain deferred and unstarted.

**Final Milestone Status:** **IMPLEMENTED — PENDING INDEPENDENT RE-REVIEW AND EXPLICIT OWNER ACCEPTANCE**
