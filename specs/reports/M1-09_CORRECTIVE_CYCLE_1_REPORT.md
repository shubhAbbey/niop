# NIOP MVP-1 — M1-09 Corrective Cycle 1 Report
## Tenant Trust Boundaries, Transaction Isolation, Outbox/Queue Isolation, Background Shutdown & Capability Integrity

**Status:** `IMPLEMENTED — PENDING INDEPENDENT RE-REVIEW AND EXPLICIT OWNER ACCEPTANCE`  
**Milestone:** M1-09 — Storage Abstraction, In-Memory Persistence & Background Execution  
**Branch:** `test_dev`  
**Baseline Committed HEAD:** `42ef9472255b3ef9117600c3338be6beef784b66`  
**Preserved Cycle 0 Archive:** `artifacts/reviews/M1-09-IMPLEMENTATION-REVIEW.zip` (`68FBCB2EF90E6631B86A92D725D2FAD5E0E72B02B01B0E6C31D318B724D5ECF7`, unchanged)

---

## 1. Five Findings Addressed

1. **Workstream A — Trusted Tenant Scope Authenticity (`storage-contracts.ts`, `in-memory-storage.ts`, `background-execution.ts`):**
   - Removed optional `verifier` fallback on `createTrustedStorageScope(rawContext, verifier)` so missing/non-function verifiers fail closed (`invalid_tenant_context:authoritative_verifier_required`).
   - Added `createTenantScopeAuthority({ authorityName, verify })` minting `TrustedTenantScope` bound to an authoritative verifier identity via a private `WeakMap`. Adapters configured with `acceptedAuthority` reject scopes issued by any untrusted authority (`untrusted_scope_authority`).
   - Eliminated `requireTrustedScope: false` everywhere (`ManagedStorageAdapterOptions`, `getRepository()`, `resolveAuthoritativeTenantScope()`); all repository, object, outbox, queue, and background paths unconditionally reject plain or forged scope objects.

2. **Workstream B — Transaction Isolation, Lock Ordering & Nested Rejection (`in-memory-storage.ts`):**
   - Replaced raw collection snapshot rollback with an isolated per-transaction staging workspace (`TransactionWorkspace`) supporting snapshot-at-first-read repeatability across repositories, objects, outbox, queue, and deferred audit events.
   - Ordinary readers read live committed state directly (**zero dirty reads**); ordinary concurrent writes never get wiped out when a transaction throws or aborts.
   - `runInTransaction` commit validates all staged preconditions against live state inside lexicographically sorted per-key locks (`obj`, `outbox`, `queue`, `repo`) before applying mutations synchronously (atomic commit, strict OCC conflict detection, deadlock-free global lock order).
   - Nested `runInTransaction()` calls are detected immediately via Node `AsyncLocalStorage` and rejected deterministically (`transaction_aborted:nested_transaction_unsupported`) without deadlocking.

3. **Workstream C — Outbox & Queue Tenant / System-Worker Trust Boundaries (`storage-contracts.ts`, `in-memory-storage.ts`):**
   - Split tenant-bound **Model A** (`ManagedOutboxPort`, `ManagedQueuePort`) from privileged cross-tenant **Model B** (`SystemOutboxWorkerPort`, `SystemQueueWorkerPort`).
   - Preserved M1-01 `packages/storage-ports/src/repository-ports.ts` unchanged while removing unguarded global outbox/queue ports from `ManagedStorageAdapter`.
   - Model A enforces genuine `TrustedTenantScope`, binds `tenantId` server-side (rejecting overrides/mismatches), enforces exclusive claim leases preventing duplicate concurrent claims, and validates status transitions (`pending -> dispatched` / `failed`).
   - Model B is reachable only via `adapter.asSystemWorker(handle)` authenticated via `createSystemWorkerAuthority` (`WeakMap` + mandatory verifier + explicit `system_outbox_worker` / `system_queue_worker` role check) with audit attribution capturing both worker identity and record `tenantId`.

4. **Workstream D — Background Shutdown State Machine (`background-execution.ts`):**
   - Coordinated `shutdown()` through a single-flight `#shutdownPromise` (supporting `abortRunning: true` escalation on repeated/overlapping calls).
   - Stopped queue pumping on shutdown start, rejected new submissions cleanly (even during pending `idempotencyStore.reserve` awaits), transitioned queued pending tasks to `cancelled` (`worker_shutdown_cancelled`), and released open idempotency reservations (`retryable: true`).
   - Fixed the retry-loop shutdown gap: running tasks hitting retryable errors while `abortRunning: false` transition deterministically to `failed` (`retry_aborted_on_shutdown`) instead of exiting to stale `running` status. Aborting shutdown (`abortRunning: true`) cancels active tasks cleanly (`worker_shutdown_aborted`) and drains via `waitForIdle()`. `dispose()` delegates safely to `shutdown({ abortRunning: true })`.

5. **Workstream E — Ephemeral Capability Integrity (`capabilities.ts`, `in-memory-storage.ts`, `in-memory-idempotency.ts`, `background-execution.ts`):**
   - Separated invariant ephemeral properties (`durability: "ephemeral"`, `processLocal: true`, `sharedAcrossInstances: false`, `crossProcessCoordination: false`, `distributedLocking: false`, `durableTaskScheduling: false`, `processLocalGuaranteesOnly: true`, `guaranteedDelivery: "best_effort_process_local"`) from configurable options.
   - `createEphemeralStorageCapabilities` and `createEphemeralBackgroundCapabilities` reject own-property overrides of invariant keys or `limitations` at TypeScript and JS runtime level and freeze all returned descriptors.
   - Added `validateAndSnapshotStorageCapabilities`, `validateAndSnapshotBackgroundCapabilities`, `assertBackgroundExecutorForRuntimeMode`, and `WeakMap`-backed tamper detection in `assertStorageAdapterForRuntimeMode` to reject malformed/contradictory declarations and post-validation capability mutation.

---

## 2. Changed & Added Files (Cycle 0 → Cycle 1)

- **Modified:**
  - `packages/storage-ports/src/capabilities.ts`
  - `packages/storage-ports/src/storage-contracts.ts`
  - `packages/storage-ports/src/in-memory-idempotency.ts`
  - `packages/storage-ports/src/in-memory-storage.ts`
  - `packages/storage-ports/src/background-execution.ts`
  - `packages/storage-ports/src/storage-adapter.test.ts`
  - `packages/storage-ports/src/background-execution.test.ts`
  - `packages/storage-ports/README.md`
  - `docs/adr/ADR-009-in-memory-persistence-and-background-execution.md`
  - `specs/NIOP_MVP1_REQUIREMENT_TRACEABILITY.md`
  - `specs/reports/M1-09_SCOPE_AND_DEPENDENCY_REPORT.md`
  - `specs/reports/M1-09_IMPLEMENTATION_REPORT.md`
- **Added:**
  - `packages/storage-ports/src/corrective-cycle1-regressions.test.ts` (`8` deterministic regression tests covering Workstreams A–E and Cross-Workstream 1–8)
  - `specs/reports/M1-09_CORRECTIVE_CYCLE_1_REPORT.md`
- **Deleted:** None (`0` files).
- **Preserved:** `packages/storage-ports/src/repository-ports.ts`, all `50` M1-01–M1-08 protected files, and `artifacts/reviews/M1-09-IMPLEMENTATION-REVIEW.zip` (`51` protected files unchanged).

---

## 3. Verified Execution Summary

| Command | Result | Scope / Observed Counts |
|---|---|---|
| `pnpm --filter @niop/storage-ports test` | Exit `0` | `4` files, `21` tests passed (`index.test.ts` 3, `storage-adapter.test.ts` 6, `background-execution.test.ts` 4, `corrective-cycle1-regressions.test.ts` 8) |
| `pnpm --filter @niop/workflow-sdk test` | Exit `0` | `2` files, `33` tests passed |
| `pnpm --filter @niop/integration-sdk test` | Exit `0` | `9` files, `56` tests passed |
| `pnpm build` | Exit `0` | `9` workspace build projects succeeded |
| `pnpm typecheck` | Exit `0` | `9` workspace typecheck projects succeeded |
| `pnpm test` | Exit `0` | `29` test files (`226` tests) passed across all packages, `apps/api`, and `tests/architecture.test.ts` |
| `pnpm test:architecture` | Exit `0` | `1` file, `3` architecture/boundary tests passed |
| `git diff --check` | Exit `0` | Clean whitespace/conflict check |
