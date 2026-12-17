# NIOP MVP-1 — M1-09 Corrective Cycle 2 Report
## Mandatory Authority Binding, Atomic Transactional Claims & Complete Capability Integrity

**Status:** `IMPLEMENTED — PENDING INDEPENDENT RE-REVIEW AND EXPLICIT OWNER ACCEPTANCE`  
**Milestone:** M1-09 — Storage Abstraction, In-Memory Persistence & Background Execution  
**Branch:** `test_dev`  
**Baseline Committed HEAD:** `42ef9472255b3ef9117600c3338be6beef784b66`  
**Preserved Review Archives:**
- Cycle 0: `artifacts/reviews/M1-09-IMPLEMENTATION-REVIEW.zip` (`68FBCB2EF90E6631B86A92D725D2FAD5E0E72B02B01B0E6C31D318B724D5ECF7`, unchanged)
- Cycle 1: `artifacts/reviews/M1-09-CORRECTIVE-CYCLE-1-REVIEW.zip` (`06A9A1EDDD9EF3C2C27477FE0795AA6F6146E11AA7FAF571436D7BE742B76EDF`, unchanged)

---

## 1. Three Corrective Workstreams Implemented

1. **Workstream A — Mandatory Tenant & System-Worker Authority Binding (`package.json`, `authority-internals.ts`, `storage-contracts.ts`, `index.ts`, `in-memory-storage.ts`, `background-execution.ts`):**
   - Added explicit package `"exports": { ".": { "types": "./dist/index.d.ts", "default": "./dist/index.js" } }` in `packages/storage-ports/package.json` blocking external subpath imports of `authority-internals`.
   - Moved `createTenantScopeAuthority`, `createSystemWorkerAuthority`, and `ManagedTenantScopeAuthority` / `ManagedSystemWorkerAuthority` controls strictly into internal `authority-internals.ts`; removed `createTenantScopeAuthority`, `createTrustedStorageScope`, and `createSystemWorkerAuthority` from `src/index.ts`.
   - Made `acceptedAuthority: TrustedTenantScopeAuthority` unconditionally required in `ManagedStorageAdapterOptions`, `InMemoryStorageAdapter`, `resolveAuthoritativeTenantScope`, `InMemoryBackgroundExecutorOptions`, and `InMemoryBackgroundExecutor` (missing/unsealed authority fails closed with `accepted_tenant_authority_required`).
   - Required `acceptedSystemWorkerAuthority` whenever `asSystemWorker()` is called (`system_worker_authority_not_configured` when omitted), verified exact issuer & role isolation (`system_outbox_worker` vs `system_queue_worker`) on every call.
   - Added pre- and post-async-authorizer `revalidateSealedScope` execution-time checks in `InMemoryBackgroundExecutor.#reauthorize` so membership revocation or authority deactivation during an in-flight auth await blocks handler execution (`0` invocations).

2. **Workstream B — Atomic Claim Ownership & Monotonic Object Revisions (`in-memory-storage.ts`, `storage-contracts.ts`):**
   - Unified ordinary and transactional `outbox` and `queue` claims around live `InternalClaimLease` records (`claimToken`, `ownerId`, `tenantId`, `expiresAtMs`, monotonic claim generation).
   - Staged transactional claims use a provisional uncommitted lease token inside `TransactionWorkspace` that rejects external dispatch/ack/nack prior to commit (`claim_token_invalid_or_uncommitted`).
   - `#commitWorkspace` checks live claim generations and active leases inside lexicographically ordered locks (`OUTBOX_LOCK_KEY`, `QUEUE_LOCK_KEY`, `obj\0...`, `repo\0...`), rejecting stale/raced claims atomically without leaking leases while promoting winning transactional claims atomically on commit.
   - `markDispatched`, `markFailed`, `ack`, and `nack` verify owner identity (`actorId`/`workerId`), unexpired lease, and matching optional `claimToken`. Expired leases reject direct settlement (`claim_lease_expired`) and recover cleanly on re-claim.
   - Replaced `createdAt`-based object concurrency checks with monotonic per-key integer revisions (`#objectRevisionCounters` surviving deletions) and frozen `ManagedObjectMetadata.revision`, protecting transactions against fixed-clock collisions and delete/recreate ABA reuse.

3. **Workstream C — Complete Capability Validation & Tamper Detection (`capabilities.ts`):**
   - Added mandatory `processLocalGuaranteesOnly: true` to `BackgroundExecutionCapabilities` and enforced complete schema validation across all storage & background fields (rejecting any missing field, non-plain/getter/Symbol object, or contradictory override).
   - Bound full canonical capability digests (`computeCanonicalStorageDigest`) + descriptor references to exact adapter/executor instances via `WeakMap`s in `assertStorageAdapterForRuntimeMode` and `assertBackgroundExecutorForRuntimeMode`, detecting post-validation mutations to any field, descriptor replacements, and cross-instance descriptor reuse while preserving fail-closed `"production"` mode rejection (`STO-004`).

---

## 2. Changed & Added Files (Cycle 1 → Cycle 2)

- **Modified:**
  - `packages/storage-ports/package.json`
  - `packages/storage-ports/src/index.ts`
  - `packages/storage-ports/src/capabilities.ts`
  - `packages/storage-ports/src/storage-contracts.ts`
  - `packages/storage-ports/src/in-memory-storage.ts`
  - `packages/storage-ports/src/background-execution.ts`
  - `packages/storage-ports/src/storage-adapter.test.ts`
  - `packages/storage-ports/src/background-execution.test.ts`
  - `packages/storage-ports/src/corrective-cycle1-regressions.test.ts`
  - `packages/storage-ports/README.md`
  - `docs/adr/ADR-009-in-memory-persistence-and-background-execution.md`
  - `specs/NIOP_MVP1_REQUIREMENT_TRACEABILITY.md`
  - `specs/reports/M1-09_SCOPE_AND_DEPENDENCY_REPORT.md`
  - `specs/reports/M1-09_IMPLEMENTATION_REPORT.md`
- **Added:**
  - `packages/storage-ports/src/authority-internals.ts` (package-internal trusted authority composition & `WeakMap` provenance)
  - `packages/storage-ports/src/corrective-cycle2-regressions.test.ts` (`7` deterministic suites covering A1–A12, B1–B22, C1–C16, and Cross-Workstream 1–12)
  - `specs/reports/M1-09_CORRECTIVE_CYCLE_2_REPORT.md`
- **Deleted:** None (`0` files).
- **Preserved:** `packages/storage-ports/src/repository-ports.ts`, all `50` M1-01–M1-08 protected files, Cycle 0 ZIP, and Cycle 1 ZIP (`52` protected files unchanged).

---

## 3. Verified Execution Summary

| Command | Result | Observed Counts |
|---|---|---|
| `pnpm --filter @niop/storage-ports test` | Exit `0` | `5` files, `28` tests passed (`index.test.ts` 3, `storage-adapter.test.ts` 6, `background-execution.test.ts` 4, `corrective-cycle1-regressions.test.ts` 8, `corrective-cycle2-regressions.test.ts` 7) |
| `pnpm --filter @niop/workflow-sdk test` | Exit `0` | `2` files, `33` tests passed |
| `pnpm --filter @niop/integration-sdk test` | Exit `0` | `9` files, `56` tests passed |
| `pnpm build` | Exit `0` | `9` workspace build projects succeeded |
| `pnpm typecheck` | Exit `0` | `9` workspace typecheck projects succeeded |
| `pnpm test` | Exit `0` | `30` test files (`233` tests) passed across all packages, `apps/api`, and `tests/architecture.test.ts` |
| `pnpm test:architecture` | Exit `0` | `1` file, `3` architecture/boundary tests passed |
| `git diff --check` | Exit `0` | Clean whitespace/conflict check |
