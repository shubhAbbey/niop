# NIOP MVP-1 — M1-09 Corrective Cycle 5 Report
## Exclusive Trusted Composition Boundary & Live System-Worker Authorization

**Status:** `IMPLEMENTED — PENDING INDEPENDENT RE-REVIEW AND EXPLICIT OWNER ACCEPTANCE`  
**Milestone:** M1-09 — Storage Abstraction, In-Memory Persistence & Background Execution  
**Branch:** `test_dev`  
**Baseline Committed HEAD:** `42ef9472255b3ef9117600c3338be6beef784b66`  
**Preserved Review Archives:**
- Cycle 0: `artifacts/reviews/M1-09-IMPLEMENTATION-REVIEW.zip` (`68FBCB2EF90E6631B86A92D725D2FAD5E0E72B02B01B0E6C31D318B724D5ECF7`, unchanged)
- Cycle 1: `artifacts/reviews/M1-09-CORRECTIVE-CYCLE-1-REVIEW.zip` (`06A9A1EDDD9EF3C2C27477FE0795AA6F6146E11AA7FAF571436D7BE742B76EDF`, unchanged)
- Cycle 2: `artifacts/reviews/M1-09-CORRECTIVE-CYCLE-2-REVIEW.zip` (`97C8EAFAF7865F941FF33F76EE28500C53FDAF0CAE9FDDE6EC314387C1564053`, unchanged)
- Cycle 3: `artifacts/reviews/M1-09-CORRECTIVE-CYCLE-3-REVIEW.zip` (`FF75FB66C6E917D870B7A4EC638E382DCC270D867C289A5CD7BA9A74C6E785D2`, unchanged)
- Cycle 4: `artifacts/reviews/M1-09-CORRECTIVE-CYCLE-4-REVIEW.zip` (`966384516A3C109792592CCF284341E595C80BC498658915B6826518119FBB3E`, unchanged)

---

## 1. Workstream A — Exclusive Trusted Application-Composition Boundary

1. **Public API Removal & Package Export Map Enforcement (`packages/storage-ports/src/index.ts`, `package.json`, `dist/index.d.ts`):**
   - Removed `export * from "./trusted-composition.js";` from `packages/storage-ports/src/index.ts`, removing `createTrustedServerStorageComposition`, `TrustedServerStorageComposition`, `TrustedServerStorageCompositionOptions`, and `claimExclusiveApiStorageCompositionFactory` from all ordinary public runtime exports and generated public `dist/*.d.ts` files.
   - Kept `packages/storage-ports/package.json` `"exports"` strictly as `{ ".": { "types": "./dist/index.d.ts", "default": "./dist/index.js" } }`, ensuring pure Node.js ESM (`ERR_PACKAGE_PATH_NOT_EXPORTED`) and Vite/Vitest block all subpath imports (`@niop/storage-ports/trusted-composition`, `@niop/storage-ports/authority-internals`, `@niop/storage-ports/internal/api-composition`, `@niop/storage-ports/dist/...`).

2. **Exclusive Bootstrap Registrar & Real `apps/api` Integration (`packages/storage-ports/src/trusted-composition.ts`, `apps/api/src/storage-composition.ts`, `apps/api/src/main.ts`):**
   - `packages/storage-ports/src/trusted-composition.ts` makes `createTrustedServerStorageCompositionInternal` module-private (unexported) and exposes strictly `claimExclusiveApiStorageCompositionFactory()`, protected by a one-shot claim latch (`exclusiveCompositionClaimed`).
   - `apps/api/src/storage-composition.ts` claims the factory **once** at server bootstrap load (`const createServerComposition = internalCompositionModule.claimExclusiveApiStorageCompositionFactory()`) and never exports it. Any second attempt to claim the registrar in the process throws `StorageError("unauthorized_access", "exclusive_api_composition_already_claimed")`.
   - `apps/api/src/main.ts` (`createNiopApiApp` -> `createNiopApiStorageComposition`) continues to construct `InMemoryStorageAdapter`, `InMemoryBackgroundExecutor`, consumer-safe `storageServices` (`storage`, `background`, `issueTenantScope`, `openTenantRepository`), and `shutdown()`, preserving `STO-004` production fail-closed checks and all `23` existing M1-02/M1-06 tests in `apps/api/src/main.test.ts`.

3. **Dependency Provenance & Ordinary Consumer Exclusion:**
   - Every tenant scope and worker handle requires `@niop/authorization`'s M1-02 WeakMap provenance (`deriveVerifiedTenantContext`) plus live `DetailedTenantContextResolverPort.resolveDetailed(...)` checks against active principal/installation/membership state.
   - Ordinary `@niop/storage-ports` consumers cannot mint tenant or worker authorities, substitute mock resolvers/authorizers, reach `.deactivate()`, or inspect `SealedScopeSnapshot` / `rawContextSnapshot`.

---

## 2. Workstream B — Operation-Time System-Worker Authorization & Concurrency Semantics

1. **Exact Operation-to-Role-and-Permission Mapping:**

| Subsystem Operation | Required Worker Role | Live Required RBAC Permission (`action`) | `resourceType` | Target `resourceId` |
|---|---|---|---|---|
| Initial Outbox Worker Provisioning | `system_outbox_worker` | `storage.outbox_worker.execute` | `system_outbox_worker` | `resourceId ?? workerId` |
| Initial Queue Worker Provisioning | `system_queue_worker` | `storage.queue_worker.execute` | `system_queue_worker` | `resourceId ?? workerId` |
| `outbox.claimPending(limit)` | `system_outbox_worker` | `storage.outbox_worker.claim` | `system_outbox_worker` | `worker.workerId` |
| `outbox.markDispatched(eventId, opts)` | `system_outbox_worker` | `storage.outbox_worker.mark_dispatched` | `system_outbox_worker` | `eventId` |
| `outbox.markFailed(eventId, reason, opts)` | `system_outbox_worker` | `storage.outbox_worker.mark_failed` | `system_outbox_worker` | `eventId` |
| `queue.claimPending(topic, limit)` | `system_queue_worker` | `storage.queue_worker.claim` | `system_queue_worker` | `topic` |
| `queue.ack(messageId, opts)` | `system_queue_worker` | `storage.queue_worker.ack` | `system_queue_worker` | `messageId` |
| `queue.nack(messageId, requeue, reason, opts)` | `system_queue_worker` | `storage.queue_worker.nack` | `system_queue_worker` | `messageId` |

2. **Safe Two-Stage Protocol & Per-Worker Epoch Fencing (`authority-internals.ts`, `in-memory-storage.ts`, `trusted-composition.ts`):**
   - **Stage 1 (`beginSystemWorkerOperationAuth` — outside storage locks):** Validates sealed handle provenance, exact authority match, active authority state, and required role; captures `opGlobalEpoch` and `opWorkerEpoch`; and invokes `systemWorkerLiveAuthorizers` without holding `OUTBOX_LOCK_KEY` or `QUEUE_LOCK_KEY`. Inside the authorizer, live principal status, live `DetailedTenantContextResolverPort` membership, and live M1-03 `AuthorizationServicePort.authorize()` are executed fresh per call (no `allowed: true` caching). Denials increment `workerRevocationEpochs` for that `workerId`, emit non-secret `worker.authorization_denied` audit events (retaining `actorId` and target `tenantId` where applicable without exposing tokens/secrets/snapshots), and abort before acquiring any storage lock (`0` record mutations).
   - **Stage 2 (`revalidateSystemWorkerInLock` — inside `withKeyLock`):** Atomically re-checks authority liveness, handle validity, role match, and combined global + per-worker `revocationEpoch` before executing any outbox/queue state transition (`stale_worker_authorization_revoked` if a newer denial or authority deactivation superseded an in-flight slow authorization). Existing `claimToken`, owner identity, lease expiry, and generation protections remain unchanged.

---

## 3. Files Changed & Added (Cycle 4 → Cycle 5)

- **Modified:**
  - `packages/storage-ports/src/index.ts` *(removed `export * from "./trusted-composition.js";`)*
  - `packages/storage-ports/src/trusted-composition.ts` *(removed public composition export; restricted to single-use `claimExclusiveApiStorageCompositionFactory()`; added live `registerSystemWorkerLiveAuthorizer` & per-operation RBAC/membership checks)*
  - `packages/storage-ports/src/authority-internals.ts` *(added `registerSystemWorkerLiveAuthorizer`, `beginSystemWorkerOperationAuth`, `revalidateSystemWorkerInLock`, per-worker `workerRevocationEpochs`)*
  - `packages/storage-ports/src/in-memory-storage.ts` *(upgraded all 6 outbox/queue worker operations to two-stage live authorization + denial audit events)*
  - `packages/storage-ports/src/corrective-cycle4-regressions.test.ts` *(asserts absence of `createTrustedServerStorageComposition` & `claimExclusiveApiStorageCompositionFactory` from public `@niop/storage-ports`; updated internal fixture permissions)*
  - `apps/api/src/storage-composition.ts` *(claims single-use factory at module load via compiled `packages/storage-ports/dist/trusted-composition.js`)*
  - `apps/api/src/main.ts` *(retained Cycle 4 bootstrap integration; imports `SystemWorkerCompositionOptions`, `TaskExecutionAuthorizer`, and `TrustedServerStorageServices` cleanly through `storage-composition.ts`)*
  - `apps/api/src/storage-composition.test.ts` *(updated operation permissions and added Cycle 5 exclusive-claim & live revocation tests)*
  - `packages/storage-ports/README.md`, `docs/adr/ADR-009-in-memory-persistence-and-background-execution.md`, `specs/NIOP_MVP1_REQUIREMENT_TRACEABILITY.md`, `specs/reports/M1-09_SCOPE_AND_DEPENDENCY_REPORT.md`, `specs/reports/M1-09_IMPLEMENTATION_REPORT.md`
- **Added:**
  - `packages/storage-ports/src/corrective-cycle5-regressions.test.ts` *(A1–A5 including pure Node.js ESM check + B1–B22 concurrency/revocation tests)*
  - `specs/reports/M1-09_CORRECTIVE_CYCLE_5_REPORT.md`
- **Deleted:** None (`0` files).
- **Preservation Status:** `54` of `55` Cycle 5 baseline files (`49/50` M1-01–M1-08 protected files including `apps/api/src/main.test.ts` and `packages/storage-ports/src/repository-ports.ts`, plus all `5` prior M1-09 Cycle 0–4 review ZIPs) are byte-for-byte `UNCHANGED` relative to the Cycle 4 baseline (`apps/api/src/main.ts` adjusted its TypeScript type-only import source cleanly from `@niop/storage-ports` to `./storage-composition.js` while retaining all M1-02/M1-06/M1-09 bootstrap behavior).

---

## 4. Remaining Limitations (Honest Release Classification)

- **Not Production-Ready:** All persistence, object storage, outbox/queue state, idempotency entries, and background tasks remain strictly in-memory and process-local (`durability: "ephemeral"`, `sharedAcrossInstances: false`) under ADR-008 Option A. State is lost on restart, crash, or `dispose()`.
- **Deferred to M1-14:** Durable database/object/queue adapters, distributed locks/schedulers, and production connector wiring (`STO-004` rejects guarded ephemeral storage/execution in `"production"`).
