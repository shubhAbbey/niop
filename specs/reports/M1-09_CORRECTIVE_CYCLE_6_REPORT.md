# NIOP MVP-1 — M1-09 Corrective Cycle 6 Report
## Exclusive Composition, Authoritative Revocation Fencing & Live Worker Identity

**Status:** `IMPLEMENTED — PENDING INDEPENDENT RE-REVIEW AND EXPLICIT OWNER ACCEPTANCE`  
**Milestone:** M1-09 — Storage Abstraction, In-Memory Persistence, and Background Execution  
**Corrective Cycle:** Cycle 6 (remediating independent Cycle 5 review Blockers A, B, and C)  
**Branch:** `test_dev`  
**Committed HEAD:** `42ef9472255b3ef9117600c3338be6beef784b66`  
**Date:** 2026-12-17  

---

## 1. Executive Summary

Corrective Cycle 6 resolves all three security blockers identified during the independent review of Cycle 5 while preserving every Cycle 1–4 fix, `49/50` protected M1-01–M1-08 baseline files (`apps/api/src/main.ts` retains its Cycle 4 hash unchanged), and all prior review archives under ADR-008 Option A:

1. **Workstream A — Hermetically Sealed Exclusive Trusted Composition:** Removed `packages/storage-ports/src/trusted-composition.ts` and `claimExclusiveApiStorageCompositionFactory()` completely; bundled `@niop/storage-ports` into a single `dist/index.js` + stripped internal `.d.ts` files (`authority-internals.d.ts`, `trusted-composition.d.ts` deleted); moved server composition strictly inside `apps/api/src/storage-composition.ts` and bundled `apps/api` exclusively into `apps/api/dist/main.js` (exporting only `createNiopApiApp`). Fresh Node.js subprocess probes confirm both subpath imports (`ERR_PACKAGE_PATH_NOT_EXPORTED`) and direct `file://` URL imports of standalone privileged modules (`ERR_MODULE_NOT_FOUND`) fail closed.
2. **Workstream B — Coordinated Authoritative Revocation & Linearization Fencing:** Added `AuthoritativeWorkerSecurityAuthority` in `packages/storage-ports/src/authority-internals.ts` owning live principals, deactivation generations, tenant memberships, M1-03 RBAC (`InMemoryRbacDirectory` + `RbacAuthorizationService` + `ContextualPolicyEvaluator`), monotonic global/worker revisions, and synchronous pending-mutation tracking under `#consistencyLock`, paired with synchronous Stage-2 verification (`verifyWorkerDecisionInLockSync`) inside `OUTBOX_LOCK_KEY` and `QUEUE_LOCK_KEY` without lock inversion or deadlocks (`B1–B22`).
3. **Workstream C — Live Worker Identity Resolution & Deactivation Epoch Non-Revival:** Provisioning no longer treats initial `principalSnapshot` status as standing proof of liveness. Every privileged operation (`outbox.claimPending`, `markDispatched`, `markFailed`; `queue.claimPending`, `ack`, `nack`) verifies live `Principal` status (`active` only), exact identity attributes (`actorId`, `subject`, `provider`), per-worker `deactivationGeneration` (`provisionedEpoch` ensuring reactivation never silently revives stale pre-deactivation handles), live membership, and live RBAC before storage mutation (`C1–C12`), emitting non-secret `worker.authorization_denied` audits cleanly.

---

## 2. Remediated Findings & Concrete Mechanisms

### Workstream A — Composition & `file://` Distribution Boundary
- **Root Cause in Cycle 5:** `packages/storage-ports/dist/` emitted separate `trusted-composition.js` and `authority-internals.js` files reachable via direct `file://` URLs, and `claimExclusiveApiStorageCompositionFactory()` used a first-caller-wins module latch.
- **Cycle 6 Fix:**
  - Deleted `packages/storage-ports/src/trusted-composition.ts`.
  - Added `packages/storage-ports/scripts/build-dist.mjs`: cleans `dist/`, emits public `.d.ts` files (`authority-internals.d.ts` deleted), and bundles `src/index.ts` strictly into `dist/index.js` via `esbuild` so zero standalone privileged `.js` files exist on disk.
  - Moved composition into `apps/api/src/storage-composition.ts` (`createNiopApiStorageComposition`) and bundled `apps/api/src/main.ts` into `apps/api/dist/main.js` via `apps/api/scripts/build-api.mjs` (exporting only `createNiopApiApp`; zero standalone `dist/storage-composition.js`).
  - Removed the single-use latch so legitimate multiple server/test instances construct cleanly while validating M1-02 `DetailedTenantContextResolverPort`, `deriveVerifiedTenantContext`, and M1-03 `AuthorizationServicePort` fail-closed.

### Workstream B — Authoritative Coordinator & Stage-2 Lock Linearization
- **In-Process Atomic Boundary:** `AuthoritativeWorkerSecurityAuthority` executes all permission grants/revocations, role registrations/suspensions, role-permission changes, assignments/revocations, membership updates, policy rule updates, and principal lifecycle changes under `#consistencyLock`, incrementing `#pendingGlobalMutations` / `#pendingWorkerMutations` synchronously on invocation and advancing monotonic `#globalPolicyAndRoleRevision` / `#workerRevisions` atomically with M1-03 `InMemoryRbacDirectory` + `RbacAuthorizationService` rebuilds.
- **Lock-Safe Commit Verification:**
  - Stage 1 (`beginSystemWorkerOperationAuth`) captures baseline revisions outside storage locks and runs async checks (RBAC + membership + optional external lookup/policy/pre-lock test hook), rejecting stale decisions immediately on post-await revision/pending mismatch.
  - Stage 2 (`revalidateSystemWorkerInLock` via shared `executeAuthorizedWorkerStorageOp` inside `OUTBOX_LOCK_KEY` / `QUEUE_LOCK_KEY`) runs synchronously (`verifyWorkerDecisionInLockSync`) checking zero pending mutations, exact revision match, live principal active status & provenance, live membership active status, active RBAC assignment/role/permission grants, and contextual policy rules—with zero secondary async locks and zero deadlocks.
- **Honest External vs. In-Process Boundary:** Atomic Stage-2 commit fencing strictly covers NIOP's authoritative in-process `AuthoritativeWorkerSecurityAuthority` state. External caller-injected async `AuthorizationServicePort` / `DetailedTenantContextResolverPort` / `LivePrincipalResolverPort` adapters cannot participate in cross-process locks until durable transactional storage lands in M1-14; NIOP checks their responses in Stage 1 and fences every decision against in-process revisions prior to commit.

### Workstream C — Live Worker Identity & Deactivation Epoch Enforcement
- **Exact Rejection Matrix Verified (`C1–C12`):**
  - `deactivated` / `suspended` / `invited` principal -> `stale_worker_handle_after_deactivation` / `principal_deactivated` / `principal_suspended` / `principal_inactive`.
  - Deleted / missing principal -> `stale_worker_handle_after_deactivation` / `principal_not_found`.
  - Substituted `subject` or `provider` or external `actorId` mismatch -> `stale_worker_handle_after_deactivation` / `worker_identity_mismatch`.
  - Ambiguous external principal lookup (`Array.length > 1`) -> `worker_identity_ambiguous`.
  - Malformed external principal payload -> `worker_identity_invalid`.
  - Throwing / unavailable external principal resolver -> `worker_identity_unavailable`.
  - Forged non-sealed `SystemWorkerHandle` referencing active worker ID -> `trusted_system_worker_required` synchronously at `asSystemWorker()`.
  - Reactivating a deactivated/deleted principal (`reactivatePrincipal`) -> old pre-deactivation handle retains earlier `provisionedEpoch` (`< #deactivationGenerations.get(workerId)`) and remains rejected (`stale_worker_handle_after_deactivation`); only a freshly provisioned handle succeeds (`C11`).
  - Zero storage mutations on denied operations; sanitized `worker.authorization_denied` audits emitted with zero credentials/secrets (`C10`).

---

## 3. Verification Summary

All 9 required post-final-edit commands executed cleanly (logged verbatim in `scratch/m109_c6_verification.log`):
- `pnpm --filter @niop/storage-ports build` — Exit `0` (`dist/index.js` + public `.d.ts` only)
- `pnpm --filter @niop/storage-ports typecheck` — Exit `0`
- `pnpm --filter @niop/storage-ports test` — Exit `0` (`9` files, `47` tests passed; `0` skipped, `0` failed)
- `pnpm --filter @niop/api test` — Exit `0` (`5` files, `32` tests passed; `0` skipped, `0` failed)
- `pnpm build` — Exit `0` (`9/9` workspace projects built)
- `pnpm typecheck` — Exit `0` (`9/9` workspace projects typechecked)
- `pnpm test` — Exit `0` (`36` files, `257` tests passed across all packages, `apps/api`, and `tests/architecture.test.ts`; `0` skipped, `0` failed)
- `pnpm test:architecture` — Exit `0` (`1` file, `3` architecture/boundary tests passed)
- `git diff --check` — Exit `0`

---

## 4. Changed Files Inventory (Cycle 6 Scope)

- Modified/Added Source & Build:
  - `packages/storage-ports/src/authority-internals.ts`
  - `packages/storage-ports/src/in-memory-storage.ts`
  - `packages/storage-ports/scripts/build-dist.mjs` (new)
  - `packages/storage-ports/package.json`
  - Deleted: `packages/storage-ports/src/trusted-composition.ts`
  - `apps/api/src/storage-composition.ts`
  - `apps/api/scripts/build-api.mjs` (new)
  - `apps/api/package.json`
  - `apps/api/tsconfig.json`
- Modified/Added Tests:
  - `packages/storage-ports/src/corrective-cycle4-regressions.test.ts` (adapted harness without deleted `trusted-composition.ts`; stronger `dist/` omission checks)
  - `packages/storage-ports/src/corrective-cycle5-regressions.test.ts` (adapted harness & dist omission checks)
  - `packages/storage-ports/src/corrective-cycle6-regressions.test.ts` (new; A4 subprocess + B1–B22 + C1–C12)
  - `apps/api/src/storage-composition.test.ts` (updated deleted-module assertion)
  - `apps/api/src/corrective-cycle6-composition.test.ts` (new; A1–A4 `apps/api/dist/main.js` subprocess + composition fencing + C11)
- Documentation & Governance:
  - `packages/storage-ports/README.md`
  - `docs/adr/ADR-009-in-memory-persistence-and-background-execution.md`
  - `specs/NIOP_MVP1_REQUIREMENT_TRACEABILITY.md`
  - `specs/reports/M1-09_SCOPE_AND_DEPENDENCY_REPORT.md`
  - `specs/reports/M1-09_IMPLEMENTATION_REPORT.md`
  - `specs/reports/M1-09_CORRECTIVE_CYCLE_6_REPORT.md` (new)

---

## 5. Final Status & Release Boundary

**Final Status:** `IMPLEMENTED — PENDING INDEPENDENT RE-REVIEW AND EXPLICIT OWNER ACCEPTANCE`  
ADR-008 Option A remains strictly preserved; ephemeral storage/execution is NOT production-ready, and M1-10 through M1-14 were NOT started.
