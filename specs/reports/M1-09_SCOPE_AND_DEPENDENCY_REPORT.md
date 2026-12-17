# NIOP MVP-1 — M1-09 Scope, Package Placement, and Dependency Report

**Milestone:** M1-09 — Storage Abstraction, In-Memory Persistence, and Background Execution (Corrective Cycle 6)  
**Author:** Antigravity (AGY)  
**Date:** 2026-12-17  
**Baseline HEAD:** `42ef9472255b3ef9117600c3338be6beef784b66` (`test_dev`)

---

## 1. Repository Baseline & Package Constraint Analysis

The workspace architecture enforcement suite (`tests/architecture.test.ts`) enforces:
1. Strictly **8** workspace packages under `packages/`.
2. Acyclic `@niop/*` dependency graph (`@niop/storage-ports -> @niop/authorization -> @niop/core-contracts`).
3. Zero durable DB/queue client libraries (`node:crypto` and `node:async_hooks` only).
4. Zero imports from `apps/`, `modules/`, `agents/`, `workflows/`, or `integrations/`.

**Package Boundary & M1-01 Preservation:**
- Bundled `@niop/storage-ports/dist/index.js` via `packages/storage-ports/scripts/build-dist.mjs` (deleting `dist/authority-internals.d.ts` and omitting standalone `authority-internals.js` and `trusted-composition.js`), plus `apps/api/scripts/build-api.mjs` bundling exclusively into `apps/api/dist/main.js` (exporting only `createNiopApiApp`).
- Preserved M1-01 `packages/storage-ports/src/repository-ports.ts` byte-for-byte unchanged (`55/56` Cycle 5 baseline entries preserved unchanged relative to Cycle 5: `49/50` M1-01–M1-08 protected files + all `6` prior M1-09 Cycle 0–5 review archives byte-for-byte unchanged; `apps/api/src/main.ts` matches its Cycle 4 hash unchanged).

---

## 2. Workstream & Corrective Cycle 5 Mapping

| Workstream | Delivered Cycle 0–6 Artifacts |
|---|---|
| A — Hermetically Sealed Exclusive Application Composition (No `file://` `.js` Bypass) | Removed `trusted-composition.ts` & single-use latch; `@niop/storage-ports` `scripts/build-dist.mjs` emits only bundled `dist/index.js` + public `.d.ts` (zero `dist/authority-internals.js` or `dist/trusted-composition.js`); `apps/api/src/storage-composition.ts` bundled privately into `apps/api/dist/main.js` (exporting only `createNiopApiApp`); proven by fresh Node.js subprocess tests (`corrective-cycle6-regressions.test.ts` A4, `apps/api/src/corrective-cycle6-composition.test.ts`) |
| B — Authoritative Revocation & Linearization Fencing + Atomic Leases/Revisions | `AuthoritativeWorkerSecurityAuthority` in `authority-internals.ts` owning live M1-03 RBAC/policy + `#consistencyLock` + monotonic global/worker revisions + pending-mutation tracking + synchronous Stage-2 verification inside `OUTBOX_LOCK_KEY` / `QUEUE_LOCK_KEY`; plus unified `InternalClaimLease` & monotonic `#objectRevisionCounters` (`corrective-cycle6-regressions.test.ts` B1–B22) |
| C — Live Worker Identity Resolution, Epoch Non-Revival & Capability Integrity | Live principal status validation (`deactivated`, `suspended`, `deleted`, identity mismatch, ambiguous, malformed, unavailable, forged handle) across all 6 worker operations + per-worker `#deactivationGenerations` preventing stale handle revival on reactivation (`corrective-cycle6-regressions.test.ts` C1–C12) + Cycle 2 complete capability validation & tamper detection |

---

## 3. Dependency Impact Summary

- Workspace dependencies: `@niop/core-contracts` (`workspace:*`) and sibling foundation package `@niop/authorization` (`workspace:*`) in `packages/storage-ports/package.json` (linked offline in `pnpm-lock.yaml`).
- Zero external npm, DB, or distributed-queue packages added.
- `49/50` M1-01–M1-08 protected files (`apps/api/src/main.ts` retains its Cycle 4 bootstrap integration unchanged) + all `6` prior M1-09 Cycle 0–5 review archives (`55/56` Cycle 6 preservation baseline entries) preserved byte-for-byte unchanged; `M1-10` through `M1-14` NOT started.
