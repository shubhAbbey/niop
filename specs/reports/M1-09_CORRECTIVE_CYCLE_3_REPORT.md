# NIOP MVP-1 — M1-09 Corrective Cycle 3 Report
## Remove Public Authority Introspection, Isolate Internal Resolvers & Deep-Freeze Scope Snapshots

**Status:** `IMPLEMENTED — PENDING INDEPENDENT RE-REVIEW AND EXPLICIT OWNER ACCEPTANCE`  
**Milestone:** M1-09 — Storage Abstraction, In-Memory Persistence & Background Execution  
**Branch:** `test_dev`  
**Baseline Committed HEAD:** `42ef9472255b3ef9117600c3338be6beef784b66`  
**Preserved Review Archives:**
- Cycle 0: `artifacts/reviews/M1-09-IMPLEMENTATION-REVIEW.zip` (`68FBCB2EF90E6631B86A92D725D2FAD5E0E72B02B01B0E6C31D318B724D5ECF7`, unchanged)
- Cycle 1: `artifacts/reviews/M1-09-CORRECTIVE-CYCLE-1-REVIEW.zip` (`06A9A1EDDD9EF3C2C27477FE0795AA6F6146E11AA7FAF571436D7BE742B76EDF`, unchanged)
- Cycle 2: `artifacts/reviews/M1-09-CORRECTIVE-CYCLE-2-REVIEW.zip` (`97C8EAFAF7865F941FF33F76EE28500C53FDAF0CAE9FDDE6EC314387C1564053`, unchanged)

---

## 1. Security Finding Resolved (Public Authority Introspection Leak)

1. **Removed `readTrustedStorageScope` and internal authority resolvers from public exports (`packages/storage-ports/src/index.ts`, `packages/storage-ports/src/authority-internals.ts`):**
   - Removed the re-export of `readTrustedStorageScope`, `resolveAuthoritativeTenantScope`, and `resolveAuthoritativeSystemWorker` from `packages/storage-ports/src/index.ts`.
   - Made `readTrustedStorageScope` strictly non-exported inside `packages/storage-ports/src/authority-internals.ts`, leaving no runtime or `.d.ts` path by which an ordinary consumer holding a `TrustedTenantScope` can retrieve `SealedScopeSnapshot`, `rawContextSnapshot`, `authority`, or `authority.deactivate()`.
   - Kept `package.json` `"exports": { ".": { "types": "./dist/index.d.ts", "default": "./dist/index.js" } }` intact so external subpath imports (`@niop/storage-ports/authority-internals`, `@niop/storage-ports/dist/authority-internals.js`) reject cleanly at module resolution.
   - Confirmed repository-wide via search across `packages/`, `apps/`, and `tests/` that zero consumers outside `packages/storage-ports/src/` imported `readTrustedStorageScope`, `resolveAuthoritativeTenantScope`, or `resolveAuthoritativeSystemWorker`.

2. **Deep-Froze `rawContextSnapshot` and `SealedScopeSnapshot` (`packages/storage-ports/src/authority-internals.ts`):**
   - Cloned and deeply froze `rawContextSnapshot` via `deepFreezeStorageValue(clonePlainStorageValue(...))` and froze `SealedScopeSnapshot` via `Object.freeze(...)` before storing inside the module-private `WeakMap` (`sealedScopes`).

3. **Documented Trusted Composition Pattern & Added Deterministic Regression Suite (`docs/adr/ADR-009-in-memory-persistence-and-background-execution.md`, `packages/storage-ports/README.md`, `packages/storage-ports/src/corrective-cycle3-regressions.test.ts`):**
   - Documented how privileged server composition creates `acceptedAuthority` (`createTenantScopeAuthority`) / `acceptedSystemWorkerAuthority` (`createSystemWorkerAuthority`) inside the composition boundary and injects them into `InMemoryStorageAdapter` / `InMemoryBackgroundExecutor`, passing only opaque `TrustedTenantScope` / `SystemWorkerHandle` values to downstream consumers.
   - Added deterministic regression tests **A13–A20** verifying zero public runtime/declaration exposure of internal helpers, canary raw-context secret isolation, blocked subpath imports, preserved legitimate storage/object/background operations, and live membership + `authority.deactivate()` execution-time revalidation (`0` handler runs).

---

## 2. Changed & Added Files (Cycle 2 → Cycle 3)

- **Modified:**
  - `packages/storage-ports/src/index.ts`
  - `packages/storage-ports/src/authority-internals.ts`
  - `packages/storage-ports/src/storage-adapter.test.ts` (moved internal `resolveAuthoritativeTenantScope` test import to `./authority-internals.js`)
  - `packages/storage-ports/src/corrective-cycle1-regressions.test.ts` (moved internal `resolveAuthoritativeTenantScope` test import to `./authority-internals.js`)
  - `packages/storage-ports/README.md`
  - `docs/adr/ADR-009-in-memory-persistence-and-background-execution.md`
  - `specs/NIOP_MVP1_REQUIREMENT_TRACEABILITY.md`
  - `specs/reports/M1-09_SCOPE_AND_DEPENDENCY_REPORT.md`
  - `specs/reports/M1-09_IMPLEMENTATION_REPORT.md`
- **Added:**
  - `packages/storage-ports/src/corrective-cycle3-regressions.test.ts` (`2` deterministic suites covering Tests A13–A20)
  - `specs/reports/M1-09_CORRECTIVE_CYCLE_3_REPORT.md`
- **Deleted:** None (`0` files).
- **Preserved:** `packages/storage-ports/src/repository-ports.ts`, all `50` M1-01–M1-08 protected files, and Cycle 0, Cycle 1, and Cycle 2 review ZIPs (`53` protected files unchanged).

---

## 3. Verified Execution Summary

| Command | Result | Observed Counts |
|---|---|---|
| `pnpm --filter @niop/storage-ports test` | Exit `0` | `6` files, `30` tests passed (`index.test.ts` 3, `storage-adapter.test.ts` 6, `background-execution.test.ts` 4, `corrective-cycle1-regressions.test.ts` 8, `corrective-cycle2-regressions.test.ts` 7, `corrective-cycle3-regressions.test.ts` 2) |
| `pnpm --filter @niop/workflow-sdk test` | Exit `0` | `2` files, `33` tests passed |
| `pnpm --filter @niop/integration-sdk test` | Exit `0` | `9` files, `56` tests passed |
| `pnpm build` | Exit `0` | `9` workspace build projects succeeded |
| `pnpm typecheck` | Exit `0` | `9` workspace typecheck projects succeeded |
| `pnpm test` | Exit `0` | `31` test files (`235` tests) passed across all packages, `apps/api`, and `tests/architecture.test.ts` |
| `pnpm test:architecture` | Exit `0` | `1` file, `3` architecture/boundary tests passed |
| `git diff --check` | Exit `0` | Clean whitespace/conflict check |
