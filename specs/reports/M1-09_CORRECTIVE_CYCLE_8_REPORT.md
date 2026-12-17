# NIOP MVP-1 — M1-09 Corrective Cycle 8 Report
## Identity Resolver Fencing, Lifecycle Generation Safety, Actor Identity Integrity & Independent Package Installation

> **Formal Closure Note (2026-12-17):** Following independent review of this Cycle 8 submission (`167D4F9A6A650AB2E8BA4C455089D1E3D150AE72B6ADE46E07D26775FBE3D487`), the owner issued explicit `ACCEPT` on **2026-12-17**. Formal closeout is recorded in [M1-09_FINAL_ACCEPTANCE_AND_CLOSURE.md](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/specs/reports/M1-09_FINAL_ACCEPTANCE_AND_CLOSURE.md). Historical Cycle 8 evidence remains preserved below verbatim.

**Final Status:** `IMPLEMENTED — PENDING INDEPENDENT RE-REVIEW AND EXPLICIT OWNER ACCEPTANCE`
**Milestone:** M1-09 — Storage Abstraction, In-Memory Persistence, and Background Execution
**Cycle:** Corrective Cycle 8
**Branch:** `test_dev`
**Committed Base HEAD:** `42ef9472255b3ef9117600c3338be6beef784b66`
**Architecture Baseline:** ADR-008 Option A + Owner-Approved Cycle 7 Option 1 preserved
**Date:** 2026-12-17

---

## 1. Executive Summary

Corrective Cycle 8 resolves all four blockers identified in independent review of Cycle 7:

1. **C8-01 — Authoritative Identity Resolver Binding (`Workstream A`):**
   - Removed `#livePrincipalResolverOverride` from `InMemoryAuthoritativeIdentityDirectory` (`packages/authorization/src/identity.ts`); `setLivePrincipalResolverOverride()` fails closed synchronously with `Error("authoritative_identity_fencing_required")`.
   - Bound `resolveLivePrincipal` via `Object.defineProperty(..., { writable: false, configurable: false })` strictly to the directory's `#resolveLivePrincipalInternal` method reading `#principals`.
   - Added `verifyAuthoritativeDirectoryBindingSync?(directory, resolveLivePrincipalFn)` to `SyncIdentityFencingOracle` (`packages/core-contracts/src/index.ts`), implemented strictly inside `InMemoryAuthoritativeIdentityDirectory.getSyncFencingOracle()`, and enforced in `AuthoritativeWorkerSecurityAuthority` (`packages/storage-ports/src/authority-internals.ts`) across constructor validation, Stage-1 pre-lock entry, post-hook recheck, and Stage-2 commit lock (`verifyWorkerDecisionInLockSync`), together with explicit Stage-1 post-hook and Stage-2 `hasPendingIdentityMutationsSync` / `hasPendingAuthMutationsSync` checks.

2. **C8-02 — Monotonic Lifecycle Generation Across All Mutation Paths (`Workstream B`):**
   - Centralized generation increments inside `InMemoryAuthoritativeIdentityDirectory.#advanceLifecycleGeneration(actorId)` and tracked deletions via `#deletedPrincipals`.
   - `upsertPrincipal()` validates status before mutation (routing terminal `"deleted"` cleanly through `deletePrincipal()`, rejecting unknown statuses with `invalid_principal`), clears stale deletion markers only after advancing `#deactivationGenerations` on any transition away from `"active"`, any reactivation into `"active"`, any post-deletion recreation, or any `subject`/`provider` change.
   - `activatePrincipal()`, `deactivatePrincipal()`, `suspendPrincipal()`, `deletePrincipal()`, and `substitutePrincipal()` all share the strictly monotonic generation rule without rollback (`#deactivationGenerations` never decreases).

3. **C8-03 — Same-Actor Substitution & Oracle Actor-ID Provenance (`Workstream C`):**
   - Enforced same-actor substitution in `InMemoryAuthoritativeIdentityDirectory.substitutePrincipal(actorId, replacement)`: validates inputs and enforces `replacement.actorId === actorId` + principal existence **before** mutating any map or counter (leaving both principals, revisions, generations, and memberships untouched on rejection), advances `#deactivationGenerations` and actor revisions atomically, and transfers zero memberships.
   - Enforced `principal.actorId === actorId` in `verifyLiveIdentitySync`, `resolveLivePrincipal`, and `AuthoritativeWorkerSecurityAuthority.issueWorkerHandle()`.

4. **C8-04 — Independently Installable Package Tarball (`Workstream D`):**
   - Removed runtime `@niop/authorization` value import/re-export from `packages/storage-ports/src/authority-internals.ts` (`dist/index.js` contains zero `@niop/*` imports).
   - Moved `@niop/authorization` and `@niop/core-contracts` in `packages/storage-ports/package.json` from `"dependencies"` to `"devDependencies"`, eliminating `workspace:*` runtime protocols from published tarballs while keeping monorepo builds and `tests/architecture.test.ts` intact.
   - Extended `packages/storage-ports/scripts/build-dist.mjs` to emit `dist/shared-contracts.d.ts` and rewrite `@niop/core-contracts` type-only imports in public `.d.ts` files, failing build if any `@niop/` specifier or unbundled privileged symbol appears in `dist/`.
   - Proven in a genuinely isolated directory outside the NIOP workspace (`os.tmpdir()`) using real `npm install <tarball.tgz>` (no symlinks, no manually copied `node_modules`), Node ESM import smoke tests, strict `tsc --noEmit` compilation (`skipLibCheck: false`), blocked internal subpaths, absent `src/`/`scripts/`, and relocated `.tgz` installation (`corrective-cycle8-consumer-install.test.ts`).

---

## 2. Exact Cycle 8 Source Changes & Explanations

| File | Scope / Change Summary |
|---|---|
| `packages/core-contracts/src/index.ts` | Minimal additive optional method `verifyAuthoritativeDirectoryBindingSync?(directory: object, resolveLivePrincipalFn: unknown): boolean` on `SyncIdentityFencingOracle`. |
| `packages/authorization/src/identity.ts` | Removed `#livePrincipalResolverOverride`; `setLivePrincipalResolverOverride()` throws `authoritative_identity_fencing_required`; immutable non-writable `resolveLivePrincipal` instance property; centralized `#advanceLifecycleGeneration` + `#deletedPrincipals` monotonic rules across `upsertPrincipal` (incl. `deleted`/reactivation/subject-change handling) & `activatePrincipal`/`deactivatePrincipal`/`suspendPrincipal`/`deletePrincipal`/`substitutePrincipal`; strict pre-mutation same-actor validation in `substitutePrincipal`; `principal.actorId === actorId` verification in `verifyLiveIdentitySync` & `resolveLivePrincipal`. |
| `packages/storage-ports/src/authority-internals.ts` | Dropped unused runtime `InMemoryAuthoritativeIdentityDirectory` import/export; enforced `verifyAuthoritativeDirectoryBindingSync` + `resolveLivePrincipal` identity binding in constructor, Stage 1, and Stage 2; added explicit Stage-1 post-hook & Stage-2 `hasPendingIdentityMutationsSync` / `hasPendingAuthMutationsSync` checks; added explicit `check.principal.actorId === input.workerId` guard in `issueWorkerHandle`. |
| `packages/storage-ports/package.json` | Moved `@niop/authorization: workspace:*` and `@niop/core-contracts: workspace:*` from `"dependencies"` to `"devDependencies"` (`0` runtime tarball dependencies). |
| `packages/storage-ports/scripts/build-dist.mjs` | Emits structural `dist/shared-contracts.d.ts`, rewrites public `.d.ts` `@niop/core-contracts` imports to `./shared-contracts.js`, and fails build on any remaining `@niop/` import or privileged token in `dist/`. |
| `packages/storage-ports/src/corrective-cycle6-regressions.test.ts` | Legitimate Cycle 8 update replacing deleted `setLivePrincipalResolverOverride` mock setup with direct `setLivePrincipalResolverOverride` fail-closed check + `setUnavailable(true)` + bound mock defensive `#validateResolvedPrincipal` test (`worker_identity_invalid`). |
| `packages/storage-ports/src/corrective-cycle7-tarball.test.ts` | Added `dist/shared-contracts.d.ts` (`12` entries) and verified zero `@niop/*` specifiers & zero `dependencies` in published `package.json`. |
| `packages/authorization/src/cycle8-identity-hardening.test.ts` | New deterministic unit & attack suite for C8-01, C8-02, C8-03 at M1-02 directory & oracle boundary. |
| `packages/storage-ports/src/corrective-cycle8-fencing.test.ts` | New deterministic suite covering Workstreams A (`A1–A6`), B (`B1–B12`), and C (`C1–C8`) across `outbox`/`queue` system workers. |
| `packages/storage-ports/src/corrective-cycle8-consumer-install.test.ts` | New clean-consumer suite outside monorepo (`D1–D10`, `C8-04-A`) installing real `.tgz` via `npm install`, running Node + strict `tsc`, and testing relocated `.tgz`. |
| `apps/api/src/corrective-cycle8-composition.test.ts` | New `apps/api` end-to-end integration test covering hybrid resolver rejection, immutable override blocking, `upsertPrincipal` lifecycle invalidation, and cross-actor substitution rejection. |
| Docs & Reports (`README.md`, `ADR-009`, `TRACEABILITY`, `M1-09_IMPLEMENTATION_REPORT.md`, `M1-09_CORRECTIVE_CYCLE_8_REPORT.md`) | Updated documentation cleanly for Cycle 8 without altering any M1-04–M1-08 or unrelated API behavior. |

---

## 3. Mandatory Verification & Package Evidence (Executed After Final Edits)

Full execution log archived in `VERIFICATION_LOG.txt` (`scratch/m109_c8_verification.log`):

| Check | Exit | Counts / Result |
|---|---|---|
| `pnpm --filter @niop/authorization build` | `0` | Built cleanly |
| `pnpm --filter @niop/authorization typecheck` | `0` | Strict TS check passed |
| `pnpm --filter @niop/authorization test` | `0` | `5` files, `34` tests passed (`0` failed, `0` skipped) |
| `pnpm --filter @niop/storage-ports build` | `0` | Bundled `dist/index.js` + `10` public `.d.ts` files (`0` `@niop/*` imports) |
| `pnpm --filter @niop/storage-ports typecheck` | `0` | Strict TS check passed |
| `pnpm --filter @niop/storage-ports test` | `0` | `13` files, `55` tests passed (`0` failed, `0` skipped) |
| `pnpm --filter @niop/integration-sdk test` | `0` | `9` files, `56` tests passed (M1-08 intact) |
| `pnpm --filter @niop/api test` | `0` | `7` files, `37` tests passed (`main.test.ts` 23/23 + Cycle 4–8 integration/attack tests) |
| `pnpm build` | `0` | `9/9` workspace projects built |
| `pnpm typecheck` | `0` | `9/9` workspace projects passed |
| `pnpm test` | `0` | `43` test files, `273` tests passed (`0` failures, `0` skipped) |
| `pnpm test:architecture` | `0` | `1` file, `3` architecture/boundary tests passed |
| `git diff --check` | `0` | Clean whitespace/conflict check |

### Clean Independent Tarball Verification
- Command: `npm pack --dry-run --json` & `npm pack --pack-destination <external-dir>` (zero `.tgz` stored inside `packages/storage-ports/`).
- Tarball filename: `niop-storage-ports-0.1.0.tgz` (`12` entries):
  - `README.md`, `package.json`, `dist/index.js`, `dist/index.d.ts`, `dist/repository-ports.d.ts`, `dist/storage-errors.d.ts`, `dist/capabilities.d.ts`, `dist/storage-contracts.d.ts`, `dist/in-memory-idempotency.d.ts`, `dist/in-memory-storage.d.ts`, `dist/background-execution.d.ts`, `dist/shared-contracts.d.ts`.
- Clean consumer (`os.tmpdir()`, zero workspace symlinks, zero copied `@niop/*` packages):
  - `npm install --no-audit --no-fund <tgzPath>` exited `0`.
  - Runtime ESM `import("@niop/storage-ports")` passed smoke assertions.
  - Strict `tsc --noEmit` (`moduleResolution: "NodeNext"`, `skipLibCheck: false`) compiled `consumer.ts` with exit `0`.
  - Forbidden subpaths (`authority-internals`, `trusted-composition`, `src/authority-internals.ts`, `dist/shared-contracts.d.ts`, `dist/index.js`) threw `ERR_PACKAGE_PATH_NOT_EXPORTED`; `src/`, `scripts/`, `tsconfig.json` absent; relocated tarball install exited `0`.

---

## 4. Residual Architecture Scope & Release Honesty

- All persistence, outbox/queue leases, idempotency entries, and background tasks remain strictly in-memory and process-local (`durability: "ephemeral"`) under **ADR-008 Option A**.
- Remote/asynchronous external IdPs or PDPs lacking synchronous fencing oracles fail closed for M1-09 privileged system workers (`authoritative_authorization_fencing_required` / `authoritative_identity_fencing_required`); cross-process distributed transactional fencing remains deferred to M1-14.
- Protected baseline audit (`PRESERVATION_AUDIT.md`) verifies every protected M1-01–M1-08 file, all 8 prior Cycle 0–7 archives, and all Cycle 7–8 changes against pre-Cycle-8 SHA-256 hashes.

**Final Status:** `IMPLEMENTED — PENDING INDEPENDENT RE-REVIEW AND EXPLICIT OWNER ACCEPTANCE`
