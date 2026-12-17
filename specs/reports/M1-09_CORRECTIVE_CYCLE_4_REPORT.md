# NIOP MVP-1 — M1-09 Corrective Cycle 4 Report
## Trusted Application Composition Boundary & Real `apps/api` Bootstrap Integration

**Status:** `IMPLEMENTED — PENDING INDEPENDENT RE-REVIEW AND EXPLICIT OWNER ACCEPTANCE`  
**Milestone:** M1-09 — Storage Abstraction, In-Memory Persistence & Background Execution  
**Branch:** `test_dev`  
**Baseline Committed HEAD:** `42ef9472255b3ef9117600c3338be6beef784b66`  
**Preserved Review Archives:**
- Cycle 0: `artifacts/reviews/M1-09-IMPLEMENTATION-REVIEW.zip` (`68FBCB2EF90E6631B86A92D725D2FAD5E0E72B02B01B0E6C31D318B724D5ECF7`, unchanged)
- Cycle 1: `artifacts/reviews/M1-09-CORRECTIVE-CYCLE-1-REVIEW.zip` (`06A9A1EDDD9EF3C2C27477FE0795AA6F6146E11AA7FAF571436D7BE742B76EDF`, unchanged)
- Cycle 2: `artifacts/reviews/M1-09-CORRECTIVE-CYCLE-2-REVIEW.zip` (`97C8EAFAF7865F941FF33F76EE28500C53FDAF0CAE9FDDE6EC314387C1564053`, unchanged)
- Cycle 3: `artifacts/reviews/M1-09-CORRECTIVE-CYCLE-3-REVIEW.zip` (`FF75FB66C6E917D870B7A4EC638E382DCC270D867C289A5CD7BA9A74C6E785D2`, unchanged)

---

## 1. Architecture Decision & Trusted Composition Root

1. **Trusted Composition Root:**
   - The server application bootstrap lives in `apps/api/src/main.ts` (`createNiopApiApp`), delegating storage and background execution wiring to `apps/api/src/storage-composition.ts` (`createNiopApiStorageComposition`), which invokes `@niop/storage-ports`'s `createTrustedServerStorageComposition` (`packages/storage-ports/src/trusted-composition.ts`).
2. **Why It Is Trusted (Zero Arbitrary Callbacks or Forged Identities):**
   - `packages/storage-ports/package.json` adds strictly workspace sibling `@niop/authorization` (`workspace:*`), keeping `packages/` strictly at 8 acyclic foundation packages under `tests/architecture.test.ts` and keeping `"exports": { ".": { "types": "./dist/index.d.ts", "default": "./dist/index.js" } }` closed to subpath imports.
   - `createTrustedServerStorageComposition` **never** accepts arbitrary caller-supplied `{ verify: () => TenantContext }` callbacks, raw tenant IDs, booleans, strings, or environment variables.
   - Every tenant scope and worker handle must first pass `@niop/authorization`'s M1-02 module-private `WeakMap` provenance check (`deriveVerifiedTenantContext(authResult)`), rejecting fabricated JSON objects or post-authentication mutations (`untrusted_authentication_context`).
   - Tenant scope issuance and pre/post-authorizer async background revalidation (`revalidateSealedScopeAsync`) additionally invoke `tenantContextResolver.resolveDetailed(...)` (`DetailedTenantContextResolverPort`) against the sealed `Principal`, `tenantInstallationId`, `correlationId`, and `channel` so live membership suspension/removal fails closed.
3. **Provisioning of Tenant & System-Worker Authorities:**
   - Internally, `createTrustedServerStorageComposition` mints one closure-private `ManagedTenantScopeAuthority` (and when `systemWorkers` is configured with `AuthorizationServicePort`, one closure-private `ManagedSystemWorkerAuthority`) inside `authority-internals.ts`, injects them into `InMemoryStorageAdapter` and `InMemoryBackgroundExecutor`, and **never** returns or exposes raw `TrustedTenantScopeAuthority`, `SystemWorkerAuthority`, `SealedScopeSnapshot`, or `.deactivate()` objects on `storage`, `background`, `scope`, or `services`.
   - Provisioning `SystemOutboxWorkerPort` or `SystemQueueWorkerPort` requires both verified M1-02 worker authentication (`deriveVerifiedTenantContext`) and M1-03 RBAC approval (`storage.outbox_worker.execute` for `system_outbox_worker`, `storage.queue_worker.execute` for `system_queue_worker`). Each worker receives only its single-role port and retains its own `workerId` (`actorId`) and target record `tenantId` in audit events.
4. **Consumer-Safe API Surface (`TrustedServerStorageServices`):**
   - Ordinary application services and `NiopApiApp` consumers receive `storageServices` (`storage`, `background`, `issueTenantScope`, `openTenantRepository`) plus additive `storage`, `background`, and `shutdown()` on `NiopApiApp`—with **zero** access to `createTenantScopeAuthority`, `createSystemWorkerAuthority`, `readTrustedStorageScope`, `resolveAuthoritativeTenantScope`, `resolveAuthoritativeSystemWorker`, `revokeAuthorities()`, raw authority handles, or worker minting.
5. **Revocation, Deactivation & STO-004 Production Guard:**
   - `revokeAuthorities()` / `shutdown()` on the composition root marks closure-private authorities deactivated, immediately invalidating previously issued scopes (`tenant_authority_deactivated`) and aborting in-flight awaiting background tasks at post-authorizer `revalidateSealedScopeAsync` (`0` handler invocations).
   - Live membership revocation blocks subsequent `issueTenantScope` calls (`membership_inactive`) and blocks async background handlers (`0` invocations).
   - When `storageCompositionOptions.enforceProductionStorageGuard` is enabled in `production` mode, `assertStorageAdapterForRuntimeMode` and `assertBackgroundExecutorForRuntimeMode` fail closed (`STO-004`).

---

## 2. Files Changed & Added (Cycle 3 → Cycle 4)

- **Modified:**
  - `packages/storage-ports/package.json` *(added internal workspace dependency `@niop/authorization: workspace:*`; `"exports": { ".": ... }` preserved)*
  - `pnpm-lock.yaml` *(offline workspace link for `@niop/authorization` in `@niop/storage-ports`)*
  - `packages/storage-ports/src/authority-internals.ts` *(added internal `registerAsyncMembershipRevalidator` and `revalidateSealedScopeAsync`)*
  - `packages/storage-ports/src/background-execution.ts` *(switched `#reauthorize` pre/post checks to `await revalidateSealedScopeAsync`)*
  - `packages/storage-ports/src/index.ts` *(exported `./trusted-composition.js`)*
  - `packages/storage-ports/README.md`
  - `apps/api/src/main.ts` *(integrated `createNiopApiStorageComposition` into `createNiopApiApp` with purely additive `storage`, `background`, `storageServices`, `shutdown`; all 23 existing M1-02/M1-06 tests in `main.test.ts` preserved unchanged)*
  - `docs/adr/ADR-009-in-memory-persistence-and-background-execution.md`
  - `specs/NIOP_MVP1_REQUIREMENT_TRACEABILITY.md`
  - `specs/reports/M1-09_SCOPE_AND_DEPENDENCY_REPORT.md`
  - `specs/reports/M1-09_IMPLEMENTATION_REPORT.md`
- **Added:**
  - `packages/storage-ports/src/trusted-composition.ts`
  - `packages/storage-ports/src/corrective-cycle4-regressions.test.ts` *(`4` test blocks covering built package surface & D3–D23)*
  - `apps/api/src/storage-composition.ts`
  - `apps/api/src/storage-composition.test.ts` *(`2` integration test blocks covering real `apps/api` bootstrap D1, D2, D5, D9–D24 & STO-004)*
  - `specs/reports/M1-09_CORRECTIVE_CYCLE_4_REPORT.md`
- **Deleted:** None (`0` files).
- **Preservation Status:** `53` of `54` baseline protected files (`49/50` M1-01–M1-08 files including `apps/api/src/main.test.ts`, `packages/storage-ports/src/repository-ports.ts`, and all 4 prior M1-09 Cycle 0–3 review ZIPs) remain byte-for-byte `UNCHANGED`; `apps/api/src/main.ts` was intentionally extended for Cycle 4 bootstrap integration per Section 5.B / D1 / D2 / D24 while preserving all M1-02/M1-06 behavior.

---

## 3. How to Run Integration & Regression Verification

```powershell
pnpm --dir niop-mvp1 --filter @niop/storage-ports test
pnpm --dir niop-mvp1 --filter @niop/api test
pnpm --dir niop-mvp1 --filter @niop/workflow-sdk test
pnpm --dir niop-mvp1 --filter @niop/integration-sdk test
pnpm --dir niop-mvp1 build
pnpm --dir niop-mvp1 typecheck
pnpm --dir niop-mvp1 test
pnpm --dir niop-mvp1 test:architecture
git -C niop-mvp1 diff --check
```

Observed results across the complete workspace: `33` test files, `241` tests passed (`0` failures, `0` skipped), `9` build & typecheck projects succeeded, `3/3` architecture boundary tests passed, and `git diff --check` exited `0`.

---

## 4. Remaining Limitations (Honest Release Classification)

- **Not Production-Ready:** All persistence, object storage, outbox/queue state, idempotency entries, and background tasks remain strictly in-memory and process-local (`durability: "ephemeral"`, `sharedAcrossInstances: false`) under ADR-008 Option A. State is lost on restart, crash, or `dispose()`.
- **Deferred to M1-14:** Durable database/object/queue adapters, distributed locking, live external connectors, and production runtime storage wiring (`STO-004` rejects ephemeral storage/background execution in `"production"` when guarded).
