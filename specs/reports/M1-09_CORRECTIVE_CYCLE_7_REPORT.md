# NIOP MVP-1 — M1-09 Corrective Cycle 7 Completion Report
## Authoritative M1-03 & M1-02 Commit-Time Fencing (Owner-Approved Option 1) & Hermetic Package Distribution

> **Formal Closure Note (2026-12-17):** Historical Cycle 7 status below reflects its pre-Cycle-8 submission state. M1-09 subsequently completed Corrective Cycle 8, passed independent review, and received explicit owner `ACCEPT` on **2026-12-17** ([M1-09_FINAL_ACCEPTANCE_AND_CLOSURE.md](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/specs/reports/M1-09_FINAL_ACCEPTANCE_AND_CLOSURE.md)). All Cycle 7 evidence remains preserved below verbatim.

**Final Status:** `IMPLEMENTED — PENDING INDEPENDENT RE-REVIEW AND EXPLICIT OWNER ACCEPTANCE`
**Milestone:** M1-09 — Storage Abstraction, In-Memory Persistence, and Background Execution
**Cycle:** Corrective Cycle 7 (Workstreams A, B, and C completed under Owner-Approved Option 1)
**Branch:** `test_dev`
**Committed Base HEAD:** `42ef9472255b3ef9117600c3338be6beef784b66`
**Owner Decision:** Option 1 approved (minimum additive dependency contracts in M1-01/M1-02/M1-03, fail-closed unavailability/un-fenced handling, zero shadow security authority, independent re-review required; NO automatic M1-09 acceptance)
**Date:** 2026-12-17

---

## 1. Status Overview

Following owner approval of **Option 1** on the Cycle 7 architecture decision request:

- **Workstream A — Hermetic Published Package Boundary:** Retained and verified via `packages/storage-ports/package.json` `"files": ["dist", "README.md"]` and `"exports": { ".": ... }`, producing an exact `11`-entry tarball (`corrective-cycle7-tarball.test.ts` Tests `A1–A13`).
- **Workstream B — Authoritative M1-03 Commit-Time Fencing (Zero Shadow Copy):** Extended `@niop/core-contracts` (`RevisionFencedAuthorizationDecision`, `SyncAuthorizationFencingOracle`, `FencedAuthorizationServicePort`) and `@niop/authorization` (`InMemoryRbacDirectory`, `ContextualPolicyEvaluator`, `RbacAuthorizationService`) with minimum additive revision/pending-mutation/lifecycle APIs and synchronous commit-time decision verification. Eliminated all shadow RBAC, permission, role, assignment, and contextual-policy state from `AuthoritativeWorkerSecurityAuthority` and `apps/api/src/storage-composition.ts`.
- **Workstream C — Authoritative M1-02 Identity & Membership Commit-Time Fencing (Zero Shadow Copy):** Extended `@niop/core-contracts` (`SyncIdentityFencingOracle`) and `@niop/authorization` (`InMemoryAuthoritativeIdentityDirectory`) with authoritative principal lifecycle (`upsertPrincipal`, `activatePrincipal`, `deactivatePrincipal`, `suspendPrincipal`, `deletePrincipal`, `substitutePrincipal`), membership lifecycle (`setMembershipStatus`, `revokeMembership`), monotonic identity revisions, deactivation generation tracking (`C11`), and synchronous `verifyLiveIdentitySync`. Eliminated all shadow principal and membership state from `AuthoritativeWorkerSecurityAuthority` and `apps/api/src/storage-composition.ts`.
- **Fail-Closed Verification & Remote Provider Limitation:** Missing, un-fenced, pending-mutation, or unavailable M1-02/M1-03 providers fail closed unconditionally (`authoritative_authorization_fencing_required`, `authoritative_identity_fencing_required`, `authoritative_authorization_unavailable`, `authoritative_identity_unavailable`, `authoritative_verification_unavailable`).

M1-09 remains unaccepted pending independent re-review; M1-10 through M1-14 were NOT started; ADR-008 Option A is preserved.

---

## 2. Workstream A — Hermetic Published Package Boundary

- **Package Manifest (`packages/storage-ports/package.json`):** `"files": ["dist", "README.md"]` and `"exports": { ".": { "types": "./dist/index.d.ts", "default": "./dist/index.js" } }`.
- **Build (`packages/storage-ports/scripts/build-dist.mjs`):** Emits bundled `dist/index.js` + `8` public `.d.ts` files (`dist/authority-internals.d.ts`, `dist/trusted-composition.d.ts`, `dist/authority-internals.js`, `dist/trusted-composition.js` do not exist on disk). `esbuild` tree-shakes `AuthoritativeWorkerSecurityAuthority`, `createTenantScopeAuthority`, and `createSystemWorkerAuthority` out of `dist/index.js`.
- **Verified `npm pack --dry-run --json` / `npm pack` Member List (`11` entries total):**
  1. `README.md`
  2. `dist/background-execution.d.ts`
  3. `dist/capabilities.d.ts`
  4. `dist/in-memory-idempotency.d.ts`
  5. `dist/in-memory-storage.d.ts`
  6. `dist/index.d.ts`
  7. `dist/index.js`
  8. `dist/repository-ports.d.ts`
  9. `dist/storage-contracts.d.ts`
  10. `dist/storage-errors.d.ts`
  11. `package.json`
- **Excluded:** Zero `src/**`, zero `scripts/**`, zero `*.test.ts`, zero `tsconfig.json`, zero `authority-internals.*`.
- **Residual Monorepo Limitation:** Inside the monorepo workspace checkout itself, `apps/api` builds from workspace TypeScript sources and bundles into `apps/api/dist/main.js` (exporting only `createNiopApiApp`). Consumers installing the published `@niop/storage-ports` tarball never receive `src/` or `authority-internals.ts`.

---

## 3. Workstream B — Authoritative M1-03 Fencing & Complete Mutation Inventory

### Minimum Additive Contracts (`packages/core-contracts/src/index.ts`)
- `RevisionFencedAuthorizationDecision`: `{ readonly decision: AuthorizationDecision; readonly authRevision: number }`.
- `SyncAuthorizationFencingOracle`:
  - `getAuthRevisionSync(): number`
  - `hasPendingAuthMutationsSync(): boolean`
  - `isDecisionCurrentSync(context: PolicyEvaluationContext, expectedAuthRevision: number): { readonly current: true; readonly authRevision: number } | { readonly current: false; readonly authRevision: number; readonly reasonCode: string }`
- `FencedAuthorizationServicePort extends AuthorizationServicePort`:
  - `authorizeWithRevision(context: PolicyEvaluationContext): Promise<RevisionFencedAuthorizationDecision>`
  - `getSyncFencingOracle(): SyncAuthorizationFencingOracle`

All existing M1-01/M1-03/M1-08 interfaces (`AuthorizationServicePort`, `AuthorizationDecision`, `PolicyEvaluationContext`, `RoleDefinition`, `PermissionDefinition`, `RolePermission`, `RoleAssignment`, `PolicyRule`) remain backward-compatible and unchanged in existing method signatures.

### Complete M1-03 Mutation-Path Inventory (`packages/authorization/src/rbac.ts`, `policy.ts`)

| M1-03 Mutation Path | Authoritative Method | Revision Behavior | Stage-2 Commit Serialization (`OUTBOX_LOCK_KEY` / `QUEUE_LOCK_KEY`) |
|---|---|---|---|
| Permission registration / grant | `InMemoryRbacDirectory.registerPermission(permission)` | Increments `#revisionCounter` synchronously | `SyncAuthorizationFencingOracle.isDecisionCurrentSync` compares `expectedAuthRevision` & re-evaluates `evaluateRbacSync` synchronously |
| Permission revocation | `InMemoryRbacDirectory.revokePermission(permissionId)` | Increments `#revisionCounter` synchronously | Fail closed (`permission_not_granted` / `authorization_revision_changed`) before commit |
| Role creation | `InMemoryRbacDirectory.registerRole(role)` | Increments `#revisionCounter` synchronously | Revision fence + sync RBAC re-evaluation |
| Role suspension / deprecation / activation | `InMemoryRbacDirectory.setRoleStatus(roleId, status)` | Increments `#revisionCounter` synchronously | Inactive roles excluded immediately in `evaluateRbacSync` |
| Role-permission grant | `InMemoryRbacDirectory.grantRolePermission(entry)` | Increments `#revisionCounter` synchronously | Revision fence + sync RBAC re-evaluation |
| Role-permission removal | `InMemoryRbacDirectory.revokeRolePermission(roleId, permissionId)` | Increments `#revisionCounter` synchronously | Fail closed immediately before commit |
| Principal role assignment (async) | `InMemoryRbacDirectory.assignRole(assignment, actorContext)` | Increments `#pendingMutations` synchronously on entry before `await auditSink.record`; decrements in `finally`; increments `#revisionCounter` on commit | Blocked deterministically whenever `#pendingMutations > 0` (`authorization_mutation_in_progress`) OR on revision change |
| Principal role removal | `InMemoryRbacDirectory.revokeRoleAssignment(tenantId, assignmentId)` | Increments `#revisionCounter` synchronously | Fail closed before commit |
| Contextual policy add / remove / replace | `ContextualPolicyEvaluator.addRule` / `removeRule` / `setRules` | Increments evaluator `#revision` synchronously | `RbacAuthorizationService` combines `rbac.revision + policyEvaluator.revision`; `evaluateSync` denies immediately (`policy_denied`) |

- **Zero Shadow Copy:** `AuthoritativeWorkerSecurityAuthority` in `packages/storage-ports/src/authority-internals.ts` contains **zero** `#permissions`, `#roles`, `#rolePermissions`, `#assignments`, or `#policies` shadow collections and **zero** shadow mutation methods. Stage 1 calls `FencedAuthorizationServicePort.authorizeWithRevision(evalContext)` outside storage locks; Stage 2 calls `SyncAuthorizationFencingOracle.isDecisionCurrentSync(evalContext, opAuthRev)` synchronously inside `OUTBOX_LOCK_KEY` / `QUEUE_LOCK_KEY`.
- **Fail-Closed Fencing Requirement:** `RbacAuthorizationService.getSyncFencingOracle()` throws `authoritative_authorization_fencing_required` if constructed with an external/custom `PolicyEvaluatorPort` lacking synchronous `revision` + `evaluateSync`. `AuthoritativeWorkerSecurityAuthority` and `createNiopApiStorageComposition` fail closed identically if given an un-fenced `AuthorizationServicePort`.

---

## 4. Workstream C — Authoritative M1-02 Identity Fencing & Complete Lifecycle Inventory

### Minimum Additive Contract (`packages/core-contracts/src/index.ts`)
- `SyncIdentityFencingOracle`:
  - `getIdentityRevisionSync(principalId?: Identifier): number`
  - `getDeactivationGenerationSync(principalId: Identifier): number`
  - `hasPendingIdentityMutationsSync(): boolean`
  - `verifyLiveIdentitySync(input: { readonly principalId: Identifier; readonly tenantId: Identifier; readonly expectedSubject?: string; readonly expectedIdentityProvider?: string; readonly expectedGeneration: number; readonly expectedIdentityRevision: number }): { readonly valid: true; readonly identityRevision: number; readonly deactivationGeneration: number } | { readonly valid: false; readonly reasonCode: string; readonly identityRevision?: number; readonly deactivationGeneration?: number }`

### Authoritative M1-02 Directory & Mutation Inventory (`packages/authorization/src/identity.ts`)

`InMemoryAuthoritativeIdentityDirectory` implements `IdentityProviderPort`, `ExternalIdentityResolverPort`, `DetailedTenantContextResolverPort`, `ChannelInstallationBindingPort`, AND `AuthoritativeIdentityDirectoryPort` (`resolveLivePrincipal`, `getSyncFencingOracle`):

| M1-02 Identity / Membership Lifecycle Event | Authoritative Method | Revision & Epoch Behavior | Stage-2 Commit-Lock Behavior |
|---|---|---|---|
| Principal creation / upsert | `upsertPrincipal(principal, initialToken?)` | Validates well-formedness & monotonic `#revisionCounter++` | Live check required on every op |
| Principal deactivation | `deactivatePrincipal(principalId)` | Increments per-principal `#deactivationGenerations` AND `#revisionCounter++` | Stage 2 fails (`principal_deactivated` / `identity_revision_changed` / generation mismatch) |
| Principal suspension / non-active status | `suspendPrincipal(principalId)` | Sets `status = "suspended"`, increments `#revisionCounter++` | Stage 2 fails (`principal_suspended` / `principal_inactive`) |
| Principal soft/hard deletion | `deletePrincipal(principalId)` | Marks deleted (`#deletedPrincipals`), increments `#deactivationGenerations` & `#revisionCounter++` | Stage 2 fails (`principal_not_found`) |
| Principal reactivation / restoration (C11) | `activatePrincipal(principalId)` | Restores `status = "active"` while preserving bumped `#deactivationGenerations` and incrementing `#revisionCounter++` | Previously provisioned worker handles remain rejected (`worker_deactivated_generation_mismatch`) unless re-provisioned |
| Principal subject/provider substitution | `substitutePrincipal(principalId, update)` | Replaces subject/provider & increments `#deactivationGenerations` + `#revisionCounter++` | Fails (`worker_identity_mismatch` + generation mismatch) |
| Membership creation / status change / revocation | `setMembershipStatus(tenantId, userId, status)` / `revokeMembership(tenantId, userId)` | Updates authoritative `#memberships` & `#revisionCounter++` | Fails (`membership_inactive` / `membership_missing`) |
| Directory unavailability | `setUnavailable(unavailable, reasonCode?)` | Toggles outage state & `#revisionCounter++` | Both Stage 1 & Stage 2 fail closed (`authoritative_identity_unavailable`); cleanly recovers when cleared without corrupting generations |

- **Zero Shadow Copy:** `AuthoritativeWorkerSecurityAuthority` holds ZERO shadow principal maps, membership maps, or deactivation generation counters. Both Stage 1 (`resolveLivePrincipal`) and Stage 2 (`SyncIdentityFencingOracle.verifyLiveIdentitySync`) read directly from the M1-02 directory.

---

## 5. Honest Architectural Limitations (External / Remote Async Providers)

Per Owner Directive 2 and ADR-008 Option A:

1. **Remote Asynchronous IdPs / PDPs Fail Closed for Privileged Workers:** An arbitrary external async `IdentityProviderPort`, `DetailedTenantContextResolverPort` (such as a read-only `TrustedTenantContextResolver` lacking synchronous oracle methods), or remote HTTP/gRPC `AuthorizationServicePort` cannot participate in NIOP's synchronous Stage-2 storage commit lock without holding locks across network I/O or inventing forbidden shadow copies. Therefore:
   - Passing a remote/un-fenced `AuthorizationServicePort` or `TrustedTenantContextResolver` into `createNiopApiStorageComposition({ systemWorkers: ... })` or `AuthoritativeWorkerSecurityAuthority` fails closed immediately with `StorageError("unauthorized_access", "authoritative_authorization_fencing_required")` or `"authoritative_identity_fencing_required"`.
   - If a synchronous oracle becomes unavailable mid-flight or throws at Stage 2, storage commits fail closed (`authoritative_identity_unavailable` / `authoritative_authorization_unavailable` / `authoritative_verification_unavailable`) without mutating outbox/queue state.
2. **Deferred to M1-14:** Cross-process distributed commit-time fencing (database transactional CAS / version-fenced external directory synchronization across independent worker nodes or remote IdPs/PDPs) and non-ephemeral persistence remain explicitly deferred to M1-14 under ADR-008 Option A.

---

## 6. Adversarial & Regression Test Coverage Added / Updated

- **M1-09 Tarball Tests (`packages/storage-ports/src/corrective-cycle7-tarball.test.ts` — `A1–A13`):**
  - Real `npm pack`, extracted isolated consumer installation, `11`-file tarball allowlist check, zero `src/` or `scripts/`, subpath import blocking, `dist/index.js` exclusion of `AuthoritativeWorkerSecurityAuthority`.
- **M1-09 Fencing Unit Regressions (`packages/storage-ports/src/corrective-cycle7-fencing.test.ts` — `3` tests):**
  - Missing/un-fenced M1-03 or M1-02 oracle fail-closed construction rejection + runtime `setUnavailable` fail-closed Stage 1 / Stage 2 recovery (`C4`).
  - All M1-03 mutation paths (`registerPermission`, `revokePermission`, `grantRolePermission`, `revokeRolePermission`, `assignRole` concurrent pending mutation + async commit barrier, `revokeRoleAssignment`, `addRule`, `removeRule`, `setRules`, `setRoleStatus`) proven via synchronous promise barriers (`B7`).
- **Cycle 6 Regressions Rewired to Authoritative M1-02/M1-03 (`packages/storage-ports/src/corrective-cycle6-regressions.test.ts` — `9` tests):**
  - Zero shadow helpers; all `B1–B22` and `C1–C12` tests operate directly through M1-03 `InMemoryRbacDirectory` / `ContextualPolicyEvaluator` and M1-02 `InMemoryAuthoritativeIdentityDirectory`.
- **`apps/api` Fencing Integration & Attack Simulations (`apps/api/src/corrective-cycle7-fencing-integration.test.ts` — `4` tests):**
  - Fail-closed rejection when wiring remote async/un-fenced `AuthorizationServicePort` or `TrustedTenantContextResolver` into `systemWorkers`.
  - **`B-ATTACK-01`:** External M1-03 RBAC permission revocation + policy denial immediately after `authorizeWithRevision()` during pre-lock Stage-1 barrier -> blocked cleanly before storage commit across `outbox.claimPending`.
  - **`B-ATTACK-02`:** Exact in-flight mutation fence across ALL 5 additional worker settlement paths (`queue.claimPending`, `outbox.markDispatched`, `outbox.markFailed`, `queue.ack`, `queue.nack`) + mid-operation revocation/recovery.
  - **`C-ATTACK-01`:** Live M1-02 `deactivatePrincipal`, `suspendPrincipal`, and `revokeMembership` during Stage-1 pre-lock barrier -> blocked cleanly at Stage 2 with zero outbox/queue lease mutation; reactivation preserves generation bump so old worker handle never revives (`C11`).
- **`apps/api` Exclusive Composition & C11 (`apps/api/src/corrective-cycle6-composition.test.ts` — `2` tests, `apps/api/src/storage-composition.test.ts` — `3` tests):**
  - Fresh Node subprocess verifies zero standalone `storage-composition.js` / `authority-internals.js` / `trusted-composition.js` files; verified full API composition lifecycle, `STO-004` production fail-closed guard, and M1-02 `main.test.ts` (`23/23` tests including `@niop/authorization` boundary check).

---

## 7. Complete Verification Matrix (Executed After Final Edit)

All verification commands exited `0` with `0` failures and `0` skipped tests (`VERIFICATION_LOG.txt` / `scratch/m109_c7_verification.log`):

| Check | Command | Exit | Observed Scope / Result |
|---|---|---|---|
| 1 | `pnpm --filter @niop/storage-ports build` | `0` | Built bundled `dist/index.js` + `8` public `.d.ts` files only |
| 2 | `pnpm --filter @niop/storage-ports typecheck` | `0` | Strict TS typecheck passed |
| 3 | `pnpm --filter @niop/storage-ports test` | `0` | `11` test files, `51` tests passed (incl. Cycles 1–6 + `A1–A13` + `B7`/`C4`) |
| 4 | `pnpm --filter @niop/authorization test` | `0` | `4` test files, `31` tests passed (M1-02/M1-03 preserved + Option-1 APIs) |
| 5 | `pnpm --filter @niop/integration-sdk test` | `0` | `9` test files, `56` tests passed (M1-08 preserved) |
| 6 | `pnpm --filter @niop/api test` | `0` | `6` test files, `36` tests passed (`main.test.ts` 23/23 + Cycle 6/7 `B-ATTACK-01/02`, `C-ATTACK-01`) |
| 7 | `pnpm build` | `0` | `9/9` workspace projects built |
| 8 | `pnpm typecheck` | `0` | `9/9` workspace projects typechecked |
| 9 | `pnpm test` | `0` | `39` test files, `265` tests passed across all packages, `apps/api`, and `tests/architecture.test.ts` |
| 10 | `pnpm test:architecture` | `0` | `1` file, `3` architecture boundary tests passed |
| 11 | `git diff --check` | `0` | Clean whitespace/conflict check |
| 12 | `npm pack --dry-run --json` & real `npm pack` + isolated import | `0` | Exact `11` allowlisted files; zero `src/` or `scripts/`; clean isolated ESM import |

---

## 8. Protected Baseline Preservation Audit (`PRESERVATION_AUDIT.md`)

- **Unchanged Protected Files (`53/57` baseline entries):** Byte-for-byte **UNCHANGED**, including `apps/api/src/main.ts` (Cycle 4 hash preserved), `apps/api/src/main.test.ts`, `packages/storage-ports/src/repository-ports.ts`, `packages/authorization/src/index.ts`, `packages/authorization/src/trusted-context.ts`, all `packages/module-sdk/*`, `packages/agent-sdk/*`, `packages/workflow-sdk/*`, `packages/integration-sdk/*`, `packages/platform-orchestrator/*`, `tests/architecture.test.ts`, and all `7` prior M1-09 Cycle 0–6 review archives.
- **Intentionally Modified Option-1 Files (`4/57` baseline entries — Owner Directive 1):**
  - `packages/core-contracts/src/index.ts` (additive fencing interfaces only)
  - `packages/authorization/src/rbac.ts` (monotonic `#revisionCounter`, `#pendingMutations`, sync evaluation oracle helper, revocation/status APIs)
  - `packages/authorization/src/policy.ts` (evaluator `revision`/`evaluateSync`/`addRule`/`removeRule`/`setRules`, `RbacAuthorizationService` `FencedAuthorizationServicePort`)
  - `packages/authorization/src/identity.ts` (`InMemoryAuthoritativeIdentityDirectory` implementing M1-02 contracts + live principal/membership lifecycle & `SyncIdentityFencingOracle`)

**Final Status:** `IMPLEMENTED — PENDING INDEPENDENT RE-REVIEW AND EXPLICIT OWNER ACCEPTANCE`
