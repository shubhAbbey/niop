# NIOP MVP-1 — M1-08 Corrective Cycle 4 Report

- **Date:** 2026-12-16
- **Milestone:** M1-08 — Tool Broker, Integrations and Approval Engine (Corrective Cycle 4 — Exclusive Authorization Mutation Boundary)
- **Repository:** `shubhAbbey/niop` (`C:\Users\Shubham\OneDrive\Desktop\NIOP\niop-mvp1`)
- **Branch:** `test_dev`
- **Base Committed `HEAD`:** `42ef9472255b3ef9117600c3338be6beef784b66` (unmutated)
- **Status:** **IMPLEMENTED — PENDING INDEPENDENT RE-REVIEW AND EXPLICIT OWNER ACCEPTANCE**

---

## 1. Cycle 4 Root Cause

Cycle 3 introduced `CoordinatedAuthorizationAuthority` with shared locking and monotonic revision fencing, but the underlying stores still allowed direct mutation bypasses outside the coordinator:
1. `@niop/integration-sdk` exported `InMemoryApproverStatusDirectory` publicly with direct runtime mutators (`setPrincipalStatus()`, `setMembershipStatus()`, `registerActiveApprover()`).
2. M1-08 harnesses and consumers constructed an external `InMemoryRbacDirectory` (with `registerPermission()`, `registerRole()`, `registerDelegationRule()`, `grantRolePermission()`, `assignRole()`, `revokeRoleAssignment()`) and passed separate `authorizationService` / `rbacDirectory` / `approverStatusLookup` references into `CoordinatedAuthorizationAuthority` and `InMemoryApprovalService`. Any caller retaining a handle to the raw stores could mutate authoritative security state without acquiring `#consistencyLock`, advancing `#revision`, or invalidating prepared consistency tokens.

---

## 2. Authoritative Mutation-Path Inventory

| Category | Cycle 3 Uncoordinated Path | Cycle 4 Resolution |
|---|---|---|
| **Principal active/inactive status** | Public `InMemoryApproverStatusDirectory.setPrincipalStatus()` & public `principalStatuses` map | Removed `InMemoryApproverStatusDirectory` export; `#principals` stored in JS `#private` field inside `CoordinatedAuthorizationAuthority`; mutated only via `bootstrap.registerPrincipal` (pre-activation) or locked `authority.updatePrincipalStatus()` (+`#revision`) |
| **Tenant membership active/inactive status** | Public `InMemoryApproverStatusDirectory.setMembershipStatus()` & public `membershipStatuses` map | `#memberships` stored in JS `#private` field inside `CoordinatedAuthorizationAuthority`; mutated only via `bootstrap.registerMembership` (pre-activation) or locked `authority.updateMembershipStatus()` (+`#revision`) |
| **Approver registration** | Public `InMemoryApproverStatusDirectory.registerActiveApprover()` | Bootstrap-only `bootstrap.registerActiveApprover()` (permanently throws `authority_already_activated` once `activate()` completes) |
| **Role definition registration / status** | External caller-held `InMemoryRbacDirectory.registerRole()` | Bootstrap-only `bootstrap.registerRole()`; runtime lifecycle transition solely via locked `authority.setRoleStatus()` (+`#revision`); `#roles` stored in JS `#private` field |
| **Permission definition registration / updates** | External caller-held `InMemoryRbacDirectory.registerPermission()` | Bootstrap-only `bootstrap.registerPermission()`; runtime definition updates (e.g. `scopeRules`) solely via locked `authority.updatePermissionDefinition()` (+`#revision`); `#permissions` stored in JS `#private` field |
| **Delegation-rule grants & removals** | External caller-held `InMemoryRbacDirectory.registerDelegationRule()` | Bootstrap-only `bootstrap.registerDelegationRule()`; runtime rule changes solely via locked `authority.updateDelegationRule()` / `authority.revokeDelegationRule()` (+`#revision`); `#delegationRules` stored in JS `#private` field |
| **Role-permission grants & removals** | External caller-held `InMemoryRbacDirectory.grantRolePermission()` (removal unsupported cleanly) | Bootstrap-only `bootstrap.grantRolePermission()`; runtime grants/removals solely via locked `authority.grantRolePermission()` / `authority.revokeRolePermission()` (+`#revision`); `#rolePermissions` stored in JS `#private` field |
| **Role assignments & revocations** | External caller-held `InMemoryRbacDirectory.assignRole()` & `revokeRoleAssignment()` | Bootstrap-only `bootstrap.assignBootstrapRole()`; runtime assignment & revocation solely via locked `authority.assignRole()` (requiring M1-03 `AssignRoleActorContext`) & `authority.revokeRoleAssignment()` (+`#revision`); internal `#rbac` & `#assignments` stored in JS `#private` fields |
| **Raw store / uncoordinated dependency injection** | Passing separate `authorizationService`, `rbacDirectory`, `approverStatusLookup` or arbitrary `mutateAuthorization()` | Removed `mutateAuthorization()`; constructor requires `INTERNAL_AUTHORITY_KEY` (`createBootstrap()`/`fromBootstrapSeed()`); `InMemoryApprovalService` derives views strictly from `authorizationConsistency` and rejects any separate or mismatched view (`uncoordinated_authority_source_rejected`); `authorize` (`approval.decide` / `approval.revoke`), SoD, `approverRoles`, and broker checks read from coordinated state |

---

## 3. Before-and-After Architecture & Runtime Encapsulation

- **Before (Cycle 3):** Callers constructed mutable `InMemoryRbacDirectory` and `InMemoryApproverStatusDirectory` instances externally and passed references to `RbacAuthorizationService`, `CoordinatedAuthorizationAuthority`, and `InMemoryApprovalService`.
- **After (Cycle 4):**
  - `CoordinatedAuthorizationAuthority` exclusively owns `#permissions`, `#roles`, `#rolePermissions`, `#delegationRules`, `#assignments`, `#principals`, `#memberships`, `#rbac`, and `#authService` in **ECMAScript `#private` fields**.
  - Public constructor is gated by module-private `Symbol` (`INTERNAL_AUTHORITY_KEY`), forcing instantiation via `createBootstrap()` or `fromBootstrapSeed()`.
  - `InMemoryApproverStatusDirectory` is removed from public `@niop/integration-sdk` exports.
  - Zero `getRawStore()`, `getMutableDirectory()`, `getInternalAuthority()`, `principals`, `memberships`, `assignments`, or writable internal store properties exist on any public object (`Reflect.ownKeys` and `Object.keys` verified in Test N).

---

## 4. Bootstrap Lifecycle & Activation Semantics

1. **`CoordinatedAuthorizationAuthority.createBootstrap(options)`** returns `{ authority, bootstrap }` with `lifecycleState = "bootstrapping"` and `revision = 0`.
2. While `"bootstrapping"`, all runtime queries (`authorize`, `isApproverActive`, `evaluateRbac`) and execution claims fail closed (`authority_not_activated`) and runtime mutators reject calls.
3. **`bootstrap.activate()`** atomically constructs the synchronized internal `#rbac` / `#authService`, transitions `lifecycleState = "active"`, sets deterministic initial `revision = 1`, and returns `1`.
4. Once `"active"`, **every method on `bootstrap`** (including retained pre-activation references: `registerPermission`, `registerRole`, `registerDelegationRule`, `grantRolePermission`, `assignBootstrapRole`, `registerPrincipal`, `registerMembership`, `registerActiveApprover`, `activate`) permanently throws `authority_already_activated` without altering authoritative state or `#revision`.
5. `CoordinatedAuthorizationAuthority.fromBootstrapSeed(seed, options)` provides a one-shot initializer returning only the active `authority` with no bootstrap handle exposed.

---

## 5. Read-Only Consumer Interfaces & Coordinated Authorization Access

- `authority.getRbacDirectory(): RbacDirectoryPort` returns a deeply frozen facade (`Object.freeze`) exposing ONLY `getPermission`, `getRole`, `getActiveRoleIds`, and `evaluateRbac`, each returning cloned and `deepFreezeToolValue`-protected outputs.
- `authority.getApproverStatusLookup(): ApproverActiveStatusPort` returns a deeply frozen facade exposing ONLY `durability: "ephemeral"` and `isApproverActive` (serialized under `#consistencyLock`, returning frozen `tenantId`-bound results).
- `authority.getAuthorizationService(): AuthorizationServicePort` returns a deeply frozen facade exposing ONLY `authorize` (serialized under `#consistencyLock`, delegating to internal `#authService` which reads strictly from the same coordinated `#rbac`, returning frozen decisions).
- Module-private `WeakMap` (`verifiedAuthoritySubViewOwner`) binds each read-only facade to its owning `CoordinatedAuthorizationAuthority` instance; `InMemoryApprovalService` verifies reference identity & WeakMap ownership against `authorizationConsistency` and rejects any separately injected or uncoordinated `authorizationService`, `rbacDirectory`, or `approverStatusLookup` (`uncoordinated_authority_source_rejected`).

---

## 6. Revision Advancement, Shared Consistency Lock & Deadlock Analysis

- **Revision Rules:** Activation establishes `revision = 1`. Every **successful** coordinated mutation (`assignRole`, `revokeRoleAssignment`, `grantRolePermission`, `revokeRolePermission`, `updatePermissionDefinition`, `setRoleStatus`, `updateDelegationRule`, `revokeDelegationRule`, `updatePrincipalStatus`, `updateMembershipStatus`) increments `#revision += 1` inside the same `#consistencyLock` critical section that applies the state change. Failed or invalid mutations throw before advancing `#revision`. Prepared single-use `WeakMap`-sealed tokens bound to revision `N` fail closed with `stale_authorization_revision` if `#revision !== N` at commit.
- **Lock Ordering & Deadlock Analysis:**
  - `InMemoryApprovalService` operations (`decide`, `revokeOrCancel`, `claimForExecution`) acquire per-approval lock `withApprovalLock(approvalId)` -> `#consistencyLock` (when entering `prepareApprovalClaimAuthorization`, `executeAtomicApprovalClaim`, `isApproverActive`, or `authorize`).
  - Runtime mutations and read views on `CoordinatedAuthorizationAuthority` acquire `#consistencyLock` only (never `withApprovalLock`).
  - Internal claim evaluation inside `#consistencyLock` calls non-locking `#isApproverActiveRaw`, `#rbac.getActiveRoleIds`, and `#authService.authorize` directly (never calling the outer locking read views).
  - Lock acquisition forms a strict DAG (`withApprovalLock(approvalId) < #consistencyLock`), making re-entrant or multi-party deadlocks structurally impossible.

---

## 7. External Custom `ExecutionClaimApprovalServicePort` Constraints

External approval services outside `InMemoryApprovalService` must implement `ExecutionClaimApprovalServicePort`:
- Declare `claimConsistencyCapabilities.atomicAuthorizationLinearization === true` (`SecureToolExecutionBroker` otherwise fails closed with `atomic_approval_claim_unsupported` and zero fallback to `verifyForExecution()`).
- Return a valid tenant-, approval-, and approver-bound `ClaimAuthorizationAttestation` (`tenantId === approval.tenantId`, `approvalId === approval.id`, `approverId === approval.decidedBy`, non-empty `authorizationDecisionId`, valid `authorizationRevision`, matching `consistencyModel`) validated strictly at the broker boundary before dispatch (`authorization_consistency_attestation_invalid` if missing/spoofed).
- Enforce internal atomic claim serialization and live authority consistency inside their own storage backend; declaring capabilities alone without returning valid attestations fails closed at the broker (Test O).

---

## 8. Deterministic Regression Suite (Cycle 4 Tests A–P)

Implemented in [cycle4-security-regressions.test.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/integration-sdk/src/cycle4-security-regressions.test.ts) with zero sleeps:
- **Tests A–G:** Prove `InMemoryApproverStatusDirectory` is absent from exports and `setPrincipalStatus`, `setMembershipStatus`, `registerActiveApprover`, `revokeRoleAssignment`, `assignRole`, `assignBootstrapRole`, `grantRolePermission`, `revokeRolePermission`, `registerPermission`, `registerRole`, `registerDelegationRule` are absent from consumer read views and uncoordinated objects; only coordinated authority methods advance `#revision`.
- **Test H:** Proves returned permission, role, role-ID array, active-status, and authorization decision objects are frozen/cloned and immune to caller mutation.
- **Tests I & J:** Prove pre-activation bootstrap succeeds (`revision` `0 -> 1` upon `activate()`), pre-activation queries/mutations fail closed (`authority_not_activated`), and retained `bootstrap` references reject every method after activation (`authority_already_activated`).
- **Test K:** Exercises all 10 runtime mutators; proves failed mutations leave state & `revision` unchanged (`1`) while every valid mutation advances `revision` `+1` atomically with state.
- **Test L:** Proves deterministic pre-linearization rejection (`stale_authorization_revision`, `0` dispatches, unclaimed) and active-linearization serialization (`1` dispatch strictly before `mutation.committed`) across all 6 required mutation categories (principal deactivation, tenant membership deactivation, role revocation, role-permission removal, permission definition change, delegation-rule change).
- **Test M:** Proves `getAuthorizationService()` observes coordinated state changes and `InMemoryApprovalService` / `CoordinatedAuthorizationAuthority.createBootstrap` reject uncoordinated stores (`uncoordinated_authority_source_rejected`).
- **Test N:** Inspects `Reflect.ownKeys` / `Object.keys` across all public instances confirming zero mutable backing maps/escape getters escape and direct `new CoordinatedAuthorizationAuthority()` fails closed.
- **Test O:** Proves capability flag without valid `ClaimAuthorizationAttestation` fails closed (`authorization_consistency_attestation_invalid`, `0` dispatches) while conforming custom service enforces single-claim and zero `verifyForExecution()` fallback.
- **Test P:** Full adversarial sweep after activation proving bypassed read views and retained bootstrap handles cannot alter revision or invalidate valid state, whereas coordinated revocation invalidates stale revision-`1` tokens (`0` dispatches).

---

## 9. Cycle 1–3 Preservation & Exact Verification Results

All Cycle 1 ([cycle1-security-regressions.test.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/integration-sdk/src/cycle1-security-regressions.test.ts)), Cycle 2 ([cycle2-security-regressions.test.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/integration-sdk/src/cycle2-security-regressions.test.ts)), Cycle 3 ([cycle3-security-regressions.test.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/integration-sdk/src/cycle3-security-regressions.test.ts)), and baseline tests ([tool-broker-and-approvals.test.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/integration-sdk/src/tool-broker-and-approvals.test.ts), [tool-registry-and-connections.test.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/integration-sdk/src/tool-registry-and-connections.test.ts)) pass after adaptation to the Cycle 4 bootstrap lifecycle.

All verification commands executed after the final source, test, and documentation edits:

| Command | Exit Code | Result |
|---|---:|---|
| `pnpm --dir niop-mvp1 build` | `0` | Built all 9 TypeScript workspace projects |
| `pnpm --dir niop-mvp1 typecheck` | `0` | Passed strict `tsc --noEmit` across all 9 workspace projects |
| `pnpm --dir niop-mvp1 test` | `0` | **24 test files, 191 tests passed, 0 failed, 0 skipped** (`core-contracts`: 4, `storage-ports`: 3, `authorization`: 31, `module-sdk`: 12, `platform-orchestrator`: 23, `workflow-sdk`: 33, `integration-sdk`: 39, `agent-sdk`: 16, `apps/api`: 27, `tests/architecture.test.ts`: 3) |
| `pnpm --dir niop-mvp1 --filter @niop/integration-sdk test` | `0` | **7 test files, 39 tests passed, 0 failed, 0 skipped** |
| `pnpm --dir niop-mvp1 --filter @niop/workflow-sdk test` | `0` | **2 test files, 33 tests passed, 0 failed, 0 skipped** |
| `pnpm --dir niop-mvp1 test:architecture` | `0` | **1 test file, 3 tests passed, 0 failed, 0 skipped** |
| `git -C niop-mvp1 diff --check` | `0` | Clean (0 whitespace errors or conflict markers) |

---

## 10. Changed & Added Files (Cycle 4)

- [approvals.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/integration-sdk/src/approvals.ts): Cycle 4 exclusive mutation boundary, `#private` backing state, bootstrap/activation lifecycle, frozen read-only consumer interfaces, coordinated mutators, and single-source enforcement.
- [index.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/integration-sdk/src/index.ts): Removed `InMemoryApproverStatusDirectory` export; exported Cycle 4 bootstrap types and `validateApproverActiveStatusLookup`.
- [README.md](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/integration-sdk/README.md): Updated package boundary, bootstrap lifecycle, and read-only consumer view documentation.
- [tool-broker-and-approvals.test.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/integration-sdk/src/tool-broker-and-approvals.test.ts), [cycle1-security-regressions.test.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/integration-sdk/src/cycle1-security-regressions.test.ts), [cycle2-security-regressions.test.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/integration-sdk/src/cycle2-security-regressions.test.ts), [cycle3-security-regressions.test.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/integration-sdk/src/cycle3-security-regressions.test.ts): Adapted harnesses cleanly to exclusive `CoordinatedAuthorizationAuthority` without external mutable stores.
- [cycle4-security-regressions.test.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/integration-sdk/src/cycle4-security-regressions.test.ts): Added deterministic Tests A–P.
- [NIOP_MVP1_REQUIREMENT_TRACEABILITY.md](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/specs/NIOP_MVP1_REQUIREMENT_TRACEABILITY.md), [M1-08_SCOPE_AND_DEPENDENCY_REPORT.md](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/specs/reports/M1-08_SCOPE_AND_DEPENDENCY_REPORT.md), [M1-08_IMPLEMENTATION_REPORT.md](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/specs/reports/M1-08_IMPLEMENTATION_REPORT.md), [M1-08_CORRECTIVE_CYCLE_4_REPORT.md](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/specs/reports/M1-08_CORRECTIVE_CYCLE_4_REPORT.md): Updated Cycle 4 evidence and reports.

---

## 11. Limitations, Honest Risks & Boundary Status

- **ADR-008 Option A Process-Locality:** `CoordinatedAuthorizationAuthority` and `InMemoryApprovalService` remain process-local in memory (`durability: "ephemeral"`). Cross-process distributed locking and persistent backing storage are deferred to M1-09+.
- **M1-03 Standalone Package Boundary:** Accepted M1-03 `@niop/authorization` (`InMemoryRbacDirectory`) retains its existing standalone methods untouched to preserve M1-03 behavior; M1-08 prevents bypass by encapsulating its own `#private` RBAC state inside `CoordinatedAuthorizationAuthority` and rejecting injection of standalone `InMemoryRbacDirectory` instances into M1-08 `CoordinatedAuthorizationAuthority` / `InMemoryApprovalService`.
- **External `ExecutionClaimApprovalServicePort` Conformance:** `SecureToolExecutionBroker` enforces capability declarations and runtime tenant/approver/approval/revision `ClaimAuthorizationAttestation` checks, while atomic database/lock semantics inside custom external approval-service implementations remain the responsibility of the external backend.
- **Archive & Manifest SHA-256 Note:** `M1-08-CORRECTIVE-CYCLE-4-REVIEW.zip` size, Archive SHA-256, and `MANIFEST_SHA256.txt` checksum are calculated on the finalized review bundle (stored alongside `PRESERVATION_AUDIT.md`, patch validation evidence, and ZIP comment) and reported in the delivery handoff response since an archive cannot embed its own post-compression digest inside a hashed member file.
- **Git & Milestone Integrity:** Branch `test_dev` and `HEAD` (`42ef9472255b3ef9117600c3338be6beef784b66`) remain unmutated. **M1-09 has NOT started.**
