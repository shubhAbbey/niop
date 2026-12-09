# M1-03 Implementation Report — Authorization, RBAC and Policy Engine

**Date:** 2026-12-09 (Updated after M1-03 Security Correction Pass 3)
**Project:** NAVOSYS Intelligent Operations Platform (NIOP)
**Repository:** `shubhAbbey/niop` (`C:\Users\Shubham\OneDrive\Desktop\NIOP\niop-mvp1`)
**Branch:** `test_dev`
**Base Commit:** `c012da081aaa62e638e2a48ce353a15f1c8ad261`
**Milestone:** M1-03 — Authorization, RBAC and policy engine (Canonical Phase 3)
**Dependencies:** M1-00 accepted; M1-01 accepted; M1-02 accepted
**Status:** **Implemented and Tested — Pending Explicit Owner Acceptance (Not Self-Accepted)**

---

## 1. Summary of Changes

Implemented deny-by-default RBAC, resource-level authorization, contextual policy evaluation, independent entitlement vs. permission checks, separation-of-duties enforcement, package-enforced authentication sealing, immutable actor snapshots, mandatory tenant context checks, and role delegation boundaries without coupling reusable foundation packages to NIOP product modules. Following Security Correction Passes 1–3:

- **Core RBAC & Policy Contracts ([packages/core-contracts/src/index.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/core-contracts/src/index.ts)):** Defines `RoleDefinition`, `PermissionDefinition`, `RolePermission`, `RoleAssignment`, `RoleScope`, `RoleStatus`, `RoleAssignmentScopeType`, `PolicyRule`, and `PolicyEvaluationContext` — with **caller-supplied `approverId` and `allowSelfApproval` removed** from `PolicyEvaluationContext`.
- **Package-Boundary Restricted Authentication Sealing ([packages/authorization/package.json](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/authorization/package.json), [packages/authorization/src/identity.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/authorization/src/identity.ts), [packages/authorization/src/trusted-context.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/authorization/src/trusted-context.ts)):**
  - **Module-private sealing (`identity.ts`):** `verifiedAuthenticationResults` (`WeakMap`) and `sealVerifiedAuthenticationResult` are **not exported** from `identity.ts` or any other module. Inspection of `packages/authorization/dist/*.d.ts` (`index.d.ts`, `identity.d.ts`, `rbac.d.ts`, `trusted-context.d.ts`) and `dist/index.js` confirms `sealVerifiedAuthenticationResult` does not appear in any exported runtime entry point or TypeScript declaration file. Only `IdentityAuthenticationPipeline.authenticate(...)` inside `identity.ts` can insert verified authentication snapshots into `verifiedAuthenticationResults`.
  - **Explicit package `"exports"` map (`packages/authorization/package.json`):** Restricts `@niop/authorization` strictly to `"."` (`./dist/index.d.ts` and `./dist/index.js`), causing Node ESM resolution (`ERR_PACKAGE_PATH_NOT_EXPORTED`) and TypeScript (`NodeNext`) to reject all subpath imports (`@niop/authorization/trusted-context`, `@niop/authorization/dist/trusted-context.js`, `@niop/authorization/dist/identity.js`, etc.).
  - **Single-use internal registrar (`trusted-context.ts`):** `claimVerifiedAssignRoleActorRegistrar()` can be claimed only once (claimed at module initialization in `identity.ts` by `deriveAssignRoleActorContext`), preventing secondary consumers from registering handles into `verifiedAssignRoleActors`.
- **Immutable Verified Actor Snapshots ([packages/authorization/src/trusted-context.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/authorization/src/trusted-context.ts), [packages/authorization/src/identity.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/authorization/src/identity.ts)):**
  - `verifiedAuthenticationResults` stores `Object.freeze`d snapshots, preventing post-authentication mutation of `authResult.tenantContext` from altering derived `actorId` or `tenantId`.
  - Both the returned `AssignRoleActorContext` handle and the snapshot stored in `verifiedAssignRoleActors` are wrapped with `Object.freeze(...)` so callers cannot mutate `actorId`, `tenantId`, or internal attributes at runtime.
- **Mandatory Tenant Context, Delegation Authorization & Scope Matrix ([packages/authorization/src/rbac.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/authorization/src/rbac.ts)):**
  - Separated private constructor bootstrap seeding (`assignBootstrapRole`) from runtime `assignRole(assignment, actorContext, nowMs?)`.
  - Unconditionally validates non-empty, non-whitespace `verifiedActor.tenantId` (`"tenant_scope_required"`); never skips validation when `tenantId` is `undefined` or blank.
  - Derives platform-admin status exclusively from active `scopeType: "platform"` role assignments granting `"role.assign"` inside `InMemoryRbacDirectory`; enforces role delegation authorization (`assertActorDelegationAuthorized`), permission-subset and `resourceTypeScope` ceilings, `isSystem` role bounds, optional `RoleDelegationRule` allowlists, and strict `isCompatibleRoleAssignmentScope` compatibility.
- **Policy & Separation-of-Duties Engine ([packages/authorization/src/policy.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/authorization/src/policy.ts)):**
  - Derives approver identity strictly from `tenantContext.actorId`, rejects forged `approverId` and caller `allowSelfApproval`, enforces `exceptionalSelfApprovalPolicies` only from constructor config, and enforces privileged MFA and high-impact approval rules.
- **API Integration ([apps/api/src/main.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/apps/api/src/main.ts)):** Seeds `InMemoryRbacDirectory` via constructor bootstrap and enforces `RbacAuthorizationService` on `POST /v1/requests`.

---

## 2. Complete List of Changed & Added Files

### Added Files
- `packages/authorization/src/trusted-context.ts` — package-internal single-use registrar (`claimVerifiedAssignRoleActorRegistrar`), frozen `verifiedAssignRoleActors` `WeakMap`, and `readVerifiedAssignRoleActor`.

### Modified / Updated Files
- `packages/core-contracts/src/index.ts` — removed `approverId` and `allowSelfApproval` from `PolicyEvaluationContext`.
- `packages/authorization/package.json` — added explicit `"exports"` map restricting consumers solely to root entry point `"."`.
- `packages/authorization/src/identity.ts` — holds non-exported module-private `verifiedAuthenticationResults` & `sealVerifiedAuthenticationResult`, validates non-empty matching `actorId`/`tenantId`, claims the single-use actor registrar, and exports `deriveAssignRoleActorContext`.
- `packages/authorization/src/rbac.ts` — consumes immutable `readVerifiedAssignRoleActor` snapshots, validates mandatory tenant context, enforces verified RBAC platform-admin & role delegation boundaries, and enforces strict `RoleDefinition.scope` x `RoleAssignment.scopeType` compatibility.
- `packages/authorization/src/policy.ts` — derived approver strictly from `tenantContext.actorId`, rejected forged `approverId` and caller `allowSelfApproval`, added separately configured `exceptionalSelfApprovalPolicies`.
- `apps/api/src/main.ts` — updated `buildDefaultAuthorizationService` to seed `InMemoryRbacDirectory` via constructor bootstrap.
- `packages/authorization/src/rbac.test.ts` — expanded to **8 tests** adding runtime immutability regression assertions on verified actor handles and stored `WeakMap` snapshots alongside sealed-context, tenant-isolation, and delegation tests.
- `packages/authorization/src/policy.test.ts` — expanded to **4 tests** covering forged `approverId`, caller `allowSelfApproval` bypass rejection, and separately configured `exceptionalSelfApprovalPolicies`.
- `apps/api/src/main.test.ts` — expanded to **14 tests** adding Node ESM external-consumer package export boundary verification (`ERR_PACKAGE_PATH_NOT_EXPORTED`) and declaration/bundle inspection.
- `specs/NIOP_MVP1_REQUIREMENT_TRACEABILITY.md` — updated `AUTH-003` and `AUTH-004` evidence (`M1-03 Status` = `T`, not self-accepted).
- `specs/reports/M1-03_IMPLEMENTATION_REPORT.md` — this updated report.

---

## 3. Exact Build, Typecheck, Test & Diff Verification Results

| Command | Exit Code | Result |
|---|---:|---|
| `pnpm build` | `0` | Built all 9 TypeScript workspace projects (`packages/*` + `apps/api`). |
| `pnpm typecheck` | `0` | Passed strict `tsc --noEmit -p tsconfig.json` across all 9 TypeScript workspace projects. |
| `pnpm test` (`pnpm -r test && pnpm test:architecture`) | `0` | **13 test files, 70 tests passed, 0 failed, 0 skipped:**<br/>- `packages/core-contracts`: 4 passed<br/>- `packages/storage-ports`: 3 passed<br/>- `packages/integration-sdk`: 3 passed<br/>- `packages/authorization`: 27 passed (`index.test.ts` 5, `identity.test.ts` 10, `rbac.test.ts` 8, `policy.test.ts` 4)<br/>- `packages/module-sdk`: 3 passed<br/>- `packages/agent-sdk`: 3 passed<br/>- `packages/workflow-sdk`: 3 passed<br/>- `packages/platform-orchestrator`: 7 passed<br/>- `apps/api`: 14 passed (`main.test.ts` 14)<br/>- `tests/architecture.test.ts`: 3 passed |
| `git diff --check` | `0` | Zero whitespace errors or conflict markers. |

*(Environment note: `apps/api/src/main.test.ts` HTTP tests invoke `app.handleRequest(req, res)` directly via Node streams due to sandbox TCP `EACCES` on loopback sockets; `apps/ai-service` Python tests are outside M1-03 scope and were not run or claimed.)*

---

## 4. Security Test Evidence & Boundary Verification

- **External package import boundary (`apps/api/src/main.test.ts`):**
  - Verifies `packages/authorization/package.json` `"exports"` only exposes `"."` (`./dist/index.d.ts` / `./dist/index.js`).
  - Confirms built declaration files (`dist/index.d.ts`, `dist/identity.d.ts`, `dist/rbac.d.ts`, `dist/trusted-context.d.ts`) and `dist/index.js` contain no export of `sealVerifiedAuthenticationResult`.
  - Executes real Node.js ESM (`node --input-type=module`) from the external consumer workspace `apps/api`: importing `@niop/authorization` exposes `deriveAssignRoleActorContext` without `sealVerifiedAuthenticationResult`, `claimVerifiedAssignRoleActorRegistrar`, or `readVerifiedAssignRoleActor`, and importing any internal subpath (`@niop/authorization/trusted-context`, `@niop/authorization/trusted-context.js`, `@niop/authorization/dist/trusted-context.js`, `@niop/authorization/src/trusted-context.ts`, `@niop/authorization/identity`, `@niop/authorization/dist/identity.js`, `@niop/authorization/rbac`) fails with `ERR_PACKAGE_PATH_NOT_EXPORTED`.
- **Immutable verified actor snapshots (`packages/authorization/src/rbac.test.ts`):**
  - Verifies `Object.isFrozen(actorContext)` and `Object.isFrozen(snapshot)` are `true`.
  - Confirms runtime assignments, `Reflect.set`, and `Object.defineProperty` targeting `actorId`, `tenantId`, and `isPlatformAdmin` on both the returned handle and `verifiedAssignRoleActors` snapshot fail with `TypeError` / `false`.
  - Confirms post-authentication mutation of `authResult.tenantContext` cannot alter `deriveAssignRoleActorContext(authResult)` output, and subsequent `dir.assignRole` and `readVerifiedAssignRoleActor` calls retain the original verified `actorId` and `tenantId`.
- **Preserved negative-path coverage:** All forged/cloned actor-context tests, mandatory tenant-context tests (missing/empty/whitespace `tenantId`), unauthorized tenant role assignment and tenant-admin escalation tests, module/delegation-rule boundary tests, strict `RoleScope`/`scopeType` compatibility matrix tests, and `ContextualPolicyEvaluator` separation-of-duties tests pass.

---

## 5. Security Assumptions Not Verifiable by Automated Tests

- **Same-process Node.js filesystem / isolate trust:** Package `"exports"` blocks external package-specifier subpath imports and `sealVerifiedAuthenticationResult` is not exported anywhere; however, arbitrary code executing in the same OS user and Node.js V8 process could still tamper with process-wide JS intrinsics or import raw local file URLs directly via filesystem paths outside package specifiers if untrusted code were loaded into the same runtime process.
- **Production identity/tenant adapters:** In-memory M1-03 tests rely on `ProviderNeutralIdentityProvider` and `InMemoryExternalIdentityResolver` / `TrustedTenantContextResolver` fixtures; correctness of external OIDC/SSO signature validation, token revocation, and upstream directory sync remains contingent on production M1-02 provider integration.
- **Bootstrap seed integrity:** `new InMemoryRbacDirectory(seed)` assumes the host composition root supplies trusted initial bootstrap roles/assignments at startup; no durable out-of-process persistence exists under ADR-008 Option A.

---

## 6. Governance & Release Impact

- **ADR-008 Option A:** Unchanged. Zero databases, queues, or microservices added; `tests/architecture.test.ts` passes.
- **Scope Control:** Restricted strictly to M1-03; M1-04+ untouched.
- **Release Classification (OD-11):** **Pre-Demonstration / Development Foundation Baseline** (not Demonstration-, Pilot-, or Production-ready).

---

**Acceptance Gate:** M1-03 is **not** self-accepted. Stopping here for explicit owner review and acceptance.
