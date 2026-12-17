# NIOP MVP-1 — M1-08 Corrective Cycle 3 Report

- **Date:** 2026-12-16
- **Milestone:** M1-08 — Tool Broker, Integrations and Approval Engine (Corrective Cycle 3)
- **Repository:** `shubhAbbey/niop` (`C:\Users\Shubham\OneDrive\Desktop\NIOP\niop-mvp1`)
- **Branch:** `test_dev`
- **Base Committed `HEAD`:** `42ef9472255b3ef9117600c3338be6beef784b66` (unmutated)
- **Status:** **IMPLEMENTED — PENDING INDEPENDENT RE-REVIEW AND EXPLICIT OWNER ACCEPTANCE**

---

## 1. Finding 1 — Atomic Authorization Consistency at Execution-Claim Boundary

### 1.1 Root Cause
Cycle 2 introduced per-approval serialization (`withApprovalLock`) in `InMemoryApprovalService` and invoked `await this.authorizationService.authorize(...)` inside `claimForExecution()`. However, the per-approval lock did not serialize or version-coordinate against permission/role/status mutations in the external authorization/RBAC authority. An approver's `approval.decide` permission could validate in `authorize()`, be removed before `this.records.set(...)` committed, and allow a stale authorization decision to commit an execution claim.

### 1.2 Chosen Design & Justification
Selected **Option A (Shared Atomic Consistency Boundary) combined with Option B (Monotonic Revision Fencing)**, implemented cleanly in `@niop/integration-sdk` without altering frozen M1-01–M1-07 contracts or introducing external DB/queue dependencies (preserving ADR-008 Option A):
- Introduced `AuthorizationConsistencyPort` and reference ephemeral implementation `CoordinatedAuthorizationAuthority` in [approvals.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/integration-sdk/src/approvals.ts).
- Required `authorizationConsistency: AuthorizationConsistencyPort` in `InMemoryApprovalServiceOptions` (constructor throws `authorization_consistency_required` if missing or non-serializing).
- Extended `ExecutionClaimApprovalServicePort` with mandatory `claimConsistencyCapabilities` (`atomicAuthorizationLinearization: true`) and mandatory `ClaimAuthorizationAttestation` on every `{ valid: true }` `claimForExecution` return, enforced fail-closed by [broker.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/integration-sdk/src/broker.ts).

### 1.3 Linearization Point & Permission-Removal Serialization
- **Pre-commit preparation (`prepareApprovalClaimAuthorization`):** Acquires `CoordinatedAuthorizationAuthority`'s `consistencyLock`, validates live approver active status, tool `approverRoles`, and `approval.decide` + Separation of Duties, captures monotonic `revision`, mints a single-use `WeakMap`-sealed frozen `SealedAuthorizationConsistencyToken`, and releases `consistencyLock`.
- **Single atomic linearization point (`executeAtomicApprovalClaim`):** Inside `withApprovalLock(approvalId)` (strict lock order `withApprovalLock -> consistencyLock`, preventing deadlocks), acquires `consistencyLock` and synchronously/atomically verifies inside that same critical section:
  1. `WeakMap`-sealed token authenticity, single-use status, and `(tenantId, approverId, approvalId)` binding.
  2. **Revision fencing:** `sealed.revision === this.revision` (any intervening permission/role/status mutation bumps `this.revision` and forces immediate `stale_authorization_revision`).
  3. Live defense-in-depth re-evaluation of `approverStatusLookup.isApproverActive`, `rbacDirectory.getActiveRoleIds`, and `authorizationService.authorize("approval.decide")` + Separation of Duties.
  4. Re-validation of approval record invariants and `ClaimAuthorizationAttestation` validity prior to setting `executionClaimedAt`, `executionClaimId`, `claimAttestation`, and `version + 1` in `this.records` before releasing `consistencyLock`.
- **Serialization semantics:** Authoritative mutations (`revokeRoleAssignment`, `assignRole`, `setPrincipalStatus`, `setMembershipStatus`, `mutateAuthorization`) acquire the exact same `consistencyLock` and atomically bump `revision`:
  - Permission removal committing **before** linearization increments `revision` and revokes permission, causing any in-flight claim to fail closed (`stale_authorization_revision`) with `0` adapter dispatches and leaving the approval unclaimed (`"approved"`).
  - A claim entering linearization **first** holds `consistencyLock` until `executionClaimedAt` is committed; concurrent permission removals queue cleanly behind `consistencyLock` and execute strictly **after** the linearized claim.

### 1.4 External Approval-Service Contract Requirements
Every external `ExecutionClaimApprovalServicePort` implementation must:
1. Declare `claimConsistencyCapabilities` with `atomicAuthorizationLinearization: true`.
2. Refuse verification-only execution (`SecureToolExecutionBroker` rejects missing `claimForExecution` or missing `atomicAuthorizationLinearization` with `atomic_approval_claim_unsupported` without falling back to `verifyForExecution()`).
3. Return a valid tenant-, approval-, and approver-bound `ClaimAuthorizationAttestation` (`tenantId === approval.tenantId`, `approvalId === approval.id`, `approverId === approval.decidedBy`, non-empty `authorizationDecisionId`, valid `authorizationRevision`, matching `consistencyModel`) produced at the atomic linearization point; `SecureToolExecutionBroker` rejects missing or mismatched attestations with `authorization_consistency_attestation_invalid` and `0` adapter dispatches.
4. Fail closed on unavailable/throwing/malformed authority responses without consuming the approval.

---

## 2. Finding 2 — Mandatory Tenant Identity in Approver Active-Status Results

### 2.1 Root Cause
In Cycle 2, `ApproverActiveStatusResult.tenantId` was optional (`tenantId?: Identifier`), allowing an active-status implementation to return `{ active: true }` without explicit tenant binding.

### 2.2 Required Contract Changes
- Changed `ApproverActiveStatusResult.tenantId` to a **mandatory** field (`readonly tenantId: Identifier`) in [approvals.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/integration-sdk/src/approvals.ts).
- Updated `InMemoryApproverStatusDirectory` to store `StoredMembershipStatusRecord` with explicit `tenantId` and return authoritative membership `tenantId` on active lookups.
- Updated `CoordinatedAuthorizationAuthority` (`prepareApprovalClaimAuthorization` / `executeAtomicApprovalClaim`) and `InMemoryApprovalService.decide()` to fail closed (`approver_tenant_binding_missing`) whenever `tenantId` is missing, non-string, or whitespace-only, and fail closed (`approver_inactive_or_revoked`) whenever `tenantId !== expectedTenantId`.

---

## 3. Changed & Added Files (Cycle 3)

- [approvals.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/integration-sdk/src/approvals.ts): Required `ApproverActiveStatusResult.tenantId`; added `AuthorizationConsistencyPort`, `CoordinatedAuthorizationAuthority`, `SealedAuthorizationConsistencyToken`, `ClaimAuthorizationAttestation`, `ExecutionClaimConsistencyCapabilities`; required `authorizationConsistency` on `InMemoryApprovalServiceOptions`; atomic two-phase preparation + linearization claim commit + tenant-binding validation.
- [broker.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/integration-sdk/src/broker.ts): Enforced `claimConsistencyCapabilities.atomicAuthorizationLinearization === true` and strict tenant/approval/approver/model validation on `claimAttestation` prior to adapter dispatch.
- [index.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/integration-sdk/src/index.ts): Exported Cycle 3 authorization consistency & attestation contracts and `CoordinatedAuthorizationAuthority`.
- [README.md](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/integration-sdk/README.md): Updated security boundary and consistency model documentation.
- [tool-broker-and-approvals.test.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/integration-sdk/src/tool-broker-and-approvals.test.ts), [cycle1-security-regressions.test.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/integration-sdk/src/cycle1-security-regressions.test.ts), [cycle2-security-regressions.test.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/integration-sdk/src/cycle2-security-regressions.test.ts): Wired `CoordinatedAuthorizationAuthority` and Cycle 3 mandatory contract fields while retaining all Cycle 1 & Cycle 2 assertions.
- [cycle3-security-regressions.test.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/integration-sdk/src/cycle3-security-regressions.test.ts): Added deterministic Cycle 3 Tests A–D and F–L (omitting lease Test E per selected non-lease design).
- [NIOP_MVP1_REQUIREMENT_TRACEABILITY.md](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/specs/NIOP_MVP1_REQUIREMENT_TRACEABILITY.md), [M1-08_SCOPE_AND_DEPENDENCY_REPORT.md](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/specs/reports/M1-08_SCOPE_AND_DEPENDENCY_REPORT.md), [M1-08_IMPLEMENTATION_REPORT.md](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/specs/reports/M1-08_IMPLEMENTATION_REPORT.md), [M1-08_CORRECTIVE_CYCLE_3_REPORT.md](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/specs/reports/M1-08_CORRECTIVE_CYCLE_3_REPORT.md): Updated evidence and Cycle 3 findings documentation.

---

## 4. Deterministic Regression Coverage (Tests A–D, F–L)

Implemented in [cycle3-security-regressions.test.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/integration-sdk/src/cycle3-security-regressions.test.ts) using deterministic promise barriers and zero arbitrary sleeps (Test E omitted because lease tokens are not part of the selected Option A + revision fencing design):
- **Test A:** Pre-commit authorization succeeds at revision `1`; paused before linearization while `revokeRoleAssignment` bumps revision to `2`; claim resumes and fails closed (`stale_authorization_revision`, `0` dispatches, approval unclaimed).
- **Test B:** Claim held inside linearization critical section forces concurrent `revokeRoleAssignment` to queue until claim commits; result succeeds once (`1` dispatch) strictly before `permission.revoked`.
- **Test C:** Concurrent execution claims + permission removal deterministically serialize in both orderings (claim-first -> `1` dispatch + `1` denial; revoke-first -> `0` dispatches + unclaimed).
- **Test D:** Valid token at revision `1` rejected (`stale_authorization_revision`, `0` commit callbacks, `0` broker dispatches) after `mutateAuthorization` advances revision to `2`.
- **Test F:** Throwing `executeAtomicApprovalClaim` fails closed (`approver_authority_unavailable`), keeps approval `"approved"` & unclaimed, avoids secret leakage in audit events, and recovers once healthy.
- **Test G:** External non-`InMemory` `ExecutionClaimApprovalServicePort` backed by `CoordinatedAuthorizationAuthority` enforces stale rejection and post-claim revoke serialization with `0` `verifyForExecution` fallbacks; unattested or non-linearizing services fail closed (`atomic_approval_claim_unsupported` / `authorization_consistency_attestation_invalid`).
- **Test H:** Missing/whitespace `tenantId` on `ApproverActiveStatusResult` fails closed (`approver_tenant_binding_missing`) at both `decide()` and `claimForExecution()`, `0` dispatches, unclaimed.
- **Test I:** Authoritative `InMemoryApproverStatusDirectory` returning `{ active: true, tenantId: "tenant_a" }` succeeds with `1` dispatch.
- **Test J:** Wrong `tenantId` (`"tenant_b"`) fails closed (`approver_inactive_or_revoked`, `0` dispatches).
- **Test K:** Throwing `approverStatusLookup` fails closed (`approver_authority_unavailable`), `0` dispatches, redacted audit logging, unclaimed.
- **Test L:** `@ts-expect-error` compile-time checks verified by `tsc --noEmit` proving `ApproverActiveStatusResult` cannot omit `tenantId` and `ExecutionClaimApprovalServicePort` cannot omit `claimConsistencyCapabilities`.

---

## 5. Verification Command Results (Post-Final-Code-Edit)

| Command | Exit Code | Result |
|---|---:|---|
| `pnpm --dir niop-mvp1 build` | `0` | All 9 TypeScript workspace projects built cleanly |
| `pnpm --dir niop-mvp1 typecheck` | `0` | All 9 workspace projects passed strict `tsc --noEmit` (including Test L `@ts-expect-error` contracts) |
| `pnpm --dir niop-mvp1 test` | `0` | **23 test files, 182 tests passed, 0 failed, 0 skipped** (`core-contracts`: 4, `storage-ports`: 3, `authorization`: 31, `module-sdk`: 12, `platform-orchestrator`: 23, `workflow-sdk`: 33, `integration-sdk`: 30, `agent-sdk`: 16, `apps/api`: 27, `tests/architecture.test.ts`: 3) |
| `pnpm --dir niop-mvp1 --filter @niop/integration-sdk test` | `0` | **6 test files, 30 tests passed, 0 failed, 0 skipped** |
| `pnpm --dir niop-mvp1 --filter @niop/workflow-sdk test` | `0` | **2 test files, 33 tests passed, 0 failed, 0 skipped** |
| `pnpm --dir niop-mvp1 test:architecture` | `0` | **1 test file, 3 tests passed, 0 failed, 0 skipped** |
| `git -C niop-mvp1 diff --check` | `0` | Clean (0 whitespace errors or conflict markers) |

---

## 6. Limitations, Risks & Boundary Status

- **Ephemeral In-Memory State (ADR-008 Option A):** `CoordinatedAuthorizationAuthority`, `InMemoryApprovalService`, and `InMemoryApproverStatusDirectory` use process-local memory and locks (`durability: "ephemeral"`). Multi-process durable locks and persistent stores belong in M1-09+.
- **Direct underlying mutation assumption:** Authoritative permission/role/status mutations must flow through `CoordinatedAuthorizationAuthority` (`revokeRoleAssignment`, `assignRole`, `setPrincipalStatus`, `setMembershipStatus`, `mutateAuthorization`) to advance the fencing revision and share `consistencyLock`; however, defense-in-depth live re-evaluation inside `executeAtomicApprovalClaim` still catches any out-of-band underlying status/permission denial.
- **Archive & Manifest SHA-256 note:** `M1-08-CORRECTIVE-CYCLE-3-REVIEW.zip` size, Archive SHA-256, and `MANIFEST.sha256` SHA-256 are computed directly on the finalized output bundle and reported in the delivery response and `MANIFEST.sha256`/ZIP comment (cannot be self-embedded inside a file hashed within the same ZIP).
- **Git & Milestone Discipline:** Branch `test_dev` and committed `HEAD` (`42ef9472255b3ef9117600c3338be6beef784b66`) remain unmutated with zero prohibited Git commands. **M1-09 has NOT started.**
