# NIOP MVP-1 — M1-08 Corrective Cycle 2 Report

- **Date:** 2026-12-16
- **Milestone:** M1-08 — Tool Broker, Integrations and Approval Engine (Corrective Cycle 2)
- **Repository:** `shubhAbbey/niop` (`C:\Users\Shubham\OneDrive\Desktop\NIOP\niop-mvp1`)
- **Branch:** `test_dev`
- **Base Committed `HEAD`:** `42ef9472255b3ef9117600c3338be6beef784b66`
- **Status:** **IMPLEMENTED — PENDING INDEPENDENT RE-REVIEW AND EXPLICIT OWNER ACCEPTANCE**

---

## Summary of Security Corrections

### Finding 1 — Atomic execution claiming made a mandatory approval-service contract
- **Files:** [approvals.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/integration-sdk/src/approvals.ts), [broker.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/integration-sdk/src/broker.ts), [index.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/integration-sdk/src/index.ts)
- **Contract Change:** Defined `ExecutionClaimApprovalServicePort extends ApprovalServicePort` in `@niop/integration-sdk`, making `claimForExecution(input: ApprovalExecutionClaimInput): Promise<ApprovalVerificationDetail>` mandatory. Typed `SecureToolExecutionBrokerOptions.approvalService` as `ExecutionClaimApprovalServicePort` for compile-time enforcement.
- **Broker Changes:**
  - Removed `instanceof InMemoryApprovalService` completely from [broker.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/integration-sdk/src/broker.ts).
  - Removed the runtime fallback to non-atomic `verifyForExecution()` at execution claim time.
  - Added fail-closed runtime guard (`atomic_approval_claim_unsupported`) if an approval service missing `claimForExecution` is ever passed via unsafe cast.
  - Hardened `InMemoryApprovalService.claimForExecution()` to allow **at most one** successful execution claim per approval (`approval_already_consumed` if `executionClaimedAt !== undefined`), serialized under per-`approvalId` `withApprovalLock` alongside `decide()` and `revokeOrCancel()`.

### Finding 2 — Mandatory claim-time approver active-status and `approval.decide` authorization revalidation
- **Files:** [approvals.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/integration-sdk/src/approvals.ts), [index.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/integration-sdk/src/index.ts)
- **Contract & Implementation Changes:**
  - Removed the optional `isApproverStillActive` callback completely.
  - Added `ApproverActiveStatusPort` (`isApproverActive(tenantId, approverId)`) and deny-by-default `InMemoryApproverStatusDirectory` (`principalStatus === "active" && membershipStatus === "active"`), made **mandatory** on `InMemoryApprovalServiceOptions.approverStatusLookup` (constructor throws `approver_status_lookup_required` if omitted).
  - Inside `evaluateVerificationRecord()` (executed inside `withApprovalLock` on every `claimForExecution()` and `verifyDetailedForExecution()`), the service unconditionally:
    1. Revalidates live active principal + tenant membership status via `approverStatusLookup.isApproverActive(record.tenantId, approverId)` (confirming tenant match).
    2. Revalidates live tool-specific `approverRoles` against `rbacDirectory.getActiveRoleIds(record.tenantId, approverId, nowMs)`.
    3. Revalidates live `approval.decide` authorization & Separation of Duties against `authorizationService.authorize({ tenantContext: sanitizedRevalidationCtx, action: "approval.decide", resourceType: "approval_request", resourceId: record.id, resourceTenantId: record.tenantId, requestedBy: record.requestedBy })`.
    4. Fails closed (`approver_authority_unavailable`) and emits a secret-redacted denial audit event without claiming/consuming the approval whenever any authority source throws or returns invalid/ambiguous output.

---

## Deterministic Regression Coverage (Tests A–J)

Implemented in [cycle2-security-regressions.test.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/integration-sdk/src/cycle2-security-regressions.test.ts) (zero arbitrary sleeps):

- **Test A:** Custom non-`InMemoryApprovalService` `ExecutionClaimApprovalServicePort` implementation claims atomically before `adapter.execute()`, and denies execution (`0` invocations) when claim fails.
- **Test B:** Legacy `ApprovalServicePort` lacking `claimForExecution()` fails closed (`atomic_approval_claim_unsupported`, `0` `verifyForExecution()` calls, `0` adapter calls).
- **Test C:** Two concurrent `broker.execute()` calls contending on the same approval via `health()` barrier produce strictly `1` succeeded dispatch and `1` `approval_already_consumed` denial (`execute` count === `1`).
- **Test D:** Deterministic barriers verify both `revocation wins -> approval_revoked (0 calls)` and `claim wins -> approval_already_claimed_for_execution (1 call)`.
- **Test E:** Standard configuration with `InMemoryApproverStatusDirectory` (no optional callback, no `approverRoles`) blocks deactivated principal and removed tenant membership (`0` calls).
- **Test F:** Removing `approval.decide` permission post-approval blocks execution claim (`0` calls).
- **Test G:** Removing tool-specific `approverRoles` role post-approval blocks execution claim (`0` calls).
- **Test H:** Throwing `authorizationService.authorize()` with secret text fails closed (`approver_authority_unavailable`), preserves unclaimed `"approved"` state, audits safely without secret leakage, and recovers once authority returns.
- **Test I:** Cross-tenant `approverStatusLookup` response and cross-tenant claim attempts both fail closed (`0` calls).
- **Test J:** Deterministic barrier inside `authorizationService.authorize()` races `approval.decide` removal against claim linearization -> claim rejects cleanly with `0` calls, proving stale preflight never bypasses live claim revalidation.
