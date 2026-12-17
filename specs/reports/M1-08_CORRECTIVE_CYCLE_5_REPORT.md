# NIOP MVP-1 — M1-08 Corrective Cycle 5 Report

- **Date:** 2026-12-16
- **Milestone:** M1-08 — Tool Broker, Integrations and Approval Engine (Corrective Cycle 5 — Coordinated Policy Consistency)
- **Repository:** `shubhAbbey/niop` (`C:\Users\Shubham\OneDrive\Desktop\NIOP\niop-mvp1`)
- **Branch:** `test_dev`
- **Base Committed `HEAD`:** `42ef9472255b3ef9117600c3338be6beef784b66` (unmutated)
- **Status:** **IMPLEMENTED — PENDING INDEPENDENT RE-REVIEW AND EXPLICIT OWNER ACCEPTANCE**

---

## 1. Cycle 5 Investigation & Root Cause

In Corrective Cycle 4, `CoordinatedAuthorizationAuthority` closed out-of-band RBAC and approver active-status bypasses, but three entry points still permitted uncoordinated external `PolicyEvaluatorPort` instances:
1. **`CoordinatedAuthorizationAuthorityOptions.policyEvaluator`:** Passed directly into internal `RbacAuthorizationService` during `#rebuildInternalRbac()` without locking, cloning, tenant scoping, or `#revision` advancement on rule changes.
2. **`InMemoryApprovalServiceOptions.policyEvaluator`:** Evaluated directly inside `InMemoryApprovalService.decide()` for exceptional self-approval authorization outside `#consistencyLock` and `#revision` fencing.
3. **`DefaultApprovalPolicyEvaluatorOptions.policyEvaluator`:** Accepted arbitrary caller `PolicyEvaluatorPort` objects used by `SecureToolExecutionBroker` during approval-requirement escalation checks (Step 8).

An external or mutable `PolicyEvaluatorPort` could therefore mutate or spoof policy decisions across approval decisions, preflight verification (`verifyDetailedForExecution`), atomic claim preparation (`prepareApprovalClaimAuthorization`), atomic claim commit (`executeAtomicApprovalClaim`), revocation (`revokeOrCancel`), and broker authorization without participating in `#consistencyLock` or incrementing `#revision`.

---

## 2. Architecture & Design Remediation

Documented in [ADR-008A-coordinated-policy-consistency.md](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/docs/adr/ADR-008A-coordinated-policy-consistency.md) while preserving [ADR-008-storage-abstraction.md](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/docs/adr/ADR-008-storage-abstraction.md) (Option A) and M1-03 `@niop/authorization` unmodified:

1. **Private Coordinated Policy Stores Inside `CoordinatedAuthorizationAuthority` (`packages/integration-sdk/src/approvals.ts`):**
   - Stores contextual rules (`CoordinatedPolicyRule`, requiring explicit non-empty `tenantId`) and `ExceptionalSelfApprovalPolicy` records in ECMAScript `#private` maps (`#policyRules`, `#exceptionalSelfApprovalPolicies`) keyed cleanly by `${tenantId}\0${id}`.
   - Input rules/policies are validated with plain-own-record inspection, deep-cloned, and deep-frozen (`deepFreezeToolValue`) before storage; caller input mutations after registration have zero effect.
   - `#rebuildInternalRbac()` atomically rebuilds per-tenant `ContextualPolicyEvaluator` instances (`#policyEvaluatorsByTenant`) alongside `#rbac` and `#authService`, routing internal RBAC/policy evaluation (`#evaluatePolicyRaw`) strictly through per-tenant coordinated evaluators.
2. **Locked Bootstrap & Runtime Policy Mutators + Monotonic `#revision`:**
   - **Pre-activation bootstrap:** `AuthorityBootstrapHandle.registerPolicyRule()`, `AuthorityBootstrapHandle.registerExceptionalSelfApprovalPolicy()`, and `AuthorityBootstrapSeed` (`policyRules`, `exceptionalSelfApprovalPolicies`) configure initial policy state and permanently throw `authority_already_activated` once `activate()` transitions to `"active"` (`revision = 1`).
   - **Runtime mutations:** `addPolicyRule`, `setPolicyRule`, `removePolicyRule`, `setExceptionalSelfApprovalPolicy`, and `revokeExceptionalSelfApprovalPolicy` acquire `#consistencyLock`, assert `lifecycleState === "active"`, validate and clone inputs, rebuild internal evaluators (with rollback on error), and atomically advance `#revision += 1` strictly on success.
3. **Immutable Read-Only Policy Views & Rejection of Uncoordinated Evaluators:**
   - `AuthorizationConsistencyPort` adds `getPolicyEvaluator(): PolicyEvaluatorPort`. `CoordinatedAuthorizationAuthority.getPolicyEvaluator()` returns a deeply frozen, WeakMap-tagged facade (`#policyReadView`) acquiring `#consistencyLock` and returning deeply frozen cloned `AuthorizationDecision` objects.
   - `getPolicyRulesSnapshot(tenantId)` and `getExceptionalSelfApprovalPoliciesSnapshot(tenantId)` return cloned, deeply frozen read-only arrays.
   - `CoordinatedAuthorizationAuthority` (constructor/`createBootstrap`/`fromBootstrapSeed`), `InMemoryApprovalService`, and `DefaultApprovalPolicyEvaluator` reject external mutable or cross-authority `PolicyEvaluatorPort` instances (`uncoordinated_policy_evaluator_rejected`).
4. **Fail-Closed Policy Error Handling Across Decision, Revocation, Claim & Broker Flows:**
   - `InMemoryApprovalService.decide()` and `revokeOrCancel()`, `DefaultApprovalPolicyEvaluator.evaluateRequirement()`, and `CoordinatedAuthorizationAuthority.#evaluatePolicyRaw()` catch throws or malformed/non-plain policy responses, fail closed (`approver_authority_unavailable` / `policy_authority_unavailable`), leave approvals unclaimed/unchanged, and emit only secret-redacted audit metadata.

---

## 3. Deterministic Regression Suite (Cycle 5 Tests A–I)

Implemented in [cycle5-security-regressions.test.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/integration-sdk/src/cycle5-security-regressions.test.ts) using deterministic deferred promise barriers (zero sleeps):

- **Test A:** Policy update (`addPolicyRule` deny on `approval.decide`) before claim preparation (`verifyDetailedForExecution`) immediately denies preflight and broker dispatch (`permission_denied`, `0` adapter calls).
- **Test B:** Policy update (`setPolicyRule`) landing after claim preparation (`rev 1`) and before claim commit (`rev 2`) rejects the prepared claim (`stale_authorization_revision`, `0` adapter calls, approval unclaimed).
- **Test C:** Deterministic barrier ordering proves (C1) claim entering linearization completes its single commit strictly before a concurrent `addPolicyRule` takes effect, and (C2) revoking an `ExceptionalSelfApprovalPolicy` before commit fails closed (`stale_authorization_revision`, `0` dispatches).
- **Test D:** Concurrent policy updates (`addPolicyRule`) and competing claim dispatches serialize cleanly inside shared locking with zero stale commits and at most `1` execution.
- **Test E:** External mutable `PolicyEvaluatorPort` injection fails cleanly (`uncoordinated_policy_evaluator_rejected`) on `CoordinatedAuthorizationAuthority.createBootstrap`, `fromBootstrapSeed`, `InMemoryApprovalService`, cross-authority views, and `DefaultApprovalPolicyEvaluator`; `getPolicyEvaluator()` is frozen with zero `#private` leaks.
- **Test F:** Post-registration mutation of caller input arrays (`actions`, `resourceTypes`, `authorizedActorIds`) has zero effect; returned policy snapshots and `AuthorizationDecision` outputs are deeply frozen (`Object.isFrozen === true`, strict mutation throws `TypeError`).
- **Test G:** Policy denials (`deny`, even reusing identical rule IDs) and exceptional self-approval policies added to `tenant_b` never affect decisions, preflight, or execution claims in `tenant_a`.
- **Test H:** Pre-activation mutators and invalid runtime policy updates leave state and `#revision` unchanged; unavailable/throwing policy evaluators fail closed (`approver_authority_unavailable` / `policy_authority_unavailable`), leave approvals unclaimed, and redact sensitive error text from audit logs.
- **Test I:** End-to-end broker policy escalation (`require_approval` added at runtime via `addPolicyRule` on `low-read`) transitions `low-read` from direct success to `approval_required` (`0` extra calls) and executes once upon valid `InMemoryApprovalService` approval.

---

## 4. Verification & Preservation Summary

All post-edit checks executed cleanly with exit code `0`:

| Command | Exit Code | Observed Result |
|---|---:|---|
| `pnpm --dir niop-mvp1 build` | `0` | Built all 9 TypeScript workspace projects cleanly |
| `pnpm --dir niop-mvp1 typecheck` | `0` | Passed strict `tsc --noEmit` across all 9 workspace projects |
| `pnpm --dir niop-mvp1 test` | `0` | **25 test files (24 workspace + `tests/architecture.test.ts`), 200 tests passed, 0 failed, 0 skipped** |
| `pnpm --dir niop-mvp1 --filter @niop/integration-sdk test` | `0` | **8 test files, 48 passed, 0 failed, 0 skipped** (`cycle5-security-regressions.test.ts`: 9 passed; Cycle 1–4 & baseline suites preserved) |
| `pnpm --dir niop-mvp1 --filter @niop/workflow-sdk test` | `0` | **2 test files, 33 passed, 0 failed, 0 skipped** |
| `pnpm --dir niop-mvp1 test:architecture` | `0` | **1 test file (`tests/architecture.test.ts`), 3 passed, 0 failed, 0 skipped** |
| `git -C niop-mvp1 diff --check` | `0` | Clean (0 whitespace errors or conflict markers) |

Accepted M1-01–M1-07 source/artifacts, [ADR-008-storage-abstraction.md](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/docs/adr/ADR-008-storage-abstraction.md), M1-08 Cycle 1–4 archives/reports, and unchanged Cycle 5 files (`tool-registry.ts`, `connections.ts`, `broker.ts`, `tool-registry-and-connections.test.ts`) are verified unchanged against their 64-character SHA-256 baseline digests.

**Status:** **IMPLEMENTED — PENDING INDEPENDENT RE-REVIEW AND EXPLICIT OWNER ACCEPTANCE**
