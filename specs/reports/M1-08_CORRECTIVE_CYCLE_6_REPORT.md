# NIOP MVP-1 — M1-08 Corrective Cycle 6 Report

> **Acceptance Reconciliation Note (2026-12-17, Owner Decision D1):** Owner confirmed M1-08 was accepted following independent review of this Cycle 6 submission (`M1-08-CORRECTIVE-CYCLE-6-REVIEW.zip`, SHA-256 `8C552ABC422A4FA8624CF4C89B4DEB61F22E2FEE87774DD87F27ADBCB7F1C175`). Historical Cycle 6 status and evidence below remain preserved without modification or reopening of M1-08 implementation.

- **Date:** 2026-12-16
- **Milestone:** M1-08 — Tool Broker, Integrations and Approval Engine (Corrective Cycle 6 — Final Tool Authorization Linearization)
- **Repository:** `shubhAbbey/niop` (`C:\Users\Shubham\OneDrive\Desktop\NIOP\niop-mvp1`)
- **Branch:** `test_dev`
- **Base Committed `HEAD`:** `42ef9472255b3ef9117600c3338be6beef784b66` (unmutated)
- **Status:** **IMPLEMENTED — PENDING INDEPENDENT RE-REVIEW AND EXPLICIT OWNER ACCEPTANCE**

---

## 1. Cycle 6 Findings & Root Cause

Independent Cycle 5 review identified three remaining authorization gaps at the tool execution broker boundary:
1. **Unrevalidated Tool Permission/Resource Across Approval Claim Linearization:** `SecureToolExecutionBroker` checked `tool.permission` (`Step 6`) prior to asynchronous preflight/connection/secret/health/idempotency/audit steps, whereas `InMemoryApprovalService.claimForExecution()` and `CoordinatedAuthorizationAuthority.#evaluateAuthorityInsideLock()` revalidated only `approval.decide` and SoD. A coordinated policy or RBAC change revoking the actual tool permission or target resource access after Step 6 could be bypassed by an already-approved approval request.
2. **Authorization-to-Dispatch Gap for No-Approval Executions:** Low-risk / reversible operations (`requiresApproval === false`) dispatched `adapter.execute(...)` without a final coordinated authorization linearization gate inside `CoordinatedAuthorizationAuthority.#consistencyLock`.
3. **Policy Denial Converted to `requiresApproval: true`:** `DefaultApprovalPolicyEvaluator.evaluateRequirement()` set `requiresApproval: true` on `decision.allowed === false` or evaluator failure, and `requiresHumanApproval()` returned `detailed.requiresApproval`, risking misclassifying policy denials as `approval_required`.

---

## 2. Architecture & Security Remediation

Documented in [ADR-008B-final-tool-dispatch-linearization.md](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/docs/adr/ADR-008B-final-tool-dispatch-linearization.md) while preserving [ADR-008-storage-abstraction.md](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/docs/adr/ADR-008-storage-abstraction.md) (Option A), [ADR-008A-coordinated-policy-consistency.md](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/docs/adr/ADR-008A-coordinated-policy-consistency.md), and M1-03 `@niop/authorization`:

1. **Sealed `ToolExecutionAuthorizationContext` Bound to Canonical Tool Action Pins ([approvals.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/integration-sdk/src/approvals.ts), [broker.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/integration-sdk/src/broker.ts)):**
   - `buildToolExecutionAuthorizationContext()` pins server-derived `TenantContext`, tool `permission` (`action`), `resourceType`, `resourceId`, `resourceTenantId`, `riskLevel`, `sideEffectClass`, `mfaAssurance`, trusted attributes (`moduleId`, `capability`, `toolId`, `toolVersion`), `executionId`, and canonical `ToolActionBindingSpec` (`payloadDigest`, `toolActionDigest`) inside a private `WeakMap` (`verifiedToolAuthSnapshots`) + SHA-256 `toolAuthDigest`.
   - `validateToolExecutionAuthorizationContext()` rejects cloned, substituted, mutated, cross-tenant, or mismatched contexts fail-closed.
   - `CoordinatedPolicyRule` adds optional `resourceIds?: readonly Identifier[]` so both resource-scoped policy rules and RBAC resource assignments participate in `#consistencyLock` and `#revision` fencing.
2. **Joint Reauthorization at Claim Linearization (Approval-Required Operations):**
   - `ClaimAuthorizationEvaluationRequest`, `ApprovalDetailedVerificationInput`, `#sealedTokens`, and `ClaimAuthorizationAttestation` bind `toolAuthorization` (`toolActionDigest` & `toolAuthDigest`).
   - Inside `CoordinatedAuthorizationAuthority.#evaluateAuthorityInsideLock()`, claim preparation and atomic claim commit jointly reauthorize **both** `approval.decide` + SoD and live tool execution (`#authService.authorize(...)` over the exact sealed context).
   - `SecureToolExecutionBroker` validates both `toolActionDigest` and `toolAuthDigest` on `ClaimAuthorizationAttestation` prior to synchronous dispatch.
3. **Synchronous Dispatch Handoff Linearization Without Holding Global Lock Across Slow I/O (No-Approval Operations):**
   - `CoordinatedAuthorizationAuthority.executeAuthorizedDispatchHandoff()` validates `toolAuthorization`, re-evaluates live `#authService.authorize(...)` inside `#consistencyLock`, rejects denials and `approval_required` / `high_impact` / `irreversible` escalations, and initiates `adapter.execute(...)` + timeout setup synchronously inside `#consistencyLock`, then immediately releases `#consistencyLock` before awaiting adapter completion.
4. **Explicit `DefaultApprovalPolicyEvaluator` & Broker Denial Separation:**
   - Denials (`allowed === false`) and malformed/throwing policy evaluations return `{ allowed: false, requiresApproval: false, ... }` (`requiresHumanApproval()` returns `detailed.allowed && detailed.requiresApproval`), and `SecureToolExecutionBroker` strictly distinguishes `denied`, `approval_required`, and allowed no-approval dispatch.

---

## 3. Deterministic Regression Suite (Cycle 6 Tests A–H)

Implemented in [cycle6-security-regressions.test.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/integration-sdk/src/cycle6-security-regressions.test.ts) using deterministic deferred barriers (zero sleeps):

- **Test A:** Coordinated `deny` on `tool.exec` added after Step 6 initial auth fails final claim (`permission_denied`, `0` dispatches, approval unclaimed).
- **Test B:** Resource-scoped `resourceIds` policy denial and RBAC resource-role revocation after Step 6 reject access to the targeted resource (`0` dispatches, unclaimed) while permitting an unrestricted resource.
- **Test C:** MFA requirement rule added before final authorization denies unverified-MFA session (`0` dispatches, unclaimed).
- **Test D:** Claim/dispatch handoff winning `#consistencyLock` completes commit/synchronous adapter start strictly prior to concurrent `addPolicyRule`; no-approval slow adapter awaits completion outside `#consistencyLock`.
- **Test E:** No-approval `low-read` paused after Step 6 fails closed on late `deny`, late `require_approval`, or stripped consistency port (`0` dispatches).
- **Test F:** `DefaultApprovalPolicyEvaluator` separates `require_approval` (`allowed: true, requiresApproval: true`) from `deny` (`allowed: false, requiresApproval: false`); pre-existing approved request cannot bypass a `deny` policy.
- **Test G:** Tampering or substituting permission, resource, tenant, risk, or MFA context between initial auth, claim preparation, and atomic claim commit fails closed (`untrusted_tool_authorization_context`, `tool_authorization_binding_mismatch`, `authorization_context_substitution_rejected`, approval unclaimed).
- **Test H:** Preserves tenant isolation, SoD, single-claim consumption (`approval_already_consumed`), reversible-write idempotency replay, and explicit `mock` metadata.

---

## 4. Verification & Preservation Summary

| Command | Exit Code | Observed Result |
|---|---:|---|
| `pnpm --dir niop-mvp1 --filter @niop/integration-sdk test` | `0` | **9 test files, 56 passed, 0 failed, 0 skipped** |
| `pnpm --dir niop-mvp1 --filter @niop/workflow-sdk test` | `0` | **2 test files, 33 passed, 0 failed, 0 skipped** |
| `pnpm --dir niop-mvp1 build` | `0` | Built all 9 TypeScript workspace projects cleanly |
| `pnpm --dir niop-mvp1 typecheck` | `0` | Passed strict `tsc --noEmit` across all 9 workspace projects |
| `pnpm --dir niop-mvp1 test` | `0` | **26 test files (25 workspace + `tests/architecture.test.ts`), 208 tests passed, 0 failed, 0 skipped** |
| `pnpm --dir niop-mvp1 test:architecture` | `0` | **1 test file (`tests/architecture.test.ts`), 3 passed, 0 failed, 0 skipped** |
| `git -C niop-mvp1 diff --check` | `0` | Clean (0 whitespace errors or conflict markers) |

All **52** protected baseline artifacts (`M1-01–M1-07`, `ADR-008`, `ADR-008A`, unchanged Cycle 6 files `tool-registry.ts`/`connections.ts`/`tool-registry-and-connections.test.ts`, and M1-08 Cycle 1–5 archives & reports) remain verified `UNCHANGED` against their 64-character SHA-256 digests.

**Status:** **IMPLEMENTED — PENDING INDEPENDENT RE-REVIEW AND EXPLICIT OWNER ACCEPTANCE**
