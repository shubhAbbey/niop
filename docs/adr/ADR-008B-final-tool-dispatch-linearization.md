# ADR-008B: Final Tool Authorization Binding and Dispatch Linearization

**Status:** Proposed for M1-08 Corrective Cycle 6 (Pending Independent Review and Owner Acceptance)  
**Related ADRs:** [ADR-008](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/docs/adr/ADR-008-storage-abstraction.md) (preserved unchanged), [ADR-008A](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/docs/adr/ADR-008A-coordinated-policy-consistency.md) (preserved unchanged)  
**Scope:** `@niop/integration-sdk` (`M1-08` — Tool Broker, Integrations and Approval Engine)

## Context
Prior to Corrective Cycle 6, `SecureToolExecutionBroker` authorized the target tool permission (`tool.permission`), resource, risk, and MFA context in Step 6 (`this.authorizationService.authorize(...)`), and then performed asynchronous operations (approval policy lookup, preflight claim check, resource/connection/secret/health checks, idempotency reservation, and pre-execution audit) prior to dispatch.
- On approval-required paths, `CoordinatedAuthorizationAuthority.#evaluateAuthorityInsideLock()` revalidated `approval.decide` and SoD at atomic claim linearization, but did not re-authorize the actual tool permission or resource target.
- On no-approval paths (`requiresApproval === false`), no final coordinated linearization step ran immediately prior to initiating `adapter.execute(...)`.
- Additionally, `DefaultApprovalPolicyEvaluator` set `requiresApproval: true` when `allowed === false` (or when policy evaluation threw/malformed), and `requiresHumanApproval()` returned `detailed.requiresApproval` alone, which could misclassify policy denials or evaluator failures as `approval_required`.

## Decision
1. **Tamper-Proof `ToolExecutionAuthorizationContext` Bound to Canonical Tool Pins (`packages/integration-sdk/src/approvals.ts`, `broker.ts`):**
   - `buildToolExecutionAuthorizationContext()` binds trusted server-derived `TenantContext`, tool `permission` (`action`), `resourceType`, optional `resourceId`, `resourceTenantId`, `riskLevel`, `sideEffectClass`, `mfaAssurance`, trusted attributes (`moduleId`, `capability`, `toolId`, `toolVersion`), `executionId`, and the canonical `ToolActionBindingSpec` (`payloadDigest`, `toolActionDigest`), sealing an immutable snapshot in a private `WeakMap` (`verifiedToolAuthSnapshots`) plus a canonical SHA-256 `toolAuthDigest`.
   - `validateToolExecutionAuthorizationContext()` rejects cloned, substituted, mutated, cross-tenant, cross-execution, or mismatched bindings (`untrusted_tool_authorization_context`, `authorization_context_substitution_rejected`, `tool_authorization_binding_mismatch`).
   - Coordinated policy rules (`CoordinatedPolicyRule`) also support optional `resourceIds?: readonly Identifier[]` so resource-specific policy denials and RBAC resource assignments can both revoke target resources inside `#consistencyLock`.
2. **Joint Reauthorization & Context Pinning at Claim Linearization (Approval-Required Executions):**
   - `ClaimAuthorizationEvaluationRequest` and `ApprovalDetailedVerificationInput` accept `toolAuthorization`; `#sealedTokens` binds `toolAuthDigest` between `prepareApprovalClaimAuthorization` and `executeAtomicApprovalClaim`; and `ClaimAuthorizationAttestation` records `toolActionDigest` + `toolAuthDigest`.
   - Inside `CoordinatedAuthorizationAuthority.#evaluateAuthorityInsideLock()`, atomic claim preparation and final linearization re-evaluate **both**:
     1. `approval.decide` authorization, active principal/membership tenant binding, `approverRoles`, and Separation of Duties.
     2. Live authorization (`#authService.authorize`) for the bound `tool.permission`, `resourceType`, `resourceId`, `resourceTenantId`, `riskLevel`, `mfaAssurance`, and attributes.
   - `SecureToolExecutionBroker` validates both `toolActionDigest` and `toolAuthDigest` on `ClaimAuthorizationAttestation` before synchronous dispatch handoff.
3. **Synchronous Dispatch Handoff Linearization for No-Approval Executions:**
   - `AuthorizationConsistencyPort` adds `executeAuthorizedDispatchHandoff(request, handoffUnderLinearization)`.
   - Inside `#consistencyLock`, `CoordinatedAuthorizationAuthority` validates `toolAuthorization`, re-evaluates `#authService.authorize(...)`, rejects denials or escalations (`approval_required` / `high_impact` / `irreversible`), and executes `handoffUnderLinearization()` — which **synchronously starts `adapter.execute(...)` and the timeout timer** without awaiting adapter completion — before releasing `#consistencyLock`.
   - This guarantees linearizability against concurrent policy/RBAC mutations while never holding the authorization consistency lock across potentially long-running external adapter I/O.
4. **Explicit Denial vs. Escalation Separation (`DefaultApprovalPolicyEvaluator` & `SecureToolExecutionBroker` Step 8):**
   - `DefaultApprovalPolicyEvaluator.evaluateRequirement()` never sets `requiresApproval: true` when `allowed === false`; denials and malformed/throwing evaluator outcomes return `{ allowed: false, requiresApproval: false, ... }`, and `requiresHumanApproval()` returns `detailed.allowed && detailed.requiresApproval`.
   - `SecureToolExecutionBroker` invokes `evaluateRequirement()` with resolved `resourceType`/`resourceId` and strictly separates `allowed === false` (immediate `"denied"` even if an approval exists), `{ allowed: true, requiresApproval: true }`, and `{ allowed: true, requiresApproval: false }`.

## Consequences
- Both approval-required and no-approval broker paths enforce fresh coordinated RBAC and policy authorization serialized atomically at the dispatch boundary under ADR-008 Option A.
- Long-running adapter I/O executes outside `#consistencyLock`, avoiding global lock contention while preventing stale dispatch after winning policy/RBAC revocations.
- Distributed multi-process coordination remains out of scope until M1-09+ introduces durable locking/storage adapters behind `AuthorizationConsistencyPort`.
