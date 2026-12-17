# ADR-008A: Exclusive Coordination of Policy State Under `CoordinatedAuthorizationAuthority`

**Status:** Proposed for M1-08 Corrective Cycle 5 (Pending Independent Review and Owner Acceptance)  
**Related ADRs:** [ADR-008](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/docs/adr/ADR-008-storage-abstraction.md) (Storage abstraction Option A preserved unchanged)  
**Scope:** `@niop/integration-sdk` (`M1-08` — Tool Broker, Integrations and Approval Engine)

## Context
During Corrective Cycles 3 and 4 of M1-08, `CoordinatedAuthorizationAuthority` closed out-of-band RBAC and approver active-status bypasses by moving permissions, roles, role-permissions, delegation rules, role assignments, principals, and memberships into ECMAScript `#private` state mutated exclusively under `#consistencyLock` with monotonic `#revision` fencing and immutable WeakMap-tagged read views.

However, independent Cycle 4 review identified one remaining uncoordinated path: `CoordinatedAuthorizationAuthorityOptions` (and `InMemoryApprovalServiceOptions` / `DefaultApprovalPolicyEvaluatorOptions`) still accepted caller-supplied `PolicyEvaluatorPort` instances. Because an external `PolicyEvaluatorPort` can encapsulate arbitrary mutable rules or state outside `CoordinatedAuthorizationAuthority.#consistencyLock`, an attacker or uncoordinated caller could alter policy decisions across approval creation/decision, preflight preparation, atomic execution claims, or broker policy checks without serialization or advancing `#revision`.

## Decision
1. **Exclusive `#private` policy state ownership inside `CoordinatedAuthorizationAuthority`:**
   - Move contextual policy rules (`CoordinatedPolicyRule`, requiring non-empty explicit `tenantId`) and `ExceptionalSelfApprovalPolicy` records into `#private` maps (`#policyRules`, `#exceptionalSelfApprovalPolicies`) and per-tenant `ContextualPolicyEvaluator` instances (`#policyEvaluatorsByTenant`) rebuilt atomically during `#rebuildInternalRbac()`.
   - Expose read-only policy inspection solely via the locked, deeply frozen, WeakMap-tagged `getPolicyEvaluator(): PolicyEvaluatorPort` view (`#policyReadView`), plus cloned/frozen snapshot helpers (`getPolicyRulesSnapshot`, `getExceptionalSelfApprovalPoliciesSnapshot`).
2. **Separated bootstrap & locked runtime policy mutations:**
   - Pre-activation policy configuration happens solely via `AuthorityBootstrapHandle.registerPolicyRule(...)`, `AuthorityBootstrapHandle.registerExceptionalSelfApprovalPolicy(...)`, or `AuthorityBootstrapSeed` (`policyRules`, `exceptionalSelfApprovalPolicies`), permanently locked after `activate()`.
   - Runtime policy changes (`addPolicyRule`, `setPolicyRule`, `removePolicyRule`, `setExceptionalSelfApprovalPolicy`, `revokeExceptionalSelfApprovalPolicy`) execute strictly inside `#consistencyLock`, validate and deep-freeze cloned structures, preserve previous state on failure, and increment `#revision` atomically only on success.
3. **Rejection of external mutable `PolicyEvaluatorPort` injection:**
   - `CoordinatedAuthorizationAuthority`, `InMemoryApprovalService`, and `DefaultApprovalPolicyEvaluator` reject external/uncoordinated `PolicyEvaluatorPort` instances (`uncoordinated_policy_evaluator_rejected`), requiring coordinated read views issued by the active `AuthorizationConsistencyPort`.
4. **Preserve ADR-008 Option A and M1-03 `@niop/authorization` standalone design:**
   - All policy stores remain process-local and ephemeral (`durability: "ephemeral"`). Accepted M1-03 `@niop/authorization` (`ContextualPolicyEvaluator`, `RbacAuthorizationService`) remains unmodified.

## Consequences
- Every RBAC, principal/membership status, and contextual policy rule affecting an approval decision, claim preparation, atomic claim linearization commit, or broker policy escalation shares one `#consistencyLock` and one `#revision` fence.
- Concurrent policy mutations either fail an in-flight prepared claim with `stale_authorization_revision` (`0` dispatches) or serialize strictly after an already-linearized single claim commit.
- External durable/distributed policy stores remain deferred to M1-09+ behind `AuthorizationConsistencyPort` and durable storage ports.
