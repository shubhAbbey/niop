# NIOP MVP-1 — M1-08 Corrective Cycle 1 Report

- **Date:** 2026-12-16
- **Milestone:** M1-08 — Tool Broker, Integrations and Approval Engine (Corrective Cycle 1)
- **Repository:** `shubhAbbey/niop` (`C:\Users\Shubham\OneDrive\Desktop\NIOP\niop-mvp1`)
- **Branch:** `test_dev`
- **Base Committed `HEAD`:** `42ef9472255b3ef9117600c3338be6beef784b66`
- **Status:** **IMPLEMENTED — PENDING INDEPENDENT RE-REVIEW AND EXPLICIT OWNER ACCEPTANCE**

---

## Findings Resolution Summary

### Finding 1 — Workflow approval binds exact M1-08 tool version, risk, side-effect class & resource type
- **Files:** [approvals.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/integration-sdk/src/approvals.ts), [broker.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/integration-sdk/src/broker.ts)
- **Resolution:** Introduced immutable `ToolActionBindingSpec` (`buildToolActionBindingPin`) persisted onto `StoredApproval` at creation time and verified at both preflight and atomic execution claim (`claimForExecution`) without altering frozen M1-07 source. Workflow-bridged calls require an explicit M1-08 tool pin matching `toolId`, `toolVersion`, `risk`, `sideEffectClass`, `resourceType`, `resourceId`, `payloadDigest`, and `toolActionDigest` alongside M1-07's workflow `actionDigest`. Upgrading an approved tool from `1.0.0` to `2.0.0` or altering `risk`, `sideEffectClass`, or `resourceType` fails closed (`approval_tool_binding_mismatch` / `approval_tool_binding_missing`) with zero adapter invocations.

### Finding 2 — Fail-closed approval authorization, request provenance & revocation policy
- **Files:** [approvals.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/integration-sdk/src/approvals.ts), [broker.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/integration-sdk/src/broker.ts)
- **Resolution:**
  - `InMemoryApprovalService` now requires `tenantContextVerifier`, `authorizationService`, and `rbacDirectory` at construction time and fails closed (`tenant_context_verifier_required`, `authorization_service_required`, `rbac_directory_required`) if any dependency is missing.
  - `createRequest` requires a WeakMap-sealed `TrustedApprovalCreatorHandle` (`issueCreatorHandle`) verifying verified actor/tenant provenance (`forged_requester_identity`, `forged_approval_tenant`, `untrusted_approval_request_creator`).
  - `decide()` checks RBAC (`approval.decide`), assigned approver membership, Separation of Duties (`self_approval_forbidden`), and tool-specific `approverRoles` strictly against `rbacDirectory.getActiveRoleIds()` (ignoring caller-supplied `roles`).
  - `revokeOrCancel()` enforces verified actor context, live RBAC permission `approval.revoke`, and authorized relationship eligibility (assigned approver, approval administrator role, or requester while `pending`).

### Finding 3 — Atomic execution claim eliminating approval revocation/dispatch race
- **Files:** [approvals.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/integration-sdk/src/approvals.ts), [broker.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/integration-sdk/src/broker.ts)
- **Resolution:** Added `InMemoryApprovalService.claimForExecution()`, serialized under the same per-`approvalId` lock (`withApprovalLock`) as `decide()` and `revokeOrCancel()`. In `SecureToolExecutionBroker.execute()`, `claimForExecution()` runs immediately prior to synchronous `adapter.execute()` handoff after health, connection, secret, reservation, and pre-dispatch audit steps complete, atomically revalidating expiry, revocation, approver active status, `approverRoles`, and digests. Once claimed, concurrent `revokeOrCancel()` fails closed cleanly (`approval_already_claimed_for_execution`); if `revokeOrCancel()`, expiry, or deactivation commits before claim, dispatch aborts with zero adapter calls.

### Finding 4 — Adapter `supportsIdempotency`, ambiguous timeout safety & `reconciled` verification
- **Files:** [index.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/integration-sdk/src/index.ts), [connections.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/integration-sdk/src/connections.ts), [broker.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/integration-sdk/src/broker.ts)
- **Resolution:**
  - Side-effecting tools with `key_required` or `reconciled` require `IntegrationCapability.supportsIdempotency === true` (`adapter_idempotency_not_supported` otherwise) before dispatch; `reconciled` tools additionally require `adapter.reconcile()` (`adapter_reconciliation_not_supported`).
  - Ambiguous timeouts (`BrokerTimeoutError`) on side-effecting operations mark `IdempotencyStore.fail(..., retryable: false)`, blocking blind retries (`idempotency_conflict`).
  - `reconciled` retries invoke `adapter.reconcile()` explicitly (`applied` returns existing reconciled result with `0` duplicate dispatches; `not_applied` unlocks safe retry with the same key; `unknown` fails closed as `reconciliation_inconclusive`).
  - Confirmed transient adapter errors with `supportsIdempotency: true` allow safe retry with the identical `idempotencyKey`; read-only tools preserve safe behavior.

### Finding 5 — Validated portable repository-relative patch
- Regenerated `M1-08.patch` using clean newline-terminated Git/unified diffs and verified clean application with `git apply --check` against the pre-M1-08 baseline in an isolated temp repository without running Git mutation commands on `niop-mvp1`.

---

## Remaining Limitations & Risks

- All stores (`InMemoryToolRegistry`, `InMemoryApprovalService`, `InMemorySecretProvider`, `InMemoryIntegrationConnectionManager`, `InMemoryIdempotencyStore`) remain process-local and ephemeral under **ADR-008 Option A** (`durability: "ephemeral"`); durable database persistence and cross-instance locks are deferred to M1-09+.
- Physical cancellation of mid-flight remote adapter promises remains cooperative in single-threaded JavaScript; ambiguous timeouts therefore block blind side-effect retries until explicitly reconciled.
- No live third-party vendor connectors are included without credentials and consent.
