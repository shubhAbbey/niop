# NIOP MVP-1 — M1-08 Scope, Dependency Audit, Implementation Plan & Test Matrix

- **Date:** 2026-12-16
- **Milestone:** M1-08 — Tool Broker, Integrations and Approval Engine (Canonical Phase 6)
- **Repository:** `shubhAbbey/niop` (`C:\Users\Shubham\OneDrive\Desktop\NIOP\niop-mvp1`)
- **Branch:** `test_dev`
- **Base Committed `HEAD`:** `42ef9472255b3ef9117600c3338be6beef784b66`
- **Authorization:** Owner accepted M1-07 on 2026-12-16 and authorized M1-08 kickoff.

---

## 1. Phase 1 Scope & Dependency Audit

### 1.1 Accepted Predecessor Verification
- **M1-00 – M1-06:** Formally accepted; accepted source/test files (`M1-06-cycle2.patch`, `packages/platform-orchestrator/*`, `apps/api/src/main*`, etc.) remain preserved untouched.
- **M1-07:** Formally accepted on 2026-12-16 (`packages/workflow-sdk/*`, M1-07 Cycle 1–5 review archives); frozen as an upstream dependency and will **not** be modified for M1-08.
- **ADR Compliance:** ADR-008 Option A remains binding (`durability: "ephemeral"`, `sharedAcrossInstances: false`, zero database/queue clients, process-local development adapters only). No ADR modifications are required.

### 1.2 Architecture & Package Boundary Audit
- [architecture.test.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/tests/architecture.test.ts) enforces strictly **8** workspace foundation packages (`core-contracts`, `authorization`, `module-sdk`, `agent-sdk`, `workflow-sdk`, `integration-sdk`, `storage-ports`, `platform-orchestrator`), strict inheritance from `tsconfig.base.json`, acyclic dependencies, and zero imports of `apps/`, `modules/`, `agents/`, `workflows/`, `integrations/`, `@niop/api`, or DB/framework libraries.
- [packages/integration-sdk](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/integration-sdk/package.json) currently contains only contract interfaces and secret-reference helpers (`src/index.ts`, 181 lines) with no internal runtime dependencies, making it the clean designated home for M1-08 runtime implementations with runtime dependencies solely on `@niop/core-contracts`, `@niop/storage-ports`, and `@niop/authorization` (plus dev/test integration dependencies on `@niop/workflow-sdk` and `@niop/module-sdk`, keeping the dependency graph strictly acyclic).

### 1.3 Existing Contracts Reused Without Duplication
- **@niop/core-contracts ([index.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/core-contracts/src/index.ts)):**
  - `ToolDefinition`, `ToolApprovalPolicy`, `ToolSideEffectClass`, `ToolIdempotencyMode`, `ToolRegistryPort`, `ToolExecutionRequest`, `ToolExecutionResult`, `ToolExecutionBrokerPort`, `RiskLevel`
  - `ApprovalStatus`, `ApprovalDecisionAction`, `ApprovalRequest`, `ApprovalDecisionRequest`, `ApprovalPolicyPort`, `ApprovalServicePort`
  - `AuthorizationServicePort`, `PolicyEvaluatorPort`, `EntitlementServicePort`, `AuditSinkPort`, `TenantContext`, `FORBIDDEN_REQUEST_SECURITY_FIELDS`
- **@niop/storage-ports ([repository-ports.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/storage-ports/src/repository-ports.ts)):**
  - `IdempotencyStore`, `IdempotencyReservation`, `StorageCapabilities`, `assertNonEmptyTenantScope`
- **@niop/authorization ([index.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/authorization/src/index.ts)):**
  - `RbacAuthorizationService`, `InMemoryRbacDirectory`, `ContextualPolicyEvaluator`, `deriveVerifiedTenantContext`, `InMemoryAuditSink`
- **@niop/integration-sdk ([index.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/integration-sdk/src/index.ts)):**
  - `IntegrationAdapter`, `IntegrationRegistryPort`, `IntegrationConnection`, `SecretProviderPort`, `WebhookVerifierPort`, `IntegrationExecutionEnvelope`, `isOpaqueSecretRef`, `assertOpaqueSecretRef`, `redactIntegrationContext`
- **@niop/workflow-sdk ([engine.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/workflow-sdk/src/engine.ts)) (Frozen M1-07 Integration):**
  - `ManagedWorkflowEngine`, `WorkflowApprovalVerifierPort`, `InMemoryIdempotencyStore`, `InMemoryWorkflowState`, `computeCanonicalActionDigest`

### 1.4 Traceability Requirements Mapped to M1-08
- **TOL-001** (Tool registry & execution-time authorization revalidation)
- **TOL-002** (Risk levels & high-impact approval defaults; OD-10)
- **APR-001** (Approval binds to immutable action digest)
- **APR-002** (Expired/rejected/revoked approval blocks tool execution with 0 adapter calls)
- **AUTH-004** (Resource-level authorization & separation of duties in approvals)
- **AGT-002** (Agents/callers cannot bypass broker or assert `authorized`/`isApproved`)
- **INT-001**, **INT-002**, **INT-003** (Integration contracts, secret references, webhook signature/replay verification, explicit mock/live labeling)
- **WF-003** (Side-effect idempotency at the tool-broker boundary)
- **SEC-001**, **SEC-002**, **SEC-003** (Secret redaction, rate/concurrency/timeout limits, payload/accessor/proxy/security-claim validation)
- **REL-001** (Honest release classification & explicit ephemeral/mock boundaries)

### 1.5 Conflict & Deferred Scope Check
- **Conflicts:** None found. Existing M1-07 `ManagedWorkflowEngine` calls `toolBroker.execute(...)` with `actorId: "workflow_engine"`; an explicit `WorkflowToolBrokerBridge` / `WorkflowCallerProvenanceVerifier` backed by `WorkflowStatePort` bridges M1-07 cleanly without modifying frozen M1-07 source or weakening direct-caller provenance fail-closed defaults.
- **Deferred (Out of M1-08 Scope):** Live vendor connectors without credentials/consent (Teams, Slack, Google, Jira, GitHub, etc.), durable database/queue adapters (M1-09), UI approval inbox (M1-13), vertical business slices (M1-10+).

---

## 2. Implementation Plan

1. Update [packages/integration-sdk/package.json](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/integration-sdk/package.json) with internal workspace deps and run `pnpm install --offline`.
2. **`packages/integration-sdk/src/tool-registry.ts`:** `InMemoryToolSchemaRegistry`, `validateToolPayloadAgainstSchema`, `InMemoryToolRegistry` (versioned definitions, immutable published versions, lifecycle state transitions, OD-10 high-impact approval enforcement, byte limits, forbidden field scanning).
3. **`packages/integration-sdk/src/approvals.ts`:** `computeCanonicalToolActionDigest`, `DefaultApprovalPolicyEvaluator`, `InMemoryApprovalService` (action-digest binding, separation of duties, RBAC/assigned-approver authorization, expiry, cancellation/revocation, optimistic concurrency, fail-closed `AuditSinkPort`, and `toWorkflowApprovalVerifier()` for M1-07).
4. **`packages/integration-sdk/src/connections.ts`:** `InMemoryIntegrationRegistry`, `InMemorySecretProvider` (opaque-ref enforcement, rotation/revocation), `InMemoryIntegrationConnectionManager` (connection status & scopes), `HmacWebhookVerifier` (constant-time HMAC + replay store + installation-bound tenant mapping), `MockIntegrationAdapter`.
5. **`packages/integration-sdk/src/broker.ts`:** `SecureToolExecutionBroker` (`ToolExecutionBrokerPort`) implementing full execution-time provenance, tool readiness, entitlement, RBAC/resource/policy revalidation, schema/size validation, approval/action-digest re-verification, connection/secret/health checks, atomic per-key idempotency locking, rate/concurrency/timeout caps, output validation, explicit `mock`/`live` labeling, and redacted audit logging, plus `createWorkflowToolBrokerBridge` for M1-07 integration.
6. Update [packages/integration-sdk/src/index.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/integration-sdk/src/index.ts) and [packages/integration-sdk/README.md](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/integration-sdk/README.md).
7. Create comprehensive test suites in `packages/integration-sdk/src/` covering all allowed, denied, revocation, expiry, digest-mismatch, SoD, concurrency, retry, timeout, webhook, and M1-07 E2E scenarios.

---

## 3. Verification Test Matrix

| Test Category | Scenarios Verified | Zero External Adapter Assertion |
|---|---|---|
| **Tool Registry & Schema Validation** | SemVer validation, immutable published versions, suspended/deprecated rejection, high-impact `requiresApproval: false` refused, malformed/oversize/cyclic/accessor/security-claim payload rejected | `adapter.execute` spy count === `0` |
| **Execution-Time Revalidation** | Missing entitlement, suspended module entitlement, permission revoked between planning & execution, cross-tenant `resourceTenantId`, forged `TenantContext` / untrusted provenance, caller `authorized: true` / `isApproved: true` | `adapter.execute` spy count === `0` |
| **Risk Policy & Approval Lifecycle** | `read` allowed without approval; `high_impact` & `irreversible` require approval despite overrides; pending/rejected/expired/cancelled/revoked approvals blocked; cross-tenant approval blocked; wrong approver/self-approval blocked (SoD); tampered payload / `toolId` / `resourceId` invalidates `actionDigest` | `adapter.execute` spy count === `0` |
| **Idempotency & Concurrency** | Concurrent duplicate requests share single execution lock (`execute` count === `1`, second returns cached replay); same key with mutated input returns `idempotency_conflict`; non-retryable failure blocks silent retry; retryable failure allows safe retry | Second duplicate & conflicted call count === `0` |
| **Secret Ref, Connection & Webhooks** | Inline secrets rejected by `SecretProviderPort` & connection manager; revoked secret/revoked connection blocks execution; HMAC webhook invalid signature, stale timestamp, and replayed event blocked; mock adapter explicitly labels `mode: "mock"` | Adapter count === `0` when revoked/unhealthy |
| **Exceptions, Limits & Timeouts** | Sync/async adapter failure sanitizes secrets & fails cleanly; rate-limit / concurrency cap exceeded fails closed; step timeout triggers fail-closed timeout error; pre-exec audit failure aborts execution | Denied/rate-limited/audit-fail count === `0` |
| **M1-07 Integrated E2E Workflow** | `ManagedWorkflowEngine` pauses for approval -> `InMemoryApprovalService.decide()` approves bound `actionDigest` -> `WorkflowToolBrokerBridge` executes `SecureToolExecutionBroker` (`execute` === `1`) -> revoked permission or tampered input blocks downstream workflow execution (`execute` === `0`) | Blocked step adapter count === `0` |
| **Cycle 2 Regressions (Tests A–J)** | Generic second `ExecutionClaimApprovalServicePort` implementation; missing `claimForExecution` fail-closed; concurrent dual-execution claim exclusion (1 win, 1 denied); barrier revocation-vs-claim ordering; deactivated approver (default config); `approval.decide` permission removal; `approverRoles` removal; unavailable authority audit sanitization & preservation; cross-tenant isolation; barrier permission-removal race | Losing/denied path `execute` count === `0`; consumed-approval replay blocked |
| **Cycle 3 Regressions (Tests A–D, F–L)** | Pre-commit permission removal before linearization fails closed with 0 dispatches; active claim linearization serializes permission removal strictly after single commit; concurrent dual-claim + permission removal serialization; stale revision fencing token rejected at commit; unavailable consistency authority audited without secret leaks; external `ExecutionClaimApprovalServicePort` + attestation conformance & non-fallback; mandatory non-empty `ApproverActiveStatusResult.tenantId` binding (missing/wrong/valid/unavailable + compile-time `@ts-expect-error`) | Losing/stale/missing-tenant/unattested `execute` count === `0`; approval remains unclaimed |
| **Cycle 4 Regressions (Tests A–P)** | Exclusive mutation boundary (`CoordinatedAuthorizationAuthority` `#private` backing stores); elimination of `InMemoryApproverStatusDirectory` & public direct mutators; frozen read-only `getAuthorizationService`/`getRbacDirectory`/`getApproverStatusLookup` views rejecting output tampering; bootstrap lifecycle (`bootstrapping -> active`) permanently invalidating retained bootstrap handles post-activation; atomic revision advancement on valid mutations only; deterministic claim serialization for all 6 runtime mutation categories; rejection of uncoordinated stores in `InMemoryApprovalService` & `createBootstrap`; external attestation enforcement & full bypass sweep | Direct bypasses & uncoordinated injections fail/absent; losing/stale `execute` count === `0` |
| **Cycle 5 Regressions (Tests A–I)** | Exclusive policy consistency (`CoordinatedPolicyRule` & `ExceptionalSelfApprovalPolicy` inside `CoordinatedAuthorizationAuthority` `#private` stores); rejection of external mutable `PolicyEvaluatorPort` across `CoordinatedAuthorizationAuthority`, `InMemoryApprovalService`, and `DefaultApprovalPolicyEvaluator`; frozen `getPolicyEvaluator()` view & deeply frozen cloned policy snapshots; locked runtime policy mutators (`addPolicyRule`, `setPolicyRule`, `removePolicyRule`, `setExceptionalSelfApprovalPolicy`, `revokeExceptionalSelfApprovalPolicy`) advancing `#revision`; claim prep vs commit policy change `stale_authorization_revision`; deterministic barrier linearization & tenant-isolated policy rules; fail-closed unavailable policy audit redaction; broker dynamic escalation end-to-end | Uncoordinated evaluators rejected; tenant B rules isolated; losing/stale/unavailable `execute` count === `0` |
| **Cycle 6 Regressions (Tests A–H)** | WeakMap-sealed `ToolExecutionAuthorizationContext` pinned to `ToolActionBindingSpec` & canonical `toolAuthDigest`; joint live reauthorization of `approval.decide` + SoD AND actual tool permission/resource inside `#consistencyLock`; synchronous `executeAuthorizedDispatchHandoff` linearization for no-approval executions without holding `#consistencyLock` across slow adapter I/O; explicit `DefaultApprovalPolicyEvaluator` denial-vs-escalation separation (`allowed: false` never converted to `requiresApproval: true`); resource-specific `resourceIds` & RBAC resource revocation tests; MFA policy update before claim; context substitution rejection | Revoked tool/resource/MFA, stale claims, context swaps & denied policies yield `0` adapter dispatches & unclaimed approvals |
