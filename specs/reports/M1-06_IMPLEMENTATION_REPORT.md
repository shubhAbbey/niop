# M1-06 Implementation & Security Remediation Report — Request Gateway and Platform Orchestration

**Date:** 2026-12-10  
**Project:** NAVOSYS Intelligent Operations Platform (NIOP)  
**Repository:** `shubhAbbey/niop` (`C:\Users\Shubham\OneDrive\Desktop\NIOP\niop-mvp1`)  
**Branch:** `test_dev`  
**Starting Baseline Commit (`HEAD` & `origin/test_dev`):** `90ee0190723d966ff89911a6d457c79c6bb527bc`  
**Milestone:** M1-06 — Request Gateway and Platform Orchestration (Canonical Phase 5)  
**Accepted Dependencies:** M1-00, M1-01, M1-02, M1-03, M1-04, and M1-05 (M1-05 owner-accepted 2026-12-10; recorded without code changes in [M1-05_IMPLEMENTATION_REPORT.md](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/specs/reports/M1-05_IMPLEMENTATION_REPORT.md) and [NIOP_MVP1_REQUIREMENT_TRACEABILITY.md](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/specs/NIOP_MVP1_REQUIREMENT_TRACEABILITY.md))  
**Status:** **Second-Cycle Security & API Integration Remediation Complete & Locally Verified — Pending Independent Review and Explicit Owner Acceptance (Not Self-Accepted)**

---

## 1. Repository State, Scope Control & Git Confirmations
- **Git State:** `test_dev` at `HEAD = 90ee0190723d966ff89911a6d457c79c6bb527bc` (matches `origin/test_dev`). All M1-06 implementation, remediation, test, and documentation changes remain local and uncommitted on `test_dev`.
- **No Git Operations Performed:** Zero `commit`, `push`, `pull`, `merge`, `rebase`, `reset`, `clean`, `stash`, or branch operations were executed.
- **No Predecessor Source Modifications & No Out-of-Scope Work:** Accepted M1-01–M1-05 source code remains untouched. No M1-07 workflow engine, M1-08 approval/broker engine, M1-09 durable storage/queues (`ADR-008` Option A preserved), live external connectors (Teams/Slack/Graph/Google), concrete AI providers (M1-11), or UI consoles (M1-13) were implemented.

---

## 2. Independent-Review Findings & Remediations (Cycles 1 & 2)

### First-Cycle Security Findings (Preserved)
1. **Finding 1 (Critical) — Approval-Required Actions Non-Executable ([preflight.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/platform-orchestrator/src/preflight.ts), [gateway.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/platform-orchestrator/src/gateway.ts), [index.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/platform-orchestrator/src/index.ts), [main.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/apps/api/src/main.ts)):** `RequestGateway` halts before execution whenever `preflight.requiresApproval === true` and returns `{ status: "approval_required", httpStatus: 403, reasonCode: "approval_required", requiresApproval: true, policyIds, obligations, intent, preflight, errorEnvelope }` with `0` `executionPort.execute` calls. `PlatformOrchestrator.handle()` stops similarly, and `apps/api/src/main.ts` enforces an explicit `"approval_required_non_executable"` guard inside `executionPort.execute()`.
2. **Finding 2 (Critical) — Mandatory Authentication Provenance ([gateway.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/platform-orchestrator/src/gateway.ts), [main.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/apps/api/src/main.ts)):** `GatewayIdentityAuthenticatorPort.verifyProvenance(proof, context): boolean` is mandatory at compile time and runtime; missing verifiers, missing `verifiedProof`, thrown exceptions, non-`true` results, and context mismatches fail closed (`401`) prior to classification or execution. `apps/api/src/main.ts` verifies `WeakMap` provenance backed by M1-02 `deriveVerifiedTenantContext(authResult)` plus `tenantId`, `actorId`, `channel`, `correlationId`, and `roles` equality.
3. **Finding 5 & Additional Finding (High / Medium) — Authoritative Capability Registry & Deep Preflight Immutability ([preflight.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/platform-orchestrator/src/preflight.ts), [gateway.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/platform-orchestrator/src/gateway.ts)):** `evaluateMultiCapabilityPreflight` resolves all proposed capabilities against `CapabilityDefinitionRegistryPort` (`InMemoryCapabilityDefinitionRegistry`), derives authoritative `moduleId`, `requiredPermissions`, `requiredIntegrations`, `resourceType`/`resourceId`, `riskLevel`, and `requiresApproval`, rejects unknown/ambiguous/incomplete definitions and classifier risk downgrades, ignores classifier omissions of permissions/integrations, and returns deeply frozen snapshots independent of caller/classifier references.

### Second-Cycle Blockers Remediated
1. **Entitlement Fail-Closed Resolution ([main.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/apps/api/src/main.ts)):**
   - **Root Cause:** Presence of `options.authorizationService` or default `org_demo` dev fixture could satisfy entitlement when explicit entitlement config was absent alongside custom `authorizationService` or `grants`.
   - **Fix:** Removed any `options.authorizationService` entitlement inference. `readiness.isEntitled()` requires either `options.entitlementService` (inside `try/catch`, strict `=== true`) or `options.entitledTenants.has(tenantId)`. When neither is supplied, only uncustomized non-production demo wiring (`useExplicitDevDemoEntitlement = !isProduction && !options.authorizationService && !options.grants`) permits demo `org_demo`; `production` mode and any configuration supplying custom `authorizationService` or `grants` without explicit entitlement fail closed (`false` -> `capability_not_enabled`, `0` executions).
   - **In-Memory MVP Entitlement Configuration:** Under `ADR-008` Option A, callers enable tenant entitlements on `createNiopApiApp()` exclusively via `options.entitlementService` (`EntitlementServicePort`, e.g., `@niop/module-sdk` `TenantEntitlementManager`) or `options.entitledTenants: ReadonlySet<string>`.
2. **Mandatory `RequestGateway` API Dependency Wiring ([main.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/apps/api/src/main.ts)):**
   - **Root Cause:** API gateway construction previously used an unsafe `as ChannelBoundaryVerifierPort` cast around `requireChannelVerifier` and risked partial/missing `channelVerifier` wiring.
   - **Fix:** Removed `requireChannelVerifier` from `NiopApiOptions`. `createNiopApiApp()` always constructs `new RequestGateway(...)` with concrete, typed `channelAdapter`, `channelVerifier` (no type cast), `capabilityRegistry` (`options.capabilityRegistry ?? createDefaultCapabilityRegistry()`), M1-02 `identityAuthenticator` + mandatory `verifyProvenance`, `readiness`, `authorizationService`, `auditSink`, and `executionPort`.
3. **WebChannelAdapter Contract & Cryptographic Web Channel Trust Boundary ([channel.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/platform-orchestrator/src/channel.ts), [index.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/platform-orchestrator/src/index.ts), [main.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/apps/api/src/main.ts)):**
   - **Root Cause:** Earlier docs/code differed on `WebChannelAdapterOptions` (`requireVerifier` vs mandatory `verifier`), and a previous header heuristic checked `content-type` / `Authorization: Bearer` instead of an authentic channel boundary.
   - **Fix:**
     - Removed `requireVerifier` from `WebChannelAdapterOptions` and `NiopApiOptions`; declared `verifier: ChannelBoundaryVerifierPort` on `WebChannelAdapterOptions` while keeping runtime fail-closed guards (`channel_verifier_missing`) when omitted by untyped callers.
     - Implemented cryptographic `HmacChannelBoundaryVerifier` + `createWebChannelSignatureHeaders` in [channel.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/platform-orchestrator/src/channel.ts), validating HMAC-SHA256 signature (`x-niop-channel-signature` over `${channelId}:${timestamp}:${nonce}:${rawBodyText}` with `crypto.timingSafeEqual`), server channel ID binding, timestamp freshness (`±300s` default), and ephemeral in-memory nonce replay tracking (`ADR-008` Option A).
     - In `apps/api/src/main.ts`, removed all `content-type`/`Bearer` channel heuristics. When `options.channelVerifier` or `options.channelSigningSecret` (or `NIOP_WEB_CHANNEL_SECRET` in direct server entrypoint) is configured, the API verifies every inbound request through that configured verifier; when neither is configured, `createFailClosedUnconfiguredChannelVerifier()` rejects every `/v1/requests` call with `401 authentication_required` (`channel_verifier_missing`) and `0` identity lookups, `0` classification, and `0` execution.
     - Verified normalized envelopes remain bound via module-private `WeakMap` (`verifiedChannelEnvelopes`, unexported from package root); `processEnvelope()` and `RequestGatewayPort.accept()` fail closed on unsealed envelopes lacking verified `channelEvidence`.
   - **Actual Trust Boundary & Explicit Limitations:** `HmacChannelBoundaryVerifier` proves only that a request payload for the server-configured `"web"` channel was signed within the replay window by a holder of the configured BFF/edge `channelSigningSecret`. Plain HTTP headers (`content-type`, `Authorization` presence) do not prove channel authenticity. M1-02 user authentication still runs separately inside `IdentityAuthenticationPipeline` + `deriveVerifiedTenantContext`. External Teams/Slack/Graph/Google connectors are not implemented.

---

## 3. Modified & Created Files Inventory
- [channel.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/platform-orchestrator/src/channel.ts)
- [preflight.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/platform-orchestrator/src/preflight.ts)
- [gateway.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/platform-orchestrator/src/gateway.ts)
- [index.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/platform-orchestrator/src/index.ts)
- [index.test.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/platform-orchestrator/src/index.test.ts)
- [README.md](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/platform-orchestrator/README.md)
- [main.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/apps/api/src/main.ts)
- [main.test.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/apps/api/src/main.test.ts)
- [M1-05_IMPLEMENTATION_REPORT.md](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/specs/reports/M1-05_IMPLEMENTATION_REPORT.md) (M1-05 owner-acceptance closeout only)
- [NIOP_MVP1_REQUIREMENT_TRACEABILITY.md](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/specs/NIOP_MVP1_REQUIREMENT_TRACEABILITY.md)
- [M1-06_IMPLEMENTATION_REPORT.md](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/specs/reports/M1-06_IMPLEMENTATION_REPORT.md)

---

## 4. Regression Tests Added & Updated
- **Updated Test Expectations (Section 10):**
  - `apps/api/src/main.test.ts`: `createTestApi` & `invokeApi` explicitly sign HTTP requests using `TEST_WEB_CHANNEL_SECRET` + `createWebChannelSignatureHeaders` when channel signing is configured (`channelSecret: null` bypasses signing to test fail-closed unauthenticated/unconfigured channel behavior); `policyApi` (`entitledTenants: new Set(["org_demo"])`) and M1-06 direct `createNiopApiApp` setups explicitly supply `channelSigningSecret` / `entitledTenants` where testing downstream stages.
  - `packages/platform-orchestrator/src/index.test.ts`: Direct plain `RequestEnvelope` submissions without a WeakMap adapter seal or verified `channelEvidence` assert fail-closed denial (`missing_channel_verification_evidence`).
- **Regression Test Suite Coverage:**
  - `enforces exact canonical pipeline order and multi-capability preflight before execution` (`index.test.ts`)
  - `fails closed on channel verification errors before identity, classifier, or execution` (`index.test.ts`)
  - `blocks approval-required single and multi-capability requests before execution and prevents PlatformOrchestrator approval execution (Finding 1)` (`index.test.ts`)
  - `enforces mandatory authentication provenance verification and rejects missing, invalid, throwing, or mismatched provenance (Finding 2)` (`index.test.ts`)
  - `blocks normalized-envelope verification bypasses across processEnvelope and RequestGatewayPort.accept (Finding 3)` (`index.test.ts`)
  - `ignores/rejects classifier security downgrades, enforces trusted capability definitions, and deeply freezes preflight snapshots (Finding 5 & Immutability)` (`index.test.ts`)
  - `enforces HmacChannelBoundaryVerifier signature, clock-skew expiry, replay protection, and WebChannelAdapter runtime verifier requirement (Corrections C & D)` (`index.test.ts`)
  - `exposes /v1/health with explicit ephemeral ADR-008 metadata and routes channel failures before identity lookup` (`main.test.ts` — includes failing closed when `createNiopApiApp()` lacks `channelVerifier`/`channelSigningSecret`)
  - `verifies HMAC web-channel signatures and blocks missing/invalid/replayed/wrong-channel signatures before identity lookup` (`main.test.ts`)
  - `denies multi-capability API requests cleanly when any capability fails readiness, entitlement, or permission without partial execution` (`main.test.ts`)
  - `fails entitlement closed when custom authorizationService or production lacks explicit entitlement config, or when entitlement throws (Finding 4)` (`main.test.ts` — covers custom authz without entitlement in dev/prod, throwing entitlement, false entitlement with active module + RBAC grant, grants without entitlement, and explicit `entitlementService` success)
  - `refuses execution on approval-required capabilities at the HTTP API boundary and rejects unknown capabilities (Findings 1 & 5)` (`main.test.ts`)
  - `blocks authentication provenance mismatches at the API boundary with zero classification or execution` (`main.test.ts`)

---

## 5. Latest Verification Results

| Command | Exit Code | Actual Result |
|---|---:|---|
| `pnpm --dir niop-mvp1 build` | `0` | Built all 9 TypeScript workspace projects (`packages/*` + `apps/api`). |
| `pnpm --dir niop-mvp1 typecheck` | `0` | Strict `tsc --noEmit` passed across all 9 TypeScript projects. |
| `pnpm --dir niop-mvp1 test` | `0` | **17 test files, 116 tests passed, 0 failed, 0 skipped** (`@niop/core-contracts`: 4, `@niop/storage-ports`: 3, `@niop/integration-sdk`: 3, `@niop/workflow-sdk`: 3, `@niop/authorization`: 31, `@niop/platform-orchestrator`: **17**, `@niop/module-sdk`: 12, `@niop/agent-sdk`: 16, `@niop/api`: **24**, `tests/architecture.test.ts`: 3). |
| `pnpm --dir niop-mvp1 test:architecture` | `0` | 1 test file, 3 passed, 0 failed, 0 skipped. |
| `pnpm --dir niop-mvp1 --filter @niop/platform-orchestrator test` | `0` | 1 test file, 17 passed, 0 failed, 0 skipped. |
| `pnpm --dir niop-mvp1 --filter @niop/api test` | `0` | 3 test files, 24 passed, 0 failed, 0 skipped. |
| `git -C niop-mvp1 diff --check` | `0` | Clean (zero whitespace errors or conflict markers). |

---

## 6. Remaining Limitations & Release Classification
- HTTP API tests invoke `app.handleRequest` in-process (no live TCP listening inside sandbox); Python `apps/ai-service` tests remain outside M1-06 scope.
- Ephemeral process-local storage under `ADR-008` Option A; M1-07 workflow engine, M1-08 tool broker & approval engine/persistence, M1-09 durable PostgreSQL/Redis adapters, M1-11 live LLM classification, live external channel connectors (Teams/Slack/Graph/Google), and M1-13 UI consoles remain pending in their scheduled milestones.
- **Status:** **READY FOR INDEPENDENT REVIEW** (not self-accepted; pending explicit human owner acceptance).
