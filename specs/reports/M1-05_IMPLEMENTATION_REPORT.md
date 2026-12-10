# M1-05 Implementation Report — Agent Registry, SDK and Bounded Agent Runtime

**Date:** 2026-12-10  
**Project:** NAVOSYS Intelligent Operations Platform (NIOP)  
**Repository:** `shubhAbbey/niop` (`C:\Users\Shubham\OneDrive\Desktop\NIOP\niop-mvp1`)  
**Target Branch:** `test_dev`  
**Starting & Ending HEAD SHA:** `8e2b6d908096224e132f30bcc862f1e0ede5b337` (uncommitted local working tree changes only; no commit, push, branch change, or merge performed)  
**Milestone:** M1-05 — Agent registry, SDK and bounded agent runtime (Canonical Phases 4 & 8)  
**Accepted Dependencies:** M1-00, M1-01, M1-02, M1-03, and M1-04 (explicitly owner-accepted 2026-12-10)  
**Status:** **Implemented and Unit/Contract/Integration-Tested — Pending Owner Review and Formal Acceptance (Not Self-Accepted)**

---

## 1. Repository & Working-Tree State
- **Branch:** `test_dev`
- **Starting HEAD:** `8e2b6d908096224e132f30bcc862f1e0ede5b337`
- **Ending HEAD:** `8e2b6d908096224e132f30bcc862f1e0ede5b337`
- **Working-Tree Summary:** Uncommitted M1-05 implementation, test, traceability, and report changes only; no unrelated or pre-existing untracked modifications altered; M1-04 report (`specs/reports/M1-04_IMPLEMENTATION_REPORT.md`) untouched.

---

## 2. Implementation Summary

M1-05 implements governed agent manifest validation, versioned immutable registry/readiness management, provider-neutral prompt/model-profile/schema registries, a bounded tenant-isolated agent runtime, and scoped evaluation interfaces inside `@niop/agent-sdk`, preserving legacy `InMemoryAgentRegistry` and `@niop/core-contracts` backward compatibility.

### A. SemVer, Schema & Manifest Validation ([semver.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/agent-sdk/src/semver.ts), [manifest-validator.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/agent-sdk/src/manifest-validator.ts))
- Enforces strict SemVer 2.0.0 parsing, arbitrary-precision `BigInt` ordering, and whole-comparator-set prerelease admission (`parseSemver`, `isValidSemver`, `compareSemver`, `satisfiesSemverRange`).
- `validateAgentManifestStructure()` whitelists top-level `AgentManifest` fields, rejects unknown properties, rejects raw secrets and self-grant fields (`selfGrantPermissions`, `autoApprove`, `bypassAuthorization`, `bypassBroker`, `isApproved`, `authorized`), requires valid identifiers, SemVer `version`, non-empty `description`, schema IDs, `modelProfileRef`, `promptId`, SemVer `promptVersion`, positive bounded integers (`maxExecutionMs`, `maxInputBytes`, `maxOutputBytes`, `maxTokens`, `concurrencyBudget`), and computes a key-order-invariant canonical SHA-256 `computeAgentManifestDigest()`.
- `validateAgentManifest()` fails closed unless authoritative `schemaRegistry`, `modelProfileRegistry`, `promptRegistry`, `capabilityCatalog`, `permissionCatalog`, `toolCatalog`, and declared `evaluationSuiteRegistry` resolve and validate all references and token ceilings.

### B. Versioned Agent Catalog & Readiness ([catalog.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/agent-sdk/src/catalog.ts))
- `AgentCatalogRegistry` captures an immediate `deepFreeze(structuredClone(manifest))` defensive snapshot on `registerVersion()` and `updateDraftVersion()`.
- Enforces duplicate `(agentId, version)` rejection, immutable published versions, platform-scoped governance authorization (`targetScopeType: "platform"`), separation of duties on approvals (`self_approval_forbidden`), process-local per-version serialized locks (`withVersionLock`), and fail-closed `AuditSinkPort` recording before state mutation.
- `evaluateReadiness()` rejects `draft`, `pending_review`, `approved` prior to `enabled`, `suspended`, and `deprecated` versions, and re-validates prompt/model-profile/schema/tool dependencies live.

### C. Provider-Neutral Prompt, Model Profile & Schema Registries ([prompts.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/agent-sdk/src/prompts.ts))
- `InMemoryPromptRegistry` validates prompt metadata, computes SHA-256 `contentDigest`, blocks raw secret patterns, preserves immutable approved prompt versions, and supports deprecation.
- `InMemoryModelProfileRegistry` validates `providerId`, `modelVersion`, `mode` (`"live" | "mock"`), `maxOutputTokens`, and `status` (`"active" | "disabled"`).
- `InMemoryJsonSchemaRegistry` validates nested object/array/scalar schemas with `allowAdditionalProperties: false` and explicit errors.

### D. Bounded Agent Runtime & Tool Authority ([runtime.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/agent-sdk/src/runtime.ts))
- `BoundedAgentRuntime` executes strict preflight before calling any `ModelAdapterPort`:
  1. Validates server-derived `TenantContext` and rejects root/input security override claims (`findForbiddenSecurityFields`, `systemInstructionOverride`, `bypassBroker`, etc.).
  2. Verifies registered agent readiness (`lifecycleStatus === "enabled"` + active dependencies).
  3. Authorizes every `manifest.requiredPermissions` (or `"agent.invoke"`) via `AuthorizationServicePort` on `tenantContext.tenantId`.
  4. Verifies `EntitlementServicePort.isEntitled()` whenever configured or `moduleId` is specified.
  5. Enforces `manifest.allowedToolIds` authority: caller-supplied `allowedToolIds` may only narrow allowed tools; any undeclared tool request is refused before model invocation.
  6. Resolves approved `PromptTemplateDefinition`, active `ModelProfileDefinition`, and matching `ModelAdapterPort` (`adapter.mode === profile.mode`).
  7. Enforces `maxInputBytes`, secret scanning, `inputSchemaId` validation, and separated `systemInstruction` vs. framed `userContent`.
  8. Acquires per-agent, per-(tenant, agent), and per-tenant concurrency slots released symmetrically in `finally`.
- Invokes `modelAdapter.complete()` under an `AbortController` timeout race (`manifest.maxExecutionMs`) linked to optional external `request.abortSignal`.
- Treats model output as untrusted: validates `mode`/`providerId` integrity, `outputTokens` budget ceiling (when reported), `maxOutputBytes`, `outputSchemaId`, security self-grant absence, and `proposedToolCalls` against the narrowed manifest allowlist; emits usage & fail-closed redacted audit events without secrets or raw prompts; never imports, instantiates, or invokes any tool broker.

### E. Evaluation Interfaces ([evaluation.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/agent-sdk/src/evaluation.ts))
- Added `InMemoryEvaluationSuiteRegistry` and `AgentEvaluationHarness` covering `groundedness`, `extraction_accuracy`, `tool_selection`, `refusal`, `prompt_injection`, and `cross_tenant_leakage` suites executed cleanly through `BoundedAgentRuntime`.

---

## 3. Exact Changed & Added Files
- **Modified:**
  - `packages/agent-sdk/src/index.ts` — preserves M1-01 `InMemoryAgentRegistry` and re-exports M1-05 modules
  - `packages/agent-sdk/README.md` — documents M1-05 registry, runtime bounds, and ADR-008/no-broker invariants
  - `specs/NIOP_MVP1_REQUIREMENT_TRACEABILITY.md` — adds `M1-05 Status` column and updates `AGT-001`, `AGT-002`, `AI-001`, `AI-002`, `SEC-001`, `SEC-002`, `SEC-003`, `REL-001`
- **Added:**
  - `packages/agent-sdk/src/semver.ts`
  - `packages/agent-sdk/src/prompts.ts`
  - `packages/agent-sdk/src/manifest-validator.ts`
  - `packages/agent-sdk/src/catalog.ts`
  - `packages/agent-sdk/src/runtime.ts`
  - `packages/agent-sdk/src/evaluation.ts`
  - `packages/agent-sdk/src/agent-runtime.test.ts` (5 comprehensive test suites)
  - `apps/api/src/agent-manifests.test.ts` (2 end-to-end repository manifest & RBAC/entitlement/agent gating tests)
  - `specs/reports/M1-05_IMPLEMENTATION_REPORT.md`

---

## 4. Requirement Traceability & Stage Distinction

| Req ID | M1-05 Status | Stage Achieved | Source & Test Evidence |
|---|---|---|---|
| `AGT-001` | `T` | Implemented + Unit/Integration-Tested | `semver.ts`, `manifest-validator.ts`, `catalog.ts`, `prompts.ts`; tested in `agent-runtime.test.ts` & `apps/api/src/agent-manifests.test.ts`. |
| `AGT-002` | `IP` | Agent-side Boundary Tested (Broker M1-08 pending) | `runtime.ts` refuses undeclared tool requests/proposals, blocks security claims, contains 0 broker imports; tested in `agent-runtime.test.ts` & `agent-manifests.test.ts`. |
| `AI-001` | `IP` | Contract & Mock Profile/Mode Tested (Providers M1-11 pending) | `runtime.ts` (`ModelAdapterPort`), `prompts.ts` (`InMemoryModelProfileRegistry`), mode mismatch tests in `agent-runtime.test.ts`. |
| `AI-002` | `T` | Unit/Integration-Tested (Full M1-11 retrieval/injection pending) | `prompts.ts` (`InMemoryJsonSchemaRegistry`, immutable `InMemoryPromptRegistry`), `runtime.ts`, `evaluation.ts`; tested in `agent-runtime.test.ts`. |
| `SEC-002` | `IP` | Agent Budgets/Concurrency Tested (API/M1-14 hardening pending) | `runtime.ts` enforces input/output byte limits, token budgets, timeouts, `AbortSignal`, per-agent & per-tenant concurrency; tested in `agent-runtime.test.ts`. |

*(Pending formal owner acceptance across all M1-05 requirements.)*

---

## 5. Verification Results (Commands, Exit Codes, Counts)

| Command | Exit Code | Outcome |
|---|---:|---|
| `pnpm build` | `0` | Built all 9 TypeScript workspace projects (`packages/*` + `apps/api`). |
| `pnpm typecheck` | `0` | Passed `tsc --noEmit -p tsconfig.json` across all 9 TypeScript workspace projects. |
| `pnpm test` (`pnpm -r test && pnpm test:architecture`) | `0` | **17 test files, 91 tests passed, 0 failed, 0 skipped:**<br/>- `packages/core-contracts`: 4 passed (`index.test.ts`)<br/>- `packages/storage-ports`: 3 passed (`index.test.ts`)<br/>- `packages/integration-sdk`: 3 passed (`index.test.ts`)<br/>- `packages/agent-sdk`: **8 passed** (`index.test.ts` 3, `agent-runtime.test.ts` 5)<br/>- `packages/platform-orchestrator`: 7 passed (`index.test.ts`)<br/>- `packages/authorization`: 30 passed (`identity.test.ts` 10, `index.test.ts` 5, `policy.test.ts` 4, `rbac.test.ts` 11)<br/>- `packages/module-sdk`: 12 passed (`index.test.ts` 3, `extension-lifecycle.test.ts` 9)<br/>- `packages/workflow-sdk`: 3 passed (`index.test.ts`)<br/>- `apps/api`: **18 passed** (`main.test.ts` 14, `extension-manifests.test.ts` 2, `agent-manifests.test.ts` 2)<br/>- `tests/architecture.test.ts`: 3 passed |
| `pnpm test:architecture` | `0` | **1 test file, 3 tests passed** (verifies acyclic dependencies and zero NIOP/DB/LLM SDK imports in foundation packages). |
| `git diff --check` | `0` | Zero whitespace errors or conflict markers. |

*(Environment note: `apps/api/src/main.test.ts` invokes `app.handleRequest` directly via Node streams due to Windows sandbox loopback TCP `EACCES`; `apps/ai-service` Python tests are outside M1-05 scope and were not executed.)*

---

## 6. Evidence Highlights

- **Negative-Path & Tenant Isolation:** Tests in `agent-runtime.test.ts` and `apps/api/src/agent-manifests.test.ts` assert via `vi.fn()`/`vi.spyOn()` that `draft`, `approved`-before-enable, `suspended`, unauthorized (`missing_permission`), unentitled (`organization_entitlement_missing`), forged root/input security fields, invalid input schemas, oversized inputs, and undeclared tool requests result in `completeSpy` being called **0 times**. Cross-tenant requests segregate usage/audit records by `tenantContext.tenantId`, and cross-tenant entitlement checks block `tenant_b` from running `tenant_a`'s entitled agent.
- **Tool Allowlist & No-Broker Boundary:** Callers expanding `allowedToolIds` beyond `manifest.allowedToolIds` are refused pre-model; callers narrowing `allowedToolIds` block model proposals outside the intersection (`undeclared_tool_proposed`); file-scan test inside `agent-runtime.test.ts` verifies `@niop/agent-sdk` never references `ToolExecutionBroker`, `ToolRegistryPort`, or `ApprovalServicePort`.
- **Budgets, Timeout & Concurrency:** Tests verify UTF-8 `maxInputBytes`, `maxOutputBytes`, `maxTokens` ceiling and tightening, timeout abort propagation via `AbortSignal`, pre-aborted cancellation cleanup, per-agent/per-tenant `concurrencyBudget` rejection of excess concurrent calls, slot release on completion/timeout/error, and fail-closed `audit_record_failed`.
- **Mock vs. Live Mode Inventory:** All executed adapters in M1-05 tests are explicit `mode: "mock"` deterministic test doubles; no live LLM vendor or credentials are configured or called. `BoundedAgentRuntime` rejects mismatches between `ModelProfileDefinition.mode` and `ModelAdapterPort.mode` / `ModelCompletionResponse.mode`.

---

## 7. Known Limitations, ADR-008 & Recommendation
- **Known Limitations / Deferred Work:**
  - Under provider-neutral `ModelCompletionResponse` (where `inputTokens`/`outputTokens` are optional), post-call token-count enforcement can only verify `outputTokens <= maxTokens` when reported by the adapter (`tokenUsageVerified: true`); adapters omitting token telemetry rely on pre-call `maxTokens` request bounds, UTF-8 `maxInputBytes`/`maxOutputBytes`, and optional strict `requireTokenUsage: true` configuration.
  - Under JavaScript `Promise.race`, timeout/cancellation stops waiting, flips `AbortController`, and frees concurrency slots immediately, but an uncooperative third-party async adapter that ignores `request.abortSignal` cannot be forcibly preempted by the runtime alone.
  - Existing repository drafts `agents/document-agent/agent.json`, `agents/intent-classifier/agent.json`, and `agents/knowledge-agent/agent.json` lack full M1-05 governance fields (`description`, `modelProfileRef`, `promptId`, `promptVersion`, byte/token/concurrency limits) and remain `draft` (verified failing closed in `apps/api/src/agent-manifests.test.ts` until M1-10/M1-11).
  - Tool broker execution, persistence, workflow engine, and concrete model adapters belong to deferred milestones (M1-07, M1-08, M1-09, M1-11).
- **ADR-008 Option A Compliance:** Preserved intact — zero databases, queues, external services, or microservices added; all registry/runtime state is process-local and ephemeral.
- **Scope & Git Confirmation:** M1-06 and later milestones were **not** started; no commit, push, branch creation/switch, or merge was performed.
- **Release Impact (OD-11):** Foundation / Pre-Demonstration development readiness only.
- **Recommendation:** **Accept** M1-05 upon owner review (pending explicit human acceptance; **not** self-accepted).
