# M1-06 Implementation & Security Remediation Report — Request Gateway and Platform Orchestration

- **Date:** 2026-12-14
- **Milestone:** M1-06 — Request Gateway and Platform Orchestration (Canonical Phase 5)
- **Accepted Dependencies:** M1-00, M1-01, M1-02, M1-03, M1-04, and M1-05 (M1-05 owner-accepted 2026-12-10; recorded without source changes in [M1-05_IMPLEMENTATION_REPORT.md](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/specs/reports/M1-05_IMPLEMENTATION_REPORT.md) and [NIOP_MVP1_REQUIREMENT_TRACEABILITY.md](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/specs/NIOP_MVP1_REQUIREMENT_TRACEABILITY.md))

---

## A. Repository State & Git Provenance (Corrected)

- **Repository:** `shubhAbbey/niop` (`C:\Users\Shubham\OneDrive\Desktop\NIOP\niop-mvp1`)
- **Branch:** `test_dev`
- **Previous M1-05 Accepted Baseline Commit:** `90ee0190723d966ff89911a6d457c79c6bb527bc`
- **Previous M1-05 Documentation Closeout Commit:** `66b9d392ec9a696a66341d43ea80d80cb4af8c13`
- **Previous M1-06 Remediation Commit / Starting `HEAD` for This Cycle:** `42ef9472255b3ef9117600c3338be6beef784b66`
- **Current Local `HEAD`:** `42ef9472255b3ef9117600c3338be6beef784b66`
- **Working-Tree State:** Clean at cycle start (`42ef9472255b3ef9117600c3338be6beef784b66`); all Final Corrective Cycle 2 implementation, test, and documentation changes remain local and uncommitted in the working tree on `test_dev` for independent review.
- **No Unauthorized Git Operations:** Zero `commit`, `amend`, `push`, `pull`, `fetch`, `merge`, `rebase`, `reset`, `clean`, `stash`, `cherry-pick`, tag, or branch operations were executed during this cycle.
- **No Accepted Predecessor Modifications & No Out-of-Scope Work:** Accepted M1-01 through M1-05 source code remains untouched. `ADR-008` Option A is preserved (process-local, in-memory, explicitly ephemeral). No M1-07 workflow engine, M1-08 tool broker/approval persistence, M1-09 durable storage/queues, live external connectors, concrete LLM providers, or UI consoles were added.

### Changed File List (Final Corrective Cycle 2 Uncommitted Diff on `42ef9472`)
- [channel.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/platform-orchestrator/src/channel.ts)
- [preflight.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/platform-orchestrator/src/preflight.ts)
- [index.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/platform-orchestrator/src/index.ts)
- [index.test.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/platform-orchestrator/src/index.test.ts)
- [README.md](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/platform-orchestrator/README.md)
- [main.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/apps/api/src/main.ts)
- [main.test.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/apps/api/src/main.test.ts)
- [NIOP_MVP1_REQUIREMENT_TRACEABILITY.md](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/specs/NIOP_MVP1_REQUIREMENT_TRACEABILITY.md)
- [M1-06_IMPLEMENTATION_REPORT.md](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/specs/reports/M1-06_IMPLEMENTATION_REPORT.md)

*(Across full branch delta from `90ee01907`, `gateway.ts` and `M1-05_IMPLEMENTATION_REPORT.md` also appear from earlier M1-06/M1-05-closeout commits; zero accepted M1-01–M1-05 source files were modified.)*

---

## B. Finding-by-Finding Remediation (Final Corrective Cycle 2)

### Finding A — Cryptographically Bind Raw-Event Metadata to Normalized `RequestEnvelope`
- **Original Vulnerability:** Raw-body HMAC authenticated `${channelId}:${timestamp}:${nonce}:${rawBodyText}`, while `WebChannelAdapter.verifyAndNormalize` separately read unsigned `requestId`, `correlationId`, `externalActorRef`, `installationRef`, and `receivedAt` from `rawEvent`, `apps/api/src/main.ts` forwarded unsigned `x-niop-installation` into `rawEvent.installationRef`, non-envelope `HmacChannelBoundaryVerifier.verify` verified `evidence.rawBodyText` without comparing against `rawEvent`, and duplicate array `x-niop-*` headers collapsed to `undefined`.
- **Root Cause:** Separation between wire-body HMAC computation and raw-event metadata extraction permitted unsigned caller/edge metadata fields to populate sealed `RequestEnvelope` instances, and permitted cross-request `evidence` substitution on raw verification calls.
- **Exact Implementation Changes:**
  - Added `canonicalizeRawWebEventPayload` ([channel.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/platform-orchestrator/src/channel.ts#L168-L187), exported via [index.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/platform-orchestrator/src/index.ts#L24)) and extended `createWebChannelSignatureHeaders` ([channel.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/platform-orchestrator/src/channel.ts#L189-L234)) so raw events carrying any metadata bind `channelId`, `requestId`, `correlationId`, `externalActorRef`, `installationRef`, `receivedAt`, and `rawBodyText` under `niop-raw-v2` HMAC-SHA256.
  - Hardened `HmacChannelBoundaryVerifier.verify` ([channel.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/platform-orchestrator/src/channel.ts#L323-L680)) using `readStrictHeaderValue` & `resolveBoundMetadataField` ([channel.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/platform-orchestrator/src/channel.ts#L261-L321)):
    - Rejects non-string / array `x-niop-*` headers (`invalid_channel_headers`).
    - Enforces `rawEvent.channel === this.channelId` (`channel_mismatch`).
    - When `input.evidence` and `input.rawEvent` are both passed in raw mode, enforces wire-payload equivalence (`signed_body_mismatch` / `invalid_raw_body`).
    - Detects any caller-supplied metadata in `rawEvent` or `x-niop-*` headers, verifies header-vs-event equality (`channel_evidence_identity_mismatch`), verifies `requestId`/`correlationId` match (`channel_evidence_identity_mismatch`), and requires `niop-raw-v2` HMAC authentication over all present metadata fields and wire bytes.
  - Hardened `WebChannelAdapter.verifyAndNormalize` ([channel.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/platform-orchestrator/src/channel.ts#L1042-L1240)):
    - Added optional `requireIdentityMetadata` flag on `WebChannelAdapterOptions` ([channel.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/platform-orchestrator/src/channel.ts#L59-L66)) to fail closed when mandatory channel identity metadata is absent (`missing_channel_identity_metadata`).
    - Rejects unsigned top-level `rawEvent.attachmentRefs` (`unsigned_raw_event_metadata`), parses JSON strictly from verified `rawBodyText`, and enforces `signed_body_mismatch` before envelope sealing.
  - Updated `apps/api/src/main.ts` ([main.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/apps/api/src/main.ts#L737-L745)) to pass only `{ rawBodyText, headers: normalizedHeaders }` into `gateway.processRawEvent()`, generating server-side `requestId`, `correlationId`, and `receivedAt` inside `WebChannelAdapter` while passing `{ credential, requestedInstallationRef }` strictly to M1-02 `IdentityAuthenticationPipeline`.
- **Regression Tests:**
  - `cryptographically binds raw-event metadata to normalized RequestEnvelope and blocks metadata tampering or cross-request reuse (Final Cycle 2 Finding A)` ([index.test.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/platform-orchestrator/src/index.test.ts)) — 13 assertions covering valid signed raw events, tampering of `externalActorRef`, `installationRef`, `requestId`, `correlationId`, `attachmentRefs`, `channel`, and `text`, replay and cross-evidence reuse, body-only signature tacked onto unsigned metadata, raw-vs-body mismatch, missing mandatory identity metadata, server-derived HTTP mode, array headers, accessor objects, revoked Proxies, and 0 auth/classifier/execution invocations.
  - `blocks unsigned x-niop metadata headers and enforces exact resource tenant ownership at the HTTP API boundary (Final Cycle 2)` ([main.test.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/apps/api/src/main.test.ts)) — verifies HTTP API rejection (`401`, 0 executions) when unsigned `x-niop-external-actor-ref` header is sent.
- **Security Guarantees & Remaining Limitations:** Client/edge-supplied raw-event metadata cannot influence `RequestEnvelope` without valid canonical HMAC authentication, server-derived API metadata (`requestId`, `correlationId`, `receivedAt`, `channel`) cannot be overridden by callers, and verified channel evidence cannot be transplanted across requests, actors, installations, channels, or attachments. In-memory nonce tracking remains process-local under `ADR-008` Option A.

### Finding B — Require Explicit Exact Tenant Ownership Confirmation for Resolved Resources
- **Original Vulnerability:** `evaluateMultiCapabilityPreflight` checked `fixedOutcome.resourceTenantId !== tenantContext.tenantId` only when `resourceTenantId !== undefined`, allowing missing, empty, or malformed `resourceTenantId` (and fixed `TrustedCapabilityDefinition.resourceId` entries lacking ownership metadata or a resolver) to pass preflight.
- **Root Cause:** Optional guard `(resourceOutcome.resourceTenantId !== undefined && ...)` skipped validation on absent ownership fields and did not validate strict canonical tenant ID syntax or fixed-definition ownership.
- **Exact Implementation Changes:**
  - Added strict entity identifier validator `isValidCanonicalEntityId` ([preflight.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/platform-orchestrator/src/preflight.ts#L25-L32)) rejecting missing, empty, padded/whitespace, traversal (`../`), or non-string tenant/resource identifiers.
  - Added `resourceTenantId?: Identifier` to `TrustedCapabilityDefinition` ([preflight.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/platform-orchestrator/src/preflight.ts#L87-L98)) and validated it in `isValidTrustedDefinition` & `cloneAndFreezeTrustedDefinition` ([preflight.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/platform-orchestrator/src/preflight.ts#L145-L180)).
  - Implemented `validateTenantResourceOutcome` ([preflight.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/platform-orchestrator/src/preflight.ts#L305-L350)) safely inspecting resolver outputs via `inspectPlainOwnRecord`, rejecting ambiguity flags (`ambiguous`, `multipleMatches`, multi-entry `resourceIds`), validating `allowed === true`, valid `resourceId` (exact match when fixed), valid `resourceTenantId`, and exact equality `resourceTenantId === tenantContext.tenantId`.
  - Enforced across ALL fixed-resource definitions, dynamic/resolver paths, classifier resource hints, and multi-capability loops ([preflight.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/platform-orchestrator/src/preflight.ts#L612-L728)): fixed definitions without `resourceTenantId` and without a resolver fail closed (`missing_resource_tenant_ownership`); any resolver failure, missing/empty/malformed/mismatched `resourceTenantId`, or exception denies the entire multi-capability request prior to authorization and execution.
- **Regression Tests:**
  - `requires explicit exact tenant ownership confirmation for every resolved and fixed resource (Final Cycle 2 Finding B)` ([index.test.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/platform-orchestrator/src/index.test.ts)) — covers matching owner acceptance, missing `resourceTenantId`, empty/blank `resourceTenantId`, padded/malformed `resourceTenantId`, cross-tenant `resourceTenantId` (including prefix match), fixed resource missing ownership without resolver, resolver missing ownership on fixed resource, ambiguous resolver result, throwing resolver, multi-capability with one unowned resource blocking all capabilities, classifier override rejection, and 0 auth/execution calls.
  - API integration enforcement in `blocks unsigned x-niop metadata headers and enforces exact resource tenant ownership at the HTTP API boundary (Final Cycle 2)` ([main.test.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/apps/api/src/main.test.ts)).
- **Security Guarantees & Remaining Limitations:** No fixed, resolved, or hinted resource ID can pass preflight without explicit exact `resourceTenantId === tenantContext.tenantId`; concrete persistent resource ownership stores remain deferred to M1-09 (`ADR-008` Option A).

### Finding C — Correct Report & Git Provenance
- Replaced stale provenance claiming `HEAD` was `66b9d392` and prior cycle fixes were uncommitted: documented exact commit chain (`90ee01907` -> `66b9d392` -> `42ef9472255b3ef9117600c3338be6beef784b66`), identified current local uncommitted working-tree changes on top of `42ef9472`, updated traceability test counts (`23` orchestrator tests / `23` `main.test.ts` tests) in [NIOP_MVP1_REQUIREMENT_TRACEABILITY.md](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/specs/NIOP_MVP1_REQUIREMENT_TRACEABILITY.md), and preserved `Pending Independent Review and Explicit Owner Acceptance`.

---

## C. Verification Evidence (AGY-Reported Execution Evidence)

*(No root `lint` or `format` scripts exist in [package.json](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/package.json); formatting and conflict hygiene were checked with `git diff --check`. All checks below are AGY-reported execution results run after final edits — not independently re-run by the reviewer.)*

| Command | Exit Code | AGY-Reported Result |
|---|---:|---|
| `pnpm --dir niop-mvp1 build` | `0` | Built all 9 TypeScript workspace projects (`packages/*` + `apps/api`). |
| `pnpm --dir niop-mvp1 typecheck` | `0` | Strict `tsc --noEmit` passed across all 9 TypeScript projects. |
| `pnpm --dir niop-mvp1 test` | `0` | **16 test files, 125 tests passed, 0 failed, 0 skipped** (`@niop/core-contracts`: 4, `@niop/storage-ports`: 3, `@niop/integration-sdk`: 3, `@niop/workflow-sdk`: 3, `@niop/authorization`: 31 across 4 files, `@niop/platform-orchestrator`: **23**, `@niop/module-sdk`: 12 across 2 files, `@niop/agent-sdk`: 16 across 2 files, `@niop/api`: **27** across 3 files, `tests/architecture.test.ts`: 3). |
| `pnpm --dir niop-mvp1 test:architecture` | `0` | 1 test file, 3 passed, 0 failed, 0 skipped. |
| `pnpm --dir niop-mvp1 --filter @niop/platform-orchestrator test` | `0` | 1 test file, 23 passed, 0 failed, 0 skipped. |
| `pnpm --dir niop-mvp1 --filter @niop/api test` | `0` | 3 test files, 27 passed (including 23 in `main.test.ts`), 0 failed, 0 skipped. |
| `git -C niop-mvp1 diff --check` | `0` | Clean (0 whitespace errors, 0 conflict markers). |

---

## D. Security Boundary Confirmation

1. **Unsigned client-originated security metadata cannot influence the trusted envelope:** Confirmed by `WebChannelAdapter` + `HmacChannelBoundaryVerifier` (`niop-raw-v2` canonical metadata HMAC + `channel_mismatch` + `unsigned_raw_event_metadata` + server-only metadata derivation in `apps/api/src/main.ts`); verified by Finding A regression cases 2–8, 10–13 in [index.test.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/platform-orchestrator/src/index.test.ts) and HTTP case 2 in [main.test.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/apps/api/src/main.test.ts).
2. **Cross-request signature evidence reuse is blocked:** Confirmed by nonce replay tracking, canonical envelope/raw binding of `requestId`/`correlationId`/`externalActorRef`/`installationRef`, `channel_evidence_identity_mismatch`, and `signed_body_mismatch` cross-evidence rejection; verified by Finding A cases 4, 5, 9 and existing Finding 1/4 tests in [index.test.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/platform-orchestrator/src/index.test.ts).
3. **Missing resource tenant ownership cannot pass preflight:** Confirmed by `validateTenantResourceOutcome` and fixed-definition ownership checks in [preflight.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/platform-orchestrator/src/preflight.ts#L305-L350); verified by Finding B cases 2, 3, 4, 6, 7, 10 in [index.test.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/platform-orchestrator/src/index.test.ts) and HTTP case 1 in [main.test.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/apps/api/src/main.test.ts).
4. **Cross-tenant resource resolution cannot pass preflight:** Confirmed by exact `resourceTenantId === tenantContext.tenantId` equality on both fixed definitions and resolver outcomes without prefix/caller inference; verified by Finding B cases 5, 8, 9, 11 in [index.test.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/platform-orchestrator/src/index.test.ts).
5. **Denied requests invoke zero downstream components:** Confirmed by spy counts (`0` auth/classifier/authorize/execution calls on pre-gate denials and `0` execute/audit leak on resource/preflight/approval denials) across all negative tests in [index.test.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/platform-orchestrator/src/index.test.ts) and [main.test.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/apps/api/src/main.test.ts).

---

## E. Acceptance Status

**Formally Owner-Accepted on 14 December 2026.**

*(Acceptance closeout recorded on 2026-12-14 prior to beginning M1-07 without altering M1-06 implementation source or test files.)*
