# M1-04 Implementation & Final Corrective Pass Report — Extension Registry, Catalogue and Lifecycle

**Date:** 2026-12-10
**Project:** NAVOSYS Intelligent Operations Platform (NIOP)
**Repository:** `shubhAbbey/niop` (`C:\Users\Shubham\OneDrive\Desktop\NIOP\niop-mvp1`)
**Starting Branch & M1-03 Accepted Baseline SHA:** `test_dev` at `afb8c44546553eceead21e837b3e519407b6454e`
**Initial M1-04 Implementation Commit:** `a9cbd1e8d295ab2efe31b49a138e99582f0627cd`
**Global Entitlement ID Uniqueness Correction Commit:** `8cf06f65201c487d8e1b10728bdc3c7dfa418da5`
**Prior Report Reconciliation Commit:** `6b9fad6eaf673ab0d74d0b5d1405f34f801c90df`
**Pre-Correction Reviewed Baseline (`test_dev` HEAD):** `8623dacb7d9fc91426be619ac196fc806d83b12f`
**Latest Report-Only Correction:** Pending commit on `test_dev` (updates `specs/reports/M1-04_IMPLEMENTATION_REPORT.md` only)
**Milestone:** M1-04 — Extension registry, catalogue and lifecycle (Canonical Phase 4)
**Dependencies:** M1-00 accepted; M1-01 accepted; M1-02 accepted; M1-03 accepted
**Status:** **Implemented and Test-Verified on `test_dev` — Pending Independent Source Review and Formal Owner Acceptance (Not Self-Accepted)**

---

## 1. Mandatory Blocker Corrections

### Blocker 1 — Entitlement version and capability enforcement
- **`installForTenant()` ([packages/module-sdk/src/lifecycle.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/module-sdk/src/lifecycle.ts)):** Validates `requestedVersion` with `isValidSemver()` and enforces `satisfiesSemverRange(version, entitlement.moduleVersionConstraint)` for both explicitly requested versions and resolved catalog versions, throwing `entitlement_version_constraint_mismatch` when outside the entitlement constraint.
- **`isEntitled()` & exact installed version ([packages/module-sdk/src/entitlement.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/module-sdk/src/entitlement.ts), [packages/module-sdk/src/lifecycle.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/module-sdk/src/lifecycle.ts)):**
  - `TenantEntitlementManager` accepts an `installedVersionProvider` (and optional 4th `installedVersion` argument on `isEntitled`) so capability and constraint checks evaluate **strictly the exact installed catalog version** (`catalog.getVersion(moduleId, exactVersion)`), never falling back to a newer approved version.
  - `ExtensionLifecycleService.evaluateReadinessInternal()` verifies `satisfiesSemverRange(installation.moduleVersion, entitlement.moduleVersionConstraint)` and checks both `manifest.capabilities.includes(requiredCapability)` against the installed version and `entitlement.grantedCapabilities.includes(requiredCapability)` before calling `isEntitled`.

### Blocker 2 — Mandatory capability and permission registry validation
- **Mandatory vs. conditionally required registries ([packages/module-sdk/src/manifest-validator.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/module-sdk/src/manifest-validator.ts)):**
  - Under `specs/NIOP_MVP1_ENGINEERING_SPEC_AGY.md` Section 7.2 (`capabilities` and `requiredPermissions` are required on every `ModuleManifest` and must be registered), `capabilityCatalog` and `permissionCatalog` are mandatory on `ManifestValidationPorts`. Missing or throwing registries now fail closed with `dependency_resolver_unavailable:capabilityCatalog` / `dependency_resolver_unavailable:permissionCatalog`.
  - Optional dependency declarations (`requiredPackages`, `requiredAgents`, `requiredWorkflows`, non-empty `requiredIntegrations`, and `configSchemaRef`) remain optional when absent on the manifest, and fail closed whenever declared if their corresponding resolver (`packageCatalog`, `agentResolver`, `workflowResolver`, `integrationReadiness`, `configSchemaRegistry`) is missing or throws.
- **Consistent registration & publication enforcement ([packages/module-sdk/src/catalog.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/module-sdk/src/catalog.ts)):** Removed `requireRegisteredCatalogsOnPublish`. Both `registerVersion()`, `updateDraftVersion()`, and `transitionLifecycle(..., "pending_review" | "approved" | "enabled")` invoke `validateExtensionManifest()` consistently so neither draft registration nor publication can bypass mandatory registry validation.

### Blocker 3 — Complete manifest integrity and digest coverage
- **Strict schema validation ([packages/module-sdk/src/manifest-validator.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/module-sdk/src/manifest-validator.ts)):** `validateManifestStructure()` enforces exact `ALLOWED_TOP_LEVEL_MANIFEST_FIELDS` (matching `@niop/core-contracts`'s `ModuleManifest`) and `ALLOWED_PACKAGE_DEPENDENCY_FIELDS` (`id`, `range`), rejecting unknown top-level (`unknown_manifest_field:*`) and nested (`unknown_package_dependency_field:*`) keys as well as self-grant fields and secrets.
- **Complete canonical digest:** `computeManifestDigest()` hashes every property of the canonicalized manifest except the explicitly documented mutable/digest envelope keys (`status`, `lifecycleStatus`, `manifestDigest`), preserving key-order invariance while reflecting changes to any security-relevant top-level or nested field. Verified compatible with `modules/knowledge-assistant/module.json`, `modules/document-intelligence/module.json`, and `modules/it-helpdesk/module.json`.

---

## 2. Final Corrective Pass (Review Findings 4–6 / Findings 1–3 & Doc Clarification)

- **Finding 1 — Exact installed-version entitlement enforcement ([packages/module-sdk/src/entitlement.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/module-sdk/src/entitlement.ts)):**
  - Removed the fallback to `catalog.resolveApprovedVersion()` from `TenantEntitlementManager.isEntitled()`. When neither the explicit `installedVersion` argument nor `installedVersionProvider` supplies an exact installed version, `isEntitled()` now fails closed (`false`).
  - Added an explicitly named separate grant-only operation `hasActiveCapabilityGrant(tenantId, moduleId, capability)` for installation-independent active grant inspection so grant checks cannot be confused with installed-extension authorization.
  - Refactored `isEntitled()` to retrieve `getEntitlement(tenantId, moduleId)` **exactly once** and evaluate status (`enabled`), validity bounds (`validFrom`, `validUntil` with `Number.isFinite`), capability grant, and `moduleVersionConstraint` via shared `isEntitlementGrantActiveForCapability()` on that single consistent snapshot (eliminating the TOCTOU second read), then verify the exact catalog version (`approved`/`enabled` and manifest capability).
  - Preserved tenant isolation, entitlement version constraint enforcement (`satisfiesSemverRange`), exact installed manifest capability checks, and `ExtensionLifecycleService` readiness enforcement.
- **Finding 2 — Whole-comparator-set SemVer prerelease evaluation ([packages/module-sdk/src/semver.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/module-sdk/src/semver.ts)):**
  - Replaced per-comparator prerelease admission with comparator-set (whole-branch) prerelease admission in `matchesBranch()` using `compareByOperator()`: a prerelease version matches a branch only if every comparator in that branch passes AND at least one comparator in the branch specifies a prerelease tag on the exact same `[major, minor, patch]` tuple.
  - Preserved arbitrary-precision `BigInt` comparisons for `^`, `~`, explicit prerelease comparators, stable versions, and boundary values above `Number.MAX_SAFE_INTEGER`.
- **Finding 3 — Defensive manifest snapshot against async mutation ([packages/module-sdk/src/catalog.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/module-sdk/src/catalog.ts)):**
  - Both `registerVersion()` and `updateDraftVersion()` now take an immediate `deepFreeze(structuredClone(manifest))` snapshot at method entry and use that frozen snapshot exclusively for structural validation, authorization checks, asynchronous registry/dependency validation, canonical digest computation, and storage.
  - Added regression test verifying mid-flight caller mutations during async `capabilityCatalog` pauses and post-call mutations cannot alter stored manifests, nested arrays/objects, or digests.
- **Documentation Clarification ([packages/module-sdk/src/lifecycle.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/module-sdk/src/lifecycle.ts)):**
  - Clarified JSDoc on `ExtensionLifecycleService.validate()` that it is synchronous structural-only validation and does not replace authoritative asynchronous registry and dependency validation (`validateExtensionManifest` / `ExtensionCatalogRegistry` / `checkReadiness`).

---

## 3. Global Entitlement ID Uniqueness Correction ([packages/module-sdk/src/entitlement.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/module-sdk/src/entitlement.ts))

- **Finding:** `requestEntitlement()` previously serialized only by `(tenantId, moduleId)` (`pairLocks`), allowing concurrent requests for different `(tenantId, moduleId)` pairs supplying the same explicit `RequestEntitlementInput.id` to pass duplicate-ID checks and overwrite `recordsById`.
- **Correction:**
  - Added global per-ID process-local lock map `idLocks` using shared `acquireLock()` (`withIdLock` + `withPairLock`).
  - Acquired locks in strict deadlock-free hierarchy: `withIdLock(entitlementId)` (outer) -> `withPairLock(pairKey)` (inner). Since `transitionEntitlement()` acquires only `withPairLock(pairKey)`, lock ordering forms an acyclic partial order (`idLock < pairLock`).
  - Duplicate-ID validation (`this.recordsById.has(entitlementId)`), authorization, catalog validation, active-pair validation, `emitAudit()`, and atomic insertion (`recordsById.set` + `latestIdByTenantModule.set`) all execute inside this combined critical section.
  - Preserved audit-before-mutation rollback: if `emitAudit()` fails, neither `recordsById` nor `latestIdByTenantModule` is mutated, and both locks release cleanly in `finally` without reserving the ID; omitted `id` still generates `ent_<uuid>` uniformly.
  - Added regression test `enforces global entitlement ID uniqueness across concurrent cross-tenant and multi-module requests without partial audit state` covering concurrent cross-tenant duplicate IDs, same-tenant multi-module duplicate IDs, tenant isolation, consistent `latestIdByTenantModule` mappings, single winning audit event, and ID reuse after audit failure rollback.

---

## 4. Earlier Review Findings — Investigation & Disposition

- **A. SemVer numeric precision (`packages/module-sdk/src/semver.ts`) — FIXED:** Replaced JS `Number` parsing and comparison with arbitrary-precision `BigInt` across `parseSemver()`, `compareSemver()`, and `expandTokenToComparators()` (`^`/`~` upper bounds), eliminating precision loss above `Number.MAX_SAFE_INTEGER`.
- **B. Entitlement separation of duties (`packages/module-sdk/src/entitlement.ts`) — FIXED:** Extended explicit defense-in-depth requester-vs-actor checks across `under_review`, `approved`, and `rejected` (`self_review_forbidden` / `self_approval_forbidden`), in addition to passing `requestedBy` to `AuthorizationServicePort.authorize`.
- **C. Concurrent governance transitions (`catalog.ts`, `entitlement.ts`, `lifecycle.ts`) — FIXED:** Added process-local serialized promise queues (`withVersionLock`, `withPairLock`, `withInstallLock`) per resource key under ADR-008 Option A (no database or distributed lock) so concurrent async transitions re-read committed state in order and cannot overwrite rejected/revoked/approved decisions.
- **D. Audit consistency (`catalog.ts`, `entitlement.ts`, `lifecycle.ts`) — FIXED:** All three governance managers now default to an internal ephemeral `Ephemeral*AuditSink` (`getAuditEvents()` exposed cleanly) when `auditSink` is omitted, validate custom `AuditSinkPort` objects (`invalid_audit_sink`), and record a frozen `AuditEvent` **before** committing state inside the serialized lock so failed audit writes throw `audit_record_failed` without mutating state.
- **E. Dependency resolver test accuracy (`packages/module-sdk/src/extension-lifecycle.test.ts`) — FIXED:** Replaced the early-exit uninstalled check with a live installed/configured/enabled fixture whose dependency resolvers (`capabilityCatalog`, `permissionCatalog`, `packageCatalog`, `agentResolver`, `workflowResolver`, `integrationReadiness`) are toggled to fail dynamically after passing installation/entitlement/config checks, proving `checkReadiness` reaches dependency validation and prevents downstream execution.

---

## 5. Changed & Added Files

- **Committed in Global Entitlement ID Uniqueness Correction (`8cf06f65201c487d8e1b10728bdc3c7dfa418da5` on `test_dev`):**
  - `packages/module-sdk/src/entitlement.ts` — added global `idLocks` + shared `acquireLock()`, strict `withIdLock` -> `withPairLock` hierarchy around `requestEntitlement()` duplicate check, audit, and insertion
  - `packages/module-sdk/src/extension-lifecycle.test.ts` — added test block `enforces global entitlement ID uniqueness across concurrent cross-tenant and multi-module requests without partial audit state` (9 total test blocks)
  - `specs/NIOP_MVP1_REQUIREMENT_TRACEABILITY.md` — updated `ENT-001` & `ENT-002` evidence
  - `specs/reports/M1-04_IMPLEMENTATION_REPORT.md` — recorded the global entitlement ID uniqueness fix and verified test counts
- **Complete M1-04 File Set (committed across `a9cbd1e8d295ab2efe31b49a138e99582f0627cd`, `8cf06f65201c487d8e1b10728bdc3c7dfa418da5`, `6b9fad6eaf673ab0d74d0b5d1405f34f801c90df`, and `8623dacb7d9fc91426be619ac196fc806d83b12f`):**
  - `packages/module-sdk/src/index.ts`, `packages/module-sdk/README.md`, `packages/module-sdk/src/semver.ts`, `packages/module-sdk/src/manifest-validator.ts`, `packages/module-sdk/src/catalog.ts`, `packages/module-sdk/src/entitlement.ts`, `packages/module-sdk/src/lifecycle.ts`, `packages/module-sdk/src/extension-lifecycle.test.ts`, `apps/api/src/extension-manifests.test.ts`, `specs/NIOP_MVP1_REQUIREMENT_TRACEABILITY.md`, `specs/reports/M1-04_IMPLEMENTATION_REPORT.md`
- **Pre-Correction Reviewed Baseline (`8623dacb7d9fc91426be619ac196fc806d83b12f` on `test_dev`, following `6b9fad6eaf673ab0d74d0b5d1405f34f801c90df`):**
  - `specs/reports/M1-04_IMPLEMENTATION_REPORT.md` — recorded commit SHAs (`a9cbd1e8d295ab2efe31b49a138e99582f0627cd`, `8cf06f65201c487d8e1b10728bdc3c7dfa418da5`, `6b9fad6eaf673ab0d74d0b5d1405f34f801c90df`), `test_dev` baseline reference, and review/acceptance stage separation without modifying implementation source or tests
- **Latest Report-Only Correction (pending commit against `8623dacb7d9fc91426be619ac196fc806d83b12f`):**
  - `specs/reports/M1-04_IMPLEMENTATION_REPORT.md` — documentation-only update referencing pre-correction reviewed baseline `8623dacb7d9fc91426be619ac196fc806d83b12f` without modifying source code or tests

---

## 6. Exact Verification Results

| Command | Exit Code | Outcome |
|---|---:|---|
| `pnpm build` | `0` | Built all 9 TypeScript workspace projects (`packages/*` + `apps/api`). |
| `pnpm typecheck` | `0` | Passed strict `tsc --noEmit -p tsconfig.json` across all 9 TypeScript projects. |
| `pnpm test` (`pnpm -r test && pnpm test:architecture`) | `0` | **15 test files, 84 tests passed, 0 failed, 0 skipped:**<br/>- `packages/core-contracts`: 4 passed<br/>- `packages/storage-ports`: 3 passed<br/>- `packages/integration-sdk`: 3 passed<br/>- `packages/agent-sdk`: 3 passed<br/>- `packages/platform-orchestrator`: 7 passed<br/>- `packages/authorization`: 30 passed (`identity.test.ts` 10, `index.test.ts` 5, `policy.test.ts` 4, `rbac.test.ts` 11)<br/>- `packages/module-sdk`: 12 passed (`index.test.ts` 3, `extension-lifecycle.test.ts` 9)<br/>- `packages/workflow-sdk`: 3 passed<br/>- `apps/api`: 16 passed (`main.test.ts` 14, `extension-manifests.test.ts` 2)<br/>- `tests/architecture.test.ts`: 3 passed |
| `pnpm test:architecture` | `0` | **1 test file, 3 tests passed** (confirms zero product/DB/framework imports across foundation packages). |
| `git diff --check` | `0` | Zero whitespace errors or conflict markers. |

*(Environment note: `apps/api/src/main.test.ts` invokes `app.handleRequest(req, res)` directly via Node streams due to Windows sandbox loopback TCP `EACCES`; `apps/ai-service` Python tests are outside M1-04 scope and were not executed.)*

---

## 7. Governance, Stage Distinction & Acceptance Gate

- **Distinct Verification & Governance Stages:**
  - **Implementation:** Completed on `test_dev` in commit `a9cbd1e8d295ab2efe31b49a138e99582f0627cd` (initial M1-04 implementation and corrective baseline) and commit `8cf06f65201c487d8e1b10728bdc3c7dfa418da5` (global entitlement ID uniqueness correction). Pre-correction report baseline committed in `8623dacb7d9fc91426be619ac196fc806d83b12f` (following `6b9fad6eaf673ab0d74d0b5d1405f34f801c90df`); latest report-only correction is pending commit.
  - **Reported Test Verification:** Executed prior to commit `8cf06f65201c487d8e1b10728bdc3c7dfa418da5` against the exact code committed therein (`pnpm build`, `pnpm typecheck`, `pnpm test` — 15 test files, 84 passing tests — `pnpm test:architecture`, and `git diff --check` all exited `0`). No implementation source or test files were modified in the report-only correction.
  - **Source Review:** Source-review target remains `test_dev` HEAD `8623dacb7d9fc91426be619ac196fc806d83b12f` (as the latest pending changes are documentation-only).
  - **Formal Owner Acceptance:** **Pending** — M1-04 is **not** self-accepted; formal acceptance requires explicit owner sign-off.
- **No M1-01/M1-02/M1-03 regression:** All 3 foundation/auth/RBAC test suites (`core-contracts` 4, `authorization` 30, `apps/api/src/main.test.ts` 14) passed without modifying accepted M1-01/M1-02/M1-03 behavior.
- **ADR-008 Option A preserved:** No PostgreSQL, Redis, durable queues, external services, or new microservices were introduced; all registry/entitlement/installation/audit state and locks remain process-local and ephemeral.
- **NIOP manifests note (deferred to M1-05/M1-10):** `modules/it-helpdesk/module.json` still fails dependency resolution (`unknown_agent_reference:it-support-agent`) because `agents/it-support-agent/agent.json` is deferred outside M1-04.
- **Release Classification (OD-11):** **Pre-Demonstration / Development Foundation Baseline**.
- **Scope & Git Confirmations:** M1-05 was not started; no branches were merged; `test_dev` pre-correction reviewed baseline HEAD is `8623dacb7d9fc91426be619ac196fc806d83b12f`, the latest report-only correction in `specs/reports/M1-04_IMPLEMENTATION_REPORT.md` is pending commit, and M1-04 awaits explicit owner acceptance.
