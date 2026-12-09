# M1-02 Implementation Report — Identity, Authentication and Tenant Context

**Date:** 2026-12-09 (Updated after Owner Security & Governance Review)  
**Project:** NAVOSYS Intelligent Operations Platform (NIOP)  
**Repository:** `shubhAbbey/niop` (`C:\Users\Shubham\OneDrive\Desktop\NIOP\niop-mvp1`)  
**Branch:** `dev`  
**Base Commit:** `b37e5ba063e91cd882a96990785b8d83e67461d8`  
**Milestone:** M1-02 — Identity, authentication and tenant context (Canonical Phase 3)  
**Dependencies:** M1-00 accepted; M1-01 accepted  
**Status:** **Implemented and Tested — Pending Explicit Owner Acceptance (Not Self-Accepted)**

---

## 1. Summary of Changes

Replaced the starter demo's untrusted request-body identity/tenant resolution (`body.demoTenantId`, `body.demoActorId`, default `org_demo`/`user_demo`) with a fail-closed, provider-neutral identity, external-identity, trusted channel/session installation-binding, and server-derived tenant-context pipeline built on `@niop/core-contracts`:

- Implemented provider-neutral identity, external-identity, channel/session installation binding (`InMemoryChannelInstallationBinding`), session, MFA, and tenant-context resolution primitives in [packages/authorization/src/identity.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/authorization/src/identity.ts) and re-exported them from [packages/authorization/src/index.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/authorization/src/index.ts).
- Updated [apps/api/src/main.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/apps/api/src/main.ts) (`createNiopApiApp(...)`) so:
  - Production mode (`NODE_ENV=production`) fails startup unless `identityProvider` (non-simulator), `externalIdentityResolver`, `tenantContextResolver`, and `channelInstallationBinding` are all explicitly provided—never instantiating or falling back to development fixtures (`dev-simulator`, `org_demo`, `user_demo`, `web-demo-installation`).
  - Caller-supplied installation selection (`x-niop-installation`) is never trusted directly and must pass server-side `ChannelInstallationBindingPort` authorization before active membership validation.
- Added unit and API-level security tests in [packages/authorization/src/identity.test.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/authorization/src/identity.test.ts) and [apps/api/src/main.test.ts](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/apps/api/src/main.test.ts).
- Updated package documentation in [packages/authorization/README.md](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/packages/authorization/README.md) and restored M1-01 history + added separate `M1-02 Status` column in [specs/NIOP_MVP1_REQUIREMENT_TRACEABILITY.md](file:///C:/Users/Shubham/OneDrive/Desktop/NIOP/niop-mvp1/specs/NIOP_MVP1_REQUIREMENT_TRACEABILITY.md).

---

## 2. Architecture & Identity-Resolution Sequence

`POST /v1/requests` in `apps/api/src/main.ts` enforces the exact fail-closed sequence:

1. **Validate request structure:** Parse JSON (`<= 64 KB`), require a JSON object with non-empty `text`, and reject caller-supplied trust-boundary fields (`tenantId`, `actorId`, `roles`, `permissions`, `entitlements`, `isApproved`, `authorizationDecision`, `demoTenantId`, `demoActorId`) with `400 validation_failed` before authentication or execution.
2. **Verify credential / development identity:** Extract `Bearer` token strictly from the `Authorization` header (missing/malformed -> `401 authentication_required`) and call `IdentityProviderPort.verifyCredential(...)`.
3. **Resolve trusted principal:** Call `IdentityProviderPort.resolvePrincipal(...)` separately from credential verification (missing -> `401 authentication_required`).
4. **Validate principal status:** Require `principal.status === "active"` (`invited`, `suspended`, `deactivated` -> `401 authentication_required`).
5. **Resolve trusted channel/session installation binding:** Pass any caller `x-niop-installation` hint as untrusted input to `ChannelInstallationBindingPort.resolveTrustedInstallation(...)`, which resolves the server-side channel/session installation and rejects unauthorized switching (`403 tenant_context_missing`, `untrusted_installation_selection`), even if the user holds memberships in multiple tenants.
6. **Resolve trusted external identity:** Look up `(principal.provider, principal.subject, trustedInstallationRef)` in `ExternalIdentityResolverPort`; require `status === "active"`, matching `actorId`, and matching `tenantInstallationId` (`403 tenant_context_missing`).
7. **Resolve active tenant membership & installation mapping:** Call `TrustedTenantContextResolver.resolveDetailed(...)`; require a unique active installation mapping and a unique active `TenantMembership` (`403 tenant_context_missing` or `403 membership_inactive`).
8. **Construct trusted `TenantContext`:** Construct `TenantContext` strictly server-side from verified installation, principal, and server-assigned roles (`roles` never read from request body).
9. **Continue demonstration request path:** Proceed to intent matching, demo entitlement check, `DenyByDefaultAuthorization.can(...)`, and `workflowState.create(...)`.

---

## 3. Development Simulator Behavior & Fail-Closed Production Guards

- `DevelopmentSimulatorIdentityProvider` (`providerId = "dev-simulator"`, `isDevelopmentSimulator = true`) uses fixed controlled fixtures (default token `dev-sim-user-demo` -> `user_demo` / `sim-user-demo`) and never accepts caller-chosen actors or tenants.
- In `NODE_ENV=production`, `createNiopApiApp(...)` fails startup immediately if:
  - `authMode` is `"development"` or `"dev_simulator"`, or `provider.isDevelopmentSimulator === true` (`dev_simulator_blocked_in_production`);
  - `options.identityProvider` is missing (`identity_provider_required_in_production`);
  - `options.externalIdentityResolver` is missing (`external_identity_resolver_required_in_production`);
  - `options.tenantContextResolver` is missing (`tenant_context_resolver_required_in_production`);
  - `options.channelInstallationBinding` is missing (`channel_installation_binding_required_in_production`).
- Production mode defaults `grants` to `new Map()` and `entitledTenants` to `new Set()`, ensuring `org_demo`, `user_demo`, `web-demo-installation`, and `dev-sim-user-demo` fixtures are never instantiated or accessible in production.
- `DevelopmentSimulatorIdentityProvider` also re-checks `NODE_ENV` at call time and fails closed (`dev_simulator_blocked_in_production`).
- `GET /health` reports `identity: "dev-simulator"` (or `identityProvider.providerId`) without exposing fixture tokens, secrets, or internal user records.

---

## 4. Tenant-Context Resolution, Installation Binding & Membership Checks

- `channelInstallationBinding` (`ChannelInstallationBindingPort`) is **mandatory** on `IdentityPipelinePorts`; `IdentityAuthenticationPipeline.authenticate(...)` never falls back to a caller-supplied installation reference and fails closed (`installation_mapping_missing`) if the trusted binding port or channel mapping is absent.
- Authoritative `channel` identity is derived strictly from server-side channel adapter context (`SERVER_CHANNEL_ID = "web"` in `apps/api/src/main.ts`), never from `body.channel`.
- `IdentityPipelinePorts` and `NiopApiOptions` depend on the `DetailedTenantContextResolverPort` interface (extending `TenantContextResolverPort`), keeping `TrustedTenantContextResolver` as the in-memory implementation and allowing independent resolvers to be injected.
- `InMemoryChannelInstallationBinding` resolves the primary installation strictly from server-side session (`sessionInstallationBindings`) or channel (`defaultInstallationByChannel`) bindings. When a caller passes `x-niop-installation` differing from that primary binding, it denies by default (`untrusted_installation_selection`) unless `authorizedSelectionsByActor` explicitly authorizes that principal for that installation.
- `InMemoryExternalIdentityResolver` validates required fields and rejects duplicate `(provider, providerSubject, tenantInstallationId)` mappings (`duplicate_external_identity`) instead of silently overwriting existing records.
- `TrustedTenantContextResolver` (`packages/authorization/src/identity.ts`) then validates that the installation mapping exists, is active, is unambiguous, and that the authenticated principal holds a unique, active `TenantMembership` in that target tenant.
- `InMemorySessionManager` (`durability: "ephemeral"`) and `InMemoryMfaStatusProvider` implement `SessionManagerPort` and `MfaStatusProviderPort` for local development/tests without claiming production SSO or privileged-role MFA policy enforcement.

---

## 5. Complete List of Changed & Added Files

### Modified Files (5)
- `packages/authorization/src/index.ts` — re-exports `./identity.js`.
- `packages/authorization/README.md` — documents M1-02 identity/tenant primitives and security assumptions.
- `apps/api/src/main.ts` — implements fail-closed production dependency checks, trusted channel/session installation binding, and `IdentityAuthenticationPipeline` request flow.
- `apps/api/src/main.test.ts` — adds 7 API-level security boundary tests (total 10 tests in file).
- `specs/NIOP_MVP1_REQUIREMENT_TRACEABILITY.md` — restores `M1-01 Status` column and all M1-01 values/evidence verbatim (including `REL-001`), adds separate `M1-02 Status` column, and updates `TEN-001`, `AUTH-001`, and `AUTH-002` to `T`.

### Added / Untracked Files (3)
- `packages/authorization/src/identity.ts` — identity, dev simulator, external-identity, mandatory channel/session installation binding, session, MFA, and tenant-context resolution primitives.
- `packages/authorization/src/identity.test.ts` — 10 unit/contract test cases for M1-02 flows and failure cases.
- `specs/reports/M1-02_IMPLEMENTATION_REPORT.md` — this implementation report.

---

## 6. Test Cases & Exact Outcomes

All workspace suites ran after all code and traceability edits (`2026-12-09`):

| Suite / File | Tests Passed | Failed | Skipped | Key Covered Scenarios |
|---|---:|---:|---:|---|
| `packages/authorization/src/identity.test.ts` | **10** | 0 | 0 | Valid OIDC-shape resolution; missing/invalid/unknown/inactive principal denial; unknown/revoked/actor-mismatched external identity denial; missing/suspended/ambiguous installation & missing/inactive/ambiguous membership denial; dev simulator production guard & non-fallback; ephemeral session lifecycle & MFA status provider; unauthorized installation switching blocked vs explicit authorized selection allowed; missing `channelInstallationBinding` fails closed even with supplied installation ref; duplicate external identity mappings rejected without silent overwrite; independent `DetailedTenantContextResolverPort` injection. |
| `packages/authorization/src/index.test.ts` | **5** | 0 | 0 | Deny-by-default authorization primitives. |
| `apps/api/src/main.test.ts` | **12** | 0 | 0 | 3 foundation tests + 9 API security tests: valid dev simulator flow; missing/invalid credential fail-closed with execution spy = 0; forged `demoTenantId`/`demoActorId`/`tenantId`/`actorId`/`roles`/`permissions` rejected (`400`) with execution spy = 0; multi-tenant user unauthorized `x-niop-installation` header switch rejected (`403 untrusted_installation_selection`) with execution spy = 0 vs explicit authorized selection allowed; suspended membership & revoked external identity denied (`403`) with execution spy = 0; production startup fails when simulator active or any of `identityProvider`, `externalIdentityResolver`, `tenantContextResolver`, `channelInstallationBinding` is missing; dev fixtures completely unavailable in production mode; request-body `channel` cannot switch channel/installation/tenant; independent `DetailedTenantContextResolverPort` injection in `NiopApiOptions`. |
| `packages/core-contracts/src/index.test.ts` | **4** | 0 | 0 | Core contracts & envelope helpers. |
| `packages/storage-ports/src/index.test.ts` | **3** | 0 | 0 | Storage ports & namespace isolation. |
| `packages/integration-sdk/src/index.test.ts` | **3** | 0 | 0 | Integration contracts & secret ref protection. |
| `packages/module-sdk/src/index.test.ts` | **3** | 0 | 0 | Module registry validation. |
| `packages/agent-sdk/src/index.test.ts` | **3** | 0 | 0 | Agent registry validation. |
| `packages/workflow-sdk/src/index.test.ts` | **3** | 0 | 0 | Tenant-scoped workflow state. |
| `packages/platform-orchestrator/src/index.test.ts` | **7** | 0 | 0 | Orchestrator gate ordering & zero-execution spies. |
| `tests/architecture.test.ts` | **3** | 0 | 0 | Dependency direction, zero product imports, zero DB/queue/framework deps. |
| **Total** | **56** | **0** | **0** | **11 test files, 56 tests passed.** |

### Environment Limitation Note on API Tests
- During test execution inside the Windows sandbox, opening/connecting to a local loopback TCP socket (`127.0.0.1:<ephemeral-port>`) failed with `EACCES`. Therefore `apps/api/src/main.test.ts` invokes the exported `app.handleRequest(req, res)` HTTP request handler directly using Node `Readable` streams and a response capture stub, exercising the full HTTP parsing, header extraction, identity pipeline, authorization, and `workflowState` code paths deterministically.
- `apps/ai-service` (Python) is outside M1-02 scope and its tests were not run or claimed.

---

## 7. Exact Build, Typecheck & Test Commands and Exit Codes

| Command | Exit Code | Result |
|---|---:|---|
| `pnpm build` | `0` | Built all 9 TypeScript workspace projects (`packages/*` + `apps/api`). |
| `pnpm typecheck` | `0` | Passed strict `tsc --noEmit -p tsconfig.json` across all 9 TypeScript workspace projects. |
| `pnpm test` (`pnpm -r test && pnpm test:architecture`) | `0` | 11 test files, **56 passed**, 0 failed, 0 skipped. |
| `git diff --check` | `0` | Zero whitespace errors or conflict markers (standard Windows LF/CRLF warnings only). |

---

## 8. Traceability Changes (`specs/NIOP_MVP1_REQUIREMENT_TRACEABILITY.md`)

All 51 requirement IDs, baseline descriptions, canonical phases, `Initial status`, and prior `M1-01 Status` + M1-01 evidence (including `REL-001`) were preserved verbatim. Updated M1-02 rows only (none marked `Accepted`):

| Req ID | Initial Status | M1-01 Status | M1-02 Status | Evidence |
|---|---|---|---|---|
| `TEN-001` | `IP` | `IP` | **`T` (Tested)** | M1-01 core contracts + M1-02 `TrustedTenantContextResolver`, `InMemoryChannelInstallationBinding`, `IdentityAuthenticationPipeline`, `apps/api/src/main.ts`, `identity.test.ts`, `main.test.ts` (forged fields & unauthorized installation-switch tests). |
| `AUTH-001` | `IP` | `IP` | **`T` (Tested)** | M1-01 identity ports + M1-02 `ProviderNeutralIdentityProvider`, `InMemoryExternalIdentityResolver`, `InMemorySessionManager`, `InMemoryMfaStatusProvider`, `IdentityAuthenticationPipeline`, `identity.test.ts`, `main.test.ts` (production IdP vendor selection deferred). |
| `AUTH-002` | `NS` | `NS` | **`T` (Tested)** | M1-01 simulator flag + M1-02 `DevelopmentSimulatorIdentityProvider`, `assertDevelopmentSimulatorAllowed`, fail-closed production startup checks in `apps/api/src/main.ts`, `identity.test.ts`, `main.test.ts`. |

---

## 9. Governance Confirmations

- **ADR-008 Option A:** **Unchanged.** No database, Redis, queue, or external persistence service was added; `InMemorySessionManager`, `InMemoryExternalIdentityResolver`, `InMemoryChannelInstallationBinding`, and `InMemoryWorkflowState` remain ephemeral, process-local in-memory implementations.
- **Scope Control (M1-03+):** **Confirmed untouched.** Full RBAC/policy engine (M1-03), extension registry lifecycle (M1-04), agent runtime (M1-05), full gateway/orchestrator redesign (M1-06), workflow engine (M1-07), tool broker/approvals (M1-08), durable storage (M1-09), `apps/ai-service/**`, `modules/**`, `agents/**`, and `workflows/**` were not implemented or modified.

---

**Acceptance Gate:** M1-02 is **not** self-accepted. Awaiting explicit human owner review and acceptance before committing or authorizing M1-03.
