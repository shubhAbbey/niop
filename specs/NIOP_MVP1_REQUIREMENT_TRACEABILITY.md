# NIOP MVP-1 Requirement Traceability Matrix

**Status:** Baseline; AGY must update implementation status and evidence as work proceeds.  
**Status vocabulary:** NS = Not started; IP = In progress; I = Implemented; T = Tested; A = Accepted; D = Deferred.

| Req ID | Requirement | Spec section | Phase | Minimum acceptance evidence | Initial status | M1-01 Status | M1-02 Status | Evidence |
|---|---|---:|---:|---|---|---|---|---|
| ARC-001 | Product-agnostic foundation has no NIOP imports | 2, 18 | 1 | CI dependency-direction test | IP | T | — | `tests/architecture.test.ts` (3 tests), `package.json` (`test:architecture`), `packages/*/src/index.ts` |
| ARC-002 | Modular monolith; no unjustified microservices | 2 | 0, 12 | ADR/deployment graph | IP | IP | — | `pnpm-workspace.yaml`, `tests/architecture.test.ts` (8 foundation packages, 0 added microservices) |
| TEN-001 | Trusted tenant context is server-derived | 3, 5 | 3, 5 | Forged tenant field test | IP | IP | T | M1-01: `packages/core-contracts/src/index.ts` (`TenantContextResolverPort`, `RequestEnvelope`, `findForbiddenSecurityFields`). M1-02: `packages/authorization/src/identity.ts` (`TrustedTenantContextResolver`, `InMemoryChannelInstallationBinding`, `IdentityAuthenticationPipeline`), `apps/api/src/main.ts`, `packages/authorization/src/identity.test.ts`, `apps/api/src/main.test.ts` (forged fields & unauthorized installation-switch tests). |
| TEN-002 | Tenant scope enforced at repository boundary | 4, 17 | 2 | Cross-tenant repository tests | IP | IP | — | `packages/storage-ports/src/repository-ports.ts` (`TenantScope`, `TenantScopedRepository<T>`, `assertNonEmptyTenantScope`), `packages/storage-ports/src/index.test.ts`, `packages/workflow-sdk/src/index.test.ts` (M1-09 adapters pending) |
| TEN-003 | Tenant scope in cache/queue/file paths | 3, 17 | 12 | Contract tests and design review | NS | NS | — | `packages/storage-ports/src/repository-ports.ts` (`ObjectStoragePort`, `QueuePort` tenant-scoped contracts defined; runtime pending M1-09/M1-14) |
| AUTH-001 | Authentication provider abstraction | 5 | 3 | Provider contract tests | IP | IP | T | M1-01: `packages/core-contracts/src/index.ts` (`IdentityProviderPort`, `SessionManagerPort`, `ExternalIdentityResolverPort`, `MfaStatusProviderPort`). M1-02: `packages/authorization/src/identity.ts` (`ProviderNeutralIdentityProvider`, `InMemoryExternalIdentityResolver`, `InMemorySessionManager`, `InMemoryMfaStatusProvider`, `IdentityAuthenticationPipeline`), `packages/authorization/src/identity.test.ts`, `apps/api/src/main.test.ts` (production IdP vendor selection deferred). |
| AUTH-002 | Demo identity blocked in production | 5, 20 | 3, 12 | Production-mode startup test | NS | NS | T | M1-01: `isDevelopmentSimulator` flag contract in `IdentityProviderPort`. M1-02: `packages/authorization/src/identity.ts` (`DevelopmentSimulatorIdentityProvider`, `assertDevelopmentSimulatorAllowed`), `apps/api/src/main.ts` (fail-closed production startup checks), `packages/authorization/src/identity.test.ts`, `apps/api/src/main.test.ts`. |
| AUTH-003 | Deny-by-default RBAC | 6 | 3 | Missing/unknown permission tests | IP | IP | — | `packages/authorization/src/index.ts` (`DenyByDefaultAuthorization`, `AuthorizationServicePort`), `packages/authorization/src/index.test.ts` (5 tests; full RBAC pending M1-03) |
| AUTH-004 | Resource-level authorization and separation of duties | 6, 9 | 3, 6 | Scope/self-approval tests | NS | NS | — | `PolicyEvaluationContext`, `PolicyEvaluatorPort`, `ToolApprovalPolicy.allowSelfApproval` contracts in `packages/core-contracts/src/index.ts` (pending M1-03/M1-08) |
| ENT-001 | Tenant entitlement separate from user permission | 6, 7 | 4, 5 | Entitlement vs permission matrix tests | IP | IP | — | `EntitlementServicePort`, `TenantModuleEntitlement` in `packages/core-contracts/src/index.ts`; `packages/platform-orchestrator/src/index.test.ts` (M1-04 pending) |
| ENT-002 | Entitlement request/review lifecycle | 6 | 4, 11 | State transition tests | NS | NS | — | `EntitlementStatus` contract in `packages/core-contracts/src/index.ts` (pending M1-04/M1-13) |
| MOD-001 | Versioned module manifest validation | 7 | 4 | Invalid manifest tests | IP | IP | — | `ModuleManifest`, `ModuleCompatibilityValidatorPort` in `packages/core-contracts/src/index.ts`, `packages/module-sdk/src/index.ts`, `packages/module-sdk/src/index.test.ts` (3 tests; full M1-04 validation pending) |
| MOD-002 | Module lifecycle and readiness/dependencies | 7 | 4 | Incompatible/suspended module tests | NS | NS | — | `ModuleLifecycleStatus`, `ModuleReadinessResult` contracts in `packages/core-contracts/src/index.ts` & `packages/module-sdk/src/index.ts` (pending M1-04) |
| AGT-001 | Agent manifests define schemas, tools and limits | 8 | 4, 8 | Manifest validation tests | IP | IP | — | `AgentManifest` in `packages/core-contracts/src/index.ts`, `packages/agent-sdk/src/index.ts`, `packages/agent-sdk/src/index.test.ts` (3 tests; full M1-05 pending) |
| AGT-002 | Agents cannot authorize or directly execute tools | 8, 10 | 6, 8 | Broker-only invocation tests | IP | IP | — | `AgentRuntimePort`, `ToolExecutionBrokerPort` boundaries in `packages/agent-sdk/src/index.ts` & `packages/core-contracts/src/index.ts` (pending M1-05/M1-08) |
| AI-001 | Provider-neutral model adapter | 8 | 8 | Mock provider contract tests | NS | NS | — | `ModelAdapterPort`, `ModelCompletionRequest`, `ModelCompletionResponse` contracts in `packages/agent-sdk/src/index.ts` (pending M1-11) |
| AI-002 | Structured output validation and prompt-injection controls | 8, 17 | 8 | Malformed output and injection tests | NS | NS | — | Pending M1-05/M1-11 |
| ORCH-001 | Canonical request lifecycle and preflight | 3 | 5 | Sequence integration tests | IP | IP | — | `RequestGatewayPort`, `PlatformOrchestrator` in `packages/platform-orchestrator/src/index.ts`, `packages/platform-orchestrator/src/index.test.ts` (7 tests; API wiring pending M1-06) |
| ORCH-002 | Denied/disabled path does not invoke agent/tool | 3, 6 | 5 | Spy/mock invocation count = 0 | IP | IP | — | `packages/platform-orchestrator/src/index.test.ts` (unit-tested with spy ports; gateway wiring pending M1-06) |
| ORCH-003 | Multi-capability checks before side effects | 3 | 5 | One-disabled-capability test | NS | NS | — | Pending M1-06 |
| STO-001 | Pluggable storage contracts | 4 | 1, 2 | Compile-time port contract | IP | T | — | `packages/storage-ports/src/repository-ports.ts`, `packages/storage-ports/src/index.ts`, `packages/storage-ports/src/index.test.ts` (3 tests; `pnpm typecheck` & `pnpm build` exit 0) |
| STO-002 | In-memory adapter is explicitly ephemeral | 4, 20 | 2 | Health/readiness test | IP | IP | — | `StorageCapabilities` (`durability: "ephemeral"`) on `InMemoryKeyValueStore` & `InMemoryWorkflowState`; `packages/storage-ports/src/index.test.ts` (M1-09 health/adapter suite pending) |
| STO-003 | Durable adapter deferred; no mandatory PostgreSQL | 4 | 2, 12 | Dependency scan and ADR | A | A | — | `docs/adr/ADR-008-storage-abstraction.md`, `tests/architecture.test.ts` (dependency scan verifies zero DB/queue packages) |
| STO-004 | Durable production mode cannot silently fall back to memory | 4, 20 | 12 | Startup fail-closed test | NS | NS | — | Pending M1-14 |
| WF-001 | Versioned workflow definitions and valid transitions | 9 | 7 | State-machine tests | IP | IP | — | `WorkflowDefinition`, `WorkflowEnginePort`, `WorkflowDefinitionRegistryPort` in `packages/core-contracts/src/index.ts` & `packages/workflow-sdk/src/index.ts` (pending M1-07) |
| WF-002 | Retry/timeout/cancel/wait/resume semantics | 9 | 7 | Workflow integration tests | NS | NS | — | `WorkflowEnginePort` contract in `packages/workflow-sdk/src/index.ts` (pending M1-07) |
| WF-003 | Idempotency for side effects | 9, 10 | 6, 7 | Duplicate delivery test | NS | NS | — | `IdempotencyStore` & `IdempotencyReservation` ports in `packages/storage-ports/src/repository-ports.ts` (pending M1-07/M1-08) |
| APR-001 | Approval binds to immutable action digest | 9 | 6 | Changed-payload invalidation test | NS | NS | — | `ApprovalRequest` (`actionDigest`), `ApprovalServicePort` in `packages/core-contracts/src/index.ts` (pending M1-08) |
| APR-002 | Expired/rejected approval blocks tool | 9, 10 | 6 | Adapter invocation count = 0 | NS | NS | — | `ApprovalServicePort.verifyForExecution` contract in `packages/core-contracts/src/index.ts` (pending M1-08) |
| TOL-001 | Tool registry and broker revalidate authorization | 10 | 6 | Permission-revocation test | NS | NS | — | `ToolDefinition`, `ToolRegistryPort`, `ToolExecutionBrokerPort` in `packages/core-contracts/src/index.ts` (pending M1-08) |
| TOL-002 | Tool risk levels and approval defaults | 10 | 6 | High-impact approval test | NS | NS | — | `RiskLevel`, `ToolApprovalPolicy`, `ApprovalPolicyPort` in `packages/core-contracts/src/index.ts` (pending M1-08) |
| INT-001 | Integration adapter contracts and secret refs | 11 | 1, 9 | Contract tests; no secret leakage | IP | T | — | `packages/integration-sdk/src/index.ts` (`IntegrationAdapter`, `SecretProviderPort`, `isOpaqueSecretRef`, `redactIntegrationContext`), `packages/integration-sdk/src/index.test.ts` (3 tests) |
| INT-002 | Webhook verification and replay protection | 11 | 9, 12 | Invalid signature/duplicate event tests | NS | NS | — | `WebhookVerifierPort`, `ChannelAdapterPort` contracts in `packages/integration-sdk/src/index.ts` & `packages/core-contracts/src/index.ts` (pending M1-08/M1-14) |
| INT-003 | Mock/live status explicit | 11, 14 | 9 | Mock metadata assertions | IP | IP | — | `IntegrationMode` (`"live" \| "mock" \| "unconfigured"`), `IntegrationExecutionEnvelope` in `packages/integration-sdk/src/index.ts` (pending M1-10) |
| API-001 | Versioned API/error/pagination contracts | 12 | 5, 11 | API contract tests | NS | NS | — | `ApiErrorEnvelope`, `createApiErrorEnvelope`, `CursorPageQuery`, `normalizeCursorLimit` in `packages/core-contracts/src/index.ts` (endpoint wiring pending M1-06) |
| UI-001 | Platform console screen inventory | 13 | 11 | Role-based E2E flows | NS | NS | — | Pending M1-13 |
| UI-002 | Organization console screen inventory | 13 | 11 | Role-based E2E flows | NS | NS | — | Pending M1-13 |
| UI-003 | Employee experience and approval inbox | 13 | 11 | Employee/approver E2E | NS | NS | — | Pending M1-13 |
| DOC-001 | Secure document intake and validation | 14 | 9 | File validation tests | NS | NS | — | Pending M1-10 |
| DOC-002 | Extraction confidence and human verification | 14 | 9 | Low-confidence routing test | NS | NS | — | Pending M1-10 |
| KNOW-001 | Permission-aware retrieval and citations | 14 | 9 | ACL exclusion/citation tests | NS | NS | — | Pending M1-10 |
| HELP-001 | Helpdesk intake and mock/real ticket adapter boundary | 14 | 9 | Mock mode and tenant tests | NS | NS | — | Pending M1-10 |
| BRD-001 | Tenant branding for all employee-facing outcomes | 15 | 10 | Success/deny/approval/failure tests | NS | NS | — | `OrganizationBrand`, `BrandTemplates` in `packages/core-contracts/src/index.ts` (pending M1-12) |
| AUD-001 | Append-only audit event contract | 16 | 10 | Required event coverage tests | NS | NS | — | `AuditEvent`, `AuditSinkPort` in `packages/core-contracts/src/index.ts` (pending M1-12) |
| ANA-001 | Tenant-safe usage/operational analytics | 16, 14 | 10 | Cross-tenant analytics test | NS | NS | — | `UsageEvent`, `UsageMeterPort` in `packages/core-contracts/src/index.ts` (pending M1-12) |
| SEC-001 | Secret redaction and no credential logging | 17 | All | Log scanning tests | IP | IP | — | `redactIntegrationContext` & `isOpaqueSecretRef` in `packages/integration-sdk/src/index.ts` (global logging/scanning pending M1-14) |
| SEC-002 | Rate, concurrency and budget limits | 17 | 8, 12 | Limit exceeded tests | NS | NS | — | `IntegrationRateLimitPolicy` & `AgentManifest` budget fields (enforcement pending M1-05/M1-14) |
| SEC-003 | File, webhook, prompt and API input defenses | 17 | 5, 8, 9 | Security test suite | NS | NS | — | `findForbiddenSecurityFields` contract guard in `packages/core-contracts/src/index.ts` (full suite pending M1-06/M1-14) |
| OPS-001 | Typed configuration and environment validation | 20 | 12 | Invalid config startup test | NS | NS | — | Pending M1-14 |
| OPS-002 | Monitoring, backup/restore, runbooks | 17, 20 | 12 | Operational drill evidence | D | D | — | Deferred operational runbooks/drills (M1-14) |
| REL-001 | Honest release classification | 22 | Every phase | Release report with blockers | IP | IP | — | M1-00 & M1-01 reports classify starter/foundation baseline honestly (not demo/pilot/production ready) |

## AGY update rules

- Add a row for every new requirement discovered during repository audit.
- Do not delete a requirement to make the matrix green.
- `Implemented` requires code; `Tested` requires passing evidence; `Accepted` requires human acceptance.
- For `Deferred`, record reason, impact, owner and target milestone.
- Every changed requirement must include file paths and test identifiers in an `Evidence` column added by AGY.
