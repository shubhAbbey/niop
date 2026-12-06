# NIOP Architecture and Decision Register

**Snapshot:** 2026-12-07


## Evidence and status rules
This is a recovery snapshot, not a live repository audit. Accessible evidence: NIOP-specific conversation context; personal-context retrieval; `NIOP_MVP1_ENGINEERING_SPEC_AGY.md` v1.0.0; `NIOP_MVP1_REQUIREMENT_TRACEABILITY.md`; `NIOP_MVP1_AGY_MASTER_PROMPT.md`; and the extracted 71-file `niop-mvp1-agy-handoff.zip` (89,489 bytes; archive files dated 2026-12-05). The ZIP is a starter/local prototype, not a verified live repository. No fresh install/build/test run was performed.

Use exactly these classifications:
1. **Implemented and verified**
2. **Implemented, verification pending**
3. **Prototype / demo**
4. **Specified / approved, not implemented**
5. **Proposed / under consideration**
6. **Blocked**
7. **Deprecated / superseded**
8. **Unknown / not verified**

A manifest, interface, mock, specification or test fixture is not proof of a production feature. Implementation is not acceptance. No formal MVP-1 phase acceptance report was found.

## Scope boundary
Include only NIOP product engineering. Exclude ATEEVRA/Ativra/Tira, fashion/e-commerce, merchant/admin panels, catalogue/checkout/payment/product moderation, NAVOSYS website/portfolio/SEO/marketing/lead generation, and unrelated personal/business topics.

## Source authority
`NIOP_MVP1_ENGINEERING_SPEC_AGY.md` v1.0.0 is the detailed MVP-1 technical authority. `NIOP_MVP1_REQUIREMENT_TRACEABILITY.md` is a baseline mapping, not current execution evidence. `NIOP_MVP1_AGY_MASTER_PROMPT.md` governs AGY execution. `docs/adr/ADR-008-storage-abstraction.md` is accepted (2026-12-05). `docs/IMPLEMENTATION_STATUS.md` in the ZIP is explicit starter status. Owner decision on 2026-12-05 selected Option A storage. Owner instructions on 2026-12-06 require NIOP-only scope and baseline audit before any new phase.


## 1. Specified request architecture

```text
Channel adapter (web/Teams/Slack/Outlook/API/webhook)
  -> verify credential/signature and replay
  -> normalize request envelope
  -> trusted identity + tenant resolution
  -> authenticate -> authorize -> policy
  -> intent classifier (no business-action tools)
  -> capability + entitlement + module lifecycle + dependency preflight
      -> denied: branded denial / access request / audit / STOP
      -> enabled: select workflow or read-only handler
  -> workflow orchestrator
      -> deterministic rules / bounded agents / human approval wait-resume
  -> tool broker rechecks tenant, permission, entitlement, policy,
     approval, schema, idempotency and rate limit
  -> authorized integration adapter -> external system
  -> result/notification + audit/usage/operational events
```
This is specified, not a verified complete runtime. `docs/architecture/REQUEST_FLOW.md` documents it.

## 2. Planes
- Control: tenants, users, roles, entitlements, registries, policy, integrations, branding.
- Execution: gateway, identity, authorization, policy, capability resolution, workflow, agents, broker, integrations.
- Experience: platform/org consoles, employee portal, approval inbox, audit/analytics.
- Infrastructure: storage, queue, cache, secret/model provider, telemetry, deployment.

## 3. Reusable packages in ZIP
| Package | Purpose indicated by name/spec | Evidence |
|---|---|---|
| `@niop/core-contracts` | Shared core contracts | Manifest/source/tests |
| `@niop/authorization` | Authorization primitives | Source/tests; starter says basic primitive |
| `@niop/module-sdk` | Module contracts/SDK | Source/tests and manifests |
| `@niop/agent-sdk` | Agent contracts/SDK | Source/tests and manifests |
| `@niop/workflow-sdk` | Workflow contracts/SDK | Source/tests and workflow definitions |
| `@niop/integration-sdk` | Integration adapter contracts | Source/tests; no live provider |
| `@niop/storage-ports` | Storage/repository ports | Source/tests; memory only |
| `@niop/platform-orchestrator` | Request orchestration | Source/tests and demo API |

They are starter contracts/scaffolds, not individually accepted production libraries. Current public signatures and dependency graph must be confirmed from live repo before API freeze.

## 4. API/domain contracts
Base path `/v1`; starter README names `GET /health`, `POST /v1/requests`; API notes specify `POST /v1/approvals/{approvalId}/decision`. Request body may carry `channel`, `text`, `attachmentRefs`, `locale`, `replyRef`, `clientRequestId`, but must not establish trusted `tenantId`, `actorId`, roles, permissions, entitlements, approval or authorization. Error envelope has `error.code`, `message`, `correlationId`, `details`. Cursor pagination default 25/max 100. Mutable records use expected version/ETag; stale write returns `409 version_conflict`.

Logical entities specified (not necessarily SQL tables): `Organization`, `User`, `ExternalIdentity`, `TenantMembership`, `Role`, `Permission`, `RolePermission`, `RoleAssignment`, `ModuleDefinition`, `TenantModuleEntitlement`, `AgentDefinition`, `WorkflowDefinition`, `WorkflowExecution`, `WorkflowStepExecution`, `ApprovalRequest`, `ToolDefinition`, `ToolExecution`, `IntegrationConnection`, `BrandConfig`, `AuditEvent`, `UsageEvent`, `AccessRequest`, `KnowledgeSource`, `DocumentAsset`, `HelpdeskTicket`.

## 5. Trust and agent/tool rules
- Tenant and actor context server-derived from verified identity and trusted installation mapping.
- Request JSON/header is never authoritative for tenant/actor/role/permission/approval.
- Intent classifier has no action tools.
- Agents are bounded workers; workflows own business state.
- Agent output, retrieved content, attachments and tool results are untrusted.
- Every tool call goes through broker and is reauthorized at execution.
- High-impact action requires human approval by default, bound to immutable action digest and expiry.
- Side effects need idempotency; never blindly retry non-idempotent operations.
- Fail closed if identity, tenant, authorization, policy or entitlement resolver is unavailable.

## 6. Multi-tenant model
Specified: organization lifecycle `provisioning|active|suspended|closed`; user lifecycle `invited|active|suspended|deactivated`; membership and role assignment; tenant-specific entitlement, integration connection, branding, audit and usage. Tenant-owned records require `tenantId` or tenant-scoped parent. Repository tests must prove tenant A cannot read/update/delete tenant B.

**Undecided:** shared schema vs schema-per-tenant vs database-per-tenant vs hybrid. Cache, queue, object-storage, search/vector isolation, tenant encryption, backups, support access and lifecycle retention details need decisions. Starter uses process-local in-memory state; production tenant resolver absent.

## 7. Integration/security architecture
`IntegrationConnection` includes provider, status, scopes, `secretRef`, connectedBy and health-check time. Secret values must not be exposed to UI/logs. Channel adapters verify signatures/tokens and replay. Mock adapters must return/display mock mode. No live integration is verified; Teams/Slack/Google not live and ITSM is mock/interface only.

## 8. Stack/deployment
ZIP uses pnpm `9.15.0`, Node 20+, TypeScript `^5.7.3`, tsx `^4.19.2`, Vitest `^2.1.8`, Python 3.11+, FastAPI `0.115.6`, Uvicorn `0.34.0`, Pydantic `2.10.4`. API is TypeScript; AI service FastAPI. No frontend/dashboard app. No production host/database/queue/cache/object store/vector search/secret manager/DNS/proxy/TLS/CI/CD/monitoring/backup evidence.

## 9. Decision register
| Decision | Date | Status | Content |
|---|---|---|---|
| ADR-008 storage abstraction | 2026-12-05 | Accepted | Option A; ports + ephemeral memory; durable adapter later; PostgreSQL optional; no memory fallback in production. |
| Modular monolith | Spec dated 2026-12-05 | Specified / approved | Core API/control-plane modular monolith; separate AI runtime only if justified. |
| Foundation dependency direction | Spec dated 2026-12-05 | Specified / approved | Foundation must not import NIOP app/modules/agents/workflows. |
| Trusted tenant context | Spec dated 2026-12-05 | Specified / approved | Derived server-side from verified identity; body/header tenant ID untrusted. |
| Workflow/agent separation | Spec dated 2026-12-05 | Specified / approved | Workflow owns state; agent is bounded worker and cannot authorize itself. |
| Broker-only tools/approval | Spec dated 2026-12-05 | Specified / approved | Broker revalidates all controls; human approval for high-impact actions. |
| NIOP-only workspace boundary | Owner instruction 2026-12-06 | Owner constraint | Exclude unrelated e-commerce and website/marketing; audit baseline before new phase. |

## 10. Conflicts and unresolved items
`knowledge-assistant` manifest says `approved`, but implementation status says retrieval is demo-only and not accepted. ADR-008 is accepted but durable storage is not implemented. Workflow JSONs are `design`, not executable proof. `it-support-agent` is referenced but missing. Potential future modules are not confirmed approved scope. Database isolation, durable storage/queue, identity provider, model provider, live connectors and deployment remain unresolved.
