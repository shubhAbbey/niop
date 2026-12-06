# NIOP Master Product Context Handover

**Snapshot:** 2026-12-07  
**Purpose:** Transfer evidence-based NIOP product/engineering context.  
**Status:** Historical recovery; not a development authorization.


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


## 1. Coverage and limitations
Reviewed the engineering specification, traceability matrix, AGY master prompt and the handoff ZIP. The ZIP was extracted; its README, implementation status, module/agent/workflow manifests, request flow, storage ports, ADR-008, API notes, test strategy, package metadata and starter source tree were inspected.

Not available/verified: complete transcript export of every historical message; current live repository/branch; current code and tests outside the ZIP; formal AGY phase reports/owner acceptance; standalone `niop-mvp1-starter.zip`; standalone copies of `NIOP_MVP1_IMPLEMENTATION_SPEC.md` and `NIOP_MVP1_IMPLEMENTATION_PROMPT.md`; MVP-2 engineering reports; production deployment evidence.

## 2. Product definition
The Engineering Specification defines NIOP as a **multi-tenant intelligent operations platform** that helps organizations automate repeatable business processes, process documents, coordinate approvals, connect existing systems, provide department-specific assistants and measure operational outcomes.

Positioning: “Intelligent business automation that connects your systems, streamlines operations and reduces repetitive work.” Customers buy operational outcomes, not a chatbot, framework, vector database or model provider.

Explicit non-goals include replacing ERP/HRMS/CRM/accounting/ITSM systems; unrestricted autonomous agents or arbitrary shell/network access; autonomous payments or binding procurement commitments; arbitrary user code execution; premature eight-microservice architecture; full SaaS subscription/invoicing/tax engine; unverified production connectors; and production durability with in-memory state.

Specific target industries, pricing, company-size segments and buyer personas are not established in the inspected source set. Platform/organization administrators, employees and approvers are implied by the control-plane and experience-plane requirements.

## 3. Architecture and design principles
Logical planes:
- **Control:** tenants, users, role assignments, entitlements, module/agent/workflow registry, policies, integration metadata, branding.
- **Execution:** request gateway, identity, authorization, policy, capability resolution, workflow orchestration, agents, tool broker, integrations.
- **Experience:** platform console, organization console, employee portal, approval inbox, audit, analytics.
- **Infrastructure:** storage/queue/cache/secret/model-provider adapters, telemetry, deployment.

Reusable foundation rule: **the reusable NAVOSYS foundation must never depend on NIOP; NIOP and future products consume it.** Foundation packages must have explicit APIs, dependencies, versioned schemas, boundary validation, tests, documented security assumptions and no imports from `apps/**`, `modules/**`, `agents/**`, `workflows/**` or NIOP-specific integrations.

Deployment shape: modular monolith for core API/control-plane. A separately deployable AI runtime is conditional on isolation or Python library needs. A worker may share packages with API. Logical boundaries do not imply immediate microservices.

## 4. MVP-1 outcomes and slices
MVP-1 must demonstrate trusted user/tenant resolution; independent entitlement/permission/policy checks; denial before agent/tool invocation; bounded tenant-scoped workflow execution; human approval pause/resume; broker revalidation; explicit contracts for modules/agents/workflows/integrations; organization branding; audit/usage events; and document, knowledge and helpdesk demonstrations with clearly labelled mock/local adapters.

Slices:
A. Platform governance.
B. Knowledge assistant.
C. Document intelligence.
D. IT helpdesk.
E. Workflow and approvals.

Operational analytics covers platform execution and usage events. Finance/procurement may appear as workflow examples and contract tests; live ERP/accounting writes are not an MVP-1 promise.

## 5. MVP-1 phase status
The spec defines Phase 0 and Phases 1–12. See `NIOP_IMPLEMENTATION_STATUS_MATRIX.md` for full phase objectives and evidence.

| Phase | Name | Current classification |
|---|---|---|
| 0 | Repository audit and engineering plan | **Unknown / not verified** — no audit report; ZIP says AGY must establish baseline. |
| 1 | Foundation contracts and architecture enforcement | **Prototype / demo** — package scaffolds/tests present; no accepted architecture gate. |
| 2 | Storage and tenant-scoped repository adapters | **Prototype / demo** — basic in-memory ports; ephemeral. |
| 3 | Identity, tenant resolution and authorization | **Prototype / demo** — demo identity and basic primitive; production resolver absent. |
| 4 | Module and agent registries | **Prototype / demo** — basic in-memory contracts/manifests. |
| 5 | Request gateway and orchestrator | **Prototype / demo** — basic request API and narrow demo path. |
| 6 | Tool broker and approvals | **Specified / approved, not implemented** — status file says incomplete. |
| 7 | Workflow engine contracts and reference workflows | **Prototype / demo** — SDK and design manifests; durable workflow unproven. |
| 8 | AI runtime and bounded agents | **Prototype / demo** — FastAPI starter/manifests; production runtime unverified. |
| 9 | NIOP modules and mock integrations | **Prototype / demo** — three manifests; full modules/live connectors unproven. |
| 10 | Branding, notifications, audit and analytics | **Prototype / demo** — basic demo branding/partial contracts. |
| 11 | Dashboard and employee experience | **Specified / approved, not implemented** — dashboard absent in starter status. |
| 12 | Release hardening and production-readiness assessment | **Blocked** — production gates unmet. |

No MVP-1 phase is marked formally accepted in this handover.

## 6. Module catalogue
Archive manifests:
- `knowledge-assistant` v0.1.0, “Knowledge Assistant”; capabilities `knowledge.query`, `knowledge.source.manage`; permissions `knowledge.read`, `knowledge.source.manage`; agent `knowledge-agent`; manifest status `approved`. Implementation status still says demo response only, no grounded retrieval.
- `document-intelligence` v0.1.0; capabilities/permissions `documents.upload`, `documents.extract`, `documents.review`; agent `document-agent`; workflow `invoice-processing`; manifest `draft`. Implementation status says manifest/example only.
- `it-helpdesk` v0.1.0; capabilities/permissions `helpdesk.ticket.create`, `helpdesk.ticket.read`, `helpdesk.ticket.assign`; references `it-support-agent` and `it-ticket-resolution`; manifest `draft`. Connector mock/interface only.

`it-support-agent` is referenced but absent from the archive. Workflow Automation is a product slice, not a separate module manifest in the ZIP. Finance/procurement are workflow examples, not confirmed standalone modules. Cost/Expense Intelligence, Procurement/Vendor Intelligence and Operational Analytics are only potential future areas in initialization context; not approved implementations.

## 7. Agent catalogue
Present manifests:
- `intent-classifier` v0.1.0; classification only, no tools; schemas `intent.input.v1`/`intent.output.v1`; max 3,000 ms; `draft`.
- `knowledge-agent` v0.1.0; tool `knowledge.search`; permission `knowledge.read`; schemas `knowledge.input.v1`/`knowledge.output.v1`; max 15,000 ms; `draft`.
- `document-agent` v0.1.0; tool `document.extract`; permission `documents.extract`; schemas `document.input.v1`/`document.output.v1`; max 30,000 ms; `draft`.
- `it-support-agent`: **Unknown / not verified**; referenced by module manifest but no agent file.

No model provider/model name, prompt version, model profile, evaluation results or production agent runtime deployment is established by these manifests.

## 8. Workflow catalogue
All three JSON definitions are `design`, not production workflows:
- `invoice-processing` v0.1.0: receive, validate file, extract fields, confidence validation, PO match, request/wait approval, revalidate authorization, broker export, notify, complete. High-impact actions require approval.
- `it-ticket-resolution` v0.1.0: receive, classify, knowledge search, suggest resolution, authorized ticket create/update, assign, notify, complete.
- `purchase-approval` v0.1.0: receive, validate, collect/compare quotes, manager approval, finance approval, generate purchase request, notify, complete. High-impact actions require approval.

## 9. Request gateway and API
Specified pipeline: channel adapter verifies credential/signature and replay; normalize request; resolve verified identity and trusted tenant; authenticate, authorize and evaluate policy; intent classification without action tools; capability/entitlement/module/dependency preflight; denied path returns branded denial/access request/audit and stops; enabled path selects workflow/read-only handler; workflow orchestrates deterministic rules, bounded agents and approval; tool broker rechecks tenant, permission, entitlement, policy, approval, schema, idempotency and rate limit; authorized adapter executes; result/notification/audit/usage events follow.

API notes:
- Base `/v1`; `GET /health`; `POST /v1/requests`.
- `POST /v1/approvals/{approvalId}/decision` specified.
- Request fields: `channel`, `text`, `attachmentRefs`, `locale`, `replyRef`, optional `clientRequestId`.
- Body must not establish trusted `tenantId`, `actorId`, roles, permissions, entitlements, approval or authorization.
- Standard error envelope: `error.code`, `error.message`, `error.correlationId`, `error.details`.
- Cursor pagination default 25/max 100; optimistic concurrency with expected version/ETag; stale write `409 version_conflict`.

Synchronous versus asynchronous runtime boundaries are not verified. Workflow pause/resume and workers are specified but durable execution is not established.

## 10. Multi-tenancy
Specified: Organization lifecycle `provisioning|active|suspended|closed`; User lifecycle `invited|active|suspended|deactivated`; tenant membership and role assignment; server-derived trusted tenant context; independent membership, permission, entitlement and policy checks; tenant scope on tenant-owned records; tenant-bound integration `secretRef`; tenant-scoped audit/usage/branding; fail-closed dependencies; cross-tenant repository negative tests.

Database isolation model (shared schema/schema per tenant/database per tenant/hybrid) is **undecided** in inspected sources. Queue/cache/object-storage/search/vector isolation remains a requirement to specify. Current starter uses process-local memory; tenant context is demo wiring and production resolver absent.

## 11. Monorepo and stack
ZIP root `niop-mvp1/`:
- `apps/api` TypeScript reference API/orchestrator.
- `apps/ai-service` Python FastAPI starter.
- `packages/*` reusable packages.
- `modules/*`, `agents/*`, `workflows/*` manifests/definitions.
- `integrations/` adapter README.
- `docs/` specs and engineering docs.

Packages: `@niop/core-contracts`, `@niop/authorization`, `@niop/module-sdk`, `@niop/agent-sdk`, `@niop/workflow-sdk`, `@niop/integration-sdk`, `@niop/storage-ports`, `@niop/platform-orchestrator`.

Versions: pnpm `9.15.0`; Node.js 20+; TypeScript `^5.7.3`; tsx `^4.19.2`; Vitest `^2.1.8`; Python 3.11+; FastAPI `0.115.6`; Uvicorn `0.34.0`; Pydantic `2.10.4`. No frontend/dashboard app is in this starter. No current repository build/test was run.

## 12. Integrations
The archive has `integrations/README.md`; module `requiredIntegrations` arrays are empty. Web/Teams/Slack/Outlook/webhook/API are channel examples, not verified live integrations. Implementation status says IT helpdesk live connector is mock/interface only and Teams/Slack/Google are not live. No provider OAuth scopes, live credentials, webhook configuration or provider test evidence was found. Mocks must expose mock-mode metadata.

## 13. Infrastructure/deployment
Local setup: Node 20+, pnpm 9+, optional Python 3.11+. Commands specified: `pnpm install`, `pnpm build`, `pnpm typecheck`, `pnpm test`, `pnpm --filter @niop/api dev`; optional FastAPI via uvicorn on port 8010. Actual production cloud, DB, queue, cache, object store, vector/search, secrets, DNS, proxy, TLS, CI/CD, monitoring, backup/restore and rollback are not established.

Production blockers: durable storage/queue; real auth/trusted tenant mapping; tenant isolation tests; secret management; backup/restore; webhook verification/replay protection; rate limits, monitoring, alerting and incident process; retention/deletion; security review.

## 14. Decisions
- ADR-008 accepted 2026-12-05: Option A, product-agnostic storage ports, in-memory dev adapter, durable adapter deferred; PostgreSQL optional; no silent fallback to memory.
- Modular monolith default; no premature microservices.
- Foundation cannot import NIOP code.
- Tenant/actor context must be server-derived.
- Workflows own process state; agents are bounded workers.
- All tool actions pass through broker; high-impact actions require human approval.
- Mock behavior must be visibly labelled.

## 15. Open questions
Canonical repository/branch? Did AGY run Phase 0 or later phases? Where are reports and owner acceptances? Is there a separate starter ZIP? What tenant DB isolation is approved? Which identity provider/MFA? Which durable DB/queue/object store? Where is `it-support-agent`? Which model providers and prompt/eval strategy? Which integrations are genuinely live? What UX apps exist? What production deployment/secret/observability/backup strategy is approved? What is the future MVP roadmap? Do not start a new phase until these are reconciled and owner approves baseline.
