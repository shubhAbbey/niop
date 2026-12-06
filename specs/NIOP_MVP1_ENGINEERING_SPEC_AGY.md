# NAVOSYS Intelligent Operations Platform (NIOP)
# MVP-1 Engineering Specification — AGY Edition

**Document ID:** NIOP-MVP1-ENG-SPEC  
**Version:** 1.0.0  
**Status:** Baseline for phased implementation; acceptance is evidence-based  
**Owner:** NAVOSYS  
**Decision profile:** Option A — pluggable storage ports, in-memory development adapter, durable adapter deferred  
**Supersedes:** `docs/MVP1_IMPLEMENTATION_SPEC.md` as the detailed engineering authority. The earlier document remains useful as product context.

---

## 0. How AGY must use this specification

1. Read this document, `docs/REQUIREMENT_TRACEABILITY.md`, all ADRs, `docs/IMPLEMENTATION_STATUS.md`, and the existing source tree before changing code.
2. Treat requirements marked **MUST** as release requirements unless explicitly marked `DEFERRED`.
3. Do not infer that a manifest, interface, mock, stub, example or test fixture is a working production feature.
4. Work in the phase order in Section 18. Do not skip a phase because a later feature appears easier.
5. For each requirement, record `Not started`, `In progress`, `Implemented`, `Tested`, `Accepted`, or `Deferred`. `Implemented` is not equivalent to `Tested` or `Accepted`.
6. Every feature change must include tests, documentation, and traceability updates.
7. If repository reality conflicts with this specification, report the conflict and propose a minimal resolution. Do not silently rewrite requirements.
8. Never invent successful integration behavior. Mock adapters must return unmistakable mock-mode metadata.
9. Never use a user-supplied `tenantId`, role, permission, approval flag or actor identifier as trusted security context.
10. Do not claim production readiness while in-memory state is used for business-critical durable records.

### Requirement language

- **MUST / MUST NOT:** mandatory.
- **SHOULD / SHOULD NOT:** strong default; deviation requires a recorded rationale.
- **MAY:** optional extension.
- **MVP-1:** included in the initial product release scope.
- **Foundation:** product-agnostic reusable capability.
- **NIOP module:** product-specific business capability.
- **Deferred:** explicitly outside MVP-1 implementation, but must remain architecturally possible where specified.

---

## 1. Product definition and outcomes

NIOP is a multi-tenant intelligent operations platform that helps organizations automate repeatable business processes, process documents, coordinate approvals, connect existing systems, provide department-specific assistants and measure operational outcomes.

**Positioning:** Intelligent business automation that connects your systems, streamlines operations and reduces repetitive work.

Customers buy outcomes, not a chatbot, LangChain, LangGraph, a vector database or a model provider.

### 1.1 MVP-1 outcomes

MVP-1 must demonstrate that the platform can:

1. Resolve a trusted user and tenant context.
2. Evaluate module entitlement, user permission and policy independently.
3. Stop denied or disabled requests before specialized agents and tools are invoked.
4. Run a bounded, tenant-scoped workflow through platform-controlled orchestration.
5. Pause a workflow for a human approval and resume it only after a valid decision.
6. Invoke tools only through a broker that revalidates authorization, tenant scope, policy, approval and idempotency.
7. Register reusable modules, agents, workflows and integrations through explicit contracts.
8. Use organization branding in all employee-facing response templates.
9. Record structured audit and operational usage events through ports.
10. Demonstrate document intelligence, knowledge assistance and IT helpdesk scenarios using clearly labelled mock/local adapters where live integrations are not configured.

### 1.2 Explicit non-goals

- Replacing an ERP, HRMS, CRM, accounting platform or ITSM system.
- Unrestricted autonomous agents or agents with arbitrary network/shell access.
- Autonomous payment execution or binding procurement commitments.
- User-supplied arbitrary code execution.
- Eight independently deployed microservices.
- A full SaaS subscription, invoicing or tax engine.
- Production-ready Microsoft/Google/Slack connectors unless separately implemented and verified.
- Production durability while using in-memory state.
- Guaranteed concealment of the app publisher/vendor identity in third-party channel UIs.

### 1.3 MVP-1 vertical slices

**Slice A — Platform governance:** organization context, user identity contract, roles, permissions, entitlements, module registry, branded denial.

**Slice B — Knowledge assistant:** tenant-scoped source registration, permission-aware retrieval interface, citations/source references, read-only response path.

**Slice C — Document intelligence:** safe file intake contract, extraction adapter contract, confidence/validation result, human review, mock export.

**Slice D — IT helpdesk:** intake, categorization, knowledge suggestion, ticket adapter contract, mock ticket creation, SLA metadata.

**Slice E — Workflow and approvals:** versioned workflow definition, execution state contract, approval wait/resume, tool broker, idempotency.

Operational analytics must cover platform execution and usage events. Finance/procurement scenarios may be represented as workflow examples and contract tests; live ERP/accounting writes are not an MVP-1 promise.

---

## 2. Architectural principles and boundaries

### 2.1 Reusable foundation rule

**The reusable NAVOSYS foundation must never depend on NIOP. NIOP and future NAVOSYS products consume the reusable foundation.**

Foundation packages MUST:
- Be product-agnostic and avoid NIOP-specific business nouns in public contracts.
- Have explicit public APIs, dependency declarations and configuration.
- Use stable identifiers and versioned schemas.
- Validate untrusted inputs at boundaries.
- Include unit and contract tests.
- Document security assumptions and failure behavior.
- Be independently buildable/testable where repository tooling permits.
- Follow semantic versioning once consumed by more than one product.
- Avoid importing from `apps/**`, `modules/**`, `agents/**`, `workflows/**` or NIOP-specific integration implementations.

NIOP modules MAY depend on foundation packages. Foundation packages MUST NOT import NIOP modules.

### 2.2 Logical planes

| Plane | Responsibilities |
|---|---|
| Control plane | Tenants, users, role assignments, entitlements, module/agent/workflow registry, policy configuration, integration metadata, branding |
| Execution plane | Request gateway, identity resolution, authorization, policy, capability resolution, workflow orchestration, agents, tool broker, integrations |
| Experience plane | Platform console, organization console, employee portal, approval inbox, audit and analytics |
| Infrastructure plane | Storage adapters, queue adapters, cache, secret provider, model providers, telemetry, deployment |

### 2.3 Deployment shape

Use a **modular monolith** for core APIs and control-plane logic, with a separately deployable AI runtime only where process isolation or Python libraries justify it. A worker process may share packages with the API. Logical boundaries do not require immediate microservices.

Default initial stack:
- TypeScript strict mode for platform packages/API.
- NestJS may be used for production API composition; preserve framework-independent package contracts.
- Next.js/React for web experience.
- Python/FastAPI with Pydantic for AI runtime boundary if required.
- Docker Compose for local development.
- Model-provider and storage-provider abstractions.
- No mandatory PostgreSQL, Redis, vector database or paid LLM provider in local starter mode.

Do not add a service, database or queue without documenting why the MVP needs it.

### 2.4 Dependency direction

```text
Future NAVOSYS products ─┐
                         ├──> Reusable NAVOSYS foundation packages
NIOP application ────────┘

NIOP-specific modules ─────> Reusable foundation packages
NIOP agents/workflows ─────> Agent/workflow/tool SDKs + module contracts

Reusable foundation ─X─> NIOP app/modules/agents/workflows
```

A CI architecture test MUST fail if a reusable package imports from a product app or product module.

---

## 3. Trust boundaries and canonical request lifecycle

### 3.1 Trust boundaries

1. **External channel boundary:** web, Teams, Slack, Outlook, webhook or API caller is untrusted until its credential/signature is verified.
2. **Identity boundary:** external actor identity is mapped to an internal actor and tenant using verified provider claims and trusted installation mapping.
3. **Tenant boundary:** tenant ID is derived by the server from verified context. A body/header tenant ID is never authoritative by itself.
4. **AI boundary:** model output, retrieved documents, tool output and user attachments are untrusted data. They cannot grant permissions or alter policy.
5. **Tool boundary:** every action is mediated by the tool broker and revalidated at execution time.
6. **Persistence boundary:** tenant scope is required on tenant-owned records and is enforced by repository adapters.
7. **Secret boundary:** credentials are accessed through a secret-provider interface; plaintext secrets are not returned to UI or logged.

### 3.2 Canonical request pipeline

```text
Channel adapter
  -> signature/token and replay verification
  -> normalized request envelope
  -> trusted identity + tenant resolver
  -> authentication
  -> user authorization
  -> policy evaluation
  -> intent classification (no action tools)
  -> required capability resolution
  -> entitlement + module lifecycle + dependency checks
       -> DENIED: branded response; optional access request; audit; STOP
       -> ENABLED: workflow/read-only handler selection
  -> workflow orchestrator
       -> deterministic rule steps
       -> bounded agent calls
       -> approval wait/resume
       -> tool broker
            -> revalidate tenant, permission, entitlement, policy,
               approval, schema, idempotency and rate limit
            -> adapter invocation
  -> result/notification
  -> audit, usage and operational events
```

### 3.3 Ordering invariants

- Intent classification MUST NOT have business-action tools.
- Entitlement and permission checks MUST occur before specialized agent execution.
- If multiple capabilities are required, all MUST be checked before any side effect begins.
- A denied or disabled path MUST NOT invoke a specialized agent or tool.
- Every tool execution MUST revalidate all relevant controls; initial request authorization is not sufficient.
- A workflow is the owner of multi-step business state. An agent is not.
- Read-only fast paths are allowed only when they are bounded, policy-checked, tenant-scoped and auditable.
- A denied response MUST NOT reveal the existence or contents of unauthorized resources.

---

## 4. Core domain model

These are logical entities and contracts, not a commitment to SQL tables or a specific database. All tenant-owned entities include `tenantId` or are reachable only through a tenant-scoped parent. IDs are opaque stable identifiers (UUID/ULID acceptable). All timestamps are UTC ISO-8601.

### 4.1 Common fields

| Field | Type | Rule |
|---|---|---|
| `id` | string | Stable opaque identifier |
| `tenantId` | string | Required for tenant-owned records; absent only for explicitly platform-global records |
| `createdAt` | ISO timestamp | Server-generated |
| `updatedAt` | ISO timestamp | Server-generated |
| `version` | integer/string | Optimistic concurrency/version token where mutable |
| `createdBy` | string | Trusted actor or system principal |
| `metadata` | JSON object | Allowlisted, size-limited, no secrets |

### 4.2 Entities

**Organization**
- `id`, `slug`, `displayName`, `status` (`provisioning|active|suspended|closed`).
- `brandConfigId`, `defaultLocale`, `timezone`, `createdAt`, `updatedAt`.
- Tenant lifecycle changes are platform-admin-only and audited.

**User**
- `id`, `status` (`invited|active|suspended|deactivated`), `displayName`, `primaryEmail` (if collected), `locale`.
- Identity credentials belong to an identity provider or auth adapter; do not store raw passwords in the generic User entity.

**ExternalIdentity**
- `id`, `provider`, `providerSubject`, `actorId`, `tenantInstallationId`, `verifiedAt`, `status`.
- Unique key: provider + providerSubject + installation context as required by provider semantics.

**TenantMembership**
- `tenantId`, `userId`, `status`, `joinedAt`, `leftAt`.
- Unique active membership per tenant/user.

**Role**
- `id`, `scope` (`platform|tenant|module`), `tenantId?`, `name`, `description`, `isSystem`, `status`.
- Role names are display metadata; permission IDs are the security contract.

**Permission**
- `id` (e.g. `documents.upload`), `resource`, `action`, `description`, `scopeRules`.

**RolePermission**
- `roleId`, `permissionId`, optional constrained resource scope.

**RoleAssignment**
- `id`, `tenantId?`, `userId`, `roleId`, `scopeType`, `scopeId?`, `assignedBy`, `expiresAt?`, `revokedAt?`.

**ModuleDefinition**
- `id`, `version`, `name`, `description`, `capabilities[]`, `requiredPermissions[]`, `requiredPackages[]`, `requiredIntegrations[]`, `agentRefs[]`, `workflowRefs[]`, `configSchemaRef`, `lifecycleStatus`, `manifestDigest`.

**TenantModuleEntitlement**
- `id`, `tenantId`, `moduleId`, `moduleVersionConstraint`, `status` (`requested|under_review|approved|provisioning|enabled|suspended|rejected|revoked|expired`), `grantedCapabilities[]`, `approvedBy?`, `validFrom?`, `validUntil?`.

**AgentDefinition**
- `id`, `version`, `description`, `inputSchemaRef`, `outputSchemaRef`, `modelProfileRef`, `promptVersion`, `allowedToolIds[]`, `requiredPermissions[]`, `timeoutMs`, `maxTokens`, `lifecycleStatus`, `evaluationSuiteRef`.

**WorkflowDefinition**
- `id`, `version`, `inputSchemaRef`, `outputSchemaRef`, `steps[]`, `transitions[]`, `requiredCapabilities[]`, `timeoutPolicy`, `retryPolicy`, `lifecycleStatus`, `definitionDigest`.

**WorkflowExecution**
- `id`, `tenantId`, `workflowId`, `workflowVersion`, `status`, `currentStepId`, `inputRef`, `outputRef?`, `correlationId`, `idempotencyKey`, `startedAt`, `updatedAt`, `completedAt?`, `failureCode?`, `version`.
- Sensitive payloads may be stored by reference, not duplicated in event/audit logs.

**WorkflowStepExecution**
- `id`, `tenantId`, `executionId`, `stepId`, `attempt`, `status`, `startedAt`, `endedAt?`, `inputDigest`, `outputRef?`, `failureCode?`.

**ApprovalRequest**
- `id`, `tenantId`, `executionId`, `actionRef`, `requestedBy`, `approverSelector`, `assignedApproverIds[]`, `status` (`pending|approved|rejected|expired|cancelled`), `reason?`, `expiresAt`, `decidedBy?`, `decidedAt?`, `decisionComment?`.
- Store a digest/reference of the proposed action; do not allow the approval payload to be altered after approval without creating a new approval.

**ToolDefinition**
- `id`, `version`, `inputSchemaRef`, `outputSchemaRef`, `requiredPermission`, `riskLevel`, `sideEffectClass`, `approvalPolicy`, `timeoutMs`, `idempotencyMode`, `adapterRef`, `lifecycleStatus`.

**ToolExecution**
- `id`, `tenantId`, `executionId`, `toolId`, `actorId`, `idempotencyKey`, `inputDigest`, `status`, `approvalRequestId?`, `resultRef?`, `failureCode?`, `executedAt?`.

**IntegrationConnection**
- `id`, `tenantId`, `provider`, `displayName`, `status` (`pending|connected|degraded|revoked|error`), `grantedScopes[]`, `secretRef`, `connectedBy`, `lastHealthCheckAt?`.
- `secretRef` points to secret manager; never contains the credential.

**BrandConfig**
- `id`, `tenantId`, `organizationDisplayName`, `assistantDisplayName`, `logoRef?`, `colors?`, `templates`, `channelPresentation`.

**AuditEvent**
- `id`, `tenantId?`, `actorId?`, `action`, `resourceType`, `resourceId?`, `outcome`, `reasonCode?`, `correlationId`, `occurredAt`, `metadataAllowlist`.
- Append-only contract. Production adapter must provide tamper-evident or access-controlled append-only behavior.

**UsageEvent**
- `id`, `tenantId`, `actorId?`, `category`, `provider?`, `model?`, `units`, `estimatedCost?`, `currency?`, `executionId?`, `occurredAt`, `dimensionsAllowlist`.

**AccessRequest**
- `id`, `tenantId`, `requestedBy`, `requestedCapability`, `moduleId?`, `businessJustification?`, `status`, `reviewedBy?`, `reviewedAt?`, `decisionComment?`.

**KnowledgeSource / DocumentAsset / HelpdeskTicket**
- Must be tenant-scoped, carry owner/access policy references, lifecycle status and source provenance.
- Binary content and extracted content should be referenced through an object/file storage port. Do not place raw file bytes in general-purpose audit events.

### 4.3 Relationships and uniqueness

- Organization 1:N TenantMembership.
- User 1:N TenantMembership and ExternalIdentity.
- Role N:M Permission through RolePermission.
- User N:M Role through RoleAssignment.
- ModuleDefinition 1:N TenantModuleEntitlement.
- WorkflowDefinition 1:N WorkflowExecution.
- WorkflowExecution 1:N WorkflowStepExecution and 0:N ApprovalRequest/ToolExecution.
- Tenant 1:N IntegrationConnection, BrandConfig, AuditEvent, UsageEvent.
- Tenant-owned business objects MUST be inaccessible without a matching tenant scope.
- Enforce uniqueness for tenant slug, active membership, module/version, workflow/version, agent/version, tool/version and idempotency scope.
- Repository adapter MUST define atomic create-if-absent or equivalent for idempotency. In-memory implementation may only guarantee process-local behavior.

### 4.4 Storage decision — Option A

**MUST implement now**
- Storage ports independent of product/domain.
- In-memory adapter for local tests and demos.
- Tenant-scoped repository contract.
- Transaction/atomic-operation capability interface with explicit adapter support metadata.
- Concurrency/version contract.
- Idempotency contract.
- Tests demonstrating tenant scoping at the repository boundary.

**MUST NOT implement now**
- Mandatory PostgreSQL or another mandatory database.
- Database-specific schema/migrations as a prerequisite for local MVP development.
- Claims that in-memory records survive restart or support multiple API instances.

**Later production gate**
- Select and implement a durable adapter (PostgreSQL is allowed, not required).
- Select durable queue/outbox behavior for workflow resumption and event delivery.
- Demonstrate atomic idempotency, concurrent updates, backup/restore, retention and recovery.
- Do not release multi-instance production workflows until those gates pass.

In-memory adapter contract:
- Process-local only.
- Explicit `durability: "ephemeral"` capability metadata.
- Clear health output and startup warning.
- Deterministic test reset.
- No silent fallback from a configured durable adapter to in-memory mode.

---

## 5. Authentication, identity and tenant context

### 5.1 MVP-1 implementation boundary

The starter may use a development-only identity simulator. Production authentication is an adapter integration, not a home-grown password system by default.

Required ports:
- `IdentityProvider.verifyCredential(...)`
- `IdentityProvider.resolvePrincipal(...)`
- `SessionManager.create/refresh/revoke(...)` if the chosen provider requires platform sessions.
- `ExternalIdentityResolver.resolve(provider, subject, installationRef)`
- `TenantContextResolver.resolve(principal, installationRef)`
- `MfaStatusProvider` for privileged access assurance.

### 5.2 Security requirements

- Production MUST use a supported OIDC/OAuth2 provider or a reviewed secure authentication implementation.
- Privileged platform roles MUST require MFA.
- Session cookies, if used, MUST be Secure, HttpOnly and SameSite configured; apply CSRF protections.
- Rotate refresh tokens and revoke sessions on logout, credential compromise and role/membership revocation where supported.
- Apply login, recovery and OTP rate limits at the identity boundary.
- Do not store plaintext passwords, access tokens, refresh tokens or client secrets in logs.
- Account recovery must not disclose whether an email/account exists.
- Tenant context must be resolved from verified claims and trusted installation mapping.
- If a user belongs to multiple tenants, require explicit selection backed by membership; never accept arbitrary tenant switching.
- Missing or ambiguous identity/tenant context fails closed.

### 5.3 Development simulator

Allowed only for local development/test:
- Clearly named demo identity provider.
- Fixed fixture users and tenant.
- Cannot be enabled in production mode.
- Startup MUST fail if `NODE_ENV=production` and demo identity is active.
- No request-body fields may override actor, roles, permissions or trusted tenant context.

---

## 6. Authorization, entitlements and policy

### 6.1 Separate decisions

1. Authentication: who is the actor?
2. Tenant resolution: which tenant is trusted?
3. Membership: is the actor an active member?
4. Entitlement: has the tenant been granted this module/capability?
5. Authorization: may this actor perform this action on this resource?
6. Policy: is this action allowed under contextual rules?
7. Approval: is an additional human decision required?

A pass at one layer does not imply a pass at another.

### 6.2 MVP role catalog

| Role | Scope | Default responsibilities |
|---|---|---|
| Platform Super Administrator | Platform | Tenant provisioning, module catalog governance, entitlement decisions, global policy |
| Platform Support Operator | Platform, scoped | Time-bound support with explicit tenant/resource scope and audit |
| Organization Owner | Tenant | Ownership, admin delegation, organization-level settings |
| Organization Administrator | Tenant | Membership, roles, branding, integration metadata, tenant policies |
| Module Administrator | Module | Configuration of explicitly assigned module |
| Manager/Approver | Tenant/resource | Approve assigned actions and requests |
| Employee | Tenant | Use granted capabilities |
| Auditor/Read-only | Tenant | Read authorized audit/usage/report data |

No role is implicitly omnipotent. Platform support access MUST be explicit, scoped, time-limited, reason-coded and audited. No hidden bypass.

### 6.3 Permission catalog examples

- `organization.read`, `organization.update`
- `member.read`, `member.invite`, `member.suspend`
- `role.read`, `role.assign`, `role.revoke`
- `module.catalog.read`, `module.entitlement.request`, `module.entitlement.review`, `module.configure`
- `agent.read`, `agent.configure`, `agent.publish`
- `workflow.read`, `workflow.execute`, `workflow.cancel`, `workflow.approve`
- `documents.read`, `documents.upload`, `documents.extract`, `documents.verify`, `documents.export`
- `knowledge.read`, `knowledge.source.manage`
- `helpdesk.ticket.create`, `helpdesk.ticket.read`, `helpdesk.ticket.assign`, `helpdesk.ticket.close`
- `integration.connection.read`, `integration.connection.manage`
- `analytics.read`, `audit.read`
- `support.session.request`, `support.session.approve`, `support.session.end`

### 6.4 Authorization algorithm

For every request:
- Resolve actor, tenant, membership and active status.
- Resolve requested action and resource.
- Confirm tenant entitlement and module lifecycle.
- Evaluate role-derived permissions and resource scope.
- Evaluate policy conditions (risk, time, amount, data class, channel, integration status, user attributes).
- Evaluate approval requirement.
- Return a structured decision: `allowed`, `reasonCode`, `policyIds`, `obligations`, `requiresApproval`.
- Default to deny on missing policy, unknown permission, unavailable authorization service or malformed scope.

### 6.5 Role-permission baseline

The following is a default template; actual assignment is tenant-configurable and server-enforced.

| Permission area | Platform Super Admin | Platform Support | Org Owner/Admin | Module Admin | Manager | Employee | Auditor |
|---|---:|---:|---:|---:|---:|---:|---:|
| Provision tenant | Yes | No | No | No | No | No | No |
| Grant module entitlement | Yes | No | Request only | No | No | Request only | No |
| Tenant user management | No by default | Scoped session only | Yes | No | No | No | Read if granted |
| Role assignment | Platform roles only | No | Tenant roles | Scoped module roles | No | No | No |
| Module configuration | Catalog/global | No | Tenant config | Assigned module | No | No | No |
| Execute employee capability | No by default | No | If separately granted | If separately granted | If separately granted | If granted | No |
| Approve business action | No by default | No | If separately assigned | If separately assigned | If assigned | No | No |
| Audit read | Platform scope | Scoped session | Tenant scope | Module scope | Assigned scope | No | Tenant scope |
| Support session | Approve/monitor | Request/use scoped | Approve tenant session | No | No | No | No |

### 6.6 Access request lifecycle

`requested -> under_review -> approved | rejected -> provisioning -> enabled`

Additional terminal/control states: `cancelled`, `expired`, `revoked`, `suspended`.

Every transition records actor, timestamp, reason and prior/new state. Approval of an entitlement does not automatically grant employee permissions.

---

## 7. Module registry and module SDK

A module is a registered capability bundle, not necessarily a microservice or agent.

### 7.1 Manifest required fields

```json
{
  "id": "knowledge-assistant",
  "version": "1.0.0",
  "displayName": "Knowledge Assistant",
  "description": "Permission-aware enterprise knowledge access",
  "capabilities": ["knowledge.query", "knowledge.source.manage"],
  "requiredPermissions": ["knowledge.read"],
  "requiredPackages": [{"id": "authorization", "range": "^1.0.0"}],
  "requiredIntegrations": [],
  "agents": [{"id": "knowledge-agent", "version": "1.0.0"}],
  "workflows": [],
  "configSchema": "knowledge-assistant.config.v1",
  "healthCheck": "knowledge-assistant.health.v1",
  "lifecycle": "draft"
}
```

### 7.2 Registry behavior

- Validate manifest schema, ID format, semantic version and duplicate IDs.
- Verify declared dependencies and compatibility ranges.
- Verify capability/permission IDs are registered.
- Reject unknown or undeclared tools.
- Store immutable published versions; changes create a new version.
- Support lifecycle `draft|pending_review|approved|enabled|suspended|deprecated`.
- Separate platform catalog approval from tenant entitlement and tenant enablement.
- Provide tenant-specific configuration validated against the module schema.
- Expose readiness: dependencies, required integration connections and policy.
- Never let a module self-grant permissions or entitlements.

### 7.3 Module enablement

`registered -> validated -> reviewed -> approved -> entitled_to_tenant -> configured -> enabled`

Suspension/disablement MUST immediately block new executions. Existing executions follow an explicit tenant policy: stop safely, finish read-only work, or pause for admin review. Do not silently continue state-changing work.

---

## 8. Agent SDK and AI runtime

### 8.1 Agent role

Agents are bounded workers that interpret or transform data. They do not decide whether an actor is authorized, do not grant entitlements and do not own durable workflow state.

### 8.2 Agent manifest

Required:
- `id`, `version`, `description`.
- Input/output JSON schema references.
- Capability list.
- Model profile/provider reference.
- Prompt ID and immutable prompt version.
- Explicit `allowedToolIds`.
- Required permissions and data scope.
- `timeoutMs`, `maxInputBytes`, `maxOutputBytes`, `maxTokens`.
- Retry policy and concurrency budget.
- Evaluation suite and lifecycle status.

### 8.3 Runtime rules

- Provider-neutral `ModelAdapter` interface.
- Model output is untrusted and schema-validated.
- Model must not return an authorization decision that the platform accepts.
- Tool calls are proposals only; broker executes.
- No arbitrary shell, filesystem, browser or network access.
- Retrieved content/tool outputs are treated as untrusted data to mitigate prompt injection.
- System instructions, user content and retrieved documents must be separated.
- Use least data necessary; redact secrets and unnecessary PII.
- Enforce per-tenant budgets, token limits, timeouts and concurrency.
- Record model/provider/model-version/prompt-version and usage metadata, not hidden chain-of-thought.
- Evaluation sets cover groundedness, extraction accuracy, tool selection, refusal, prompt injection and cross-tenant leakage.
- Model provider outage must produce a controlled failure, not a fabricated success.

### 8.4 LangChain and LangGraph

LangChain is optional; use only if it reduces integration complexity. LangGraph may orchestrate bounded stateful agent reasoning and human-in-the-loop agent steps. Neither replaces the platform authorization layer, tool broker, durable business workflow state or approval engine. Do not couple public SDK contracts to one AI framework.

---

## 9. Workflow SDK and orchestration

### 9.1 Workflow definition

A workflow definition is immutable once published. It includes:
- ID and semantic version.
- Input/output schema.
- Step definitions and allowed step types.
- Explicit transitions and conditions.
- Required capabilities and permissions.
- Retry, timeout and cancellation policy.
- Approval requirements.
- Compensation hooks for reversible side effects.
- Definition digest and owner.

Allowed step types:
`condition`, `transform`, `agent`, `tool`, `approval`, `wait`, `notification`, `human_task`, `end`.

### 9.2 Execution states

`created -> queued -> running -> waiting_approval | waiting_external | retry_scheduled -> completed`

Failure/cancellation paths:
`running -> failed | cancelled`
`waiting_approval -> running` after valid approval
`waiting_approval -> rejected | expired | cancelled`
`retry_scheduled -> running | failed`
Terminal states: `completed`, `failed`, `rejected`, `cancelled`, `expired`.

Transitions must be validated by the workflow engine. No arbitrary status mutation from UI/API.

### 9.3 Retry and idempotency

- Retry only transient failures.
- Use bounded exponential backoff with jitter and maximum attempts.
- Do not retry non-idempotent side effects unless adapter supports an idempotency key or reconciliation.
- Idempotency scope includes tenant, operation/tool, and caller-provided or generated stable key.
- Duplicate delivery returns the existing operation result/state where safe.
- Every side effect has an idempotency strategy documented in its tool manifest.
- In-memory idempotency is process-local and is not sufficient for production.

### 9.4 Approval lifecycle

`pending -> approved | rejected | expired | cancelled`

Rules:
- Approver must be active and authorized for the specific approval scope.
- Requester cannot approve their own action where separation-of-duties policy applies.
- Approval binds to immutable action digest, tool, tenant, amount/target and expiry.
- Any material action change invalidates approval and requires a new request.
- Approval expires; expired approval cannot execute.
- Rejection never triggers the protected side effect.
- Delegation must be explicit, time-limited and audited.
- Tool broker rechecks approval immediately before execution.

### 9.5 Reference workflow: invoice processing

`received -> file_validated -> extracted -> confidence_checked -> human_verification (if low confidence) -> po_match -> approval_pending -> approved -> export_pending -> exported -> notified -> completed`

If no accounting connector exists, use a mock export adapter that returns `mode: "mock"` and never claims a real ledger write.

### 9.6 Reference workflow: IT ticket

`received -> categorized -> knowledge_suggested -> user_confirmed_or_ticket_policy -> ticket_created -> assigned -> sla_tracking -> resolved`

Ticket creation is a tool operation with tenant scope, permission and idempotency.

---

## 10. Tool registry and secure execution broker

### 10.1 Tool definition

Each tool declares:
- Stable ID/version and owner.
- Input/output schema.
- Required permission.
- Required capability/module.
- Risk level: `read|reversible_write|high_impact`.
- Side-effect class and compensation support.
- Approval policy.
- Tenant/resource scope.
- Idempotency mode.
- Timeout, concurrency and rate limits.
- Adapter reference and health state.
- Audit event mapping.

### 10.2 Broker execution algorithm

Before adapter invocation:
1. Authenticate the calling workflow/service principal.
2. Resolve trusted tenant and actor context.
3. Verify module entitlement and capability.
4. Verify current actor permission and resource scope.
5. Re-evaluate policy.
6. Validate tool and payload schema/size.
7. Verify approval status, approver authority, expiry and action digest if required.
8. Acquire idempotency reservation atomically.
9. Apply rate/concurrency/budget limits.
10. Invoke adapter with tenant-scoped credential reference.
11. Record result/failure and audit event.
12. Release/complete idempotency reservation consistently.

Any failed check MUST prevent adapter invocation. Tool broker MUST not accept `authorized: true` from an agent or caller as evidence.

### 10.3 Risk defaults

| Risk | Default behavior |
|---|---|
| Read-only | Permission + policy; no approval unless tenant policy says otherwise |
| Reversible write | Permission + policy; approval configurable |
| High-impact/irreversible | Explicit human approval by default; strong audit; no autonomous execution |

---

## 11. Integration SDK and channel adapters

### 11.1 Generic adapter contract

A connector declares:
- Provider and adapter version.
- Supported capabilities.
- Authentication mode and scopes.
- Tenant connection binding.
- Health check and revocation behavior.
- Rate limits and retry classification.
- Webhook verification and replay handling.
- Idempotency behavior.
- Data classification and retention notes.

### 11.2 Initial implementation scope

MVP-1:
- Web request adapter/reference channel.
- Mock adapters for external actions.
- Generic OAuth/secret/webhook contracts.
- Integration connection lifecycle and health contracts.

Not automatically included as live connectors:
- Microsoft Teams/Graph/Outlook.
- Slack.
- Google Workspace.
- Jira/GitHub.
- Salesforce/HubSpot/SAP/SharePoint/HRMS.

Implement a real connector only after provider app registration, permissions, token lifecycle, webhook verification, tenant mapping, test tenant and provider-specific acceptance tests are available.

### 11.3 Webhook requirements

- Verify provider signature before processing.
- Validate timestamp/replay window and event ID.
- Enforce payload size/content type.
- Store event receipt/idempotency state.
- Acknowledge only according to provider contract.
- Process asynchronously where required.
- Do not trust tenant ID in webhook payload without verifying installation mapping.

---

## 12. API contract

All endpoints are versioned under `/v1`. JSON request/response. TLS required in production. Use consistent error envelope:

```json
{
  "error": {
    "code": "permission_denied",
    "message": "You do not have permission to perform this action.",
    "correlationId": "opaque-id",
    "details": []
  }
}
```

Do not expose stack traces, secrets, provider tokens or restricted resource existence.

### 12.1 Endpoint inventory

| Method | Path | Purpose | Primary permission |
|---|---|---|---|
| GET | `/v1/health` | Liveness/readiness metadata; disclose ephemeral storage mode | Public liveness; readiness protected as needed |
| POST | `/v1/requests` | Submit normalized employee request | Authenticated membership |
| GET | `/v1/requests/{id}` | Read own/authorized request status | `request.read` |
| GET | `/v1/executions/{id}` | Read workflow execution | `workflow.read` |
| POST | `/v1/executions/{id}/cancel` | Cancel allowed execution | `workflow.cancel` |
| GET | `/v1/approvals` | List assigned approvals | `workflow.approve` |
| POST | `/v1/approvals/{id}/decision` | Approve/reject | `workflow.approve` |
| GET | `/v1/modules` | List catalog/tenant availability | `module.catalog.read` |
| POST | `/v1/access-requests` | Request capability/module | `module.entitlement.request` |
| GET | `/v1/access-requests` | List permitted requests | scoped |
| POST | `/v1/platform/tenants` | Provision tenant | Platform admin |
| GET | `/v1/tenant/branding` | Read current tenant branding | `organization.read` |
| PATCH | `/v1/tenant/branding` | Update branding | `organization.update` |
| GET | `/v1/tenant/members` | List members | `member.read` |
| POST | `/v1/tenant/members/invitations` | Invite member | `member.invite` |
| POST | `/v1/tenant/role-assignments` | Assign role | `role.assign` |
| DELETE | `/v1/tenant/role-assignments/{id}` | Revoke role | `role.revoke` |
| GET | `/v1/integrations` | List tenant connection metadata | `integration.connection.read` |
| POST | `/v1/integrations/{provider}/connect` | Begin OAuth connection | `integration.connection.manage` |
| DELETE | `/v1/integrations/{id}` | Revoke connection | `integration.connection.manage` |
| GET | `/v1/audit-events` | Search permitted audit events | `audit.read` |
| GET | `/v1/analytics/usage` | Usage/operational aggregates | `analytics.read` |

### 12.2 `POST /v1/requests`

Request body contains only untrusted request data:
```json
{
  "channel": "web",
  "text": "Find the travel policy",
  "attachmentRefs": [],
  "locale": "en-IN",
  "replyRef": null,
  "clientRequestId": "optional-idempotency-token"
}
```

It MUST NOT accept trusted `tenantId`, `actorId`, `roles`, `permissions`, `entitlements`, `isApproved` or `authorizationDecision`.

Success:
```json
{
  "requestId": "req_opaque",
  "status": "accepted",
  "executionId": "exec_opaque",
  "message": "Example Organization Assistant: Your request has been received."
}
```

Denied:
```json
{
  "requestId": "req_opaque",
  "status": "denied",
  "reasonCode": "capability_not_enabled",
  "message": "Example Organization Assistant: This capability is not enabled for your organization. Contact your administrator."
}
```

Clarification:
```json
{
  "requestId": "req_opaque",
  "status": "needs_clarification",
  "message": "Example Organization Assistant: Could you clarify what you need?"
}
```

### 12.3 Approval decision

`POST /v1/approvals/{id}/decision`
```json
{
  "decision": "approve",
  "comment": "Reviewed and approved.",
  "expectedVersion": 3
}
```
`decision` is `approve|reject`. The server resolves approver identity from auth context. The client cannot supply `decidedBy`, tenant, role or approval status.

### 12.4 Pagination and concurrency

- Use cursor pagination for audit, execution and event lists.
- Bound page size (default 25, maximum 100).
- Mutable resources use `version`/ETag and expected-version checks.
- Return `409 conflict` for stale updates.
- Use `429 rate_limited` with retry metadata where appropriate.
- All responses include correlation ID in header or body.
- Validate all input with schema validators at API boundary.

### 12.5 Error code baseline

`authentication_required`, `tenant_context_missing`, `membership_inactive`, `permission_denied`, `capability_not_enabled`, `module_suspended`, `dependency_unavailable`, `approval_required`, `approval_expired`, `approval_invalidated`, `idempotency_conflict`, `rate_limited`, `validation_failed`, `resource_not_found`, `version_conflict`, `provider_unavailable`, `internal_error`.

---

## 13. User experience and screen inventory

Implement functional pages only after backend contracts and security gates are stable. Every page must have loading, empty, success, validation, permission-denied and recoverable-error states as relevant.

### 13.1 Platform console

1. **Platform overview:** tenant count/status, enabled modules, execution volume, failure/latency indicators, recent governance events.
2. **Organizations:** search/list/detail, provision, suspend/reactivate, view status and branding metadata.
3. **Module catalog:** manifest/version, capabilities, dependencies, lifecycle, validation errors.
4. **Entitlement requests:** queue, review, approve/reject, reason, audit history.
5. **Agent catalog:** version, capabilities, model profile metadata, tools, limits, evaluation status.
6. **Global policies:** view/edit versioned policies with confirmation and audit.
7. **Support sessions:** request, approve, scope, expiry, active session indicator, end session.
8. **Platform audit:** filter by tenant, actor, action, outcome, date and correlation ID.
9. **Platform health:** API, worker, AI provider, storage durability mode, queue and integration readiness.

### 13.2 Organization console

1. **Overview:** enabled modules, request/execution status, approval backlog, usage.
2. **Organization profile & branding:** organization name, assistant name, logo, locale, timezone and templates.
3. **Members:** invite, suspend, deactivate, membership status.
4. **Roles & permissions:** role templates, assignment, scope, expiry, effective permissions.
5. **Modules:** catalog visibility, entitlement state, dependencies, request access, configure enabled module.
6. **Agents:** permitted agent settings only; no arbitrary code/prompt privilege escalation.
7. **Workflows:** templates, configuration, active versions, execution history.
8. **Approvals:** pending, approved, rejected, expired; action digest and requester context.
9. **Integrations:** provider, connection status, granted scopes, last health check, connect/revoke.
10. **Audit:** tenant-scoped searchable audit events.
11. **Analytics:** usage, execution, approval wait, extraction confidence and helpdesk SLA.

### 13.3 Employee experience

1. Organization-branded assistant/request composer.
2. Request history and execution status.
3. Knowledge results with citations/source labels and permission-safe links.
4. Document upload/review status.
5. Helpdesk ticket creation/status.
6. Approval inbox only for assigned approvers.
7. Access request status.
8. Clear failure/denial explanations and retry guidance.

### 13.4 UX security

- UI visibility is not authorization.
- Every read and mutation calls an authorized server endpoint.
- Never expose credentials or secret references in browser payloads.
- Avoid leaking module/record existence to unauthorized users.
- Destructive actions require confirmation and server-side revalidation.
- Tenant branding is applied to employee-facing messages, emails and notifications.

---

## 14. NIOP business modules

### 14.1 Document Intelligence

MVP-1 capabilities:
- Upload reference and metadata; enforce tenant/actor scope.
- Validate file extension, MIME, magic bytes, size and malware scan status.
- Extract text via pluggable parser/OCR adapter.
- Classify document with rules/model adapter.
- Extract structured fields into schema.
- Return per-field confidence and source spans where supported.
- Route low-confidence or invalid results to human verification.
- Detect duplicates using content hash scoped appropriately.
- Export only through approved tool adapter.

Initial document classes: invoice, purchase order and generic business document. No claim of perfect OCR. Do not invent fields missing from source.

### 14.2 Enterprise Knowledge Assistant

- Register source metadata and ingestion status.
- Enforce document-level and tenant-level ACLs during retrieval.
- Return answer plus citations with source title, location and version.
- Refuse/clarify when evidence is insufficient.
- Treat retrieved content as untrusted prompt-injection-prone data.
- Support source update, reindex and deletion lifecycle through adapter.
- No cross-tenant vector or cache leakage; all retrieval/cache keys include tenant and ACL context.
- Retrieval technology is pluggable; no mandatory vector database.

### 14.3 IT Helpdesk

- Intake request, category, urgency and affected service.
- Suggest knowledge result with source.
- Create ticket only through authorized ticket tool.
- Assign group/owner through connector/mock adapter.
- Track status, SLA metadata and escalation events.
- Mock ticket IDs clearly include mock mode.
- Do not claim a ticket exists in a real ITSM unless provider confirms.

### 14.4 Workflow Automation

- Trigger from user request or verified event.
- Versioned definitions and tenant config.
- Conditions and deterministic rules.
- Agent step optional and bounded.
- Tool side effects through broker only.
- Approval wait/resume, retry, cancellation and audit.
- Execution history and status.

### 14.5 Operational Analytics

MVP-1 metrics:
- Request and execution counts by tenant/module/status.
- Success/failure/denial rates.
- Execution duration and retry counts.
- Approval queue size and wait duration.
- Document extraction confidence and human correction rate.
- Helpdesk ticket volume and SLA status.
- Model/API usage by tenant, provider and feature.
- Estimated hours saved only with an explicit methodology and label.
- Verified cost savings only when supported by measured customer data.

Analytics must not expose other tenants' data. Avoid collecting sensitive payload content for metrics.

---

## 15. Branding and communication

Tenant brand configuration:
- Organization display name and logo reference.
- Assistant display name.
- Optional theme colors.
- Templates for accepted, completed, denied, disabled, approval requested, approved, rejected, expired and failed.
- Channel-specific presentation metadata.

Every employee-facing response MUST use tenant branding. Platform operator console may use NAVOSYS branding. Channel vendor metadata is outside NIOP's full control; document this limitation.

Templates must be escaped/sanitized to prevent injection. User content must not be interpreted as template code.

---

## 16. Audit, events, analytics and observability

### 16.1 Audit events

Record at minimum:
- Authentication/security events (without secrets).
- Tenant membership and role changes.
- Entitlement/module lifecycle decisions.
- Agent/workflow configuration and publish actions.
- Request allow/deny decisions.
- Workflow state transitions.
- Approval creation/decision/expiry.
- Tool invocation attempt/result/denial.
- Integration connect/revoke/health transitions.
- Support session start/end.
- Data export/deletion operations.

Fields: event ID, tenant (nullable for platform event), actor, action, resource, outcome, reason code, correlation ID, timestamp, allowlisted metadata. Append-only contract. No raw credentials, full prompts or unnecessary document content.

### 16.2 Operational telemetry

- Structured logs with correlation/request/execution IDs.
- Metrics for request volume, latency, errors, queue depth, retries, token usage and provider latency.
- Traces across API, workflow, AI runtime and adapter boundaries.
- Redaction of PII/secrets.
- Tenant labels must avoid unbounded high-cardinality metrics; use tenant ID in secure logs/events, not indiscriminately in metrics.
- Define retention and deletion controls per deployment.

### 16.3 Cost metering

Capture model/provider, model version, input/output token counts if provider returns them, external API units, duration and estimated cost/currency. Mark estimated provider cost as estimate. Apply per-tenant usage budgets and concurrency limits. No unbounded model loops.

---

## 17. Security, privacy and resilience requirements

### 17.1 Security baseline

- Deny by default.
- Tenant isolation at API, service, repository, cache, queue and file/object layers.
- Server-side authorization on every endpoint and tool.
- Least-privilege roles, integration scopes and tool permissions.
- Secure secret provider; encrypted secret references; no plaintext logs.
- TLS in production and encryption at rest for durable storage.
- Input/output schema validation and payload size limits.
- Webhook signature verification and replay protection.
- Prompt injection defenses and tool output sanitization.
- File upload validation and malware scanning strategy.
- Rate limits, concurrency and budget limits.
- Dependency/container scanning and secure CI.
- Audit retention, deletion and export policies.
- Backup/restore and disaster recovery before production.
- Security review and penetration testing before handling real customer confidential data.

### 17.2 Failure behavior

- Identity/tenant resolver unavailable: fail closed.
- Authorization/policy unavailable: fail closed for protected actions.
- Entitlement service unavailable: do not execute side effects.
- AI provider unavailable: controlled failure or approved deterministic fallback; never fabricate success.
- Integration unavailable: retry only if safe; otherwise pause/fail with clear state.
- Storage adapter reports ephemeral: expose warning and block production mode.
- Queue unavailable: do not acknowledge a job as durably accepted unless the queue contract guarantees it.
- Duplicate event: return/reuse idempotent result.
- Partial workflow failure: record state and execute only declared compensation.

### 17.3 Production blockers

MVP-1 local demo can use in-memory state. Production multi-tenant release is blocked until:
- Durable storage and queue adapters are implemented and tested.
- Real authentication and trusted tenant mapping are enabled.
- Tenant isolation/security tests pass.
- Secret management, backups and restore are proven.
- Webhook verification and replay protection are implemented for enabled connectors.
- Rate limits, monitoring, alerting and incident process exist.
- Data retention/deletion policies are configured.
- Security review is complete.

---

## 18. Implementation phases and acceptance gates

AGY must implement in this order. Phase completion requires tests and evidence.

### Phase 0 — Repository audit and engineering plan
Deliver: repository map, dependency graph, requirement-to-file matrix, current test baseline, gap report, ADR confirmation.
Gate: no code changes until current implementation and gaps are documented.

### Phase 1 — Foundation contracts and architecture enforcement
Implement: core contracts, storage ports, identity/tenant context ports, authorization/policy contracts, module/agent/workflow/tool/integration SDK boundaries, dependency direction checks.
Gate: strict typecheck/build/tests; architecture test prevents foundation importing product code.

### Phase 2 — Storage and tenant-scoped repository adapters
Implement: Option A storage interfaces, in-memory adapter, ephemeral capability reporting, tenant-scoped repository contracts, optimistic concurrency/idempotency semantics.
Gate: tenant A cannot read/update/delete tenant B records; process-local limitations documented; no durable claims.

### Phase 3 — Identity, tenant resolution and authorization
Implement: provider interfaces, dev-only simulator guard, membership/role assignment, permission evaluation, entitlement and policy checks.
Gate: unknown actor, missing tenant, inactive membership, missing permission and disabled entitlement all fail closed.

### Phase 4 — Module and agent registries
Implement: manifest schema validation, version compatibility, lifecycle, tenant entitlements, dependency readiness, allowed tool declarations.
Gate: invalid manifest, unknown capability, incompatible dependency and suspended module rejected.

### Phase 5 — Request gateway and orchestrator
Implement: normalized request envelope, request validation, classifier port, capability resolver, branded denial and accepted paths.
Gate: tests prove denied/disabled requests never invoke agent or tool ports; multi-capability preflight before side effects.

### Phase 6 — Tool broker and approvals
Implement: tool registry, schema validation, permission/policy/approval recheck, action digest, idempotency, audit.
Gate: high-impact tool cannot execute without valid approval; expired/revoked/changed action blocked; duplicate idempotency does not duplicate side effect.

### Phase 7 — Workflow engine contracts and reference workflows
Implement: definition validation, execution state transitions, retry/cancel/wait/resume, reference invoice/helpdesk workflows.
Gate: invalid transitions rejected; duplicate event safe; approval resume and failure paths tested. In-memory workflows labelled ephemeral.

### Phase 8 — AI runtime and bounded agents
Implement: model adapter, structured output validation, prompt/version metadata, token/time budgets, agent registry enforcement, evaluation harness.
Gate: no agent can bypass broker; malformed output rejected; prompt-injection test suite passes baseline.

### Phase 9 — NIOP modules and mock integrations
Implement: document, knowledge and helpdesk vertical slices with adapter interfaces and explicit mock mode.
Gate: tenant ACL tests, citation/source tests, confidence/human review tests, mock status visible, no false live connector claims.

### Phase 10 — Branding, notifications, audit and analytics
Implement: brand templates, notification ports, audit/usage events, operational metrics and tenant-safe analytics.
Gate: branding tests for success/denial/approval/failure; analytics tenant isolation and aggregation tests.

### Phase 11 — Dashboard and employee experience
Implement: platform console, org console, employee portal and approval inbox according to Section 13.
Gate: page-level authorization, loading/empty/error states, keyboard/accessibility baseline, E2E flows.

### Phase 12 — Release hardening and production-readiness assessment
Implement: deployment configs, secrets, monitoring, rate limits, backup/restore plan, security scan, runbooks, production adapter selection plan.
Gate: honest release report. With only in-memory adapters, mark production multi-instance readiness as BLOCKED.

### Definition of Done for every phase

- Requirements mapped to source files and tests.
- Code formatted and linted.
- Typecheck/build passes.
- Unit and contract tests pass.
- Security and tenant tests relevant to the phase pass.
- Docs and ADRs updated.
- No secrets or generated build artifacts committed unintentionally.
- Implementation status updated accurately.
- Known limitations and deferred work listed.
- Human acceptance recorded before next gated phase if the phase introduces a trust boundary or state-changing capability.

---

## 19. Test and acceptance matrix

| ID | Scenario | Expected result |
|---|---|---|
| SEC-001 | Tenant A requests Tenant B resource | Denied; no resource data disclosed |
| SEC-002 | Missing/ambiguous tenant context | Fail closed |
| SEC-003 | Caller submits forged tenant/actor/role fields | Ignored/rejected; trusted context remains server-derived |
| SEC-004 | Inactive membership | Denied |
| AUTH-001 | Missing permission | Denied before agent/tool |
| AUTH-002 | Unknown permission | Deny by default |
| ENT-001 | Tenant lacks module entitlement | Branded denial; no agent/tool |
| ENT-002 | Module suspended after request accepted but before tool call | Tool broker blocks action |
| ORCH-001 | Classifier confidence below threshold | Clarification; no side effects |
| ORCH-002 | Multi-capability request with one capability disabled | Entire side-effecting operation blocked before execution |
| TOOL-001 | Agent proposes undeclared tool | Broker rejects |
| TOOL-002 | Permission revoked after workflow start | Broker rejects at execution |
| TOOL-003 | Required approval missing | Adapter not invoked |
| TOOL-004 | Approval expired or action digest changed | Adapter not invoked |
| TOOL-005 | Duplicate idempotency key | No duplicate side effect |
| WF-001 | Invalid state transition | Rejected |
| WF-002 | Workflow waits for approval and resumes | Correct state and audit sequence |
| WF-003 | Transient failure | Bounded retry according to policy |
| WF-004 | Non-idempotent tool failure | No unsafe automatic retry |
| STORE-001 | Tenant scoped repository cross-tenant access | Denied/not found without leakage |
| STORE-002 | In-memory restart | Data loss limitation documented and health reports ephemeral |
| STORE-003 | Durable adapter absent in production mode | Startup/readiness blocked |
| BRAND-001 | Success response | Tenant organization/assistant brand |
| BRAND-002 | Denial/approval/failure notification | Tenant brand |
| AI-001 | Malformed model structured output | Rejected; no side effect |
| AI-002 | Prompt injection in retrieved content | Treated as untrusted; cannot alter tool policy |
| AI-003 | Provider timeout/budget exceeded | Controlled failure |
| INT-001 | Invalid webhook signature | Rejected |
| INT-002 | Duplicate webhook event | Idempotent handling |
| DOC-001 | Invalid/oversized file | Rejected before parser |
| DOC-002 | Low-confidence extracted field | Human verification required |
| KNOW-001 | Unauthorized document retrieval | Excluded from retrieval and citations |
| HELP-001 | Mock ticket creation | Response explicitly indicates mock mode |
| OBS-001 | Audit event contains secret | Test fails; secret redacted/omitted |
| ARCH-001 | Foundation imports product module | CI architecture test fails |
| UI-001 | Hidden UI button but direct API call | Server rejects unauthorized operation |

### Required evidence for acceptance

AGY must provide:
- Commands run and exit codes.
- Unit/contract/integration/E2E test counts.
- Test report locations.
- Relevant logs/assertions proving denied paths did not call agents/tools.
- Cross-tenant test evidence.
- Build/typecheck results.
- Files changed.
- Requirement status and known gaps.
- Mock/live integration inventory.
- Production blocker list.

---

## 20. Environment, configuration and deployment

### 20.1 Configuration

Use typed validated configuration. Fail startup on invalid required settings. Example variables:
- `NODE_ENV`
- `API_PORT`
- `APP_BASE_URL`
- `AUTH_MODE` (`development|oidc`)
- `OIDC_ISSUER`, `OIDC_CLIENT_ID` (secret handled by secret provider)
- `STORAGE_MODE` (`memory|durable`)
- `QUEUE_MODE` (`memory|durable`)
- `AI_PROVIDER` (`mock|provider-id`)
- `AI_MODEL_PROFILE`
- `LOG_LEVEL`
- `RATE_LIMIT_*`

Never check in real secrets. `.env.example` contains placeholders only.

### 20.2 Local mode

- In-memory storage and queue adapters allowed.
- Mock model and mock integration adapters allowed.
- Demo identity allowed only outside production.
- Health endpoint clearly reports `mode: development`, `storageDurability: ephemeral`, and mock providers.
- Seed data is deterministic and resettable.

### 20.3 Production mode

- Refuse startup if demo auth, in-memory persistence or mock integrations are configured for required production capabilities.
- Durable adapter and queue must be explicitly configured.
- Secrets supplied through secret provider.
- TLS, monitoring, alerts, backups and restore tests required.
- Deployment and rollback runbooks required.

---

## 21. Risks and unresolved decisions

These decisions do not block contract-first implementation but must be resolved before production:
1. Identity provider and exact OIDC tenant mapping.
2. Durable storage provider and queue/outbox technology.
3. File/object storage and malware scanning provider.
4. LLM provider/model profiles, data residency and retention terms.
5. Vector/search technology, if retrieval evaluation justifies it.
6. First live connector (Teams/Graph, Slack, Google Workspace or ITSM).
7. Tenant-specific data retention and deletion obligations.
8. Hosting region, backup objectives, RPO/RTO and expected concurrency.
9. Commercial packaging, plan limits and billing (outside MVP-1 core).

Do not choose a vendor solely because a framework supports it. Record tradeoffs in ADRs.

---

## 22. Final release classification

A release report must select one:
- **Local prototype:** mock/demo identity and ephemeral in-memory data.
- **Controlled pilot:** real authentication and selected durable services; explicit customer/data limitations.
- **Production candidate:** all security, durability, backup, observability and operational gates evidenced.
- **Production ready:** formal security/operational acceptance and owner sign-off.

The starter repository is a local prototype baseline, not a production-certified product. No phase report may upgrade this classification without evidence.

---

## Appendix A — Core state machines

### Entitlement
`requested -> under_review -> approved -> provisioning -> enabled`
`under_review -> rejected`
`enabled -> suspended | revoked | expired`
`requested|under_review -> cancelled`

### Integration
`not_connected -> pending_oauth -> connected -> degraded -> connected`
`connected|degraded -> revoked|error`

### Approval
`pending -> approved|rejected|expired|cancelled`

### Workflow execution
`created -> queued -> running`
`running -> waiting_approval|waiting_external|retry_scheduled|completed|failed|cancelled`
`waiting_approval -> running|rejected|expired|cancelled`
`waiting_external -> running|failed|cancelled`
`retry_scheduled -> running|failed|cancelled`

### Module
`draft -> validated -> pending_review -> approved -> enabled`
`enabled -> suspended|deprecated`
`approved -> rejected` only before tenant enablement, with audit.

---

## Appendix B — Minimum public package contracts

The exact TypeScript names may evolve, but these concepts must remain explicit and product-agnostic:
- `IdentityProvider`, `Principal`, `TenantContextResolver`
- `AuthorizationService`, `PolicyEvaluator`, `AuthorizationDecision`
- `StorageAdapter`, `TenantScopedRepository<T>`, `TransactionManager`, `IdempotencyStore`
- `ModuleManifest`, `ModuleRegistry`, `EntitlementService`
- `AgentManifest`, `AgentRegistry`, `AgentRuntime`, `ModelAdapter`
- `WorkflowDefinition`, `WorkflowEngine`, `WorkflowExecutionRepository`
- `ToolDefinition`, `ToolRegistry`, `ToolExecutionBroker`
- `ApprovalService`, `ApprovalPolicy`
- `IntegrationAdapter`, `IntegrationRegistry`, `SecretProvider`
- `AuditSink`, `UsageMeter`, `NotificationProvider`
- `RequestEnvelope`, `RequestGateway`, `PlatformOrchestrator`

These contracts must not import NestJS, Next.js, LangChain, LangGraph, a specific LLM provider or a specific database client unless an adapter package explicitly owns that dependency.
