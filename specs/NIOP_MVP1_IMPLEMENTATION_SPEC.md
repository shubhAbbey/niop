# NAVOSYS Intelligent Operations Platform (NIOP)
## MVP-1 Product, Architecture and Implementation Specification

**Status:** Baseline specification for implementation  
**Version:** 1.0.0  
**Owner:** NAVOSYS  
**Scope:** First complete MVP release foundation

---

## 1. Product definition

NIOP is a configurable, multi-tenant intelligent operations platform that helps organizations automate repeatable business processes, understand internal knowledge, process documents, coordinate approvals, connect existing systems and measure operational outcomes.

Customers purchase operational outcomes—not a chatbot, LangChain, LangGraph or a particular model.

### Product promise
Connect existing business systems, streamline operations and reduce repetitive work with governed AI-assisted workflows.

### MVP-1 objectives
- Establish a reusable, product-agnostic NAVOSYS platform foundation.
- Support organizations, users, roles, permissions, capabilities and module entitlements.
- Provide generic module, agent, workflow and integration extension contracts.
- Implement platform-orchestrated request processing.
- Enforce enabled and disabled/denied capability paths.
- Support approvals, requests, tool authorization, audit and usage analytics.
- Provide organization-branded employee-facing responses.
- Demonstrate useful initial business capabilities without hardcoding the platform around them.
- Keep deployment and external API costs low.

### Non-goals
- Replacing ERP, HRMS, CRM or accounting systems.
- Unrestricted autonomous agents.
- Autonomous payments, binding procurement commitments or destructive actions without approval.
- Arbitrary user-supplied code execution.
- A full commercial billing/subscription engine in MVP-1.
- Eight independently deployed microservices.
- Claiming a connector is live when only a mock adapter exists.

## 2. Foundational architecture principle: product-agnostic first

NIOP is one product built on reusable NAVOSYS platform capabilities. Reusable packages must not depend on NIOP business modules.

### Reusable foundation
- Authentication interfaces and session/token adapters.
- Identity and tenant-context contracts.
- RBAC and capability authorization.
- Policy evaluation interfaces.
- Request gateway contracts and middleware.
- Module SDK and registry contracts.
- Agent SDK and registry contracts.
- Workflow SDK and orchestration contracts.
- Tool registry and secure execution contracts.
- Integration adapter SDK.
- Approval and notification contracts.
- Audit/event contracts.
- Model-provider abstraction and AI runtime contracts.
- Storage, queue, cache and secret-provider interfaces.

### Product-specific capabilities
- Document Intelligence.
- Enterprise Knowledge Assistant.
- IT Helpdesk.
- Workflow Automation templates.
- Finance and Procurement workflows.
- Operational Analytics dashboards.

A future NAVOSYS CRM, HR product or customer-support product must be able to consume reusable packages independently. Product packages may depend on reusable packages; reusable packages must never import NIOP modules.

### Package quality rules
Every reusable package must have:
- A clear public API and explicit dependencies.
- No hidden dependency on NIOP-specific entities.
- Typed input/output contracts and validation.
- Configuration schema and secure defaults.
- Semantic versioning and compatibility policy.
- Unit and contract tests.
- Documentation and a minimal usage example.
- No unnecessary runtime dependency.
- Explicit extension points rather than forks or source edits.

## 3. Architecture overview

Use a modular monolith for the core API, a separate AI runtime process where isolation is useful, and background workers. This is a logical separation, not a mandate for microservices.

### Three planes

**Control plane**
- Organizations and tenant configuration.
- User/role/permission administration.
- Module and capability entitlements.
- Agent registry and policies.
- Integration registry and credentials metadata.
- Approval policy configuration.
- Platform governance.

**Execution plane**
- Channel adapters and request gateway.
- Identity/tenant resolution.
- Authorization and policy evaluation.
- Intent classification and capability resolution.
- Workflow planning and durable orchestration.
- Agents, deterministic business rules and approved tools.
- External integrations and human approval waits.

**Experience and observability plane**
- Platform administration dashboard.
- Organization administration dashboard.
- Employee portal and chat experience.
- Channel responses and notifications.
- Execution history, audit and analytics.
- Cost/usage reporting.

## 4. Canonical request lifecycle

```text
Incoming Channel Adapter
  Web / Teams / Slack / Outlook / future channels
                |
                v
          Request Gateway
                |
                v
     Identity + Tenant Context
                |
                v
      Authentication / Authorization
                |
                v
      Policy and Safety Evaluation
                |
                v
        Intent Classification
       (no business-action tools)
                |
                v
    Module + Capability Resolution
                |
          +-----+------+
          |            |
       ENABLED       DENIED
          |            |
          v            v
   Dependency check  Explain using
   + policy check    organization brand
          |            |
          v            +--> optional access request
    Workflow selection
          |
          v
   Workflow Orchestrator
      |       |       |
      v       v       v
    Agent   Rules   Human approval
      |       |       |
      +---+---+-------+
          |
          v
    Authorized Tool Broker
          |
          v
   External system adapters
          |
          v
   Result + Audit + Analytics
```

This is a logical sequence. The orchestrator can call agents, rules, tools and approval steps repeatedly. Simple read-only questions may use a bounded request execution path without creating a long-running workflow. Multi-step or state-changing tasks must use a workflow.

### Required order and controls
1. Verify the channel signature/token and normalize the inbound envelope.
2. Resolve a trusted identity and organization context.
3. Authenticate the actor.
4. Authorize access to the requested operation.
5. Apply organization, user, data and action policies.
6. Classify intent. The classifier has no business-action tools.
7. Resolve required modules/capabilities.
8. Check organization entitlement, user permission, dependencies, integration state and policy.
9. If denied, stop before specialized agent/tool invocation; return a branded explanation and optionally create an access request.
10. If enabled, select a registered workflow or permitted read-only handler.
11. The orchestrator owns execution state and invokes deterministic steps, agents and tools.
12. Revalidate permission at each tool execution; do not trust only the initial check.
13. Pause for human approval when policy requires it.
14. Resume safely and idempotently.
15. Record result, audit trail, metrics and usage.

For requests requiring multiple capabilities, check every required capability before starting side effects. Do not silently skip a disabled capability and claim the whole task completed.

## 5. Tenancy, identity and branding

### Tenant isolation
Every tenant-owned record and operation must be scoped to a trusted `tenantId`. Tenant context must come from verified identity/channel installation mapping, not a request body field supplied by the employee.

Requirements:
- Deny by default when tenant resolution is ambiguous.
- Never allow cross-tenant resource lookup.
- Include tenant scope in cache keys, queue messages, object paths and audit events.
- Use tenant-scoped integration credentials.
- Enforce tenant scope again in repositories and tool brokers.
- Test cross-tenant access attempts.
- Avoid logging secrets or unnecessary personal data.

### Authentication
The starter exposes interfaces only. Production authentication must use a mature OIDC/OAuth2 identity provider or securely implemented session system. Support MFA for privileged roles, secure session rotation, CSRF protection where cookie sessions are used, rate limits and account lifecycle.

Channel identity linking must map verified provider identities to internal users and tenant installations. Never trust an email address or tenant ID supplied only in a message body.

### Organization-facing branding
Tenant configuration includes:
- Organization display name and logo.
- Assistant display name.
- Optional brand colors.
- Response, rejection, approval and notification templates.
- Channel-specific bot/app presentation settings.

All employee-facing messages—including success, disabled-module, access-denied, approval and failure messages—must use the tenant's configured identity. Avoid exposing NAVOSYS in message copy, assistant display name, workflow text or user-facing templates.

**External platform limitation:** Teams, Slack, Outlook and other channels may expose app publisher, app registration, bot identity or marketplace metadata according to their own rules. NIOP can control configurable app/assistant presentation and message content but cannot guarantee hiding the underlying publisher/vendor in every platform UI.

## 6. Authorization and governance

Use a layered model: RBAC plus capability/action permissions and policy evaluation.

### Distinct checks
- Authentication: who is the actor?
- Tenant resolution: which organization context is trusted?
- Entitlement: has the organization been granted this module/capability?
- Authorization: may this user perform this action?
- Policy: is this action allowed under current conditions?
- Approval: does this action require an authorized human decision?

Passing one check does not imply passing the others.

### Suggested roles
- Platform Super Administrator: platform governance, tenant provisioning, module/agent entitlement decisions.
- Platform Support Operator: limited support access, audited and time-bounded.
- Organization Owner: organization configuration and administrator delegation.
- Organization Administrator: users, roles, enabled capabilities, integrations and policies.
- Module Administrator: configuration for assigned modules.
- Manager/Approver: approve assigned requests/actions.
- Employee: use permitted capabilities.
- Auditor/Read-only: view allowed records and reports.

Do not create a broad invisible support bypass. Any support access must be explicitly authorized, time-limited, scoped and audited.

### Permission naming
Use stable names such as:
- `documents.read`
- `documents.upload`
- `documents.extract`
- `helpdesk.ticket.create`
- `helpdesk.ticket.assign`
- `workflow.execute`
- `workflow.approve`
- `integration.connection.manage`
- `agent.configure`
- `module.request`
- `analytics.read`

### Authorization rules
- Deny by default.
- Enforce server-side on every API and tool operation.
- UI visibility is not a security boundary.
- Revalidate at execution time.
- Check resource ownership and tenant scope.
- Prevent privilege escalation through role/permission administration.
- Approval must be performed by a distinct authorized actor where policy requires separation of duties.

## 7. Module registry and lifecycle

A module is a registered business capability bundle, not necessarily a service or an agent.

### Module manifest
- Stable ID, name, description and version.
- Capabilities and API contract versions.
- Required platform package versions.
- Required permissions.
- Required agents and workflows.
- Required integrations.
- Configuration schema and defaults.
- Health/readiness checks.
- Lifecycle status: draft, pending review, approved, enabled, suspended, deprecated.
- Migration/compatibility metadata if needed.

### Module lifecycle
`Register → Validate → Review → Approve → Grant to tenant → Configure dependencies → Enable → Monitor → Suspend/Disable/Deprecate`

Module installation must not automatically grant every employee every permission. Tenant entitlement and individual authorization are separate.

### Disabled path
- No specialized agent invocation.
- No tool invocation.
- No side effects.
- Branded explanation.
- Optional module/capability request with status tracking.
- Audit the decision without leaking restricted data.

## 8. Agent framework

Agents are bounded intelligent workers. They are not trusted policy authorities and do not own business workflow state.

### Agent manifest
- Stable ID, name, description, version.
- Input/output schema.
- Supported capabilities.
- Model/provider selection and parameters.
- Prompt/instruction version.
- Allowed tool IDs.
- Required permissions.
- Data access scope.
- Timeout, token and retry limits.
- Evaluation suite and release status.
- Tenant-specific configuration overrides within safe bounds.

### Agent runtime requirements
- Provider-agnostic model adapter.
- Support rules-first and model-assisted routing.
- Structured output validation.
- Prompt/version tracking.
- Explicit tool allowlist.
- Tool broker mediates all tool calls.
- Per-tenant and per-agent budgets.
- Redaction and data-minimization policies.
- No secrets in prompts or logs.
- Human approval for high-impact actions.
- Evaluation for accuracy, groundedness, tool correctness and refusal behavior.

LangGraph may be used for stateful agent reasoning and human-in-the-loop agent steps. It is not automatically the platform's complete business workflow engine. LangChain is optional, not a mandatory abstraction for every model call.

## 9. Workflow engine

Workflows own business process state, deadlines, retries, waits, approvals and completion.

### Required workflow features
- Versioned workflow definitions.
- Typed input and output.
- Explicit states and transitions.
- Deterministic conditions and business rules.
- Agent steps as optional steps.
- Tool steps via broker only.
- Human approval wait/resume.
- Timeouts and escalation.
- Retry with backoff and retry classification.
- Idempotency keys for side effects.
- Cancellation and compensation hooks where meaningful.
- Execution history and correlation IDs.
- Tenant-specific configuration.
- Safe handling of duplicate webhook/event delivery.

### Example: invoice workflow
`Receive → Validate file → Extract fields → Validate confidence → Match PO → Route approval → Wait → Revalidate permission → Export to accounting adapter → Notify → Complete`

Low-confidence extraction must route to human verification. The workflow must not invent missing invoice data.

### Workflow durability
The starter uses in-memory development adapters only. These are not durable across restart and cannot safely support production multi-instance workflows. Before production, select and implement a durable state adapter and queue. Keep the workflow SDK independent of the chosen persistence engine.

## 10. Tool registry and execution broker

Agents must never call arbitrary external APIs directly.

Every tool has:
- Stable ID and version.
- Input/output schema.
- Required permission.
- Allowed tenant scope.
- Risk classification.
- Side-effect classification.
- Idempotency behavior.
- Approval requirement.
- Timeout and rate limit.
- Audit metadata.

The broker validates actor, tenant, capability entitlement, permission, policy, approval state, input schema and idempotency before invoking an adapter.

Risk classes:
- Read-only: may execute with valid read permission.
- Reversible write: permission plus policy; approval according to tenant policy.
- High-impact/irreversible: explicit human approval and strong audit by default.

## 11. Integration framework

Use adapters behind common contracts. Do not put business logic in channel-specific adapters.

### Initial channel priorities
1. Web portal reference adapter.
2. Microsoft Teams.
3. Microsoft Graph / Outlook.
4. Slack.
5. Google Workspace.

Later: Jira, GitHub, Salesforce, HubSpot, SAP, SharePoint, HRMS and customer-specific systems.

### Adapter requirements
- OAuth or platform-supported authentication.
- Least-privilege scopes.
- Tenant-specific credential storage.
- Webhook signature verification.
- Token refresh and revocation.
- Rate limiting and retry handling.
- Idempotent event processing.
- Clear capability declarations.
- Health and connection status.
- No credentials in source code or logs.

The starter includes interfaces and mock adapters, not production connectors.

## 12. Request gateway and channel envelope

Normalize all channels into a common request envelope:
- requestId and correlationId.
- channel and channelInstallationId.
- verified external actor identity.
- trusted tenant mapping reference.
- message text and attachment references.
- locale and received timestamp.
- reply destination reference.

The gateway must validate payload size, content type, signature/token, replay protection, rate limits and attachment safety. It must not accept a caller-supplied tenant ID as authoritative.

## 13. Initial NIOP modules

### Document Intelligence
- Secure upload and file validation.
- PDF/text extraction and OCR adapter.
- Classification and structured field extraction.
- Confidence scores and validation.
- Duplicate detection.
- Human verification.
- Export through authorized adapters.

### Enterprise Knowledge Assistant
- Ingest approved content sources.
- Permission-aware retrieval.
- Retrieval citations and source references.
- Tenant and document-level access checks.
- Reindexing and deletion lifecycle.
- Evaluation and freshness tracking.

### IT Helpdesk
- Request intake and categorization.
- Knowledge retrieval.
- Ticket creation and assignment.
- SLA and escalation metadata.
- Human resolution.
- Connector-backed ticket operations only when configured.

### Workflow Automation
- Workflow templates and configuration.
- Triggers, conditions, approvals, reminders and escalation.
- Execution history and failure handling.

### Operational Analytics
- Execution counts, success/failure, duration and retry metrics.
- Agent/model usage and cost estimates.
- Approval wait times.
- Document extraction quality.
- Ticket SLA metrics.
- Estimated hours saved, explicitly labeled as estimates.
- Verified savings only when supported by customer data.

Finance and Procurement should be added as extensions using the same contracts, not as privileged hardcoded platform components.

## 14. Dashboard requirements

### Platform administration
- Organization provisioning.
- Module/agent catalog and review.
- Tenant entitlement requests and decisions.
- Platform health and usage overview.
- Global safety and execution policies.
- Audited support access.

### Organization administration
- Organization profile and branding.
- Users, roles and permission assignments.
- Module entitlement visibility and access requests.
- Agent and workflow configuration within granted scope.
- Integration connections and health.
- Approval policies and approver assignments.
- Usage, audit and analytics.

### Employee experience
- Organization-branded assistant.
- Permitted requests and knowledge search.
- Approval inbox.
- Workflow/task status.
- Clear errors and request tracking.

Dashboard controls must call server-side APIs; hiding a button is not authorization.

## 15. Storage, persistence and database constraint

The initial implementation must not require PostgreSQL. Keep persistence behind product-agnostic interfaces.

The starter uses in-memory adapters for local demonstrations. This respects the low-cost/no-mandatory-database constraint, but it is intentionally not durable.

Before a production release, implement a durable storage adapter for:
- Organizations and identity mappings.
- Module/agent registry and entitlements.
- Workflow definitions and execution state.
- Approval records.
- Audit events.
- Integration metadata and secret references.
- Usage and analytics events.

Choose the lowest-cost suitable durable option after deployment and concurrency requirements are known. PostgreSQL is a supported future adapter, not a mandatory dependency in this starter. Never store production secrets as ordinary database fields; use a secret manager or encrypted secret adapter.

## 16. Cost strategy

- Rules-first classification; call an LLM only when necessary.
- Small/low-cost models for classification and extraction where quality is sufficient.
- Larger models only for complex reasoning.
- Provider abstraction to avoid lock-in.
- Optional local model support, subject to hardware and operational cost.
- Token, time, concurrency and per-tenant budget limits.
- Cache only safe, permission-aware results.
- Batch and asynchronously process suitable workloads.
- Avoid unnecessary vector database services; pgvector is optional if PostgreSQL is later selected.
- Track external API calls and model usage per tenant.
- Separate platform operating cost from customer-specific third-party charges.
- Never promise a specific production cost before workload and provider pricing are measured.

## 17. Security and privacy requirements

- Secure authentication and session lifecycle.
- RBAC and capability authorization.
- Tenant isolation at API, service, repository, queue, cache and object layers.
- Secrets managed outside source control.
- Encryption in transit and at rest for production.
- Webhook verification and replay protection.
- Input validation and output schema validation.
- File type, size and malware scanning strategy.
- Prompt-injection defenses for retrieved documents and tool outputs.
- Tool allowlists and execution broker.
- Approval gates for sensitive actions.
- Audit logs with tamper-resistant production storage.
- PII minimization, retention and deletion policies.
- Rate limits and abuse protection.
- Dependency and container scanning.
- Backup, restore and disaster-recovery procedures.
- Security testing before production.

## 18. Repository structure

```text
niop/
  apps/
    web/                 # Next.js dashboard and employee portal
    api/                 # NestJS modular monolith
    ai-service/          # Python/FastAPI agent runtime
    worker/              # Background jobs
  packages/
    core-contracts/
    auth-sdk/
    identity-context/
    authorization/
    policy-engine/
    request-gateway/
    module-sdk/
    agent-sdk/
    workflow-sdk/
    tool-sdk/
    integration-sdk/
    approval-sdk/
    audit-sdk/
    notification-sdk/
    model-adapters/
    storage-ports/
    observability/
    config/
    ui/
  modules/
    document-intelligence/
    knowledge-assistant/
    it-helpdesk/
    workflow-automation/
    operational-analytics/
  agents/
    intent-classifier/
    document-agent/
    knowledge-agent/
    it-support-agent/
    reporting-agent/
  integrations/
    web/
    microsoft-teams/
    microsoft-graph/
    slack/
    google-workspace/
    mock/
  workflows/
    invoice-processing/
    it-ticket-resolution/
    purchase-approval/
  infrastructure/
    docker/
    nginx/
    monitoring/
    deployment/
  docs/
    architecture/
    adr/
    security/
    api/
    modules/
    agents/
  tests/
    contract/
    integration/
    security/
    e2e/
    performance/
```

The starter may initially contain only a subset of these folders. Empty future extension directories should not be mistaken for implemented features.

## 19. Suggested milestones

- M1-00: architecture decisions, monorepo, coding standards and local environment.
- M1-01: core contracts, tenant context and identity interfaces.
- M1-02: authorization, roles, capabilities and policy interfaces.
- M1-03: module registry and entitlement paths.
- M1-04: agent registry, manifests and tool allowlists.
- M1-05: request gateway, channel envelope and intent classification.
- M1-06: workflow definitions, orchestrator and execution state abstraction.
- M1-07: tool broker and integration adapter framework.
- M1-08: approval requests, decisions and notifications.
- M1-09: initial business modules and bounded agents.
- M1-10: channel connector implementations.
- M1-11: organization branding and dashboards.
- M1-12: audit, analytics, budgets and cost attribution.
- M1-13: security, isolation, reliability and performance verification.
- M1-14: deployment, documentation and release acceptance.

## 20. End-to-end reference scenarios

### A. Enabled module
An employee asks in Teams to check an invoice. The verified Teams installation maps to an organization and user. The platform authenticates the actor, classifies intent, checks Document Intelligence entitlement, employee permission and integration availability. The workflow starts, invokes the document agent for extraction, validates fields, and creates an approval task if required. Tool broker rechecks permissions before any external write. Employee receives a response branded as the organization.

### B. Disabled module
An employee requests procurement analysis, but the organization does not have the Procurement capability. The platform stops before invoking the Procurement agent or tools. It sends an organization-branded explanation and may create a capability request for the organization administrator. The request can be submitted to platform governance for review.

### C. Approval
An invoice export requires finance-manager approval. The workflow persists a pending approval record in the production durable adapter, notifies the assigned approver, pauses, validates the decision and approver permission, resumes idempotently, revalidates the tool action and records the outcome.

### D. Reusable package in another product
A separate NAVOSYS CRM imports the auth, authorization, audit and notification packages without importing NIOP modules. It defines CRM-specific permissions and consumes the shared contracts.

## 21. Acceptance criteria

MVP-1 is not accepted until:

1. A new tenant can be provisioned through authorized administration.
2. Tenant context is derived from trusted identity/channel mapping.
3. Cross-tenant access tests fail closed.
4. Organization module entitlements and employee permissions are independent.
5. Disabled capability paths do not invoke agents or tools.
6. UI bypass does not bypass server-side authorization.
7. A module can be registered and validated through its manifest contract.
8. An agent can be registered with explicit capabilities and tool allowlists.
9. A tool call revalidates tenant, permission, policy, approval and idempotency.
10. A workflow can call an agent and deterministic rules.
11. A workflow can pause for human approval and resume safely.
12. Duplicate events do not duplicate side effects.
13. Organization branding is used in employee-facing responses.
14. Channel-specific publisher identity limitations are documented.
15. Mock integrations are visibly identified as mocks.
16. Audit records correlate request, tenant, workflow, agent, tool and approval.
17. Usage and model cost can be attributed to a tenant.
18. Reusable packages do not import NIOP-specific modules.
19. Package contract tests and version compatibility checks pass.
20. Production persistence, secret management, backup/restore, monitoring, security and deployment gates are completed before production claims.

## 22. Release gates and honest status

The initial starter repository is a development scaffold. In-memory state, demo identity, mock channel adapters and mock tools are not production-ready.

Production requires, at minimum:
- Real identity provider and verified channel installation.
- Durable persistence and queue.
- Secret management.
- Production integration OAuth and webhook validation.
- Tenant isolation tests across every data boundary.
- Rate limits, abuse controls and idempotency.
- Observability, alerts, backups and restore drills.
- Load, security and dependency testing.
- Privacy, retention and customer data handling review.

## 23. Architecture decisions to record

- ADR-001: Modular monolith first; split services only for demonstrated need.
- ADR-002: Product-agnostic shared packages; product modules depend on foundation, never the reverse.
- ADR-003: Platform-orchestrated execution; agents are bounded workers.
- ADR-004: RBAC plus capability permissions and policy evaluation.
- ADR-005: Organization entitlement is separate from user authorization.
- ADR-006: Tool broker is the only path for agent-initiated external actions.
- ADR-007: Organization-configured employee-facing identity; external publisher identity is channel-dependent.
- ADR-008: No mandatory PostgreSQL in starter; persistence is abstracted, in-memory adapter is development-only.
- ADR-009: Low-cost, provider-agnostic model strategy with budgets and usage metering.
- ADR-010: Human approval for high-impact actions.

---
**Specification review checklist:** architecture sequence, enabled/disabled branch, tenancy, authorization, module/agent extensibility, approval lifecycle, branding, storage constraint, cost controls, reusable package direction, honest mock-vs-live status, tests and release gates.
