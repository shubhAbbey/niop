# NIOP MVP-1 Requirement-to-Phase Mapping

**Document ID:** NIOP-MVP1-REQ-PHASE-MAP  
**Version:** Draft 0.1  
**Repository:** `shubhAbbey/niop`  
**Branch reviewed:** `dev`  
**Status:** Proposed mapping — pending owner review and approval  
**Implementation status:** No implementation authorized by this document

---

## 1. Purpose

This document maps the 51 baseline MVP-1 requirements to the implementation sequence and identifies dependencies, evidence expectations, scope boundaries and unresolved decisions.

It is intended to:

1. Preserve the original canonical Phase 0–12 sequence in the engineering specification.
2. Compare the two different M1-00–M1-14 milestone plans.
3. Provide a traceable proposed mapping for all 51 requirements.
4. Identify one accountable milestone for each requirement, with supporting milestones where needed.
5. Prevent a planned requirement from being mistaken for an implemented, tested or accepted requirement.
6. Identify owner decisions required before implementation sequencing is finalized.

This document does not replace the engineering specification, requirement traceability baseline, AGY master prompt or ADRs.

## 2. Source baseline

The following files were fetched from `dev` for this draft:

| Source | Revision / identity | Authority |
|---|---|---|
| `specs/NIOP_MVP1_ENGINEERING_SPEC_AGY.md` | v1.0.0; blob SHA `3d5ff0ae88f1bad84c879a1b2d076554d366adcd` | Detailed MVP-1 engineering authority; original Phase 0–12 sequence |
| `specs/NIOP_MVP1_REQUIREMENT_TRACEABILITY.md` | Blob SHA `5e4c2dcfe62886c2a14f8130dee8a98f006025ba` | 51 baseline requirement IDs and initial status values |
| `specs/NIOP_MVP1_IMPLEMENTATION_SPEC.md` | Fetched from `dev`; Section 19 contains M1-00–M1-14 Plan A | Product and architecture context; suggested milestone plan |

Additional contextual sources:

- `specs/NIOP_ARCHITECTURE_AND_DECISION_REGISTER.md`
- `specs/NIOP_OPEN_QUESTIONS_AND_EVIDENCE_GAPS.md`
- `specs/NIOP_IMPLEMENTATION_STATUS_MATRIX.md`
- `specs/NIOP_MVP1_AGY_MASTER_PROMPT.md`
- `docs/adr/ADR-008-storage-abstraction.md`

The architecture/decision register, open questions and status matrix are recovery snapshots. They are not substitutes for fresh test execution, runtime verification or formal owner acceptance.

### 2.1 Baseline limitations

- The requirement traceability statuses are inherited baseline values, not newly verified implementation results.
- No fresh local install, build, typecheck, unit test, integration test, security scan or E2E test was run for this mapping.
- This draft does not establish the current `dev` branch-head commit SHA.
- This draft does not establish the working-tree state.
- No repository file was created or modified as part of preparing this draft.

## 3. Phase and milestone authority

### 3.1 Canonical engineering sequence: original Phase 0–12

The engineering specification's Section 18 defines this sequence. It remains canonical unless the owner explicitly approves a replacement or formal mapping.

| Phase | Canonical name | Main responsibility |
|---|---|---|
| 0 | Repository audit and engineering plan | Repository map, dependency graph, requirement-to-file matrix, test baseline, gap report and ADR confirmation |
| 1 | Foundation contracts and architecture enforcement | Core contracts, storage/identity/tenant/auth/policy ports, SDK boundaries and dependency direction tests |
| 2 | Storage and tenant-scoped repository adapters | Storage ports, in-memory adapter, ephemeral capability, tenant-scoped repositories, concurrency and idempotency |
| 3 | Identity, tenant resolution and authorization | Identity interfaces, development simulator guard, membership, roles, permissions, entitlements and policy checks |
| 4 | Module and agent registries | Manifest validation, version compatibility, lifecycle, tenant entitlements, dependencies and tool allowlists |
| 5 | Request gateway and orchestrator | Request envelope, validation, classifier, capability resolver, denial and accepted paths |
| 6 | Tool broker and approvals | Tool registry/schema, execution-time rechecks, action digest, idempotency and audit |
| 7 | Workflow engine contracts and reference workflows | Definition validation, transitions, retry, cancel, wait/resume and reference workflows |
| 8 | AI runtime and bounded agents | Model adapter, structured output, prompt/version, budgets and evaluation |
| 9 | NIOP modules and mock integrations | Document, knowledge and helpdesk vertical slices with explicit mock mode |
| 10 | Branding, notifications, audit and analytics | Brand templates, notification ports, audit/usage events and tenant-safe metrics |
| 11 | Dashboard and employee experience | Platform console, organization console, employee portal and approval inbox |
| 12 | Release hardening and production-readiness assessment | Deployment, secrets, monitoring, rate limits, backup/restore, security and runbooks |

**Important:** The engineering specification's storage decision means Phase 2 does not imply implementing a durable production database. The in-memory adapter is a development adapter. Durable storage and queue implementation remain a later production gate unless the owner changes the decision.

### 3.2 Plan A: M1-00–M1-14 in repository Section 19

| Milestone | Name |
|---|---|
| M1-00 | Architecture decisions, monorepo, coding standards and local environment |
| M1-01 | Core contracts, tenant context and identity interfaces |
| M1-02 | Authorization, roles, capabilities and policy interfaces |
| M1-03 | Module registry and entitlement paths |
| M1-04 | Agent registry, manifests and tool allowlists |
| M1-05 | Request gateway, channel envelope and intent classification |
| M1-06 | Workflow definitions, orchestrator and execution state abstraction |
| M1-07 | Tool broker and integration adapter framework |
| M1-08 | Approval requests, decisions and notifications |
| M1-09 | Initial business modules and bounded agents |
| M1-10 | Channel connector implementations |
| M1-11 | Organization branding and dashboards |
| M1-12 | Audit, analytics, budgets and cost attribution |
| M1-13 | Security, isolation, reliability and performance verification |
| M1-14 | Deployment, documentation and release acceptance |

### 3.3 Plan B: granular M1-00–M1-14 proposal

This is the alternative decomposition proposed for consideration. It is not currently owner-approved.

| Milestone | Proposed name |
|---|---|
| M1-00 | Repository baseline, architecture and engineering governance |
| M1-01 | Core contracts and reusable foundation |
| M1-02 | Identity, authentication and tenant context |
| M1-03 | Authorization, RBAC and policy engine |
| M1-04 | Extension registry, catalogue and lifecycle |
| M1-05 | Agent registry, SDK and bounded agent runtime |
| M1-06 | Request gateway and platform orchestration |
| M1-07 | Workflow engine and execution lifecycle |
| M1-08 | Tool broker, integrations and approval engine |
| M1-09 | Storage, persistence and background execution |
| M1-10 | Initial business extensions and their workflows |
| M1-11 | AI model providers, knowledge retrieval and document intelligence |
| M1-12 | Notifications, branding, audit and analytics |
| M1-13 | Platform administration, tenant dashboard and employee portal |
| M1-14 | Security, reliability, testing and production release |

### 3.4 Differences requiring an explicit decision

| Concern | Plan A | Plan B | Consequence |
|---|---|---|---|
| Identity and authorization | Authorization is early; identity is part of M1-01 | Identity is M1-02; authorization is M1-03 | Different foundational dependency boundaries |
| Module and extension lifecycle | M1-03 | M1-04 | Different point at which tenant capability lifecycle is completed |
| Agent registry/runtime | M1-04 | M1-05 | Different sequencing relative to extension registry |
| Request gateway | M1-05 | M1-06 | Different dependency and integration point |
| Workflow engine | M1-06 | M1-07 | Plan B separates gateway and workflow more explicitly |
| Tool broker and approvals | Broker M1-07; approval M1-08 | Combined M1-08 | Plan B may make cross-cutting approval dependencies easier to track, but needs clear sub-gates |
| Storage | Execution state abstraction in M1-06 | M1-09 | Plan B risks implying durable persistence unless constrained by ADR-008 |
| AI and knowledge | Bounded agents M1-09 | AI providers/retrieval/document intelligence M1-11 | Plan B separates business extensions from AI foundation concerns |
| Channels | M1-10 | No equivalent dedicated milestone | Channel work must be explicitly scoped in another milestone |
| Dashboards and branding | M1-11 | M1-12 and M1-13 | Plan B separates branding/telemetry from application experience |
| Security | M1-13 | M1-14 | Different placement of security verification and release hardening |
| Release | M1-14 | M1-14 | Similar final gate, but the preceding security scope differs |

**Recommendation for owner review:** Plan B is a useful candidate for a more explicit decomposition of identity, authorization, extension lifecycle, agents, orchestration and workflows. However, it should not be adopted implicitly. Plan A is already present in the repository specification. The owner must select the governing milestone plan or explicitly approve a reconciled plan before implementation is sequenced against M1 IDs.

## 4. Mapping rules

The mapping below uses Plan B solely as a proposed candidate so that all requirements can be reviewed against one consistent set of M1 labels.

1. Accountable milestone: the milestone responsible for delivering the requirement's primary implementation contract or capability.
2. Supporting milestones: milestones that must integrate with, enforce or verify the requirement.
3. A supporting milestone does not transfer ownership of the requirement.
4. A requirement is not complete because its ID appears in a plan, manifest, interface or document.
5. Requirements involving security boundaries must have negative-path tests, not only happy-path tests.
6. `SEC-001`, `SEC-002`, `SEC-003` and `REL-001` are cross-cutting. Their accountable milestones identify governance or final verification responsibility, not permission to postpone basic security controls until the end.
7. A change to the original requirement, phase assignment or scope requires an explicit traceability update and recorded owner decision.
8. Original Phase 0–12 IDs and requirement IDs must be preserved.

## 5. Proposed mapping of all 51 requirements

All proposed M1 assignments in this section are pending owner approval.

| Req ID | Requirement | Original phase(s) | Accountable M1 | Supporting M1 | Evidence / acceptance focus |
|---|---|---:|---|---|---|
| ARC-001 | Product-agnostic foundation has no NIOP imports | 1 | M1-01 | M1-00, M1-14 | Dependency-direction tests prove foundation packages do not import product apps, modules, agents or workflows |
| ARC-002 | Modular monolith; no unjustified microservices | 0, 12 | M1-00 | M1-14 | Architecture decision and deployment topology document justify process/service boundaries |
| TEN-001 | Trusted tenant context is server-derived | 3, 5 | M1-02 | M1-06, M1-14 | Spoofed body/header tenant identifiers cannot override verified identity and installation context |
| TEN-002 | Tenant scope enforced at repository boundary | 2 | M1-09 | M1-01, M1-14 | Cross-tenant repository tests fail closed for reads, writes, updates and deletes |
| TEN-003 | Tenant scope in cache/queue/file paths | 12 | M1-14 | M1-09, M1-10 | Isolation tests cover cache keys, queue messages, file/object references and retrieval paths |
| AUTH-001 | Authentication provider abstraction | 3 | M1-02 | M1-01 | Provider-neutral identity interfaces and contract tests; no production reliance on demo identity |
| AUTH-002 | Demo identity blocked in production | 3 | M1-02 | M1-14 | Production configuration and startup tests reject development identity mode |
| AUTH-003 | Deny-by-default RBAC | 3 | M1-03 | M1-02, M1-06, M1-08 | Unassigned permissions and unknown actions are denied at API and broker boundaries |
| AUTH-004 | Resource-level authorization and separation of duties | 3, 6 | M1-03 | M1-08, M1-14 | Resource ownership checks and tests proving prohibited self-approval or role escalation are rejected |
| ENT-001 | Tenant entitlement separate from user permission | 4, 5 | M1-04 | M1-03, M1-06 | Tests demonstrate that entitlement does not grant user permission and permission does not grant entitlement |
| ENT-002 | Entitlement request/review lifecycle | 4, 11 | M1-04 | M1-13 | Request, review, grant, reject, suspend/revoke and audit paths have explicit states and authorization |
| MOD-001 | Versioned module manifest validation | 4 | M1-04 | M1-01 | Valid/invalid manifest contract tests, schema/version compatibility and deterministic validation errors |
| MOD-002 | Module lifecycle and readiness/dependencies | 4 | M1-04 | M1-10, M1-14 | Lifecycle transitions, dependency readiness and disabled/suspended execution blocking are tested |
| AGT-001 | Agent manifests define schemas, tools and limits | 4, 8 | M1-05 | M1-11 | Manifest schema validates input/output, capabilities, tools, limits, version and lifecycle |
| AGT-002 | Agents cannot authorize or directly execute tools | 6, 8 | M1-08 | M1-05, M1-11 | Agent output cannot grant permissions; every action reaches the broker and is revalidated |
| AI-001 | Provider-neutral model adapter | 8 | M1-11 | M1-05 | Model-provider contract and adapter tests; business logic does not depend on one provider |
| AI-002 | Structured output validation and prompt-injection controls | 8 | M1-11 | M1-05, M1-14 | Invalid output is rejected; untrusted retrieved content cannot override system policy or tool authorization |
| ORCH-001 | Canonical request lifecycle and preflight | 5 | M1-06 | M1-02, M1-03, M1-04 | Request lifecycle tests verify identity, authorization, policy and capability checks occur in order |
| ORCH-002 | Denied/disabled path does not invoke agent/tool | 5 | M1-06 | M1-05, M1-08, M1-14 | Instrumented negative-path tests prove no agent, broker, adapter or side effect is invoked |
| ORCH-003 | Multi-capability checks before side effects | 5 | M1-06 | M1-03, M1-04, M1-08 | A request requiring multiple capabilities is rejected before any side effect if one check fails |
| STO-001 | Pluggable storage contracts | 1, 2 | M1-01 | M1-09 | Product-agnostic storage ports, explicit capabilities and adapter contract tests |
| STO-002 | In-memory adapter explicitly ephemeral | 2 | M1-09 | M1-01, M1-14 | Runtime metadata and health output clearly report ephemeral/process-local durability |
| STO-003 | Durable adapter deferred; no mandatory PostgreSQL | 2, 12 | M1-01 | M1-09, M1-14 | Local development works without mandatory PostgreSQL; docs preserve the deferred durable-adapter gate |
| STO-004 | Durable production mode cannot silently fall back to memory | 12 | M1-14 | M1-09 | Startup/configuration tests fail when durable mode is requested but unavailable |
| WF-001 | Versioned workflow definitions and valid transitions | 7 | M1-07 | M1-01, M1-10 | Schema/version validation and transition tests reject invalid workflow definitions and transitions |
| WF-002 | Retry/timeout/cancel/wait/resume semantics | 7 | M1-07 | M1-08, M1-09, M1-14 | Lifecycle tests cover retries, timeout, cancellation, wait/resume and duplicate delivery; durability limitations are explicit |
| WF-003 | Idempotency for side effects | 6, 7 | M1-07 | M1-08, M1-09, M1-14 | Repeated requests/events do not duplicate side effects within the guarantees of the selected adapter |
| APR-001 | Approval binds to immutable action digest | 6 | M1-08 | M1-07 | Approval record binds to action digest/version; altered action requires a new approval |
| APR-002 | Expired/rejected approval blocks tool | 6 | M1-08 | M1-07, M1-14 | Expired, rejected, cancelled or invalidated approval cannot pass broker execution |
| TOL-001 | Tool registry and broker revalidate authorization | 6 | M1-08 | M1-03, M1-04, M1-07 | Broker rechecks tenant, permission, entitlement, policy, approval, schema and idempotency |
| TOL-002 | Tool risk levels and approval defaults | 6 | M1-08 | M1-03, M1-07 | Risk classification maps to explicit approval defaults; high-impact tools cannot bypass policy |
| INT-001 | Integration adapter contracts and secret refs | 1, 9 | M1-01 | M1-08, M1-10 | Provider-neutral adapter contracts; credentials represented by references, never plaintext in logs or UI |
| INT-002 | Webhook verification and replay protection | 9, 12 | M1-08 | M1-10, M1-14 | Signature, timestamp/replay and duplicate-delivery tests reject forged or repeated events |
| INT-003 | Mock/live status explicit | 9 | M1-10 | M1-08, M1-14 | Every mock adapter and response identifies mock mode; no mock result is presented as a live operation |
| API-001 | Versioned API/error/pagination contracts | 5, 11 | M1-06 | M1-13, M1-14 | API contract tests cover versioning, error codes, validation, cursor pagination and concurrency conflicts |
| UI-001 | Platform console screen inventory | 11 | M1-13 | M1-04, M1-12 | Platform administration screens and server-side authorization are documented and tested |
| UI-002 | Organization console screen inventory | 11 | M1-13 | M1-03, M1-04, M1-12 | Tenant admin screens cover users, roles, entitlements, integrations and policies with server enforcement |
| UI-003 | Employee experience and approval inbox | 11 | M1-13 | M1-07, M1-08, M1-12 | Employee request/status and approval inbox paths use tenant branding and authorized APIs |
| DOC-001 | Secure document intake and validation | 9 | M1-10 | M1-11, M1-14 | File type/size/content validation, safe storage references and malicious-input rejection |
| DOC-002 | Extraction confidence and human verification | 9 | M1-10 | M1-11, M1-08 | Confidence/validation results route uncertain extraction to human review; no fabricated fields |
| KNOW-001 | Permission-aware retrieval and citations | 9 | M1-10 | M1-11, M1-03, M1-14 | Retrieval filters by tenant and document permission; answers include grounded source references |
| HELP-001 | Helpdesk intake and mock/real ticket adapter boundary | 9 | M1-10 | M1-08, M1-11 | Intake and categorization work with an explicit mock ticket adapter; live ticket creation only when configured |
| BRD-001 | Tenant branding for employee-facing outcomes | 10 | M1-12 | M1-13 | Tenant-specific templates and branding are applied without cross-tenant leakage |
| AUD-001 | Append-only audit event contract | 10 | M1-12 | M1-06, M1-08, M1-14 | Audit contract records actor, tenant, action, outcome and correlation; mutation/deletion protections are tested |
| ANA-001 | Tenant-safe usage/operational analytics | 10 | M1-12 | M1-09, M1-13, M1-14 | Tenant-scoped metrics and usage attribution; cross-tenant aggregation is controlled and tested |
| SEC-001 | Secret redaction and no credential logging | All | M1-14 | M1-01 through M1-13 | Secret scanning, log redaction tests and review of all credential-bearing boundaries |
| SEC-002 | Rate, concurrency and budget limits | 8, 12 | M1-14 | M1-05, M1-08, M1-11 | Enforced request/tool/model limits, concurrency controls and tenant budget behavior under tests |
| SEC-003 | File, webhook, prompt and API input defenses | 5, 8, 9 | M1-14 | M1-06, M1-08, M1-10, M1-11 | Adversarial and malformed input tests across API, webhook, file and AI boundaries |
| OPS-001 | Typed configuration and environment validation | 12 | M1-14 | M1-00, M1-09 | Invalid or missing required configuration fails startup with safe, actionable diagnostics |
| OPS-002 | Monitoring, backup/restore, runbooks | 12 | M1-14 | M1-09, M1-12 | Operational runbooks and monitoring; backup/restore applies to a durable adapter when one is selected |
| REL-001 | Honest release classification | Every phase | M1-00 | M1-01 through M1-14 | Each milestone reports specification, implementation, tests, runtime evidence, limitations and acceptance separately |

### 5.1 Mapping caveats

- `STO-001`, `STO-002` and `STO-003` are primarily foundation/storage-contract requirements. They must not be interpreted as approval to implement a durable database in M1-09.
- `INT-001` belongs to reusable integration contracts and secret-reference boundaries. M1-08 consumes these contracts for brokered execution; M1-10 uses them in business extensions.
- `SEC-001` is not a final-phase-only task. Redaction and safe secret handling must be designed into contracts and enforced at every boundary. M1-14 is accountable for consolidated verification.
- `SEC-002` and `SEC-003` also require implementation in the relevant request, AI, file and tool paths. Final verification cannot compensate for missing controls.
- `REL-001` applies to every milestone. The status of a milestone must never be inferred from its planned completion date or from the existence of source files.
- `TEN-003` requires explicit treatment of cache, queue and file/object boundaries even if those adapters are deferred or represented by local interfaces in the starter.
- `WF-002` and `WF-003` must state the actual guarantees of the selected execution/storage adapter. Process-local in-memory behavior must not be represented as durable or distributed behavior.

## 6. Cross-phase dependency model

The proposed Plan B sequence has the following high-level dependencies:

1. **M1-00 — Governance and baseline**
   - Establishes repository constraints, source authority, coding standards and evidence expectations.
   - Must not be treated as implementation of the platform capabilities themselves.
2. **M1-01 — Reusable contracts**
   - Provides stable interfaces for identity, storage, integrations and shared domain contracts.
   - Must remain product-agnostic.
3. **M1-02 and M1-03 — Trust and authorization**
   - Identity and tenant resolution must precede authorization decisions.
   - Entitlement, permission and policy must remain separate checks.
4. **M1-04 and M1-05 — Extension and agent definitions**
   - Extension and agent manifests must be versioned and validated.
   - Agent registration must not imply tenant entitlement or employee authorization.
5. **M1-06 — Request gateway**
   - Consumes identity, authorization and capability lifecycle contracts.
   - Denied/disabled paths must stop before specialized agents and tools.
6. **M1-07 — Workflow lifecycle**
   - Owns business execution state, transitions, waits, retries, cancellation and resumption.
   - Agents do not own business workflow state.
7. **M1-08 — Broker and approvals**
   - Tool execution must revalidate the relevant controls.
   - Approval binds to the exact action and cannot be reused for altered actions.
8. **M1-09 — Storage and background execution**
   - Must implement only the storage scope authorized by ADR-008.
   - In-memory mode remains explicitly ephemeral.
   - Durable queue/state work remains a production gate unless the owner approves a changed decision.
9. **M1-10 and M1-11 — Business extensions and AI**
   - Initial vertical slices consume the foundation and broker/workflow contracts.
   - AI outputs remain untrusted and cannot authorize actions.
10. **M1-12 and M1-13 — Operations and experience**
    - Branding, audit and analytics are platform capabilities.
    - User interfaces must use server-side authorization and tenant-scoped APIs.
11. **M1-14 — Consolidated release verification**
    - Verifies isolation, security, reliability, deployment and honest release classification.
    - Passing M1-14 does not make deferred production capabilities implemented.

### 6.1 Dependency gates

A milestone should not consume an unstable upstream contract without recording the dependency and compatibility risk. In particular:

- Authorization must not be built on caller-supplied tenant or actor identity.
- Request orchestration must not bypass the entitlement and authorization boundaries.
- Agent runtime must not expose direct external action execution.
- Workflow execution must not claim durable resume when the adapter is process-local.
- Approval must not be a boolean flag supplied by a request or agent.
- Integration adapters must not receive credentials through ordinary configuration or logs.
- Dashboard visibility must not be treated as permission enforcement.

## 7. MVP-1 scope and deferred capability boundaries

| Capability | MVP-1 treatment | Boundary / qualification |
|---|---|---|
| Reusable foundation | Included | Product-agnostic contracts; no dependency on NIOP modules |
| Modular monolith | Included | Separate processes only where justified; not eight microservices |
| Trusted identity and tenant context | Included | Development simulator may exist only behind explicit non-production controls |
| RBAC, entitlement and policy | Included | Independent checks; deny by default |
| Extension/module registry | Included | Explicit manifests, validation, lifecycle and tenant enablement |
| Agent registry and bounded runtime | Included | Allowlisted tools, schemas, limits and provider abstraction |
| Request gateway and orchestration | Included | Denied/disabled requests stop before agents and tools |
| Workflow and approvals | Included | Contracts and reference scenarios; guarantees limited by adapter capability |
| Tool broker | Included | Sole path for agent-initiated external actions |
| Integration framework | Included | Contracts and mock adapters; mock/live status explicit |
| Document Intelligence | Included | Safe intake, extraction boundary, confidence and human verification |
| Knowledge Assistant | Included | Tenant- and permission-aware retrieval with citations |
| IT Helpdesk | Included | Intake and mock/real adapter boundary |
| Operational analytics | Included | Platform execution and usage metrics; estimated savings clearly labeled |
| Branding and notifications | Included | Organization-branded employee-facing outcomes |
| Platform and organization consoles | Included as MVP-1 experience scope | Server-side authorization; no UI-only security |
| Durable database adapter | Deferred | No mandatory PostgreSQL; ADR-008 remains in force |
| Durable queue/outbox | Deferred production gate | Required before reliable multi-instance durable workflows |
| Production-ready external connectors | Not assumed | Microsoft, Google, Slack and other live connectors require separate implementation and verification |
| Third-party/customer executable extensions | Deferred | No arbitrary code execution in the API |
| Full SaaS billing/subscription/tax engine | Out of scope | Initial entitlement may be platform-admin controlled |
| Autonomous payments/procurement commitments | Out of scope | High-impact actions require explicit human approval; autonomous commitments are not an MVP-1 promise |
| ERP/HRMS/CRM replacement | Out of scope | NIOP coordinates and augments existing systems |
| Unrestricted autonomous agents | Out of scope | Bounded, permission-scoped, broker-mediated execution only |

## 8. Extension and agent lifecycle clarification

The product model requires several distinct states. They must not be collapsed into a single "enabled" flag.

### 8.1 Extension/module lifecycle

The platform should distinguish:

1. Platform publication and review.
2. Tenant entitlement.
3. Tenant installation.
4. Tenant configuration.
5. Tenant activation.
6. Health and readiness.

A published extension is not automatically entitled to a tenant. An entitled extension is not automatically installed. An installed extension is not automatically configured or enabled. An enabled extension is not proof that its dependencies are healthy.

### 8.2 Agent lifecycle and selection

An extension may:

- Operate without an agent.
- Have an optional agent.
- Require one or more agents for a specific capability.
- Support multiple selectable agents for the same capability.

Agents are independently registered and reusable. A tenant must only be able to select supported, compatible and entitled agents. An agent invocation must still be scoped to tenant, extension, capability, permissions, policy and tool allowlists.

### 8.3 Current contract gaps to resolve

The earlier repository audit identified these areas requiring explicit treatment:

- Module manifests have `requiredAgents`, but do not yet express the complete optional/supported agent relationship model.
- Full extension publication, tenant entitlement, installation, configuration and activation lifecycles are not established by the starter manifests alone.
- The `knowledge-assistant` manifest and current demo implementation have a grounding gap; a manifest declaration does not establish a working grounded retrieval capability.
- The `it-helpdesk` module refers to `it-support-agent`, but a matching agent manifest was not found in the earlier audit.
- Workflow JSON definitions are descriptive designs; they do not by themselves establish durable workflow transitions, retry, cancellation, wait/resume or approval behavior.

These are audit findings to revalidate during implementation planning, not evidence that the capabilities have since been corrected.

## 9. Storage and ADR-008 constraint

ADR-008 is accepted for the starter baseline and must be treated as controlling unless the owner explicitly changes it.

### Included now

- Product-agnostic storage ports.
- In-memory development adapter.
- Explicit ephemeral durability metadata.
- Tenant-scoped repository contracts.
- Concurrency/version and idempotency contracts.
- Adapter capability reporting.
- Tests for repository-boundary tenant scoping.

### Not included by default

- Mandatory PostgreSQL.
- Database-specific migrations as a prerequisite for local MVP development.
- Claims of persistence across restart from in-memory state.
- Claims of safe multi-instance workflow execution using process-local state.
- Silent fallback from a requested durable mode to in-memory mode.

### Production gate

Before production workflows depend on durable state, the owner must approve a durable storage and queue strategy and require evidence for atomic idempotency, concurrent updates, backup/restore, retention, recovery and tenant isolation.

**Mapping rule:** M1-09 may implement and verify the authorized adapter abstraction and in-memory behavior. It must not silently become a durable database implementation milestone.

## 10. Evidence and acceptance policy

Each requirement must have a traceable evidence record. The evidence must identify the actual implementation and verification artifacts.

### 10.1 Minimum evidence fields

For every requirement:

- Requirement ID and exact baseline wording.
- Accountable milestone.
- Implementation file paths.
- Public contract/schema/manifest references where applicable.
- Unit test identifiers.
- Contract test identifiers.
- Integration/security/E2E test identifiers where applicable.
- Actual test command and result.
- Runtime verification evidence where the requirement needs runtime behavior.
- Known limitations and deferred behavior.
- Status and status-change rationale.
- Owner acceptance reference, when accepted.

### 10.2 Status vocabulary

The existing traceability baseline uses:

- `NS` — Not started
- `IP` — In progress
- `I` — Implemented
- `T` — Tested
- `A` — Accepted
- `D` — Deferred

The engineering specification also describes a human-readable status vocabulary. The repository should preserve a single clearly documented translation between the two rather than allowing inconsistent labels.

**Status interpretation:**

- A manifest, interface or stub is not proof of working behavior.
- Implemented is not tested.
- Tested is not accepted.
- A passing unit test is not necessarily runtime or security verification.
- A phase report is not owner acceptance unless the owner explicitly accepts it.
- Deferred must include a reason, boundary and any release impact.
- Production-ready must not be claimed while required production gates remain open.

### 10.3 Minimum verification expectations by requirement type

| Requirement type | Required evidence |
|---|---|
| Architecture and package boundaries | Dependency graph and automated import-direction test |
| Identity and tenant context | Forged identity/tenant tests, membership tests and trusted resolver tests |
| Authorization and entitlement | Deny-by-default, resource-level and independent entitlement/permission tests |
| Extension and agent registries | Valid/invalid manifest, version compatibility and lifecycle tests |
| Orchestration | Instrumented denied-path and preflight ordering tests |
| Storage | Tenant isolation, ephemeral-mode, concurrency and idempotency contract tests |
| Workflow | State transition, retry, timeout, cancel, wait/resume and duplicate-event tests |
| Approval and broker | Action digest, approver authorization, expiry and execution-time revalidation tests |
| Integrations | Signature, replay, secret-reference and explicit mock-mode tests |
| AI | Structured output, prompt injection, tool allowlist and budget tests |
| Business extensions | Vertical-slice scenario tests with mock/live status made explicit |
| Branding and UI | Tenant isolation, server-side authorization and employee-facing outcome tests |
| Audit and analytics | Append-only contract, correlation, tenant attribution and cross-tenant access tests |
| Operations and release | Configuration, monitoring, recovery, deployment and security evidence |

## 11. Unresolved owner decisions

These decisions must be resolved before treating the proposed M1 mapping as the approved implementation baseline.

| Decision ID | Owner decision required | Current position | Impact if unresolved |
|---|---|---|---|
| OD-01 | Which milestone plan governs: repository Section 19 Plan A, granular Plan B, or an explicitly reconciled plan? | Pending | M1 references remain ambiguous; phase reporting may diverge |
| OD-02 | Does original Phase 0–12 remain the canonical phase sequence with M1 milestones acting only as a decomposition? | Recommended, pending approval | Risk of two competing sources of implementation order |
| OD-03 | Does ADR-008 remain unchanged for MVP-1? | Accepted Option A baseline; no change approved | M1-09 scope and production claims remain constrained |
| OD-04 | Which vertical slices are mandatory for MVP-1 acceptance? | Engineering specification names knowledge, document intelligence, IT helpdesk and workflow/approvals | Scope and acceptance test planning cannot be finalized without confirmation |
| OD-05 | Are Workflow Automation and Operational Analytics separate installable extensions in MVP-1, or platform capabilities/reference workflows? | Not conclusively resolved by the mapping sources | Extension catalogue and module boundaries may change |
| OD-06 | What is the MVP-1 channel delivery commitment? | Web portal is a reference priority; Teams, Graph/Outlook, Slack and Google are listed priorities, but production connectors are not assumed | M1 channel scope and integration effort may expand |
| OD-07 | What is the minimum platform UI required for acceptance? | Platform console, organization console and employee experience are specified | Screen inventory and E2E acceptance scope remain open |
| OD-08 | Which identity provider or authentication integration is selected for production? | Provider abstraction required; development simulator only for local use | Production identity integration cannot be claimed complete |
| OD-09 | Which durable storage/queue strategy will be selected for production, and when? | Deferred under Option A | Multi-instance durable production remains blocked |
| OD-10 | What is the approval policy for high-impact and irreversible tools? | Human approval required by default for high-impact actions | Tool risk defaults and separation-of-duties tests need final policy |
| OD-11 | What are the exact release classifications and gates for MVP-1 demonstration, pilot and production? | Honest release classification required; detailed owner sign-off still needed | Risk of overstating release readiness |

No decision above should be silently inferred from a milestone label or existing source-code structure.

## 12. Conflicts and interpretation hazards

1. Two milestone plans: Plan A is in repository Section 19; Plan B is a proposed alternative. Neither should be silently substituted for the other.
2. Original phases versus M1 milestones: The original Phase 0–12 sequence is explicit in the engineering specification. M1 milestones need a formal relationship to that sequence.
3. Storage scope: The name “storage, persistence and background execution” in proposed M1-09 could be misread as approval for durable persistence. ADR-008 does not authorize that by default.
4. Security timing: Security cannot be postponed until M1-14. M1-14 is a consolidated verification gate; security controls must be present in every relevant implementation milestone.
5. Agent versus workflow responsibility: Agents are bounded workers. Workflow state, approvals, retries and business transitions remain platform-controlled.
6. Entitlement versus authorization: A tenant's entitlement to a capability does not grant every employee permission to use it.
7. Publication versus activation: Publishing an extension does not automatically install, configure or activate it for a tenant.
8. Mock versus live integrations: A mock adapter must be unmistakably labelled. It cannot be reported as a completed live integration.
9. Manifest versus implementation: A declared module, agent, tool or workflow is not proof of functional implementation.
10. In-memory versus durable behavior: Process-local state cannot be represented as restart-safe, distributed or production durable.
11. Status versus acceptance: An implementation report, passing test suite or generated AGY output does not independently establish owner acceptance.
12. Cross-cutting requirements: Security, configuration, isolation and honest release classification must be checked throughout the project, not merely at the final milestone.

## 13. Recommended approval sequence

The following is a proposed governance sequence, not an implementation authorization:

1. Review and approve the governing M1 plan.
2. Confirm whether Phase 0–12 remains canonical and how M1 milestones map to it.
3. Confirm the Option A storage boundary and retain ADR-008 unless explicitly changed.
4. Resolve the vertical-slice, channel and UI scope decisions that affect acceptance.
5. Approve the requirement-to-milestone mapping and accountable milestone owners.
6. Update the traceability baseline and AGY execution instructions only after those decisions are recorded.
7. Begin implementation only after the owner explicitly authorizes the next implementation activity and its scope.

## 14. Repository change and implementation status

This draft was prepared for review outside the repository.

- No repository files were created or updated.
- No GitHub commit, branch, pull request or issue was created.
- No implementation phase was started.
- No requirement status was changed.
- No phase or milestone was formally accepted.
- No owner decision was inferred.

If approved, the next repository change would be to add this document as:

`specs/NIOP_MVP1_REQUIREMENT_PHASE_MAPPING.md`

That repository change requires explicit authorization.

---

**End of draft — NIOP MVP-1 Requirement-to-Phase Mapping, v0.1**
