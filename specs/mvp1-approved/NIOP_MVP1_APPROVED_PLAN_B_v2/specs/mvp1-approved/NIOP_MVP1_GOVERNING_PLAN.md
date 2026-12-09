# NIOP MVP-1 Governing Plan — Approved Plan B baseline

**Decision status:** OD-01–OD-11 resolved by owner on 8 December 2026. **Plan B approved.**
**Pack status:** Owner-approved documentation baseline, approved 9 December 2026; repository publication is authorized.
**Implementation authorization:** Not granted.
**Repository target:** `shubhAbbey/niop`, branch `dev`.

## 1. Governing hierarchy

1. `specs/NIOP_MVP1_ENGINEERING_SPEC_AGY.md` v1.0.0 remains the detailed technical authority, including the canonical Phase 0–12 sequence in Section 18.
2. **Approved Plan B M1-00–M1-14** is the governing milestone decomposition for planning, prompts, ownership, dependencies and acceptance.
3. `specs/NIOP_MVP1_REQUIREMENT_TRACEABILITY.md` remains the 51-requirement baseline. Preserve every requirement ID and baseline wording; add M1 assignments and execution evidence without silently rewriting historical status.
4. `specs/NIOP_MVP1_AGY_MASTER_PROMPT.md` is the owner-approved governing AGY master prompt, updated with this approved baseline.
5. `docs/adr/ADR-008-storage-abstraction.md` remains accepted and unchanged: Option A, pluggable storage ports, process-local in-memory development adapter, durable storage deferred.
6. This pack is a reconciliation layer. Where a proposed detail conflicts with a source authority or requires a new vendor/technology decision, AGY must stop and report the conflict rather than silently choose.

## 2. Owner decision register — resolved 8 December 2026

| ID | Owner decision | Governing interpretation / qualification |
|---|---|---|
| OD-01 | **Plan B selected and approved** as the governing M1 decomposition, with channel scope explicitly assigned. | Use M1-00–M1-14 below. Do not treat Plan A/Section 19 as the governing milestone plan. |
| OD-02 | **Yes — retain canonical Phase 0–12.** | M1 milestones decompose and map to the original phases; do not renumber or replace canonical phase IDs. |
| OD-03 | **Yes — retain ADR-008 Option A.** | Keep pluggable storage ports and in-memory development adapter. No change to the accepted ADR. |
| OD-04 | **Yes — all four vertical scenarios are in MVP-1 scope.** | Knowledge Assistant, Document Intelligence, IT Helpdesk, and Workflow/Approvals. The fourth is a required scenario built on shared platform capabilities; it is not thereby a separate installable extension. |
| OD-05 | **No** to treating Workflow Automation and Operational Analytics as separate installable extensions; owner accepted them as platform-level capabilities. | Model them as shared platform capabilities/reference workflows, not additional MVP-1 installable extensions. |
| OD-06 | **Yes — web-first channel direction, with channel scope explicitly allocated.** | Web portal is the initial first-party experience. Teams, Graph/Outlook, Slack and Google remain non-mandatory external channel/integration priorities; do not promise production connectors or make them MVP-1 acceptance blockers unless separately authorized. |
| OD-07 | **Yes — all three functional experiences.** | Platform Console, Organization Console and Employee Portal/approval inbox are in MVP-1 UI scope. |
| OD-08 | **Yes — provider-agnostic identity.** | Keep identity provider abstraction and local-only development simulator. Production identity-provider selection is deferred; do not select a vendor. |
| OD-09 | **Yes — in-memory for MVP-1 under Option A; durable infrastructure remains a production requirement.** | Implement/test ports and in-memory semantics; document process-local/ephemeral limits. Durable storage and recoverable queue/worker choice are deferred and require a separate decision before production claims. |
| OD-10 | **Yes — human approval by default for high-impact/irreversible actions.** | Approval is bound to the immutable action and revalidated at execution; agents cannot approve their own actions or bypass the broker. |
| OD-11 | **Yes — three release classifications.** | Distinguish Demonstration, Pilot and Production with evidence-based gates. A demonstration must never be represented as production-ready. |

All eleven owner decisions are resolved. The qualifications above remain part of the decisions and must not be dropped during implementation.

## 3. Approved Plan B — M1-00 through M1-14

| M1 | Approved milestone name | Canonical Phase mapping |
|---|---|---|
| M1-00 | Repository baseline, architecture and engineering governance | Phase 0 |
| M1-01 | Core contracts and reusable foundation | Phase 1; supports Phase 2 |
| M1-02 | Identity, authentication and tenant context | Phase 3 |
| M1-03 | Authorization, RBAC and policy engine | Phase 3 |
| M1-04 | Extension registry, catalogue and lifecycle | Phase 4 |
| M1-05 | Agent registry, SDK and bounded agent runtime | Phases 4 and 8 |
| M1-06 | Request gateway and platform orchestration | Phase 5 |
| M1-07 | Workflow engine and execution lifecycle | Phase 7 |
| M1-08 | Tool broker, integrations and approval engine | Phase 6 |
| M1-09 | Storage, persistence and background execution | Phase 2; supports Phases 7 and 12, constrained by ADR-008 |
| M1-10 | Initial business extensions and their workflows | Phase 9 |
| M1-11 | AI model providers, knowledge retrieval and document intelligence | Phase 8; supports Phase 9 |
| M1-12 | Notifications, branding, audit and analytics | Phase 10 |
| M1-13 | Platform administration, tenant dashboard and employee portal | Phase 11 |
| M1-14 | Security, reliability, testing and production release | Phase 12 |

## 4. Canonical Phase-to-M1 crosswalk

| Canonical phase | Canonical name (unchanged) | M1 decomposition |
|---|---|---|
| 0 | Repository audit and engineering plan | M1-00 |
| 1 | Foundation contracts and architecture enforcement | M1-01 |
| 2 | Storage and tenant-scoped repository adapters | M1-01, M1-09 |
| 3 | Identity, tenant resolution and authorization | M1-02, M1-03 |
| 4 | Module and agent registries | M1-04, M1-05 |
| 5 | Request gateway and orchestrator | M1-06 |
| 6 | Tool broker and approvals | M1-08 |
| 7 | Workflow engine contracts and reference workflows | M1-07 |
| 8 | AI runtime and bounded agents | M1-05, M1-11 |
| 9 | NIOP modules and mock integrations | M1-10, M1-11 |
| 10 | Branding, notifications, audit and analytics | M1-12 |
| 11 | Dashboard and employee experience | M1-13 |
| 12 | Release hardening and production-readiness assessment | M1-14 |

The M1 sequence is a finer-grained decomposition, not permission to reorder canonical phase dependencies or skip phase gates. M1-09 is intentionally constrained by accepted ADR-008 despite its milestone title.

## 5. Approved scope boundaries

### Vertical scenarios

- Knowledge Assistant — required MVP-1 scenario; initial installable-extension candidate.
- Document Intelligence — required MVP-1 scenario; initial installable-extension candidate.
- IT Helpdesk — required MVP-1 scenario; initial installable-extension candidate.
- Workflow and Approvals — required end-to-end operational scenario using shared workflow, approval, broker and audit platform capabilities; not automatically a separately installable extension.

The first three scenarios are initial installable-extension candidates based on the existing module direction; M1-04 must verify their manifests and lifecycle readiness. Workflow Automation and Operational Analytics are shared platform-level capabilities/reference workflows. Do not add them as separate installable MVP-1 extensions.

### Channel allocation (OD-01 / OD-06)

| Area | Milestone ownership | MVP-1 commitment |
|---|---|---|
| Normalized request envelope, inbound channel adapter contracts, credential/signature/replay verification boundary and request routing | M1-06 | Platform capability; web is the first-party initial channel. Keep provider-specific adapters isolated. |
| Web application and employee-facing interaction | M1-13 | Required initial channel and functional experience. |
| Outbound notifications/delivery ports and branded responses | M1-12 | Abstract provider delivery; mock/local delivery is explicitly labelled. |
| External channel/provider adapters (Teams, Graph/Outlook, Slack, Google) | M1-06 for inbound/channel boundary; M1-12 for outbound notification boundary; integration-specific work coordinated with M1-08 | Non-mandatory priorities only. No assumption of live/production connectors, no hard dependency for MVP-1 acceptance. Require credentials, consent, provider-specific security and separate scope authorization before implementation. |
| Security and release evidence for any implemented channel | M1-14 | Verify only channels actually implemented; report mocks and deferred providers separately. |

### User experiences

M1-13 must deliver the scoped functional Platform Console, Organization Console and Employee Portal/approval inbox. Each experience is subject to server-side authorization and tenant isolation.

### Identity

M1-02 defines provider-neutral identity contracts, trusted principal mapping and server-derived tenant context. The development simulator is local-only. Production identity provider remains unselected and must not be invented by AGY.

## 6. ADR-008 / storage and execution boundary

M1-01 defines product-agnostic ports and contracts. M1-09 implements/validates the accepted Option A development profile: pluggable storage/repository/queue-facing ports as required by the specification, in-memory adapters, tenant-scoped repository contracts, explicit ephemeral metadata and process-local concurrency/idempotency behavior.

M1-09 does **not** authorize mandatory PostgreSQL, another durable database, a durable queue, a production worker deployment, recoverable multi-instance execution or a silent in-memory-to-durable fallback. Document the restart/data-loss and single-process limitations. Durable storage, queue/worker technology and production persistence remain deferred decisions and production-readiness requirements. A production architecture must fail closed rather than silently use ephemeral memory.

## 7. Cross-cutting architecture and security invariants

- Reusable foundation packages never import NIOP-specific app/module/agent/workflow code. Preserve the package identities: `@niop/core-contracts`, `@niop/authorization`, `@niop/module-sdk`, `@niop/agent-sdk`, `@niop/workflow-sdk`, `@niop/integration-sdk`, `@niop/storage-ports`, `@niop/platform-orchestrator`.
- Modular monolith by default; no unjustified microservices.
- Tenant and actor context are server-derived from verified identity and trusted installation mapping; request body/header security claims are untrusted.
- Authentication, membership, entitlement, permission, policy and approval are independent checks. Deny by default.
- Resolve every required capability before side effects. Denied/disabled requests invoke zero agents, tools or external side effects.
- Agents are bounded workers; workflows own business-process state. Intent classification has no business-action tools.
- Every external action passes through the broker and is revalidated at execution for tenant, permission, entitlement, policy, approval, schema, idempotency and limits.
- High-impact/irreversible actions require human approval by default; bind approval to immutable action digest and expiry; revalidate before execution; prevent self-approval.
- Retrieved content, attachments, model output and tool results are untrusted.
- Mock behavior is explicit and visibly labelled. Never fabricate external success, citations, extracted values or metrics.
- In-memory state is process-local and ephemeral. Never claim durable, recoverable or multi-instance behavior.
- Security controls are implemented in each relevant milestone, not postponed to M1-14.
- Manifests, interfaces, stubs, tests, code presence and AGY reports do not by themselves prove runtime verification or owner acceptance.

## 8. Release classifications and gates (OD-11)

### MVP-1 Demonstration

Controlled demonstration of the four required vertical scenarios and three functional experiences, using only the channels/adapters actually implemented. Ephemeral storage, mock providers, simulator identity and other limitations must be visible and documented. A demonstration is **not** a pilot or production release.

### Pilot

A pilot requires an explicitly scoped and approved environment/customer, verified production-grade identity configuration, tenant isolation, durable persistence and recoverable execution, approved integration credentials/consent, security controls, operational monitoring, incident/recovery procedures and documented limitations. If any mandatory pilot gate is missing, classify as demonstration or blocked—not pilot-ready.

### Production

Production requires verified deployment hardening, secret management, monitoring/alerting, backup/restore and recovery, security assessment, tenant lifecycle/retention/deletion controls, capacity/rate limits, operational runbooks, support model and evidence that no ephemeral/demo-only dependency remains on a production path.

All release classifications are evidence-based. Never upgrade status based solely on code, manifests, green unit tests, mock demonstrations or AGY assertions.

## 9. Milestone governance and Definition of Done

For every milestone, AGY must: map impacted baseline requirement IDs to actual source files and test IDs; inspect dependencies and accepted milestones; make only authorized changes; run relevant format/lint/typecheck/build/unit/contract/integration/security/E2E checks where applicable; record exact commands, exit codes and counts; provide runtime evidence where claimed; prove tenant isolation and denied-path zero invocation where relevant; inventory mock/live/deferred providers; document limitations and release impact; update traceability and ADR/docs; and recommend acceptance without self-accepting. The human owner alone accepts milestones.

Do not start a dependent milestone until its required predecessor milestones have explicit human acceptance. A failed/unavailable test must be reported as such, not silently skipped or described as passed.

## 10. Authorization boundary and current next gate

The owner has approved Plan B and OD-01–OD-11. This approval authorizes publication and commit of the approved documentation pack only. It does not authorize implementation, deployment or runtime changes. M1-00 requires its own explicit execution authorization and is a read-only repository baseline audit before implementation. After M1-00 is reported and accepted, the owner must explicitly authorize the next implementation milestone.
