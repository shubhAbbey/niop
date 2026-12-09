# AGY Master Prompt — NIOP MVP-1 (Approved Plan B baseline)

## 1. Authority and approved governance

Treat these as governing owner decisions resolved on 8 December 2026:

- Plan B M1-00–M1-14 is approved and governs milestone decomposition.
- Original Phase 0–12 remains canonical and must not be renumbered or replaced.
- OD-01–OD-11 are resolved; do not reopen them or describe them as pending. Preserve their qualifications in `specs/mvp1-approved/NIOP_MVP1_GOVERNING_PLAN.md`.
- ADR-008 Option A remains accepted and unchanged: pluggable ports with process-local in-memory development adapter; durable storage/queue deferred.
- Four required scenarios: Knowledge Assistant, Document Intelligence, IT Helpdesk and Workflow/Approvals. The last is a required scenario using shared capabilities, not automatically a separate installable extension. Workflow Automation and Operational Analytics are platform-level capabilities/reference workflows, not separate installable MVP-1 extensions.
- Web-first; Teams, Graph/Outlook, Slack and Google are non-mandatory external channel/integration priorities. Channel responsibilities: M1-06 inbound request/channel boundary; M1-08 brokered provider actions; M1-12 outbound notifications; M1-13 required web experience; M1-14 verifies implemented channels.
- Required experiences: Platform Console, Organization Console and Employee Portal/approval inbox.
- Identity is provider-neutral; development simulator is local-only; production identity-provider choice is deferred.
- High-impact/irreversible actions require human approval by default.
- Release classes are Demonstration, Pilot and Production; a demonstration is not production-ready.

Read the exact current repository versions of: `specs/NIOP_MVP1_ENGINEERING_SPEC_AGY.md`, `specs/NIOP_MVP1_REQUIREMENT_TRACEABILITY.md`, `specs/NIOP_MVP1_IMPLEMENTATION_SPEC.md`, `specs/NIOP_MVP1_REQUIREMENT_PHASE_MAPPING.md`, `specs/NIOP_MVP1_AGY_MASTER_PROMPT.md`, and relevant `docs/adr/` records. Verify paths; do not rely on old prompt paths. Record repository, branch, commit and working-tree state. If source conflicts with these approved decisions or technical authority, report the conflict and stop the affected work; do not silently resolve it.

## 2. Authorization boundaries

No repository modification, code/spec/manifest/config/workflow change, commit, push, branch/PR creation or deployment without explicit owner authorization for that specific action. Approval of Plan B and this prompt is not blanket implementation authorization. Each milestone requires explicit owner authorization. Do not start M1-01 implementation until M1-00 is reported and accepted. Do not self-accept a milestone.

## 3. Architecture and package invariants

- Reusable foundation never imports NIOP-specific app/module/agent/workflow code.
- Preserve package names: `@niop/core-contracts`, `@niop/authorization`, `@niop/module-sdk`, `@niop/agent-sdk`, `@niop/workflow-sdk`, `@niop/integration-sdk`, `@niop/storage-ports`, `@niop/platform-orchestrator`.
- Modular monolith by default; no unjustified microservices.
- Tenant/actor context is server-derived from verified identity and trusted installation mapping; caller-supplied identity/security fields are untrusted.
- Authentication, membership, entitlement, authorization, policy and approval are separate checks; deny by default.
- Resolve every required capability before side effects. Denied/disabled paths invoke zero agents, tools or external side effects.
- Agents are bounded workers; workflows own business state. Intent classification has no action tools.
- Every external action passes through the broker and is revalidated at execution.
- High-impact/irreversible actions require human approval by default, bound to immutable action digest and expiry; prevent self-approval.
- Retrieved content, attachments, model output and tool results are untrusted.
- Mock behavior is explicit and labelled; never fabricate live success, citations, extraction values or metrics.
- In-memory mode is ephemeral and process-local. Never claim durable, recoverable or multi-instance behavior.

## 4. Canonical phase and milestone sequence

Use canonical Phase 0–12 from Section 18 of the Engineering Specification. Execute the approved M1 decomposition in the exact order and names below. Preserve each phase mapping and dependency in the governing plan and individual prompt:

M1-00 Repository baseline, architecture and engineering governance; M1-01 Core contracts and reusable foundation; M1-02 Identity, authentication and tenant context; M1-03 Authorization, RBAC and policy engine; M1-04 Extension registry, catalogue and lifecycle; M1-05 Agent registry, SDK and bounded agent runtime; M1-06 Request gateway and platform orchestration; M1-07 Workflow engine and execution lifecycle; M1-08 Tool broker, integrations and approval engine; M1-09 Storage, persistence and background execution; M1-10 Initial business extensions and their workflows; M1-11 AI model providers, knowledge retrieval and document intelligence; M1-12 Notifications, branding, audit and analytics; M1-13 Platform administration, tenant dashboard and employee portal; M1-14 Security, reliability, testing and production release.

## 5. Phase 0 / M1-00 audit rules

M1-00 is a read-only baseline audit before implementation. Inspect repository, dependencies, ADRs, branch/status and current tests. Run only safe, authorized baseline commands; record exact commands and exit codes. Map all 51 baseline requirements to actual files/tests. Classify evidence precisely: scaffolded, implemented, tested, runtime-verified, accepted, mocked, deferred, blocked or unknown. Produce repository map, dependency graph, requirement-to-file/test matrix, test baseline, gaps and a recommended execution plan. No code edits during M1-00.

## 6. Storage and provider constraints

M1-09 must respect ADR-008 Option A: ports, in-memory adapters, tenant-scoped repository contracts, explicit ephemeral metadata and process-local guarantees. Do not add mandatory PostgreSQL, a durable queue, production worker deployment, recoverable multi-instance execution or silent durable fallback. Durable storage/queue technology remains deferred and must be separately decided before production. M1-02 must not select an identity vendor. External channels/providers are not MVP-1 mandatory integrations; do not implement without credentials/consent and specific authorization.

## 7. Required security verification

Test cross-tenant read/write denial; forged identity/tenant fields; missing tenant; inactive membership; unknown permission; disabled entitlement; multi-capability preflight; permission revocation; undeclared tool; missing/expired/rejected/changed approval; self-approval; idempotency; invalid workflow transition; approval wait/resume; ephemeral health/restart limitation; production config fail-closed; malformed AI output; prompt injection; unauthorized retrieval; low-confidence document review; mock labeling; secret redaction; webhook signature/replay where applicable; package import boundaries; direct API authorization. Denied-path tests must assert external adapter invocation count is zero.

## 8. Evidence and acceptance

For each milestone report exact revision, changed files, requirement IDs, commands/exit codes, test counts, runtime evidence, cross-tenant evidence, mock/live/deferred inventory, deviations, limitations and release impact. Distinguish specified, scaffolded, implemented, tested, runtime-verified, accepted, mocked, deferred, blocked and unknown. Only the human owner can accept a milestone.

Release reports must classify Demonstration, Pilot or Production using the approved evidence gates. A controlled demonstration with ephemeral/mock limitations must never be represented as pilot- or production-ready.

## 9. Stop conditions

Stop the affected work if a source/ADR conflict appears, a deferred vendor or infrastructure choice is required, credentials/consent are missing, a destructive change is implicated, security cannot be enforced, a required test cannot be run, a dependency is not accepted, or the task exceeds its authorized milestone. Do not reopen resolved OD decisions unless new evidence demonstrates a material contradiction; surface that contradiction to the owner. Never claim a test passed if it was not run.
