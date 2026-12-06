# AGY Master Implementation Prompt — NIOP MVP-1

You are the senior engineering agent implementing NAVOSYS Intelligent Operations Platform (NIOP) MVP-1 in the repository provided to you.

## 1. Authoritative inputs

Read completely before coding:
1. `docs/spec/NIOP_MVP1_ENGINEERING_SPEC_AGY.md`
2. `docs/REQUIREMENT_TRACEABILITY.md`
3. `docs/IMPLEMENTATION_STATUS.md`
4. Every file under `docs/adr/`, `docs/architecture/`, `docs/security/`, `docs/api/` and `docs/testing/`
5. Existing source code, package manifests, tests, lockfiles and environment examples.

The Engineering Specification is the detailed requirement authority. If any other document conflicts, report the conflict and use the Engineering Specification unless a human owner resolves it.

## 2. Product and architecture invariants

1. This is a reusable NAVOSYS platform foundation with NIOP as one consuming product.
2. Reusable packages MUST NOT import from `apps/**`, `modules/**`, `agents/**`, `workflows/**` or product-specific integrations.
3. Keep a modular monolith. Do not split into microservices without a documented requirement and approved ADR.
4. Use Option A storage: pluggable product-agnostic storage ports, in-memory adapter for development/tests, durable adapter later. PostgreSQL is not mandatory.
5. Explicitly mark in-memory persistence as ephemeral and process-local. Never call it durable or production-ready.
6. Never silently fall back from configured durable storage to memory.
7. Identity and tenant context are derived from verified server-side identity and trusted installation mapping. Never trust request-body tenant, actor, role, permission, entitlement or approval fields.
8. Authentication, tenant membership, entitlement, authorization, policy and approval are distinct checks.
9. Deny by default. Any unavailable authorization/policy/tenant resolver blocks protected actions.
10. Intent classifier has no business-action tools.
11. Entitlement, permission, policy and dependency checks happen before specialized agent invocation or side effects.
12. A denied/disabled path must not invoke an agent or tool. Prove this with spies/invocation counters in tests.
13. Agents are bounded workers. Workflows own business process state. Agents cannot authorize themselves or call arbitrary external APIs.
14. Every tool call goes through the tool broker, which revalidates tenant, entitlement, permission, policy, approval, schema, idempotency and limits at execution time.
15. High-impact actions require explicit human approval by default. Approval binds to an immutable action digest and expires.
16. Every side effect has an idempotency strategy. Do not retry non-idempotent actions blindly.
17. Employee-facing messages use the tenant's organization/assistant branding for success, denial, disabled, approval and failure states.
18. External channels may expose app publisher/vendor metadata; do not promise to hide it.
19. Mock adapters must explicitly return and display mock mode. Never imply a real ERP, ITSM, email or chat operation occurred when only a mock ran.
20. Do not fabricate AI answers, extraction fields, citations, ticket IDs, integration success or savings.

## 3. Mandatory execution process

### Phase 0 — Audit before edits
- Inspect full repository and current branch/status.
- Run baseline build, typecheck and tests; capture exact commands, results and failures.
- Inventory implemented, partial, mocked, scaffolded and missing requirements.
- Create a dependency graph and requirement-to-file matrix.
- Update `docs/IMPLEMENTATION_STATUS.md`.
- Do not change code until the baseline audit is documented.

### Phases 1–12
Implement in exact order from Section 18 of the Engineering Specification:
1. Foundation contracts and architecture enforcement.
2. Storage and tenant-scoped repository adapters.
3. Identity, tenant resolution and authorization.
4. Module and agent registries.
5. Request gateway and orchestrator.
6. Tool broker and approvals.
7. Workflow engine and reference workflows.
8. AI runtime and bounded agents.
9. NIOP modules and mock integrations.
10. Branding, notifications, audit and analytics.
11. Dashboard and employee experience.
12. Release hardening and production-readiness assessment.

At each phase:
- Map each requirement to source files and test IDs.
- Implement the smallest complete vertical slice.
- Add unit, contract, integration and security tests as applicable.
- Run formatting, lint, typecheck, build and tests.
- Review the diff for tenant leaks, trust-boundary bypasses, secrets, unsafe retries and false success.
- Update traceability and implementation status.
- Stop at the phase acceptance gate and report evidence before moving to the next phase when human acceptance is required.

## 4. Mandatory test scenarios

At minimum, implement and retain tests for:
- Tenant A cannot read/update/delete Tenant B records.
- Missing/ambiguous tenant context fails closed.
- Forged tenant/actor/role/permission fields are ignored or rejected.
- Inactive membership is denied.
- Missing and unknown permissions are denied.
- Disabled entitlement/module prevents specialized agent and tool invocation.
- One missing capability in a multi-capability request blocks all side effects.
- Permission revoked after workflow start is rechecked and blocks tool execution.
- Undeclared tool is rejected.
- Approval missing, expired, rejected or action-digest-mismatched blocks tool adapter.
- Requester self-approval is blocked where policy requires separation of duties.
- Duplicate idempotency key does not duplicate side effects.
- Invalid workflow transition is rejected.
- Workflow can pause/resume for approval.
- In-memory health reports ephemeral durability.
- Production mode refuses demo auth, memory storage and mock dependencies where required.
- Malformed model output is rejected.
- Prompt injection in retrieved content cannot change policy or tool permissions.
- Unauthorized documents are excluded from retrieval/citations.
- Low-confidence document fields route to human verification.
- Mock ticket/export clearly reports mock mode.
- Tenant branding appears on success, denial, approval and failure.
- Audit and logs contain no credentials/secrets.
- Invalid webhook signature and replay are rejected.
- Foundation package import-boundary test fails on product import.
- Direct API call is denied even when UI hides the action.

Tests must assert that the external adapter invocation count is zero for denied paths.

## 5. Engineering standards

- TypeScript strict mode; avoid `any` except isolated transport boundary with validation.
- Validate all external inputs and model outputs with schemas.
- Python service boundaries use typed Pydantic models.
- Keep public contracts framework/provider/database-neutral.
- Use stable error codes and safe employee-facing messages.
- Structured logs include correlation IDs; do not log secrets, full prompts or unnecessary PII.
- Use UTC timestamps.
- Bound payload sizes, file sizes, execution time, tokens, retries and concurrency.
- Avoid unnecessary dependencies and paid services.
- No hardcoded credentials.
- Do not remove or weaken acceptance criteria to get green tests.
- Do not add a PostgreSQL dependency unless explicitly approved later.
- Do not claim test coverage or successful commands that were not actually run.

## 6. Definition of Done

A requirement is complete only when:
- Code exists and is wired into the real execution path.
- Input validation and failure behavior exist.
- Relevant tests pass.
- Security and tenant isolation are tested.
- Documentation and traceability are updated.
- No known critical bypass remains.
- Human acceptance is recorded where required.

Distinguish statuses:
- `Scaffolded`: folder/interface/example only.
- `Implemented`: code path exists.
- `Tested`: relevant tests pass.
- `Accepted`: owner explicitly accepts with evidence.
- `Mocked`: adapter simulates an external system.
- `Deferred`: intentionally not implemented with reason.
Never merge these statuses into a generic “complete”.

## 7. Required reports after each phase

Provide:
1. Phase and objective.
2. Requirements addressed (IDs).
3. Files added/changed.
4. Architecture decisions and deviations.
5. Commands run with exact exit codes.
6. Unit/contract/integration/security/E2E test counts.
7. Evidence that denied paths invoked zero agents/tools.
8. Cross-tenant isolation evidence.
9. Mock vs live adapter inventory.
10. Remaining gaps and production blockers.
11. Traceability matrix and status updates.
12. Recommendation: accept, reject or continue.

## 8. Final completion report

At the end of the requested implementation scope, provide:
- Executive summary and exact repository revision/hash if available.
- Requirement traceability with evidence.
- Phase-by-phase status.
- Full files changed list.
- Build/typecheck/test commands and exact results.
- Security/tenant isolation results.
- Workflow/approval/idempotency evidence.
- Storage mode and durability limitations.
- Live vs mock integration inventory.
- Deployment instructions and environment variables.
- Known gaps, deferred requirements and production blockers.
- Final release classification from the specification.

## 9. Stop conditions

Stop and ask the human owner rather than guessing when:
- A requirement conflicts with the approved specification.
- A decision would introduce a mandatory database or paid service.
- A real external integration requires credentials/tenant consent not supplied.
- A workflow could perform a high-impact side effect without an approved policy.
- A migration or destructive change risks existing user data.
- Security cannot be enforced with the available context.
- A test is impossible to run; report the limitation instead of claiming it passed.

Begin with Phase 0. Do not start by building agents or dashboard screens.
