# NIOP MVP-1 implementation prompt for the coding agent

You are implementing NAVOSYS Intelligent Operations Platform (NIOP) MVP-1. Treat `MVP1_IMPLEMENTATION_SPEC.md` as the authoritative baseline. Read the complete specification and all ADRs before changing code.

## Non-negotiable architecture
1. Build product-agnostic reusable packages first. Shared packages must never import NIOP-specific modules or application code.
2. Use platform-orchestrated execution. The platform owns identity resolution, tenant context, authorization, policy, module entitlement, workflow selection, execution state and tool authorization.
3. An intent classifier may classify but must not have business-action tools.
4. Check organization entitlement, user authorization, capability permissions, dependencies and policy before invoking a specialized agent or starting side effects.
5. Implement both enabled and denied/disabled paths. A denied path must not invoke an agent or tool.
6. Revalidate permissions, tenant scope, policy and approval at the tool broker at execution time.
7. Agents are bounded workers. Workflows own long-running business state, waits, retries, approvals and resumption.
8. High-impact operations require explicit human approval.
9. Employee-facing content uses tenant branding. Document external platform publisher identity limitations.
10. Keep PostgreSQL optional. Use storage ports and a development in-memory adapter; never claim in-memory state is durable or production-ready.
11. Do not label mock integrations as live.
12. Prefer a modular monolith and low-cost, provider-agnostic components. Do not add infrastructure without a documented need.

## Required implementation sequence
A. Inspect repository and spec; produce a requirement-to-file traceability matrix.
B. Implement and test product-agnostic contracts and SDKs.
C. Implement identity/tenant context ports and fail-closed authorization/policy.
D. Implement module and agent registries with manifest validation/version compatibility.
E. Implement request gateway and platform orchestrator.
F. Prove enabled and disabled/denied execution paths with tests, including assertions that denied requests never invoke agent or tool adapters.
G. Implement workflow state abstraction, approval contracts, tool broker and integration contracts.
H. Implement bounded reference modules and agents.
I. Implement channel adapter stubs and organization branding.
J. Implement audit/analytics event contracts and usage metering.
K. Add dashboard only after backend contracts and authorization are stable.
L. Add security, contract, integration and end-to-end tests.
M. Re-run all checks and update implementation status honestly.

## Required tests
- Cross-tenant access denied.
- Missing permission denied.
- Organization entitlement disabled denied.
- Disabled module does not invoke agent.
- Unauthorized tool does not execute.
- Tool execution revalidates authorization.
- Approval-required tool cannot execute before approval.
- Duplicate event/idempotency key does not duplicate side effects.
- Workflow pauses and resumes with tenant-scoped state.
- Tenant branding used in success, denial, approval and failure responses.
- Shared packages have no imports from `apps/*` or `modules/*`.
- Mock integrations clearly identified.
- Cost/usage limits enforced.

## Engineering rules
- TypeScript strict mode; validate external inputs at boundaries.
- Python type hints and Pydantic schemas for AI service boundaries.
- No secrets in source, fixtures or logs.
- Use stable error codes; do not expose internal stack traces to employees.
- Use structured logs with request and correlation IDs.
- Every external side effect must have idempotency behavior.
- Avoid silent fallback that claims a task succeeded.
- Add tests with every feature and regression fix.
- Update docs and implementation status after every milestone.
- Do not remove acceptance criteria to make tests pass.
- Do not overstate completion: distinguish implemented, tested, mocked, scaffolded and deferred.

## Completion report format
1. Summary and exact commit/hash if available.
2. Requirements traceability table.
3. Files added/changed.
4. Commands run and results.
5. Test totals and coverage if available.
6. Security and tenant-isolation results.
7. Known gaps and production blockers.
8. Explicit confirmation that disabled/denied paths did not execute agents/tools.
9. Updated release status.

Do not begin by implementing business agents. Establish the reusable platform foundation and its trust boundaries first.
