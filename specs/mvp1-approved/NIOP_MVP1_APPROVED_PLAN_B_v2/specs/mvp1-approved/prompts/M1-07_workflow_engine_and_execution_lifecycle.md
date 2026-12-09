# AGY Milestone Prompt --- M1-07: Workflow engine and execution lifecycle

**Status:** Approved baseline v2; Plan B and OD-01–OD-11 approved on 8 December 2026. Execution still requires explicit owner authorization for this milestone.\
**Canonical phase:** Phase 7\
**Dependencies:** M1-01 accepted (workflow execution-state/storage port contracts). M1-09 later supplies the accepted in-memory adapter integration; it is not a prerequisite for M1-07.

## Governing decisions

Plan B M1-00–M1-14 is approved; canonical Phase 0–12 remains unchanged. OD-01–OD-11 are resolved and their qualifications are binding. Preserve ADR-008 Option A. Web-first is the channel direction; Teams, Graph/Outlook, Slack and Google are non-mandatory external priorities, not assumed live connectors. Identity-provider and durable storage/queue technology choices remain deferred. High-impact/irreversible actions require human approval by default. Demonstration, Pilot and Production are distinct evidence-based release classes; a demonstration is not production-ready.

## Task

Implement only M1-07: Workflow engine and execution lifecycle. Do not
expand scope into other milestones.

## Preflight

1.  Verify repository, branch, commit SHA and working-tree state.
2.  Read the approved engineering specification, M1 plan, requirement
    traceability and relevant ADRs.
3.  Treat Plan B and OD-01–OD-11 as resolved owner decisions; do not reopen them.
4.  Verify dependencies have explicit human acceptance evidence. If not, stop.
5.  Verify explicit owner authorization to execute this milestone.
    Without it, perform read-only analysis only.

## Scope

Versioned definitions, deterministic transitions, retry, timeout, cancellation, wait/resume and reference workflows. Define/use the execution-state port from M1-01 and test through a test adapter; do not introduce a forward dependency on M1-09 or claim durable persistence. M1-09 later integrates the in-memory adapter.

## Mandatory invariants

-   Reusable foundation never imports NIOP-specific product code.
-   Tenant/actor context is server-derived; caller-supplied security
    context is untrusted.
-   Authentication, membership, entitlement, permission, policy and
    approval are distinct.
-   Deny by default; denied/disabled paths invoke zero agents, tools or
    side effects.
-   Agents are bounded workers; workflows own business state.
-   All external actions pass through the broker and execution-time
    revalidation.
-   High-impact/irreversible actions require human approval by default
    with immutable action binding.
-   Mock behavior is explicit; never fabricate live success.
-   In-memory state is process-local and ephemeral under ADR-008.
-   Do not add mandatory databases, queues, paid services or
    microservices without separate approval.

## Out of scope

Other milestones, unapproved vendor selection, live integrations without
credentials/consent, durable storage/queue unless separately approved,
arbitrary customer executable code, autonomous payment/procurement
commitments, and changes to accepted ADRs.

## Execution and evidence

1.  Audit current implementation before changes.
2.  Map affected baseline requirement IDs to source paths and test IDs.
3.  Report conflicts before changing scope.
4.  Implement only after authorization.
5.  Add relevant unit, contract, integration, security and E2E tests.
6.  Record exact commands, exit codes and test counts.
7.  Review diff for tenant leaks, bypasses, secrets, unsafe retries and
    false success.
8.  Update traceability and documentation with actual evidence.
9.  Stop at the acceptance gate.

Expected acceptance evidence: State-machine, duplicate-event, approval
pause/resume and ephemeral-limit tests.

Also report revision, changed files, requirement status changes,
negative-path evidence, tenant-isolation evidence, mock/live inventory,
limitations and release impact. Recommend accept/reject/continue; do not
self-accept.

## Stop conditions

Stop if a dependency is unaccepted, an approved requirement/source conflict appears, an ADR change or deferred provider/infrastructure decision is needed, credentials/consent are
missing, high-impact policy is unclear, destructive change is
implicated, security cannot be enforced or a test cannot be run. Never
claim unrun tests passed.
