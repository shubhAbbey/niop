# AGY Milestone Prompt --- M1-09: Storage, persistence and background execution

**Status:** Approved baseline v2; Plan B and OD-01–OD-11 approved on 8 December 2026. Execution still requires explicit owner authorization for this milestone.\
**Canonical phase:** Phase 2; supports 7, 12\
**Dependencies:** M1-01 accepted

## Governing decisions

Plan B M1-00–M1-14 is approved; canonical Phase 0–12 remains unchanged. OD-01–OD-11 are resolved and their qualifications are binding. Preserve ADR-008 Option A. Web-first is the channel direction; Teams, Graph/Outlook, Slack and Google are non-mandatory external priorities, not assumed live connectors. Identity-provider and durable storage/queue technology choices remain deferred. High-impact/irreversible actions require human approval by default. Demonstration, Pilot and Production are distinct evidence-based release classes; a demonstration is not production-ready.

## Task

Implement only M1-09: Storage, persistence and background execution. Do
not expand scope into other milestones.

## Preflight

1.  Verify repository, branch, commit SHA and working-tree state.
2.  Read the approved engineering specification, M1 plan, requirement
    traceability and relevant ADRs.
3.  Treat Plan B and OD-01–OD-11 as resolved owner decisions; do not reopen them.
4.  Verify dependencies have explicit human acceptance evidence. If not, stop.
5.  Verify explicit owner authorization to execute this milestone.
    Without it, perform read-only analysis only.

## Scope

Storage/repository/queue-facing ports as required by the specification, in-memory adapters only, tenant-scoped repositories,
ephemeral metadata and process-local guarantees. No durable
database/queue by default; ADR-008 controls.

Durable storage and queue/worker technology are deferred production requirements and require a separate owner-approved technology decision. Production configuration must fail closed rather than silently fall back to in-memory state.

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

Expected acceptance evidence: Cross-tenant tests, health ephemeral flag,
restart limitation, no silent fallback.

Also report revision, changed files, requirement status changes,
negative-path evidence, tenant-isolation evidence, mock/live inventory,
limitations and release impact. Recommend accept/reject/continue; do not
self-accept.

## Stop conditions

Stop if a dependency is unaccepted, an approved requirement/source conflict appears, an ADR change or deferred provider/infrastructure decision is needed, credentials/consent are
missing, high-impact policy is unclear, destructive change is
implicated, security cannot be enforced or a test cannot be run. Never
claim unrun tests passed.
