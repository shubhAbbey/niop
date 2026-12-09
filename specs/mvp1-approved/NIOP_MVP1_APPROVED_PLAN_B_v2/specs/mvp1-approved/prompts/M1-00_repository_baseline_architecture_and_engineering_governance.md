# AGY Milestone Prompt --- M1-00: Repository baseline, architecture and engineering governance

**Status:** Approved baseline v2; Plan B and OD-01–OD-11 approved on 8 December 2026. Execution still requires explicit owner authorization for this milestone.\
**Canonical phase:** Phase 0\
**Dependencies:** No dependencies

## Governing decisions

Plan B M1-00–M1-14 is approved; canonical Phase 0–12 remains unchanged. OD-01–OD-11 are resolved and their qualifications are binding. Preserve ADR-008 Option A. Web-first is the channel direction; Teams, Graph/Outlook, Slack and Google are non-mandatory external priorities, not assumed live connectors. Identity-provider and durable storage/queue technology choices remain deferred. High-impact/irreversible actions require human approval by default. Demonstration, Pilot and Production are distinct evidence-based release classes; a demonstration is not production-ready.

## Task

Perform only M1-00: Repository baseline, architecture and engineering governance. This is a read-only audit; do not implement features or edit repository files.

## Preflight

1.  Verify repository, branch, commit SHA and working-tree state.
2.  Read the approved engineering specification, M1 plan, requirement
    traceability and relevant ADRs.
3.  Treat Plan B and OD-01–OD-11 as resolved owner decisions; do not reopen them.
4.  Verify dependencies have explicit human acceptance evidence. If not, stop.
5.  Verify explicit owner authorization to execute this milestone.
    Without it, perform read-only analysis only.

## Scope

Read-only audit of repository, branch/status, dependencies, ADRs,
baseline tests, 51-requirement-to-file map and gaps.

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

1.  Audit current implementation without changing files.
2.  Map affected baseline requirement IDs to source paths and test IDs.
3.  Report conflicts and evidence gaps without changing scope.
4.  Inspect existing tests and run only safe, authorized baseline checks; do not add or modify tests in this read-only milestone.
5.  Record exact commands, exit codes and test counts.
6.  Record that no diff or changed files are expected; identify any pre-existing working-tree changes without modifying them.
7.  Update the audit report and proposed traceability evidence only as report artifacts outside the repository unless separately authorized.
8.  Stop at the acceptance gate.

Expected acceptance evidence: Phase 0 report, exact commands/exit codes,
dependency graph, test baseline and gap register.

Also report the audited revision, pre-existing working-tree state, no files changed by M1-00, requirement evidence/status observations without altering baseline statuses, existing negative-path and tenant-isolation evidence, mock/live inventory, limitations and release impact. Recommend accept/reject/continue; do not
self-accept.

## Stop conditions

Stop if a dependency is unaccepted, an approved requirement/source conflict appears, an ADR change or deferred provider/infrastructure decision is needed, credentials/consent are
missing, high-impact policy is unclear, destructive change is
implicated, security cannot be enforced or a test cannot be run. Never
claim unrun tests passed.
