# NIOP MVP-1 Approved Documentation Pack — Plan B v2

**Approval:** Owner-approved on 9 December 2026.
**Decision baseline:** OD-01–OD-11 were resolved on 8 December 2026. Plan B governs M1-00–M1-14. Original Phase 0–12 remains the canonical engineering sequence.
**Repository target:** `shubhAbbey/niop`, branch `dev`.
**Scope of approval:** Documentation publication only. This does not authorize implementation, deployment, or runtime changes. Each milestone requires its own explicit execution authorization and acceptance gate.

## Contents

- `NIOP_MVP1_GOVERNING_PLAN.md` — governing hierarchy, approved decision register, Plan B and canonical Phase crosswalk.
- `NIOP_MVP1_IMPLEMENTATION_SPEC_PLAN_B.md` — consolidated MVP-1 scope, architecture, channel allocation, storage boundary and release gates.
- `../NIOP_MVP1_REQUIREMENT_PHASE_MAPPING.md` — all 51 baseline requirement IDs mapped to accountable/supporting M1 milestones.
- `../NIOP_MVP1_AGY_MASTER_PROMPT.md` — master execution contract for AGY.
- `prompts/` — 15 milestone-specific AGY prompts, M1-00 through M1-14.

## Governing rules

1. Plan B is the approved M1 decomposition; do not revert to Plan A.
2. Original Phase 0–12 remains canonical and is not renumbered.
3. ADR-008 Option A remains accepted: pluggable storage ports and a process-local in-memory development adapter; durable storage and queue technology remain deferred.
4. The four required MVP-1 scenarios are Knowledge Assistant, Document Intelligence, IT Helpdesk and Workflow/Approvals.
5. Web portal is the initial channel priority. Teams, Graph/Outlook, Slack and Google are non-mandatory external priorities, not assumed production connectors.
6. Platform Console, Organization Console and Employee Portal/approval inbox are required experiences.
7. Identity remains provider-neutral; development identity simulation is local-only.
8. High-impact or irreversible actions require human approval by default.
9. Demonstration, Pilot and Production are separate evidence-based release classes.
10. Documentation approval is not implementation authorization. M1-00 is a read-only audit and must be explicitly authorized before execution.

## Source authority

The existing `specs/NIOP_MVP1_ENGINEERING_SPEC_AGY.md` remains the detailed technical authority, including canonical Phase 0–12. The existing `specs/NIOP_MVP1_REQUIREMENT_TRACEABILITY.md` remains the baseline for the 51 requirement IDs, wording, canonical phase assignments and historical status values. This pack adds the approved Plan B milestone layer and decision clarifications; it does not imply any requirement, milestone, runtime behavior or release has been implemented or accepted.
