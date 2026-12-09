# NIOP MVP-1 Requirement-to-M1 Crosswalk — Approved Plan B baseline

**Status:** Approved baseline v2; Plan B approved and OD-01–OD-11 resolved on 8 December 2026. M1 assignments are the owner-approved governing crosswalk.\
**Baseline authority:** `specs/NIOP_MVP1_REQUIREMENT_TRACEABILITY.md`.

The existing 51 requirement rows, exact wording, original spec sections,
canonical phase assignments, minimum evidence and initial statuses
remain authoritative and must be retained verbatim. This file supplies
the approved Plan B M1 assignment layer; it does not replace or rewrite
the baseline.

  Req ID     Accountable M1   Supporting M1
  ---------- ------------------------- ----------------------------
  ARC-001    M1-01                     M1-00, M1-14
  ARC-002    M1-00                     M1-14
  TEN-001    M1-02                     M1-06, M1-14
  TEN-002    M1-09                     M1-01, M1-14
  TEN-003    M1-14                     M1-09, M1-10
  AUTH-001   M1-02                     M1-01
  AUTH-002   M1-02                     M1-14
  AUTH-003   M1-03                     M1-02, M1-06, M1-08
  AUTH-004   M1-03                     M1-08, M1-14
  ENT-001    M1-04                     M1-03, M1-06
  ENT-002    M1-04                     M1-13
  MOD-001    M1-04                     M1-01
  MOD-002    M1-04                     M1-10, M1-14
  AGT-001    M1-05                     M1-11
  AGT-002    M1-08                     M1-05, M1-11
  AI-001     M1-11                     M1-05
  AI-002     M1-11                     M1-05, M1-14
  ORCH-001   M1-06                     M1-02, M1-03, M1-04
  ORCH-002   M1-06                     M1-05, M1-08, M1-14
  ORCH-003   M1-06                     M1-03, M1-04, M1-08
  STO-001    M1-01                     M1-09
  STO-002    M1-09                     M1-01, M1-14
  STO-003    M1-01                     M1-09, M1-14
  STO-004    M1-14                     M1-09
  WF-001     M1-07                     M1-01, M1-10
  WF-002     M1-07                     M1-08, M1-09, M1-14
  WF-003     M1-07                     M1-08, M1-09, M1-14
  APR-001    M1-08                     M1-07
  APR-002    M1-08                     M1-07, M1-14
  TOL-001    M1-08                     M1-03, M1-04, M1-07
  TOL-002    M1-08                     M1-03, M1-07
  INT-001    M1-01                     M1-08, M1-10
  INT-002    M1-08                     M1-10, M1-14
  INT-003    M1-10                     M1-08, M1-14
  API-001    M1-06                     M1-13, M1-14
  UI-001     M1-13                     M1-04, M1-12
  UI-002     M1-13                     M1-03, M1-04, M1-12
  UI-003     M1-13                     M1-07, M1-08, M1-12
  DOC-001    M1-10                     M1-11, M1-14
  DOC-002    M1-10                     M1-11, M1-08
  KNOW-001   M1-10                     M1-11, M1-03, M1-14
  HELP-001   M1-10                     M1-08, M1-11
  BRD-001    M1-12                     M1-13
  AUD-001    M1-12                     M1-06, M1-08, M1-14
  ANA-001    M1-12                     M1-09, M1-13, M1-14
  SEC-001    M1-14                     M1-01 through M1-13
  SEC-002    M1-14                     M1-05, M1-08, M1-11
  SEC-003    M1-14                     M1-06, M1-08, M1-10, M1-11
  OPS-001    M1-14                     M1-00, M1-09
  OPS-002    M1-14                     M1-09, M1-12
  REL-001    M1-00                     M1-01 through M1-14

## Approved mapping rules

-   Preserve all 51 baseline requirement IDs and wording.
-   Preserve canonical Phase 0--12 identifiers.
-   Add these M1 columns to the baseline as the approved Plan B decomposition, while retaining the original canonical Phase assignments.
-   Do not alter baseline statuses based on this planning crosswalk.
-   Add implementation paths, test IDs, commands, exit codes, runtime
    evidence and owner acceptance references only when those artifacts
    exist.
-   `Implemented`, `Tested` and `Accepted` remain distinct states.
-   `STO-003` accepted means ADR-008's deferral decision is accepted; it
    does not mean durable storage exists; ADR-008 Option A remains the accepted MVP-1 storage profile.
-   M1-09 is limited by ADR-008 and must not silently become a durable
    database/queue implementation milestone.


## Owner-decision overlays affecting the crosswalk

- M1-06 owns the normalized request envelope and inbound channel boundary; M1-08 owns brokered provider actions; M1-12 owns outbound notification abstractions; M1-13 owns the required web experience; M1-14 verifies only channels actually implemented. Teams, Graph/Outlook, Slack and Google are non-mandatory priorities, not baseline MVP-1 connector acceptance requirements.
- M1-10 owns the four required vertical scenarios. Workflow/Approvals is delivered using shared platform workflow, approval, broker and audit capabilities; it is not automatically a separately installable extension.
- Workflow Automation and Operational Analytics are platform-level capabilities/reference workflows, not separate installable MVP-1 extensions.
- M1-02 remains provider-neutral; production IdP selection is deferred.
- M1-09 is constrained by accepted ADR-008 Option A: ports and in-memory development adapters; durable storage/queue and recoverable execution are deferred production requirements.
- M1-14 reports Demonstration, Pilot or Production classification using evidence. A demo cannot be labelled production-ready.
