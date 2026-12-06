# NIOP Source Document Inventory

**Snapshot:** 2026-12-07


## Evidence and status rules
This is a recovery snapshot, not a live repository audit. Accessible evidence: NIOP-specific conversation context; personal-context retrieval; `NIOP_MVP1_ENGINEERING_SPEC_AGY.md` v1.0.0; `NIOP_MVP1_REQUIREMENT_TRACEABILITY.md`; `NIOP_MVP1_AGY_MASTER_PROMPT.md`; and the extracted 71-file `niop-mvp1-agy-handoff.zip` (89,489 bytes; archive files dated 2026-12-05). The ZIP is a starter/local prototype, not a verified live repository. No fresh install/build/test run was performed.

Use exactly these classifications:
1. **Implemented and verified**
2. **Implemented, verification pending**
3. **Prototype / demo**
4. **Specified / approved, not implemented**
5. **Proposed / under consideration**
6. **Blocked**
7. **Deprecated / superseded**
8. **Unknown / not verified**

A manifest, interface, mock, specification or test fixture is not proof of a production feature. Implementation is not acceptance. No formal MVP-1 phase acceptance report was found.

## Scope boundary
Include only NIOP product engineering. Exclude ATEEVRA/Ativra/Tira, fashion/e-commerce, merchant/admin panels, catalogue/checkout/payment/product moderation, NAVOSYS website/portfolio/SEO/marketing/lead generation, and unrelated personal/business topics.

## Source authority
`NIOP_MVP1_ENGINEERING_SPEC_AGY.md` v1.0.0 is the detailed MVP-1 technical authority. `NIOP_MVP1_REQUIREMENT_TRACEABILITY.md` is a baseline mapping, not current execution evidence. `NIOP_MVP1_AGY_MASTER_PROMPT.md` governs AGY execution. `docs/adr/ADR-008-storage-abstraction.md` is accepted (2026-12-05). `docs/IMPLEMENTATION_STATUS.md` in the ZIP is explicit starter status. Owner decision on 2026-12-05 selected Option A storage. Owner instructions on 2026-12-06 require NIOP-only scope and baseline audit before any new phase.


## Read and inspected

| Exact filename | Location | Version/date | Contents | Status/authority |
|---|---|---|---|---|
| `NIOP_MVP1_ENGINEERING_SPEC_AGY.md` | `/Digital Marketing/` Library and conversation source | v1.0.0; 2026-12-06 | Detailed MVP-1 specification, domain model, architecture, security, phases | Read full; primary technical authority |
| `NIOP_MVP1_REQUIREMENT_TRACEABILITY.md` | `/Digital Marketing/` Library and conversation source | baseline; 2026-12-06 | Requirement IDs, phase mapping, acceptance evidence, initial status | Read full; baseline only |
| `NIOP_MVP1_AGY_MASTER_PROMPT.md` | `/Digital Marketing/` Library and conversation source | 2026-12-06 | AGY execution instructions, Phase 0 and phases 1–12 | Read full; prompt, not completion report |
| `niop-mvp1-agy-handoff.zip` | `/Digital Marketing/` Library | 89,489 bytes; 71 entries dated 2026-12-05 | Starter code, tests, manifests, docs | Materialized/extracted/inspected; not a live repository |
| `README.md` | inside ZIP | 3,147 bytes | Starter setup, layout, API, limitations | Read |
| `docs/IMPLEMENTATION_STATUS.md` | inside ZIP | 2,958 bytes | Starter baseline and explicit gaps | Read; key status evidence |
| `docs/architecture/REQUEST_FLOW.md` | inside ZIP | 997 bytes | Intended request pipeline | Read |
| `docs/architecture/STORAGE_PORTS.md` | inside ZIP | 1,718 bytes | Storage ports and Option A | Read |
| `docs/adr/ADR-008-storage-abstraction.md` | inside ZIP | 1,437 bytes | Accepted Option A decision, 2026-12-05 | Read; accepted ADR |
| `docs/api/API_CONTRACT_NOTES.md` | inside ZIP | 1,403 bytes | `/v1` API notes | Read |
| `docs/testing/TEST_STRATEGY.md` | inside ZIP | 1,118 bytes | Test layers and gates | Read |
| `modules/*/module.json` (3) | inside ZIP | v0.1.0 | Knowledge Assistant, Document Intelligence, IT Helpdesk | Read |
| `agents/*/agent.json` (3) | inside ZIP | v0.1.0 | Intent Classifier, Knowledge Agent, Document Agent | Read |
| `workflows/*/workflow.json` (3) | inside ZIP | v0.1.0 | Invoice, IT ticket, purchase approval designs | Read |
| `package.json`, `pnpm-workspace.yaml`, app/package manifests | inside ZIP | root v0.1.0 | Toolchain/workspaces | Read selectively |

The ZIP also includes `docs/architecture/REUSABLE_FOUNDATION.md`, `docs/security/SECURITY_BASELINE.md`, source/tests for API and several packages, `.env.example`, `tsconfig.base.json`, and the Python FastAPI starter. These were inventoried but not all read line-by-line in this snapshot.

## Referenced but not located standalone
- `NIOP_MVP1_IMPLEMENTATION_SPEC.md`: no standalone file found in the current Library search. ZIP includes `docs/MVP1_IMPLEMENTATION_SPEC.md` and `docs/spec/NIOP_MVP1_ENGINEERING_SPEC_AGY.md`, both 61,275 bytes; content equivalence not hash-verified.
- `NIOP_MVP1_IMPLEMENTATION_PROMPT.md`: no standalone file found. ZIP includes `docs/IMPLEMENTATION_PROMPT.md` and `docs/AGY_MASTER_IMPLEMENTATION_PROMPT.md` (9,885 bytes each); standalone master prompt exists.
- `niop-mvp1-starter.zip`: not located.
- MVP-1 phase completion/acceptance reports and test logs: not located.
- Phase 0 repository audit report: not located.
- MVP-2 specifications, phase reports and acceptances: not located in the NIOP-only source set reviewed.
- Current repository/branch, full OpenAPI, DB migrations/schema, event catalogue and deployment runbooks: not available/verified.

## Excluded website/marketing files
`NAVOSYS_NIOP_CONFIDENTIAL_CASE_STUDY_WEBSITE_HANDOFF.md`, `NAVOSYS_NIOP_PORTFOLIO_CONTENT_ADDENDUM_v1.1.md`, `NAVOSYS_NIOP_AGY_IMPLEMENTATION_PROMPT_v1.1.md`, and `NAVOSYS_DIGITAL_MARKETING_PROJECT_INITIALIZATION_PROMPT_v1.0.md` are website/marketing materials in `/Digital Marketing`. They are not used as NIOP engineering evidence.

## Destination write capability
This conversation can create downloadable files and manage personal Library files. No shared-write capability to the separate NIOP Project's private Project Files was available or verified. These deliverables are downloadable artifacts only; they have **not** been saved into the destination Project.
