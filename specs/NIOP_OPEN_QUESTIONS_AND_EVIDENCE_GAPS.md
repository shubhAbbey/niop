# NIOP Open Questions and Evidence Gaps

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


## 1. Priority evidence gaps
| Priority | Gap | Required evidence |
|---|---|---|
| P0 | Current canonical repository/branch unavailable | Repository access or AGY read-only baseline report |
| P0 | No Phase 0 report | Exact branch/status, commands, exit codes, test outputs, dependency map and requirement-to-file map |
| P0 | No MVP-1 phase reports/owner acceptances | Original AGY reports, test outputs, changed-file lists and owner decisions |
| P0 | Production auth/trusted tenant resolver absent in starter | Source paths, provider config and security tests |
| P0 | Durable storage/queue/outbox deferred | Approved ADR, implementation, conformance/restart/concurrency/restore tests |
| P1 | Tool broker/approval lifecycle incomplete | Broker source, action digest, expiry/revocation, reauthorization, idempotency and approval tests |
| P1 | Missing `it-support-agent` | Manifest/source or owner confirmation of removal/replacement |
| P1 | Module implementation evidence weak | Module source, APIs, UI, tests and integration reports |
| P1 | Workflows design-only | Engine source, state persistence, resume/retry and E2E evidence |
| P1 | No live connector verification | Provider setup, OAuth scopes, webhook verification and live test reports |
| P1 | Dashboard absent in starter | UX specification, app source, route map and E2E evidence |
| P2 | Production deployment unknown | Infra files, CI/CD, secrets references, runbooks, monitoring, backups and restore |
| P2 | Tenant isolation strategy undecided | Owner-approved ADR |
| P2 | Model/provider/prompt/evaluation setup missing | Agent runtime spec, model profiles, prompt versions, eval data/results |
| P2 | Billing/quotas scope unclear | Product-owner decision and requirements |

## 2. Owner questions
1. What is the canonical repository URL/branch/commit?
2. Did AGY execute Phase 0 or any phases after the 2026-12-05 starter archive?
3. Where are the phase reports, test logs and formal owner acceptances?
4. Is `niop-mvp1-starter.zip` a separate archive, and how does it differ from handoff ZIP?
5. Which tenant database-isolation model is approved?
6. Which production identity provider/session/MFA design is approved?
7. Which durable storage, queue/outbox and object storage are approved?
8. Is `it-support-agent` missing accidentally, renamed or intentionally removed?
9. Which model provider/models and prompt/evaluation versioning are approved?
10. Which integrations are live versus mock, with provider evidence?
11. Which user-facing applications exist in the current repository?
12. Which deployment, secret management, observability, backup/restore and rollback approach is approved?
13. Are finance/procurement separate modules or workflow examples only?
14. What is the approved roadmap beyond MVP-1?

## 3. Missing references
- Standalone `NIOP_MVP1_IMPLEMENTATION_SPEC.md` (ZIP contains `docs/MVP1_IMPLEMENTATION_SPEC.md`).
- Standalone `NIOP_MVP1_IMPLEMENTATION_PROMPT.md` (ZIP contains prompt copies).
- `niop-mvp1-starter.zip`.
- Phase 0 audit report.
- MVP-1 phase completion/acceptance reports and test/build logs.
- MVP-2 specifications/reports/acceptance records in NIOP-only source set.
- Current repository tree/lockfile.
- Full OpenAPI, database schema/migrations, event catalogue, deployment runbooks.
- Full security review, threat model, penetration test and incident runbook.

## 4. Architecture decisions still open
Tenant DB isolation; durable persistence/transaction model; queue/outbox/event delivery; object storage and tenant file lifecycle; cache/search/vector isolation; identity provider and channel installation binding; MFA/privileged access; model provider/runtime topology; connector OAuth/webhook scopes; notification provider/delivery guarantees; deployment/scale assumptions; retention/deletion/export/backup/DR; usage metering/quotas/billing.

## 5. Interpretation hazards
- Manifest `approved` is not implementation or release acceptance.
- Accepted ADR-008 means the decision to defer durable storage is accepted, not that durable storage exists.
- `design` workflows are not production workflows.
- Referenced `it-support-agent` is not an available manifest.
- Architecture intent must not be described as implemented without source/test evidence.
- Future module names are not approved MVP scope without an owner decision.

## 6. Minimum evidence package
Canonical repo access; AGY Phase 0 audit; phase reports and changed-file lists; exact test/typecheck/build outputs; human acceptance; current ADRs; module/agent/tool/workflow source catalogs; live integration proof; deployment/operations docs and backup/restore evidence.
