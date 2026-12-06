# NIOP Implementation Status Matrix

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


## MVP-1 phases

| Phase ID | Original name | Objective/scope | Acceptance gate | Current classification | Evidence / gap |
|---|---|---|---|---|---|
| 0 | Repository audit and engineering plan | Repository map, dependency graph, requirement-to-file matrix, test baseline, gap report, ADR confirmation. | No code edits before audit. | Unknown / not verified | ZIP status says baseline audit remains for AGY; no report found. |
| 1 | Foundation contracts and architecture enforcement | Core contracts; storage/identity/tenant/auth/policy ports; SDK boundaries; dependency-direction checks. | Typecheck/build/tests; architecture test blocks product imports. | Prototype / demo | Package scaffolds/tests exist; no formal gate acceptance. |
| 2 | Storage and tenant-scoped repository adapters | Option A ports, in-memory adapter, ephemeral capability, tenant-scoped repositories, concurrency/idempotency. | Cross-tenant read/update/delete denial; process-local limits documented. | Prototype / demo | Storage ports/in-memory baseline; ADR-008 accepted; durable deferred. |
| 3 | Identity, tenant resolution and authorization | Provider interfaces, dev simulator guard, membership/roles, permissions, entitlements, policy. | Unknown actor/tenant, inactive membership and missing permission fail closed. | Prototype / demo | Basic demo wiring/authorization primitive; production resolver absent. |
| 4 | Module and agent registries | Manifest validation, compatibility, lifecycle, tenant entitlements, dependencies, allowed tools. | Invalid/incompatible/suspended/unknown capability rejected. | Prototype / demo | Basic in-memory contracts/manifests; full lifecycle not proven. |
| 5 | Request gateway and orchestrator | Normalized envelope, validation, classifier, capability resolver, denial and accepted paths. | Denied/disabled path invokes no agent/tool; multi-capability preflight. | Prototype / demo | Basic request API and narrow knowledge demo; full pipeline unverified. |
| 6 | Tool broker and approvals | Tool registry/schema validation, policy/permission/approval recheck, action digest, idempotency, audit. | High-impact action requires valid approval; expired/changed action blocked; duplicate safe. | Specified / approved, not implemented | Implementation status explicitly says broker and approval lifecycle incomplete. |
| 7 | Workflow engine contracts and reference workflows | Definition validation, state transitions, retry/cancel/wait/resume; invoice/helpdesk references. | Invalid transitions rejected; duplicate event safe; pause/resume tested. | Prototype / demo | Workflow SDK/tests and three design manifests; no durable runtime proof. |
| 8 | AI runtime and bounded agents | Model adapter, structured output, prompt/version, token/time budgets, evaluation. | No broker bypass; malformed output and injection tests. | Prototype / demo | FastAPI starter and manifests; production provider/evaluation not verified. |
| 9 | NIOP modules and mock integrations | Document, knowledge, helpdesk slices and explicit mock adapters. | Tenant ACL, citations, confidence/review, visible mock mode. | Prototype / demo | Three manifests; implementation status says knowledge demo, document example, helpdesk mock/interface. |
| 10 | Branding, notifications, audit and analytics | Brand templates, notification ports, audit/usage events and tenant-safe metrics. | Branding for success/denial/approval/failure; analytics isolation. | Prototype / demo | Basic demo brand and partial contracts; no acceptance. |
| 11 | Dashboard and employee experience | Platform console, organization console, employee portal, approval inbox. | Page auth, loading/empty/error, accessibility and E2E. | Specified / approved, not implemented | Dashboard absent from starter status. |
| 12 | Release hardening and production-readiness assessment | Deployment configs, secrets, monitoring, rate limits, backup/restore, security, runbooks. | Honest release report; memory blocks multi-instance production. | Blocked | Production gates listed as unmet. |

## Capability matrix

| Capability | Classification | Evidence |
|---|---|---|
| Product-agnostic package skeleton | Prototype / demo | Eight workspace packages and some tests in ZIP; no architecture-gate acceptance. |
| Modular monolith | Specified / approved, not implemented | Engineering spec/README prescribe it; deployed topology unverified. |
| Storage ports | Prototype / demo | `packages/storage-ports`; memory only. |
| Durable storage | Blocked | Deferred by accepted ADR-008; no durable adapter. |
| Identity provider abstraction | Prototype / demo | Starter contracts; production auth not configured. |
| Real auth/OIDC | Specified / approved, not implemented | `IMPLEMENTATION_STATUS.md` says not implemented. |
| Trusted tenant resolution | Prototype / demo | Demo wiring; production resolver absent. |
| RBAC primitive | Prototype / demo | Basic authorization package/tests; full policy/resource checks not accepted. |
| Entitlement evaluation | Prototype / demo | Contracts/registry design; full lifecycle unverified. |
| Module/agent registries | Prototype / demo | Basic in-memory contracts and manifests. |
| Request gateway | Prototype / demo | `POST /v1/requests` and narrow demo; full secure pipeline unverified. |
| Tool broker | Specified / approved, not implemented | Status says not complete. |
| Approval lifecycle | Specified / approved, not implemented | Status says not complete. |
| Workflow SDK/state | Prototype / demo | SDK/tests/design JSON; ephemeral only. |
| AI runtime | Prototype / demo | FastAPI starter; production provider not verified. |
| Knowledge Assistant | Prototype / demo | Manifest `approved`, but retrieval is demo-only and not grounded. |
| Document Intelligence | Prototype / demo | Manifest/example only. |
| IT Helpdesk | Prototype / demo | Mock/interface only; no live connector. |
| `it-support-agent` | Unknown / not verified | Referenced by module manifest, absent from agent files. |
| Notifications | Specified / approved, not implemented | Requirements/ports; live delivery provider not verified. |
| Branding | Prototype / demo | Basic demo brand; not accepted. |
| Audit/analytics | Prototype / demo | Contracts/partial only. |
| Dashboard/employee portal | Specified / approved, not implemented | Explicitly absent from starter. |
| Live Teams/Slack/Google connectors | Specified / approved, not implemented | Explicitly not live. |
| Production hardening | Blocked | Production gates unmet. |

## Module status
| ID | Version | Manifest status | Classification |
|---|---|---|---|
| `knowledge-assistant` | 0.1.0 | approved | Prototype / demo |
| `document-intelligence` | 0.1.0 | draft | Prototype / demo |
| `it-helpdesk` | 0.1.0 | draft | Prototype / demo |

## Agent status
| ID | Version | Manifest status | Classification |
|---|---|---|---|
| `intent-classifier` | 0.1.0 | draft | Prototype / demo |
| `knowledge-agent` | 0.1.0 | draft | Prototype / demo |
| `document-agent` | 0.1.0 | draft | Prototype / demo |
| `it-support-agent` | unknown | referenced only | Unknown / not verified |

## Workflow status
| ID | Version | Manifest status | Classification |
|---|---|---|---|
| `invoice-processing` | 0.1.0 | design | Prototype / demo |
| `it-ticket-resolution` | 0.1.0 | design | Prototype / demo |
| `purchase-approval` | 0.1.0 | design | Prototype / demo |

## Storage decision and production blockers
ADR-008 is accepted: Option A, pluggable product-agnostic storage ports; in-memory development adapter with `durability: "ephemeral"`; durable adapter deferred; PostgreSQL optional; production must not silently fall back to memory.

Production blockers in status/spec: durable storage and queue/outbox; real authentication/trusted tenant mapping; tenant-isolation/security tests; secret management; backup/restore; webhook verification/replay protection; rate limits, monitoring, alerting and incident process; retention/deletion; security review.

Traceability uses `NS`, `IP`, `I`, `T`, `A`, `D` as initial status vocabulary. `STO-003` accepted means the decision to defer durable storage/no mandatory PostgreSQL is accepted; it does not mean durable storage exists.
