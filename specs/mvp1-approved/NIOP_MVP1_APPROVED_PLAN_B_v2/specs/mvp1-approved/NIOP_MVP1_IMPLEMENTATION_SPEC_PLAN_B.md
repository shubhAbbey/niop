# NIOP MVP-1 Implementation Specification — Approved Plan B baseline

**Status:** Owner-approved Plan B baseline v2; OD-01–OD-11 resolved on 8 December 2026\
**Canonical phase authority:**
`specs/NIOP_MVP1_ENGINEERING_SPEC_AGY.md`, Section 18\
**Storage authority:** Accepted ADR-008, Option A\
**Implementation authorization:** Not granted

## 1. Governance

The original Phase 0–12 sequence remains canonical. Plan B M1-00–M1-14 is the owner-approved governing milestone decomposition (OD-01, 8 December 2026). Plan A in the existing repository Section 19 is superseded as the governing M1 plan; retain it as historical source material only.

## 2. Resolved owner decisions (8 December 2026)

| ID | Owner decision | Binding qualification |
|---|---|---|
| OD-01 | Plan B approved as governing M1 decomposition; channel scope explicitly assigned. | Use M1-00–M1-14; do not revert to Plan A. |
| OD-02 | Retain canonical Phase 0–12. | M1 decomposes but does not renumber canonical phases. |
| OD-03 | Retain ADR-008 Option A. | No ADR change; ports plus in-memory development adapter. |
| OD-04 | All four vertical scenarios are required. | Knowledge Assistant, Document Intelligence, IT Helpdesk, Workflow/Approvals. |
| OD-05 | Workflow Automation and Operational Analytics are platform-level capabilities. | Not separate installable MVP-1 extensions. |
| OD-06 | Web-first channel direction. | Teams, Graph/Outlook, Slack and Google are non-mandatory external priorities; no assumed production connectors. |
| OD-07 | Three functional experiences are required. | Platform Console, Organization Console, Employee Portal/approval inbox. |
| OD-08 | Identity is provider-agnostic. | Local-only development simulator; production IdP selection deferred. |
| OD-09 | In-memory MVP-1 under Option A. | Durable storage/queue and recoverable execution are deferred production requirements and require separate technology decisions. |
| OD-10 | Human approval by default for high-impact/irreversible actions. | Immutable action binding and execution-time revalidation; no self-approval. |
| OD-11 | Three release classifications. | Demonstration, Pilot and Production have evidence-based gates; demonstration is not production-ready. |

## 3. M1 milestone definitions

  -------------------------------------------------------------------------------------------------------------------------------
  Milestone   Name              Canonical   Scope                                 Dependencies   Acceptance evidence
                                phase                                                            
  ----------- ----------------- ----------- ------------------------------------- -------------- --------------------------------
  M1-00       Repository        0           Read-only audit, branch/status,       None           Phase 0 report, exact
              baseline,                     dependency graph, baseline commands,                 commands/exit codes, dependency
              architecture and              ADR review, requirement-to-file map                  graph and gap register
              engineering                   and gaps                                             
              governance                                                                         

  M1-01       Core contracts    1; supports Product-agnostic contracts, package   M1-00 accepted Strict build/typecheck, contract
              and reusable      2           boundaries,                                          tests, import-direction test
              foundation                    storage/identity/tenant/integration                  
                                            ports and SDK boundaries                             

  M1-02       Identity,         3           Provider-neutral identity contracts,  M1-01 accepted Forged tenant/actor tests;
              authentication                dev simulator guard, trusted                         unknown/inactive identity
              and tenant                    principal and tenant resolution;                     denied; production simulator
              context                       OIDC-compatible boundary, no vendor                  guard
                                            selection                                            

  M1-03       Authorization,    3           Deny-by-default roles, permissions,   M1-02 accepted Missing/unknown permission
              RBAC and policy               resource authorization, policy and                   denied; resource scope and
              engine                        separation of duties                                 self-approval tests

  M1-04       Extension         4           Versioned manifest validation,        M1-01, M1-03   Invalid/incompatible/suspended
              registry,                     compatibility, publication,           accepted       extension blocked; lifecycle
              catalogue and                 entitlement, installation,                           tests
              lifecycle                     configuration, activation,                           
                                            suspension, dependencies and                         
                                            readiness                                            

  M1-05       Agent registry,   4, 8        Agent schemas, tool allowlists,       M1-01, M1-03   Malformed output rejected;
              SDK and bounded               prompt/model profile refs, limits,    accepted       undeclared tools unavailable;
              agent runtime                 bounded runtime and evaluation                       budgets tested

  M1-06       Request gateway   5           Channel-neutral envelope, inbound     M1-02, M1-03,  Sequence tests; zero invocation
              and platform                  adapter contracts, verification       M1-04 accepted on denied path; multi-capability
              orchestration                 boundary, trusted identity,                          preflight
                                            preflight, classification without                    
                                            action tools, denial and response                    
                                            routing                                              

  M1-07       Workflow engine   7           Versioned definitions, deterministic  M1-01 accepted State-machine, duplicate-event,
              and execution                 transitions, retry, timeout,          (execution-    approval pause/resume and
              lifecycle                     cancellation, wait/resume and         state port);    ephemeral-limit tests; no
                                            reference workflows; M1-09 later     M1-09 later    durable persistence claim
                                            supplies in-memory adapter            integrates     

  M1-08       Tool broker,      6           Tool registry, schema validation,     M1-02, M1-03,  Expired/rejected/changed
              integrations and              integration contracts, risk policy,   M1-04, M1-07   approval blocks adapter;
              approval engine               immutable action digest, approval     contracts      permission revocation and
                                            lifecycle, reauthorization,                          zero-invocation tests
                                            idempotency and secret references                    

  M1-09       Storage,          2; supports Storage/queue ports, in-memory        M1-01 accepted Cross-tenant tests, ephemeral
              persistence and   7, 12       adapters, tenant-scoped repositories,                health flag, restart limitation,
              background                    ephemeral metadata and process-local                 no silent fallback
              execution                     guarantees. No durable database/queue                
                                            by default                                           

  M1-10       Initial business  9           Knowledge Assistant, Document         M1-04 through  End-to-end scenarios,
              extensions and                Intelligence, IT Helpdesk plus        M1-09          ACL/citations, safe file
              their workflows               Workflow and Approvals scenario using contracts      intake/review, helpdesk mock
                                            shared platform capabilities;                        label and approval path
                                            explicit mock/live boundaries                        

  M1-11       AI model          8; supports Provider-neutral model adapter,       M1-05 and      Provider contract,
              providers,        9           structured output, prompt/version,    M1-10          injection/malformed output, ACL
              knowledge                     budgets, evaluation, permission-aware contracts      citation and
              retrieval and                 retrieval, citations and extraction                  confidence/human-review tests
              document                                                                           
              intelligence                                                                       

  M1-12       Notifications,    10          Tenant branding, notification ports,  M1-01, M1-08,  Branding all outcomes,
              branding, audit               audit/usage events, operational       M1-10          append-only audit, tenant-safe
              and analytics                 analytics and cost attribution.                      metrics and mock delivery
                                            Workflow Automation/Operational                      labeling
                                            Analytics are approved platform-level                        
                                            capabilities                                         

  M1-13       Platform          11          Functional Platform Console,          M1-03, M1-04,  Role-based E2E, direct API
              administration,               Organization Console and Employee     M1-07, M1-08,  denial, tenant isolation and
              tenant dashboard              Portal/approval inbox; server-side    M1-12          employee/approver flows
              and employee                  authorization and web experience                     
              portal                                                                             

  M1-14       Security,         12          Consolidated security, isolation,     All earlier    Evidence-backed release report;
              reliability,                  reliability, performance, deployment  milestones     demonstrate/pilot/production
              testing and                   and honest release verification.                     classification and explicit
              production                    Security cannot be postponed to this                 blockers
              release                       milestone                                            
  -------------------------------------------------------------------------------------------------------------------------------

## 4. Mandatory approved scope

Four vertical scenarios are in the approved MVP-1 scope: 1. Knowledge Assistant. 2.
Document Intelligence. 3. IT Helpdesk. 4. Workflow and Approvals.

The first three are the initial installable-extension candidates reflected by the current module direction; M1-04 must validate their lifecycle/manifest readiness. Workflow and
Approvals is a required operational scenario using shared workflow,
approval, broker and audit capabilities; it is not automatically a
separate installable extension.

Workflow Automation and Operational Analytics are approved shared platform-level capabilities/reference workflows, not separate installable MVP-1 extensions (OD-05).

Three functional experiences are required: Platform Console,
Organization Console and Employee Portal.

The product is web-first. Teams, Graph/Outlook, Slack and Google are non-mandatory external channel/integration priorities; no live or production connector is assumed or required for MVP-1 acceptance (OD-06).

## 5. Channel responsibility allocation (approved)

-   M1-06: normalized request envelope, inbound channel adapter contracts, credential/signature/replay verification boundary and routing.
-   M1-08: integration/tool execution contracts and broker controls for provider actions.
-   M1-12: outbound notification/delivery abstractions and branded responses.
-   M1-13: required web Platform Console, Organization Console and Employee Portal experience.
-   M1-14: security/reliability/release verification for channels actually implemented.
-   Teams, Graph/Outlook, Slack and Google remain non-mandatory; provider-specific implementation requires credentials/consent and separate scope authorization.

## 6. ADR-008 storage boundary

M1-09 is limited to product-agnostic storage/repository/queue-facing ports as required by the technical specification, in-memory development adapters only, tenant-scoped repository contracts, explicit ephemeral metadata, process-local concurrency/idempotency semantics and documented limitations.

M1-09 does not authorize mandatory PostgreSQL, a durable queue, persistent worker deployment, production persistence, recoverable execution or multi-instance workflow claims. Durable storage/queue technology and recoverable execution remain deferred production requirements requiring separate owner-approved technology decisions. Production configuration must fail closed rather than silently fall back to ephemeral memory.

## 7. Security invariants

-   Trusted identity and tenant context are server-derived.
-   Entitlement, membership, permission, policy and approval remain
    separate checks.
-   Denied/disabled requests invoke zero agents, tools or side effects.
-   Agents are bounded workers; workflows own business state.
-   Every external action passes through the broker.
-   Broker revalidates tenant, permission, entitlement, policy,
    approval, schema, idempotency and limits.
-   High-impact/irreversible actions require human approval by default,
    as an approved owner policy (OD-10).
-   Security controls are implemented in each relevant milestone.
-   Mocks are visibly labelled.

## 8. Release classifications and gates (approved)

-   **MVP-1 Demonstration:** four vertical scenarios and three UI experiences function in a controlled environment; ephemeral/mock limitations are explicit. It must not be described as pilot- or production-ready.
-   **Pilot:** a scoped/approved pilot environment with production-grade identity configuration, tenant isolation, durable persistence, recoverable execution, necessary integrations approved and verified, security and operational controls verified. Do not treat every optional external channel priority as mandatory.
-   **Production:** deployment hardening, secrets, monitoring, backup/restore, security assessment, retention/deletion, capacity controls and runbooks verified; no demo-only or ephemeral dependency remains on the production path.

## 9. Definition of Done

Each milestone must map requirements to source files and tests; record
actual commands and exit codes; include relevant
unit/contract/integration/security/E2E evidence; demonstrate tenant
isolation and denied-path zero-invocation where relevant; identify
mock/live integrations; update documentation and traceability; record
deferred work and release impact; and obtain explicit human acceptance
at the required gate.

## 10. Stop conditions

Stop and report if a requirement conflicts with the approved specification, ADR-008 would change, a deferred provider/infrastructure choice becomes necessary,
credentials/consent are missing, high-impact policy is unclear,
destructive changes are implicated or security cannot be enforced.

OD-01–OD-11 are resolved; Plan B governs. This approved specification authorizes documentation publication only; each implementation milestone remains separately gated.
