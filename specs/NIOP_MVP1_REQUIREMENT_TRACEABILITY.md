# NIOP MVP-1 Requirement Traceability Matrix

**Status:** Baseline; AGY must update implementation status and evidence as work proceeds.  
**Status vocabulary:** NS = Not started; IP = In progress; I = Implemented; T = Tested; A = Accepted; D = Deferred.

| Req ID | Requirement | Spec section | Phase | Minimum acceptance evidence | Initial status |
|---|---|---:|---:|---|---|
| ARC-001 | Product-agnostic foundation has no NIOP imports | 2, 18 | 1 | CI dependency-direction test | IP |
| ARC-002 | Modular monolith; no unjustified microservices | 2 | 0, 12 | ADR/deployment graph | IP |
| TEN-001 | Trusted tenant context is server-derived | 3, 5 | 3, 5 | Forged tenant field test | IP |
| TEN-002 | Tenant scope enforced at repository boundary | 4, 17 | 2 | Cross-tenant repository tests | IP |
| TEN-003 | Tenant scope in cache/queue/file paths | 3, 17 | 12 | Contract tests and design review | NS |
| AUTH-001 | Authentication provider abstraction | 5 | 3 | Provider contract tests | IP |
| AUTH-002 | Demo identity blocked in production | 5, 20 | 3, 12 | Production-mode startup test | NS |
| AUTH-003 | Deny-by-default RBAC | 6 | 3 | Missing/unknown permission tests | IP |
| AUTH-004 | Resource-level authorization and separation of duties | 6, 9 | 3, 6 | Scope/self-approval tests | NS |
| ENT-001 | Tenant entitlement separate from user permission | 6, 7 | 4, 5 | Entitlement vs permission matrix tests | IP |
| ENT-002 | Entitlement request/review lifecycle | 6 | 4, 11 | State transition tests | NS |
| MOD-001 | Versioned module manifest validation | 7 | 4 | Invalid manifest tests | IP |
| MOD-002 | Module lifecycle and readiness/dependencies | 7 | 4 | Incompatible/suspended module tests | NS |
| AGT-001 | Agent manifests define schemas, tools and limits | 8 | 4, 8 | Manifest validation tests | IP |
| AGT-002 | Agents cannot authorize or directly execute tools | 8, 10 | 6, 8 | Broker-only invocation tests | IP |
| AI-001 | Provider-neutral model adapter | 8 | 8 | Mock provider contract tests | NS |
| AI-002 | Structured output validation and prompt-injection controls | 8, 17 | 8 | Malformed output and injection tests | NS |
| ORCH-001 | Canonical request lifecycle and preflight | 3 | 5 | Sequence integration tests | IP |
| ORCH-002 | Denied/disabled path does not invoke agent/tool | 3, 6 | 5 | Spy/mock invocation count = 0 | IP |
| ORCH-003 | Multi-capability checks before side effects | 3 | 5 | One-disabled-capability test | NS |
| STO-001 | Pluggable storage contracts | 4 | 1, 2 | Compile-time port contract | IP |
| STO-002 | In-memory adapter is explicitly ephemeral | 4, 20 | 2 | Health/readiness test | IP |
| STO-003 | Durable adapter deferred; no mandatory PostgreSQL | 4 | 2, 12 | Dependency scan and ADR | A |
| STO-004 | Durable production mode cannot silently fall back to memory | 4, 20 | 12 | Startup fail-closed test | NS |
| WF-001 | Versioned workflow definitions and valid transitions | 9 | 7 | State-machine tests | IP |
| WF-002 | Retry/timeout/cancel/wait/resume semantics | 9 | 7 | Workflow integration tests | NS |
| WF-003 | Idempotency for side effects | 9, 10 | 6, 7 | Duplicate delivery test | NS |
| APR-001 | Approval binds to immutable action digest | 9 | 6 | Changed-payload invalidation test | NS |
| APR-002 | Expired/rejected approval blocks tool | 9, 10 | 6 | Adapter invocation count = 0 | NS |
| TOL-001 | Tool registry and broker revalidate authorization | 10 | 6 | Permission-revocation test | NS |
| TOL-002 | Tool risk levels and approval defaults | 10 | 6 | High-impact approval test | NS |
| INT-001 | Integration adapter contracts and secret refs | 11 | 1, 9 | Contract tests; no secret leakage | IP |
| INT-002 | Webhook verification and replay protection | 11 | 9, 12 | Invalid signature/duplicate event tests | NS |
| INT-003 | Mock/live status explicit | 11, 14 | 9 | Mock metadata assertions | IP |
| API-001 | Versioned API/error/pagination contracts | 12 | 5, 11 | API contract tests | NS |
| UI-001 | Platform console screen inventory | 13 | 11 | Role-based E2E flows | NS |
| UI-002 | Organization console screen inventory | 13 | 11 | Role-based E2E flows | NS |
| UI-003 | Employee experience and approval inbox | 13 | 11 | Employee/approver E2E | NS |
| DOC-001 | Secure document intake and validation | 14 | 9 | File validation tests | NS |
| DOC-002 | Extraction confidence and human verification | 14 | 9 | Low-confidence routing test | NS |
| KNOW-001 | Permission-aware retrieval and citations | 14 | 9 | ACL exclusion/citation tests | NS |
| HELP-001 | Helpdesk intake and mock/real ticket adapter boundary | 14 | 9 | Mock mode and tenant tests | NS |
| BRD-001 | Tenant branding for all employee-facing outcomes | 15 | 10 | Success/deny/approval/failure tests | NS |
| AUD-001 | Append-only audit event contract | 16 | 10 | Required event coverage tests | NS |
| ANA-001 | Tenant-safe usage/operational analytics | 16, 14 | 10 | Cross-tenant analytics test | NS |
| SEC-001 | Secret redaction and no credential logging | 17 | All | Log scanning tests | IP |
| SEC-002 | Rate, concurrency and budget limits | 17 | 8, 12 | Limit exceeded tests | NS |
| SEC-003 | File, webhook, prompt and API input defenses | 17 | 5, 8, 9 | Security test suite | NS |
| OPS-001 | Typed configuration and environment validation | 20 | 12 | Invalid config startup test | NS |
| OPS-002 | Monitoring, backup/restore, runbooks | 17, 20 | 12 | Operational drill evidence | D |
| REL-001 | Honest release classification | 22 | Every phase | Release report with blockers | IP |

## AGY update rules

- Add a row for every new requirement discovered during repository audit.
- Do not delete a requirement to make the matrix green.
- `Implemented` requires code; `Tested` requires passing evidence; `Accepted` requires human acceptance.
- For `Deferred`, record reason, impact, owner and target milestone.
- Every changed requirement must include file paths and test identifiers in an `Evidence` column added by AGY.
