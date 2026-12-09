# `@niop/core-contracts`

Product-agnostic core domain, trust-boundary, identity, authorization, extension, workflow, approval, API envelope, and observability contracts for the reusable NAVOSYS platform foundation.

## Boundary Rules
- Zero internal or external runtime dependencies.
- Never import product applications (`apps/*`), product modules (`modules/*`), agents (`agents/*`), or workflows (`workflows/*`).
- Caller-supplied request envelopes never carry trusted security claims (`findForbiddenSecurityFields` identifies rejected trust-boundary overrides).

## Main Exports
- **Trust & API:** `TenantContext`, `IncomingRequest`, `RequestEnvelope`, `ChannelAdapterPort`, `ApiErrorEnvelope`, `createApiErrorEnvelope`, `normalizeCursorLimit`, `findForbiddenSecurityFields`.
- **Identity & Tenant Ports:** `Principal`, `ExternalIdentity`, `TenantMembership`, `SessionRecord`, `IdentityProviderPort`, `SessionManagerPort`, `ExternalIdentityResolverPort`, `TenantContextResolverPort`, `MfaStatusProviderPort`.
- **Authorization & Entitlements:** `AuthorizationDecision`, `PolicyEvaluatorPort`, `AuthorizationServicePort`, `TenantModuleEntitlement`, `EntitlementServicePort`.
- **Extensions & Workflows:** `ModuleManifest`, `AgentManifest`, `ToolDefinition`, `WorkflowDefinition`, `ApprovalRequest`, `ApprovalPolicyPort`, `ApprovalServicePort`.
- **Branding & Observability:** `OrganizationBrand`, `BrandTemplates`, `AuditEvent`, `AuditSinkPort`, `UsageEvent`, `UsageMeterPort`, `NotificationProviderPort`.
