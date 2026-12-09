# `@niop/authorization`

Product-agnostic identity authentication, trusted external-identity/tenant-context resolution, deny-by-default RBAC, resource-level authorization, contextual policy evaluation, and separation-of-duties enforcement.

## Main Exports
- **Identity & Tenant Context (M1-02):** `IdentityAuthenticationPipeline`, `ProviderNeutralIdentityProvider`, `DevelopmentSimulatorIdentityProvider`, `assertDevelopmentSimulatorAllowed`, `InMemoryExternalIdentityResolver`, `InMemoryChannelInstallationBinding`, `DetailedTenantContextResolverPort`, `TrustedTenantContextResolver`, `InMemorySessionManager`, `InMemoryMfaStatusProvider`.
- **RBAC, Policy & Separation of Duties (M1-03):** `InMemoryRbacDirectory`, `ContextualPolicyEvaluator`, `RbacAuthorizationService`, `RbacDirectoryPort`, `AuthorizationServicePort`, `PolicyEvaluatorPort`.
- **Legacy Reference Primitive:** `AuthorizationPort`, `DenyByDefaultAuthorization`.

## Security Assumptions
- Always defaults to deny on missing credentials, unknown/inactive principals, revoked external identities, missing/inactive memberships, ambiguous tenant mappings, unknown/unregistered permissions, expired/revoked role assignments, resource-scope mismatch, self-approval, missing MFA on privileged roles, or cross-tenant resource scope mismatch.
- `DevelopmentSimulatorIdentityProvider` is strictly for local development and tests; `assertDevelopmentSimulatorAllowed` fails closed when `NODE_ENV=production`.
- Authentication, tenant membership, tenant entitlement, RBAC permission, contextual policy, and human approval remain strictly independent decisions.
