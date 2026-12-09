# `@niop/authorization`

Product-agnostic identity authentication, trusted external-identity/tenant-context resolution, and deny-by-default authorization contracts and reference primitives.

## Main Exports
- **Identity & Tenant Context (M1-02):** `IdentityAuthenticationPipeline`, `ProviderNeutralIdentityProvider`, `DevelopmentSimulatorIdentityProvider`, `assertDevelopmentSimulatorAllowed`, `InMemoryExternalIdentityResolver`, `InMemoryChannelInstallationBinding`, `DetailedTenantContextResolverPort`, `TrustedTenantContextResolver`, `InMemorySessionManager`, `InMemoryMfaStatusProvider`.
- **Authorization & Policy Contracts:** `AuthorizationPort`, `DenyByDefaultAuthorization`, `AuthorizationServicePort`, `PolicyEvaluatorPort`.

## Security Assumptions
- Always defaults to deny on missing credentials, unknown/inactive principals, revoked external identities, missing/inactive memberships, ambiguous tenant mappings, blank permissions, or cross-tenant resource scope mismatch.
- `DevelopmentSimulatorIdentityProvider` is strictly for local development and tests; `assertDevelopmentSimulatorAllowed` fails closed when `NODE_ENV=production`.
- Authentication, tenant membership, tenant entitlement, RBAC permission, contextual policy, and human approval remain separate decisions.
