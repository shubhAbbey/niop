# `@niop/module-sdk`

Product-agnostic extension module registry, version compatibility, entitlement lifecycle, and readiness governance (`ModuleRegistryPort`, `ModuleCompatibilityValidatorPort`, `InMemoryModuleRegistry`, `ExtensionCatalogRegistry`, `TenantEntitlementManager`, `ExtensionLifecycleService`, `validateExtensionManifest`, `InMemoryConfigSchemaRegistry`).

## Capabilities (M1-01 / M1-04)
- **SemVer & Compatibility (`semver.ts`):** Strict SemVer 2.0.0 parsing and constraint evaluation (`parseSemver`, `compareSemver`, `satisfiesSemverRange`) using `BigInt` numeric precision and whole-comparator-set prerelease admission rules.
- **Schema, Digest & Mandatory Registries (`manifest-validator.ts`):** Rejects unknown top-level and nested properties, secrets, and self-grant fields; computes canonical SHA-256 `manifestDigest` over all non-mutable manifest fields. `capabilityCatalog` and `permissionCatalog` are ALWAYS mandatory under Section 7.2; `packageCatalog`, `agentResolver`, `workflowResolver`, `integrationReadiness`, and `configSchemaRegistry` are mandatory whenever corresponding dependencies/schemas are declared.
- **Immutable Extension Catalogue (`catalog.ts`):** Takes immediate deep-frozen manifest snapshots on `registerVersion`/`updateDraftVersion` entry before async checks, enforces duplicate rejection, frozen published versions, serialized per-version lifecycle transitions, platform authorization (`targetScopeType: "platform"`), and fail-closed `AuditSinkPort` recording.
- **Independent Entitlement Lifecycle (`entitlement.ts`):** Implements `EntitlementServicePort`, full `EntitlementStatus` transitions, separation of duties across `under_review`/`approved`/`rejected`, exact installed-version constraint/capability checks (`isEntitled` fails closed without an exact installed version; `hasActiveCapabilityGrant` provides explicit installation-independent grant checks), expiry/suspension/revocation, and tenant isolation.
- **Tenant Lifecycle & Readiness (`lifecycle.ts`):** Enforces entitlement version constraints at install and readiness, secret-safe schema-validated configuration, immediate suspension blocking, and fail-closed dependency checks (`validate()` is synchronous structural-only validation; authoritative dependency checks execute via `validateExtensionManifest` / `ExtensionCatalogRegistry` / `checkReadiness`).

## Boundary Rules
- Modules are registered capability bundles; they cannot self-grant permissions, approve their own versions, or grant tenant entitlements.
- Under ADR-008 Option A, all registry/entitlement/installation/audit stores are in-memory and process-local (`durability: "ephemeral"`).
