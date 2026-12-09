# `@niop/integration-sdk`

Product-agnostic contracts for external system adapters, tenant connection metadata, opaque secret references, and webhook verification.

## Security & Mock Boundaries
- `IntegrationConnection` and `IntegrationContext` carry opaque `secretRef` / `credentialRef` identifiers, never plaintext secrets.
- `isOpaqueSecretRef` / `assertOpaqueSecretRef` reject inline bearer tokens, API key prefixes, and key-value secret literals.
- `redactIntegrationContext` masks unsafe credential strings before logging.
- Adapters declare explicit `mode: "live" | "mock" | "unconfigured"` metadata and never fabricate live external side effects when mocked.
