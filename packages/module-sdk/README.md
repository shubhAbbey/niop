# `@niop/module-sdk`

Product-agnostic extension module registry and readiness port contracts (`ModuleRegistryPort`, `ModuleCompatibilityValidatorPort`, `InMemoryModuleRegistry`).

## Boundary Rules
- Modules are registered capability bundles; they cannot self-grant permissions or tenant entitlements.
- Full lifecycle transitions and dependency readiness enforcement belong in M1-04.
