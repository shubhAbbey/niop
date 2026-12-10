# `@niop/platform-orchestrator`

Product-agnostic request gateway boundary (`RequestGateway`, `RequestGatewayPort`), web-first inbound channel normalization and HMAC verification (`WebChannelAdapter`, `HmacChannelBoundaryVerifier`, `createWebChannelSignatureHeaders`), authoritative capability resolution & multi-capability preflight (`InMemoryCapabilityDefinitionRegistry`, `evaluateMultiCapabilityPreflight`), and platform orchestration (`PlatformOrchestrator`).

## Canonical Pipeline Ordering & Security Invariants
1. **Channel Boundary & Envelope Validation (`channel.ts`, `gateway.ts`):**
   - `WebChannelAdapterOptions` requires `verifier: ChannelBoundaryVerifierPort` (no optional `requireVerifier` bypass), and both `WebChannelAdapter` and `RequestGateway` fail closed whenever a verifier is missing, malformed, throws, or rejects.
   - `HmacChannelBoundaryVerifier` validates HMAC-SHA256 channel signatures (`x-niop-channel-signature`, `x-niop-channel-timestamp`, `x-niop-channel-nonce`), server-configured `channelId`, clock-skew bounds (`±300s` default), and ephemeral in-memory nonce replay protection under `ADR-008` Option A. Plain HTTP headers (`content-type`, `Authorization` presence) never establish channel verification.
   - `WebChannelAdapter` enforces own-property-descriptor inspection without invoking getters or coercing arbitrary objects, rejects forbidden caller-supplied security fields, seals verified envelopes in a module-private `WeakMap`, and stamps server-configured `channel` rather than trusting `body.channel`.
   - `processEnvelope()` and `RequestGatewayPort.accept()` reject forged/unsealed envelopes lacking either an unforgeable `WebChannelAdapter` WeakMap seal or explicit verifiable `channelEvidence` validated by `channelVerifier`.
2. **Server-Derived Authentication & Mandatory Provenance (`gateway.ts`):**
   - `RequestGateway` requires `GatewayIdentityAuthenticatorPort.verifyProvenance(proof, context)` at runtime and rejects missing provenance verifiers, throwing verifiers, non-boolean/false proofs, or context mismatches (`verifyProvenance` backed by `@niop/authorization` `deriveVerifiedTenantContext` in `apps/api`).
3. **Tool-Free Intent Classification (`preflight.ts`):**
   - `IntentClassifierPort` receives strictly `IntentClassificationInput` (zero business-action tools, credentials, or privileged security context). Confidence below `0.65` (`DEFAULT_CONFIDENCE_THRESHOLD`) routes to `needs_clarification` without downstream execution.
4. **Authoritative Capability Resolution & Deeply Immutable Multi-Capability Preflight (`preflight.ts`):**
   - `evaluateMultiCapabilityPreflight` resolves every proposed capability against `CapabilityDefinitionRegistryPort`, deriving authoritative `moduleId`, `requiredPermissions`, `requiredIntegrations`, `resourceType`/`resourceId`, `riskLevel`, and `requiresApproval` exclusively from trusted definitions, rejecting unknown/ambiguous/incomplete capabilities and classifier risk downgrades.
   - Evaluates **every** module readiness (`isModuleEnabled`), tenant entitlement (`isEntitled`), integration readiness (`isIntegrationReady`), and RBAC/policy permission (`AuthorizationServicePort.authorize`) **before** execution and returns a deeply frozen snapshot independent of caller/classifier references.
5. **Non-Executable Approval Gate & Safe Routing (`gateway.ts`):**
   - Approval-required preflight results (`requiresApproval: true` or policy/high-impact approval default) return `status: "approval_required"` (`httpStatus: 403`, `reasonCode: "approval_required"`) with **0** calls to downstream execution (`executionPort.execute`).
   - Denied outcomes emit sanitized `ApiErrorEnvelope` payloads and metadata-allowlisted `AuditEvent` records without exposing credentials or stack traces.
