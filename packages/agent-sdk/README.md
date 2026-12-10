# `@niop/agent-sdk`

Product-agnostic bounded agent registry, manifest validation, prompt/model-profile registries, bounded agent runtime, and evaluation interfaces.

## Capabilities (M1-01 / M1-05)
- **Agent Manifest Validation & Digests (`manifest-validator.ts`, `semver.ts`):** Strict SemVer 2.0.0 validation (`BigInt` numeric precision + whole-branch prerelease evaluation), top-level property whitelist, secret/self-grant field rejection, canonical SHA-256 `computeAgentManifestDigest`, and mandatory validation of schema, model-profile, prompt, capability, permission, tool, and declared evaluation registries.
- **Versioned Governed Registry (`catalog.ts`):** `AgentCatalogRegistry` takes deep-frozen defensive manifest snapshots at entry, rejects duplicate `(agentId, version)` registrations, enforces immutable published versions, enforces separation of duties on approvals, serializes transitions per version, emits fail-closed `AuditEvent`s, and exposes explicit `evaluateReadiness()`. Legacy `InMemoryAgentRegistry` is preserved for M1-01 compatibility.
- **Prompt, Model Profile & Schema Registries (`prompts.ts`):** Immutable approved prompts with content digests (`InMemoryPromptRegistry`), provider-neutral profiles with explicit `"live" | "mock"` mode and token ceilings (`InMemoryModelProfileRegistry`), and strict input/output payload schema validation (`InMemoryJsonSchemaRegistry`).
- **Bounded Runtime (`runtime.ts`):** `BoundedAgentRuntime` validates server-derived `TenantContext`, authorization (`AuthorizationServicePort`), and optional tenant entitlement (`EntitlementServicePort`) before model invocation; enforces manifest `allowedToolIds` authority (callers may only narrow, never expand); validates input/output schemas and UTF-8 byte limits; enforces token budgets (where usage is reported by the model adapter), timeouts, `AbortController` cancellation cleanup, and per-agent / per-tenant concurrency limits; and returns proposed tool calls strictly as untrusted data without importing, instantiating, or invoking any tool broker.
- **Evaluation Interfaces (`evaluation.ts`):** `InMemoryEvaluationSuiteRegistry` and `AgentEvaluationHarness` for bounded evaluation suites covering groundedness, extraction accuracy, tool selection, refusal, prompt injection, and cross-tenant leakage.

## Security & Trust Boundaries
- Agents are bounded workers; they never hold business-process workflow state or authorize their own tool executions.
- Tool calls proposed by an agent are untrusted proposals that must pass through the platform tool broker (M1-08) and execution-time revalidation.
- Coupled AI frameworks (`langchain`, `@langchain/langgraph`) and concrete LLM SDKs (`openai`, `@anthropic-ai/sdk`) are never imported into this package.
- Under ADR-008 Option A, all registry, prompt, schema, audit, usage, and concurrency state is process-local and ephemeral.
