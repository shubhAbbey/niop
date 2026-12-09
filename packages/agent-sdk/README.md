# `@niop/agent-sdk`

Product-agnostic bounded agent registry, runtime, and provider-neutral model adapter contracts.

## Security & Trust Boundaries
- Agents are bounded workers; they never hold business-process workflow state or authorize their own tool executions.
- Tool calls proposed by an agent are untrusted proposals that must pass through the platform tool broker.
- Coupled AI frameworks (LangChain/LangGraph) and concrete LLM SDKs must never be imported into this contract package.
