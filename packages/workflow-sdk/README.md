# `@niop/workflow-sdk`

Product-agnostic workflow definition, execution-state port, and engine boundary contracts.

## Ephemeral State Limitation (ADR-008)
- `InMemoryWorkflowState` is process-local and ephemeral (`durability: "ephemeral"`).
- Workflow state-machine enforcement, retries, timeouts, and approval wait/resume belong in M1-07.
