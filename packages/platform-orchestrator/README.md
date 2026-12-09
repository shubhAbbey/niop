# `@niop/platform-orchestrator`

Product-agnostic request gateway port (`RequestGatewayPort`) and platform orchestration boundary (`PlatformOrchestrator`).

## Ordering Invariants
- Classification runs without business-action tools.
- Entitlement, module lifecycle, integration readiness, and user authorization gates must all pass before execution is invoked.
- Denied or low-confidence paths invoke zero execution ports.
