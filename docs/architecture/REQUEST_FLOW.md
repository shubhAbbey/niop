# Request flow and trust boundaries

```mermaid
flowchart TD
  A[Web / Teams / Slack / Outlook] --> B[Channel Adapter]
  B --> C[Request Gateway]
  C --> D[Verify Channel + Resolve Identity]
  D --> E[Trusted Tenant Context]
  E --> F[Authentication + Authorization]
  F --> G[Policy Evaluation]
  G --> H[Intent Classifier - no action tools]
  H --> I[Capability + Module Entitlement Check]
  I -->|Enabled| J[Dependency + Integration Check]
  I -->|Disabled / Denied| K[Branded Denial + Optional Access Request]
  J --> L[Workflow Selection]
  L --> M[Workflow Orchestrator]
  M --> N[Agent Step]
  M --> O[Deterministic Business Rules]
  M --> P[Human Approval]
  N --> Q[Tool Broker]
  O --> Q
  P --> M
  Q --> R[Authorized Integration Adapter]
  R --> S[External System]
  M --> T[Result + Audit + Analytics]
  K --> T
```

The classifier may identify a capability before entitlement is checked, but it cannot execute business actions. Tool authorization is checked again at execution time.
