# Integration adapters

Implement channel adapters and business-system connectors behind `integration-sdk` contracts. The starter intentionally contains no production OAuth credentials or live external connectors.

Every adapter must declare capabilities, required scopes, tenant credential reference, webhook verification behavior, rate limits, retry policy, idempotency support and health checks. Use mock adapters for tests and demos; label them clearly.
