# Integration adapters

Implement channel adapters and business-system connectors behind `@niop/integration-sdk` (`IntegrationAdapter`) contracts. While the platform `IntegrationMode` contract supports `"live" | "mock" | "unconfigured"`, **M1-10 implements `"mock"` and fail-closed `"unconfigured"` modes exclusively** (`D2`, `OD-06`, `INT-003`). No live vendor credentials or external connections (Teams, Graph/Outlook, Slack, Google, Jira, ServiceNow) exist in M1-10.

Implemented M1-10 adapters:
- `integrations/mock-ticketing/` — `MockTicketingIntegrationAdapter` (`mode: "mock"`, capabilities `helpdesk.ticket.read`, `helpdesk.ticket.create`, `helpdesk.ticket.assign`, `MOCK-HD-*` identifiers, SLA metadata) and `UnconfiguredConnectorAdapter`.
- `integrations/mock-document-exporter/` — `MockDocumentExportIntegrationAdapter` (`mode: "mock"`, capability `document.export`, `MOCK-EXP-*` identifiers), `MockPurchaseIntegrationAdapter` (`mode: "mock"`, capability `purchase.request.submit`, `MOCK-PO-*`), and `UnconfiguredConnectorAdapter`.
- `integrations/shared/` — `BaseMockIntegrationAdapter` and `UnconfiguredConnectorAdapter` enforcing opaque `secretRef`, tenant-isolated idempotency, health checks, and reconciliation (`reconcile()`).
