import {
  IntegrationConnectionError,
  type IntegrationCapability,
  type IntegrationContext,
} from "@niop/integration-sdk";
import {
  BaseMockIntegrationAdapter,
  UnconfiguredConnectorAdapter,
} from "../../shared/src/base-mock-adapter.js";

export { UnconfiguredConnectorAdapter };

export type MockTicketUrgency = "low" | "medium" | "high" | "critical";

export interface MockTicketSlaMetadata {
  readonly urgency: MockTicketUrgency;
  readonly responseTargetMinutes: number;
  readonly resolutionTargetMinutes: number;
  readonly tierLabel: string;
}

export interface MockHelpdeskTicketRecord {
  readonly ticketId: string;
  readonly providerId: "mock-ticketing";
  readonly mode: "mock";
  readonly isMock: true;
  readonly notice: string;
  readonly subject: string;
  readonly description: string;
  readonly category: string;
  readonly urgency: MockTicketUrgency;
  readonly assignedTeam?: string;
  readonly status: "open" | "assigned" | "closed";
  readonly sla: MockTicketSlaMetadata;
  readonly createdAt: string;
  readonly updatedAt: string;
  readonly closedAt?: string;
}

const SLA_BY_URGENCY: Readonly<Record<MockTicketUrgency, MockTicketSlaMetadata>> = {
  critical: {
    urgency: "critical",
    responseTargetMinutes: 15,
    resolutionTargetMinutes: 240,
    tierLabel: "P1-Critical-Mock",
  },
  high: {
    urgency: "high",
    responseTargetMinutes: 30,
    resolutionTargetMinutes: 480,
    tierLabel: "P2-High-Mock",
  },
  medium: {
    urgency: "medium",
    responseTargetMinutes: 120,
    resolutionTargetMinutes: 1440,
    tierLabel: "P3-Medium-Mock",
  },
  low: {
    urgency: "low",
    responseTargetMinutes: 240,
    resolutionTargetMinutes: 2880,
    tierLabel: "P4-Low-Mock",
  },
};

export function computeMockTicketSla(urgencyRaw: unknown): MockTicketSlaMetadata {
  const normalized =
    typeof urgencyRaw === "string" ? urgencyRaw.trim().toLowerCase() : "medium";
  if (normalized === "critical" || normalized === "high" || normalized === "medium" || normalized === "low") {
    return SLA_BY_URGENCY[normalized];
  }
  return SLA_BY_URGENCY.medium;
}

/**
 * M1-10 mock IT ticketing integration adapter (`INT-003`, `HELP-001`, `G5`).
 * Runs exclusively in `mode: "mock"`, issues explicitly marked `MOCK-HD-*` identifiers,
 * and enforces strict per-tenant isolation across ticket records.
 */
export class MockTicketingIntegrationAdapter extends BaseMockIntegrationAdapter {
  readonly providerId = "mock-ticketing";
  readonly capabilities: IntegrationCapability[] = [
    {
      id: "helpdesk.ticket.read",
      description: "Read a tenant-scoped mock helpdesk ticket record.",
      requiredScopes: ["helpdesk.ticket.read"],
      supportsIdempotency: true,
    },
    {
      id: "helpdesk.ticket.create",
      description: "Create an explicitly mock-labelled IT helpdesk ticket (`MOCK-HD-*`).",
      requiredScopes: ["helpdesk.ticket.create"],
      supportsIdempotency: true,
    },
    {
      id: "helpdesk.ticket.assign",
      description: "Assign a tenant-scoped mock IT helpdesk ticket to a queue/team.",
      requiredScopes: ["helpdesk.ticket.assign"],
      supportsIdempotency: true,
    },
    {
      id: "helpdesk.ticket.close",
      description: "Compensating closure marking a tenant-scoped mock ticket closed.",
      requiredScopes: ["helpdesk.ticket.create"],
      supportsIdempotency: true,
    },
  ];

  private sequence = 0;
  private readonly ticketsByTenant = new Map<string, Map<string, MockHelpdeskTicketRecord>>();
  private readonly nowIsoProvider: () => string;

  constructor(options: { readonly nowIsoProvider?: () => string } = {}) {
    super();
    this.nowIsoProvider = options.nowIsoProvider ?? (() => new Date().toISOString());
  }

  getTicketForTenant(tenantId: string, ticketId: string): MockHelpdeskTicketRecord | undefined {
    const rec = this.ticketsByTenant.get(tenantId)?.get(ticketId);
    return rec ? structuredClone(rec) : undefined;
  }

  listTicketsForTenant(tenantId: string): readonly MockHelpdeskTicketRecord[] {
    const map = this.ticketsByTenant.get(tenantId);
    return map ? [...map.values()].map((t) => structuredClone(t)) : [];
  }

  protected async performMockOperation(
    capabilityId: string,
    rawInput: unknown,
    context: IntegrationContext
  ): Promise<unknown> {
    const input =
      typeof rawInput === "object" && rawInput !== null ? (rawInput as Record<string, unknown>) : {};
    const nowIso = this.nowIsoProvider();

    if (capabilityId === "helpdesk.ticket.create") {
      const subject = typeof input.subject === "string" ? input.subject.trim() : "";
      const description = typeof input.description === "string" ? input.description.trim() : "";
      if (!subject || !description) {
        throw new IntegrationConnectionError("validation_failed", "missing_ticket_subject_or_description");
      }
      const category =
        typeof input.category === "string" && input.category.trim() ? input.category.trim() : "general_it";
      const sla = computeMockTicketSla(input.urgency);
      this.sequence += 1;
      const ticketId = `MOCK-HD-${String(this.sequence).padStart(4, "0")}`;
      const record: MockHelpdeskTicketRecord = {
        ticketId,
        providerId: "mock-ticketing",
        mode: "mock",
        isMock: true,
        notice: "Mock ticketing adapter output — no external ITSM system ticket was created.",
        subject,
        description,
        category,
        urgency: sla.urgency,
        status: "open",
        sla,
        createdAt: nowIso,
        updatedAt: nowIso,
      };
      let tenantMap = this.ticketsByTenant.get(context.tenantId);
      if (!tenantMap) {
        tenantMap = new Map();
        this.ticketsByTenant.set(context.tenantId, tenantMap);
      }
      tenantMap.set(ticketId, record);
      return structuredClone(record);
    }

    if (capabilityId === "helpdesk.ticket.assign") {
      const ticketId = typeof input.ticketId === "string" ? input.ticketId.trim() : "";
      const assignedTeam = typeof input.assignedTeam === "string" ? input.assignedTeam.trim() : "";
      if (!ticketId || !assignedTeam) {
        throw new IntegrationConnectionError("validation_failed", "missing_ticket_id_or_assigned_team");
      }
      const tenantMap = this.ticketsByTenant.get(context.tenantId);
      const existing = tenantMap?.get(ticketId);
      if (!existing) {
        throw new IntegrationConnectionError("resource_not_found", `ticket_not_found:${ticketId}`);
      }
      const updated: MockHelpdeskTicketRecord = {
        ...existing,
        assignedTeam,
        status: "assigned",
        updatedAt: nowIso,
      };
      tenantMap!.set(ticketId, updated);
      return structuredClone(updated);
    }

    if (capabilityId === "helpdesk.ticket.close") {
      const ticketId = typeof input.ticketId === "string" ? input.ticketId.trim() : "";
      if (!ticketId) {
        throw new IntegrationConnectionError("validation_failed", "missing_ticket_id");
      }
      const tenantMap = this.ticketsByTenant.get(context.tenantId);
      const existing = tenantMap?.get(ticketId);
      if (!existing) {
        throw new IntegrationConnectionError("resource_not_found", `ticket_not_found:${ticketId}`);
      }
      if (existing.status === "closed") {
        return structuredClone(existing);
      }
      const closed: MockHelpdeskTicketRecord = {
        ...existing,
        status: "closed",
        updatedAt: nowIso,
        closedAt: nowIso,
      };
      tenantMap!.set(ticketId, closed);
      return structuredClone(closed);
    }

    if (capabilityId === "helpdesk.ticket.read") {
      const ticketId = typeof input.ticketId === "string" ? input.ticketId.trim() : "";
      if (!ticketId) {
        throw new IntegrationConnectionError("validation_failed", "missing_ticket_id");
      }
      const existing = this.ticketsByTenant.get(context.tenantId)?.get(ticketId);
      if (!existing) {
        throw new IntegrationConnectionError("resource_not_found", `ticket_not_found:${ticketId}`);
      }
      return structuredClone(existing);
    }

    throw new IntegrationConnectionError("unsupported_capability", capabilityId);
  }
}
