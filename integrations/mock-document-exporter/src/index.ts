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

export interface DocumentExportValidationRequest {
  readonly tenantId: string;
  readonly documentId: string;
  readonly contentDigest?: string;
  readonly fields?: Readonly<Record<string, unknown>>;
  readonly context: IntegrationContext;
}

export interface DocumentExportValidationOutcome {
  readonly valid: boolean;
  readonly reasonCode?: string;
  readonly authoritativeFields?: Readonly<Record<string, unknown>>;
  readonly authoritativeDigest?: string;
  readonly onExportSucceeded?: (exportId: string) => Promise<void>;
  readonly onExportFailed?: (reason: string) => Promise<void>;
}

/**
 * Authoritative lifecycle verification port injected into `MockDocumentExportIntegrationAdapter` (`B1`).
 * Export refuses to execute without server-verified tenant ownership, extraction provenance,
 * stored SHA-256 digest match, human verification (where required), and `export_eligible` state.
 */
export interface AuthoritativeDocumentExportValidator {
  validateAndBindExport(
    req: DocumentExportValidationRequest
  ): Promise<DocumentExportValidationOutcome>;
}

export interface MockDocumentExportRecord {
  readonly exportId: string;
  readonly documentId: string;
  readonly contentDigest: string;
  readonly providerId: "mock-document-exporter";
  readonly mode: "mock";
  readonly isMock: true;
  readonly status: "exported" | "reverted";
  readonly notice: string;
  readonly exportedFields: Readonly<Record<string, unknown>>;
  readonly exportedAt: string;
  readonly revertedAt?: string;
}

export interface MockPurchaseSubmissionRecord {
  readonly purchaseOrderId: string;
  readonly requestId: string;
  readonly vendorName: string;
  readonly amount: number;
  readonly providerId: "mock-erp";
  readonly mode: "mock";
  readonly isMock: true;
  readonly status: "submitted" | "cancelled";
  readonly notice: string;
  readonly submittedAt: string;
  readonly cancelledAt?: string;
}

/**
 * M1-10 mock document/invoice export integration adapter (`DOC-002`, `INT-003`, `B1`, `G5`).
 * Must be invoked via `SecureToolExecutionBroker` after human approval AND fails closed unless
 * `exportValidator` confirms authoritative tenant-scoped document lifecycle readiness.
 */
export class MockDocumentExportIntegrationAdapter extends BaseMockIntegrationAdapter {
  readonly providerId = "mock-document-exporter";
  readonly capabilities: IntegrationCapability[] = [
    {
      id: "document.export",
      description: "Export verified and formally approved invoice/document fields to mock ERP target.",
      requiredScopes: ["documents.export"],
      supportsIdempotency: true,
    },
    {
      id: "document.export.revert",
      description: "Compensating rollback marking a tenant-scoped mock export record reverted.",
      requiredScopes: ["documents.export"],
      supportsIdempotency: true,
    },
  ];

  private sequence = 0;
  private readonly exportsByTenant = new Map<string, Map<string, MockDocumentExportRecord>>();
  private readonly nowIsoProvider: () => string;
  private readonly exportValidator?: AuthoritativeDocumentExportValidator;

  constructor(
    options: {
      readonly nowIsoProvider?: () => string;
      readonly exportValidator?: AuthoritativeDocumentExportValidator;
    } = {}
  ) {
    super();
    this.nowIsoProvider = options.nowIsoProvider ?? (() => new Date().toISOString());
    this.exportValidator = options.exportValidator;
  }

  listExportsForTenant(tenantId: string): readonly MockDocumentExportRecord[] {
    const map = this.exportsByTenant.get(tenantId);
    return map ? [...map.values()].map((e) => structuredClone(e)) : [];
  }

  getExportForTenant(tenantId: string, exportId: string): MockDocumentExportRecord | undefined {
    const rec = this.exportsByTenant.get(tenantId)?.get(exportId);
    return rec ? structuredClone(rec) : undefined;
  }

  protected async performMockOperation(
    capabilityId: string,
    rawInput: unknown,
    context: IntegrationContext
  ): Promise<unknown> {
    const input =
      typeof rawInput === "object" && rawInput !== null ? (rawInput as Record<string, unknown>) : {};

    if (capabilityId === "document.export.revert") {
      const exportId = typeof input.exportId === "string" ? input.exportId.trim() : "";
      const documentId = typeof input.documentId === "string" ? input.documentId.trim() : "";
      if (!exportId) {
        throw new IntegrationConnectionError("validation_failed", "missing_export_id");
      }
      const tenantMap = this.exportsByTenant.get(context.tenantId);
      const existing = tenantMap?.get(exportId);
      if (!existing) {
        throw new IntegrationConnectionError("resource_not_found", `export_not_found:${exportId}`);
      }
      if (documentId && existing.documentId !== documentId) {
        throw new IntegrationConnectionError("validation_failed", `export_document_mismatch:${exportId}`);
      }
      if (existing.status === "reverted") {
        return structuredClone(existing);
      }
      const reverted: MockDocumentExportRecord = {
        ...existing,
        status: "reverted",
        revertedAt: this.nowIsoProvider(),
      };
      tenantMap!.set(exportId, reverted);
      return structuredClone(reverted);
    }

    if (capabilityId !== "document.export") {
      throw new IntegrationConnectionError("unsupported_capability", capabilityId);
    }

    const documentId = typeof input.documentId === "string" ? input.documentId.trim() : "";
    if (!documentId) {
      throw new IntegrationConnectionError("validation_failed", "missing_document_id");
    }
    const contentDigest =
      typeof input.contentDigest === "string" && input.contentDigest.trim()
        ? input.contentDigest.trim()
        : undefined;
    const fields =
      typeof input.fields === "object" && input.fields !== null && !Array.isArray(input.fields)
        ? (input.fields as Record<string, unknown>)
        : undefined;

    if (!this.exportValidator) {
      throw new IntegrationConnectionError(
        "validation_failed",
        "missing_authoritative_document_validator"
      );
    }

    const validation = await this.exportValidator.validateAndBindExport({
      tenantId: context.tenantId,
      documentId,
      ...(contentDigest !== undefined ? { contentDigest } : {}),
      ...(fields !== undefined ? { fields } : {}),
      context,
    });
    if (!validation.valid || !validation.authoritativeFields || !validation.authoritativeDigest) {
      throw new IntegrationConnectionError(
        "validation_failed",
        validation.reasonCode ?? "authoritative_document_validation_failed"
      );
    }

    this.sequence += 1;
    const exportId = `MOCK-EXP-${String(this.sequence).padStart(4, "0")}`;
    const record: MockDocumentExportRecord = {
      exportId,
      documentId,
      contentDigest: validation.authoritativeDigest,
      providerId: "mock-document-exporter",
      mode: "mock",
      isMock: true,
      status: "exported",
      notice: "Mock document export adapter output — no external ERP/AP system was modified.",
      exportedFields: structuredClone(validation.authoritativeFields),
      exportedAt: this.nowIsoProvider(),
    };

    try {
      if (validation.onExportSucceeded) {
        await validation.onExportSucceeded(exportId);
      }
    } catch (err) {
      if (validation.onExportFailed) {
        await validation.onExportFailed(err instanceof Error ? err.message : "export_persist_failed");
      }
      throw new IntegrationConnectionError("validation_failed", "export_lifecycle_persistence_failed");
    }

    let tenantMap = this.exportsByTenant.get(context.tenantId);
    if (!tenantMap) {
      tenantMap = new Map();
      this.exportsByTenant.set(context.tenantId, tenantMap);
    }
    tenantMap.set(exportId, record);
    return structuredClone(record);
  }
}

/**
 * M1-10 mock ERP procurement submission adapter supporting the shared `purchase-approval` scenario (`G5`).
 */
export class MockPurchaseIntegrationAdapter extends BaseMockIntegrationAdapter {
  readonly providerId = "mock-erp";
  readonly capabilities: IntegrationCapability[] = [
    {
      id: "purchase.request.submit",
      description: "Submit an approved purchase request to a mock procurement system.",
      requiredScopes: ["purchase.request.submit"],
      supportsIdempotency: true,
    },
    {
      id: "purchase.request.cancel",
      description: "Compensating rollback marking a mock purchase order cancelled.",
      requiredScopes: ["purchase.request.submit"],
      supportsIdempotency: true,
    },
  ];

  private sequence = 0;
  private readonly ordersByTenant = new Map<string, Map<string, MockPurchaseSubmissionRecord>>();
  private readonly nowIsoProvider: () => string;

  constructor(options: { readonly nowIsoProvider?: () => string } = {}) {
    super();
    this.nowIsoProvider = options.nowIsoProvider ?? (() => new Date().toISOString());
  }

  listOrdersForTenant(tenantId: string): readonly MockPurchaseSubmissionRecord[] {
    const map = this.ordersByTenant.get(tenantId);
    return map ? [...map.values()].map((o) => structuredClone(o)) : [];
  }

  getOrderForTenant(tenantId: string, purchaseOrderId: string): MockPurchaseSubmissionRecord | undefined {
    const rec = this.ordersByTenant.get(tenantId)?.get(purchaseOrderId);
    return rec ? structuredClone(rec) : undefined;
  }

  protected async performMockOperation(
    capabilityId: string,
    rawInput: unknown,
    context: IntegrationContext
  ): Promise<unknown> {
    const input =
      typeof rawInput === "object" && rawInput !== null ? (rawInput as Record<string, unknown>) : {};

    if (capabilityId === "purchase.request.cancel") {
      const purchaseOrderId =
        typeof input.purchaseOrderId === "string" ? input.purchaseOrderId.trim() : "";
      if (!purchaseOrderId) {
        throw new IntegrationConnectionError("validation_failed", "missing_purchase_order_id");
      }
      const tenantMap = this.ordersByTenant.get(context.tenantId);
      const existing = tenantMap?.get(purchaseOrderId);
      if (!existing) {
        throw new IntegrationConnectionError(
          "resource_not_found",
          `purchase_order_not_found:${purchaseOrderId}`
        );
      }
      if (existing.status === "cancelled") {
        return structuredClone(existing);
      }
      const cancelled: MockPurchaseSubmissionRecord = {
        ...existing,
        status: "cancelled",
        cancelledAt: this.nowIsoProvider(),
      };
      tenantMap!.set(purchaseOrderId, cancelled);
      return structuredClone(cancelled);
    }

    if (capabilityId !== "purchase.request.submit") {
      throw new IntegrationConnectionError("unsupported_capability", capabilityId);
    }
    const requestId = typeof input.requestId === "string" ? input.requestId.trim() : "";
    const vendorName = typeof input.vendorName === "string" ? input.vendorName.trim() : "";
    const amount = typeof input.amount === "number" ? input.amount : Number.NaN;
    if (!requestId || !vendorName || !Number.isFinite(amount) || amount < 0) {
      throw new IntegrationConnectionError("validation_failed", "invalid_purchase_request_payload");
    }

    this.sequence += 1;
    const purchaseOrderId = `MOCK-PO-${String(this.sequence).padStart(4, "0")}`;
    const record: MockPurchaseSubmissionRecord = {
      purchaseOrderId,
      requestId,
      vendorName,
      amount,
      providerId: "mock-erp",
      mode: "mock",
      isMock: true,
      status: "submitted",
      notice: "Mock ERP procurement output — no external financial transaction occurred.",
      submittedAt: this.nowIsoProvider(),
    };
    let tenantMap = this.ordersByTenant.get(context.tenantId);
    if (!tenantMap) {
      tenantMap = new Map();
      this.ordersByTenant.set(context.tenantId, tenantMap);
    }
    tenantMap.set(purchaseOrderId, record);
    return structuredClone(record);
  }
}
