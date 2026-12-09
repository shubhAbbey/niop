import { describe, it, expect, vi } from "vitest";
import { PlatformOrchestrator, type RequestGatewayPort } from "./index.js";

const context = {
  tenantId: "tenant-a",
  actorId: "user-a",
  roles: ["employee"],
  channel: "web",
  correlationId: "req-1",
};

function fixture(overrides: Record<string, unknown> = {}) {
  const execute = vi.fn(async () => ({ executionId: "exec-1" }));
  const recordDenied = vi.fn(async () => {});
  const ports = {
    classify: vi.fn(async () => ({ capability: "documents.extract", moduleId: "documents", confidence: 0.99 })),
    isEntitled: vi.fn(async () => true),
    isModuleEnabled: vi.fn(async () => true),
    isIntegrationReady: vi.fn(async () => true),
    authorize: vi.fn(async () => ({ allowed: true, reason: "ok", policyIds: [] })),
    execute,
    recordDenied,
    ...overrides,
  } as any;
  return { orchestrator: new PlatformOrchestrator(ports), ports };
}

describe("PlatformOrchestrator", () => {
  it("executes only after all gates pass", async () => {
    const { orchestrator, ports } = fixture();
    const result = await orchestrator.handle(context, "extract this invoice", "documents.extract");
    expect(result.status).toBe("accepted");
    expect(ports.execute).toHaveBeenCalledTimes(1);
  });

  it("does not execute when module is disabled", async () => {
    const { orchestrator, ports } = fixture({ isModuleEnabled: vi.fn(async () => false) });
    const result = await orchestrator.handle(context, "extract this invoice", "documents.extract");
    expect(result).toEqual({ status: "denied", reason: "module_disabled" });
    expect(ports.execute).not.toHaveBeenCalled();
    expect(ports.recordDenied).toHaveBeenCalled();
  });

  it("does not execute when tenant entitlement is missing", async () => {
    const { orchestrator, ports } = fixture({ isEntitled: vi.fn(async () => false) });
    const result = await orchestrator.handle(context, "extract this invoice", "documents.extract");
    expect(result).toEqual({ status: "denied", reason: "organization_entitlement_missing" });
    expect(ports.execute).not.toHaveBeenCalled();
  });

  it("does not execute when integration dependency is not ready", async () => {
    const { orchestrator, ports } = fixture({ isIntegrationReady: vi.fn(async () => false) });
    const result = await orchestrator.handle(context, "extract this invoice", "documents.extract");
    expect(result).toEqual({ status: "denied", reason: "integration_unavailable" });
    expect(ports.execute).not.toHaveBeenCalled();
    expect(ports.recordDenied).toHaveBeenCalled();
  });

  it("does not execute when employee is unauthorized", async () => {
    const { orchestrator, ports } = fixture({
      authorize: vi.fn(async () => ({ allowed: false, reason: "missing_permission", policyIds: [] })),
    });
    await orchestrator.handle(context, "extract this invoice", "documents.extract");
    expect(ports.execute).not.toHaveBeenCalled();
  });

  it("returns needs_clarification without execution when confidence is below threshold", async () => {
    const { orchestrator, ports } = fixture({
      classify: vi.fn(async () => ({ capability: "documents.extract", moduleId: "documents", confidence: 0.4 })),
    });
    const result = await orchestrator.handle(context, "maybe?", "documents.extract");
    expect(result).toEqual({ status: "needs_clarification" });
    expect(ports.execute).not.toHaveBeenCalled();
    expect(ports.isEntitled).not.toHaveBeenCalled();
  });

  it("exposes request gateway port contract", () => {
    const gateway: RequestGatewayPort | undefined = undefined;
    expect(gateway).toBeUndefined();
  });
});
