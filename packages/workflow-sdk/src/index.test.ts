import { describe, it, expect } from "vitest";
import {
  InMemoryWorkflowState,
  type WorkflowDefinitionRegistryPort,
  type WorkflowEnginePort,
} from "./index.js";

describe("workflow state adapter", () => {
  it("does not leak executions across tenants and rejects cross-tenant updates", async () => {
    const s = new InMemoryWorkflowState();
    expect(s.durability).toBe("ephemeral");
    await s.create({
      id: "x",
      tenantId: "a",
      workflowId: "w",
      status: "running",
      currentStep: "s",
      idempotencyKey: "k",
      createdAt: "now",
      updatedAt: "now",
    });
    expect(await s.get("b", "x")).toBeUndefined();
    await expect(s.update("b", "x", { status: "completed" })).rejects.toThrow("execution_not_found");
  });

  it("rejects empty tenant or execution identifiers on create", async () => {
    const s = new InMemoryWorkflowState();
    await expect(
      s.create({
        id: "x",
        tenantId: "",
        workflowId: "w",
        status: "running",
        currentStep: "s",
        idempotencyKey: "k",
        createdAt: "now",
        updatedAt: "now",
      })
    ).rejects.toThrow("tenant_and_execution_id_required");
  });

  it("exposes workflow engine and definition registry port boundaries", () => {
    const engine: WorkflowEnginePort | undefined = undefined;
    const registry: WorkflowDefinitionRegistryPort | undefined = undefined;
    expect(engine).toBeUndefined();
    expect(registry).toBeUndefined();
  });
});
