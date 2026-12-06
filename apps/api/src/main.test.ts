import { describe, it, expect } from "vitest";
import { InMemoryModuleRegistry } from "@niop/module-sdk";
import { InMemoryAgentRegistry } from "@niop/agent-sdk";
import { InMemoryWorkflowState } from "@niop/workflow-sdk";

describe("NIOP extension foundations", () => {
  it("registers a generic module manifest", () => {
    const registry = new InMemoryModuleRegistry();
    registry.register({ id:"sample", version:"1.0.0", name:"Sample", description:"test", capabilities:["sample.read"], requiredPermissions:["sample.read"], requiredIntegrations:[], status:"approved" });
    expect(registry.get("sample")?.capabilities).toContain("sample.read");
  });
  it("registers an agent with explicit tool allowlist", () => {
    const registry = new InMemoryAgentRegistry();
    registry.register({ id:"sample-agent", version:"1.0.0", name:"Sample", capabilities:["sample.read"], requiredPermissions:["sample.read"], allowedToolIds:["sample.read"], inputSchemaId:"in.v1", outputSchemaId:"out.v1", maxExecutionMs:1000 });
    expect(registry.get("sample-agent")?.allowedToolIds).toEqual(["sample.read"]);
  });
  it("scopes workflow state by tenant", async () => {
    const state = new InMemoryWorkflowState();
    await state.create({ id:"e1", tenantId:"t1", workflowId:"w1", status:"running", currentStep:"start", idempotencyKey:"k1", createdAt:"now", updatedAt:"now" });
    expect(await state.get("t2", "e1")).toBeUndefined();
  });
});
