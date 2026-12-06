import { describe, it, expect } from "vitest";
import { InMemoryWorkflowState } from "./index.js";
describe("workflow state adapter", () => {
  it("does not leak executions across tenants", async () => {
    const s = new InMemoryWorkflowState();
    await s.create({ id:"x", tenantId:"a", workflowId:"w", status:"running", currentStep:"s", idempotencyKey:"k", createdAt:"now", updatedAt:"now" });
    expect(await s.get("b", "x")).toBeUndefined();
  });
});
