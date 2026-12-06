import { describe, it, expect } from "vitest";
import { InMemoryAgentRegistry } from "./index.js";
describe("agent registry", () => {
  it("rejects malformed agent schema references", () => {
    const r = new InMemoryAgentRegistry();
    expect(() => r.register({ id:"a", version:"1", name:"A", capabilities:[], requiredPermissions:[], allowedToolIds:[], inputSchemaId:"", outputSchemaId:"out", maxExecutionMs:1000 })).toThrow("invalid_agent_manifest");
  });
});
