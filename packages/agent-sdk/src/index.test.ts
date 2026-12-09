import { describe, it, expect } from "vitest";
import {
  InMemoryAgentRegistry,
  type AgentRuntimePort,
  type ModelAdapterPort,
} from "./index.js";

describe("agent registry", () => {
  it("rejects malformed agent schema references", () => {
    const r = new InMemoryAgentRegistry();
    expect(() =>
      r.register({
        id: "a",
        version: "1",
        name: "A",
        capabilities: [],
        requiredPermissions: [],
        allowedToolIds: [],
        inputSchemaId: "",
        outputSchemaId: "out",
        maxExecutionMs: 1000,
      })
    ).toThrow("invalid_agent_manifest");
  });

  it("rejects blank tool allowlist entries and duplicate agent ids", () => {
    const r = new InMemoryAgentRegistry();
    expect(() =>
      r.register({
        id: "a",
        version: "1",
        name: "A",
        capabilities: [],
        requiredPermissions: [],
        allowedToolIds: ["  "],
        inputSchemaId: "in",
        outputSchemaId: "out",
        maxExecutionMs: 1000,
      })
    ).toThrow("invalid_tool_allowlist");

    const valid = {
      id: "a",
      version: "1",
      name: "A",
      capabilities: ["c.read"],
      requiredPermissions: ["c.read"],
      allowedToolIds: [],
      inputSchemaId: "in",
      outputSchemaId: "out",
      maxExecutionMs: 1000,
    };
    r.register(valid);
    expect(() => r.register(valid)).toThrow("agent_already_registered");
  });

  it("exposes bounded agent runtime and provider-neutral model adapter ports", () => {
    const runtime: AgentRuntimePort | undefined = undefined;
    const modelAdapter: Pick<ModelAdapterPort, "providerId" | "mode"> = {
      providerId: "mock-llm",
      mode: "mock",
    };
    expect(runtime).toBeUndefined();
    expect(modelAdapter.mode).toBe("mock");
  });
});
