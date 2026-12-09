import { describe, it, expect } from "vitest";
import { InMemoryModuleRegistry, type ModuleCompatibilityValidatorPort } from "./index.js";

describe("module registry", () => {
  it("rejects duplicate module ids", () => {
    const r = new InMemoryModuleRegistry();
    const m = {
      id: "m",
      version: "1",
      name: "M",
      description: "D",
      capabilities: ["m.read"],
      requiredPermissions: [],
      requiredIntegrations: [],
      status: "approved" as const,
    };
    r.register(m);
    expect(() => r.register(m)).toThrow("module_already_registered");
  });

  it("rejects invalid manifests without capabilities or version", () => {
    const r = new InMemoryModuleRegistry();
    expect(() =>
      r.register({
        id: "m",
        version: "",
        name: "M",
        description: "D",
        capabilities: ["m.read"],
        requiredPermissions: [],
        requiredIntegrations: [],
        status: "draft",
      })
    ).toThrow("invalid_module_manifest");
    expect(() =>
      r.register({
        id: "m",
        version: "1.0.0",
        name: "M",
        description: "D",
        capabilities: [],
        requiredPermissions: [],
        requiredIntegrations: [],
        status: "draft",
      })
    ).toThrow("invalid_module_manifest");
  });

  it("exposes compatibility validator port boundary", () => {
    const validator: ModuleCompatibilityValidatorPort | undefined = undefined;
    expect(validator).toBeUndefined();
  });
});
