import { describe, it, expect } from "vitest";
import { InMemoryModuleRegistry } from "./index.js";
describe("module registry", () => {
  it("rejects duplicate module ids", () => {
    const r = new InMemoryModuleRegistry();
    const m = { id:"m", version:"1", name:"M", description:"D", capabilities:["m.read"], requiredPermissions:[], requiredIntegrations:[], status:"approved" as const };
    r.register(m);
    expect(() => r.register(m)).toThrow("module_already_registered");
  });
});
