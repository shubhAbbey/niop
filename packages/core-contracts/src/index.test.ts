import { describe, it, expect } from "vitest";
import type { TenantContext, ModuleManifest } from "./index.js";
describe("core contracts", () => {
  it("allows typed tenant context and module manifests", () => {
    const tenant: TenantContext = { tenantId:"t1", actorId:"u1", roles:[], channel:"web", correlationId:"r1" };
    const module: ModuleManifest = { id:"m1", version:"1.0.0", name:"M", description:"D", capabilities:["m.read"], requiredPermissions:["m.read"], requiredIntegrations:[], status:"approved" };
    expect(tenant.tenantId).toBe("t1");
    expect(module.capabilities[0]).toBe("m.read");
  });
});
