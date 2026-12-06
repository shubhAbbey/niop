import { describe, it, expect } from "vitest";
import { DenyByDefaultAuthorization } from "./index.js";

describe("DenyByDefaultAuthorization", () => {
  const ctx = { tenantId: "t1", actorId: "u1", roles: ["employee"], channel: "web", correlationId: "c1" };
  it("denies missing grants", async () => {
    const auth = new DenyByDefaultAuthorization(new Map());
    expect((await auth.can(ctx, "documents.read", "t1")).allowed).toBe(false);
  });
  it("denies cross-tenant access", async () => {
    const auth = new DenyByDefaultAuthorization(new Map([["t1:u1", new Set(["documents.read"])]]));
    expect((await auth.can(ctx, "documents.read", "t2")).reason).toBe("tenant_scope_mismatch");
  });
  it("allows explicit grant within tenant", async () => {
    const auth = new DenyByDefaultAuthorization(new Map([["t1:u1", new Set(["documents.read"])]]));
    expect((await auth.can(ctx, "documents.read", "t1")).allowed).toBe(true);
  });
});
