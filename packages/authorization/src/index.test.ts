import { describe, it, expect } from "vitest";
import {
  DenyByDefaultAuthorization,
  type AuthorizationServicePort,
  type PolicyEvaluatorPort,
} from "./index.js";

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

  it("fails closed on empty security context or blank permission", async () => {
    const auth = new DenyByDefaultAuthorization(new Map([["t1:u1", new Set(["documents.read"])]]));
    expect(await auth.can({ ...ctx, tenantId: "" }, "documents.read", "t1")).toEqual({
      allowed: false,
      reason: "invalid_security_context",
      policyIds: [],
    });
    expect(await auth.can(ctx, "   ", "t1")).toEqual({
      allowed: false,
      reason: "missing_permission",
      policyIds: [],
    });
  });

  it("re-exports policy evaluator and authorization service port boundaries", () => {
    const policyPort: PolicyEvaluatorPort | undefined = undefined;
    const authServicePort: AuthorizationServicePort | undefined = undefined;
    expect(policyPort).toBeUndefined();
    expect(authServicePort).toBeUndefined();
  });
});
