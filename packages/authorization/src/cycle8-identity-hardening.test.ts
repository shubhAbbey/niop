import { describe, expect, it } from "vitest";
import type { Principal } from "@niop/core-contracts";
import { InMemoryAuthoritativeIdentityDirectory } from "./identity.js";

function makePrincipal(overrides: Partial<Principal> = {}): Principal {
  return {
    actorId: "worker-1",
    subject: "sub-worker-1",
    provider: "oidc-niop",
    status: "active",
    mfaStatus: "verified",
    ...overrides,
  };
}

describe("M1-09 Corrective Cycle 8 — M1-02 InMemoryAuthoritativeIdentityDirectory Hardening (C8-01, C8-02, C8-03)", () => {
  it("C8-01: rejects unfenced resolver overrides, freezes resolveLivePrincipal binding, and binds oracle synchronously to the same directory", async () => {
    const dir = new InMemoryAuthoritativeIdentityDirectory({
      principals: [makePrincipal()],
      memberships: [
        {
          tenantId: "tenant-alpha",
          userId: "worker-1",
          roleIds: ["system_outbox_worker"],
          status: "active",
          joinedAt: "2026-12-17T00:00:00.000Z",
        },
      ],
    });

    expect(() =>
      dir.setLivePrincipalResolverOverride(async () => makePrincipal({ status: "suspended" }))
    ).toThrow(/authoritative_identity_fencing_required/);

    expect(() => {
      (dir as unknown as { resolveLivePrincipal: unknown }).resolveLivePrincipal = async () =>
        makePrincipal({ status: "suspended" });
    }).toThrow(TypeError);

    const oracle = dir.getSyncFencingOracle();
    expect(oracle.verifyAuthoritativeDirectoryBindingSync?.(dir, dir.resolveLivePrincipal)).toBe(true);
    expect(
      oracle.verifyAuthoritativeDirectoryBindingSync?.(
        { resolveLivePrincipal: async () => makePrincipal() },
        dir.resolveLivePrincipal
      )
    ).toBe(false);
    expect(
      oracle.verifyAuthoritativeDirectoryBindingSync?.(dir, async () => makePrincipal())
    ).toBe(false);

    const resolved = await dir.resolveLivePrincipal("worker-1");
    expect(resolved.actorId).toBe("worker-1");
    expect(resolved.status).toBe("active");
  });

  it("C8-02: advances monotonic lifecycle generation across all upsertPrincipal and lifecycle transitions without rollback", () => {
    const dir = new InMemoryAuthoritativeIdentityDirectory({
      principals: [makePrincipal()],
      memberships: [
        {
          tenantId: "tenant-alpha",
          userId: "worker-1",
          roleIds: ["system_outbox_worker"],
          status: "active",
          joinedAt: "2026-12-17T00:00:00.000Z",
        },
      ],
    });
    const oracle = dir.getSyncFencingOracle();

    const g0 = dir.getDeactivationGeneration("worker-1");
    expect(g0).toBe(0);

    // Active -> suspended via upsertPrincipal
    dir.upsertPrincipal(makePrincipal({ status: "suspended" }));
    const g1 = dir.getDeactivationGeneration("worker-1");
    expect(g1).toBeGreaterThan(g0);

    // Suspended -> active via upsertPrincipal must NOT revert generation
    dir.upsertPrincipal(makePrincipal({ status: "active" }));
    const g2 = dir.getDeactivationGeneration("worker-1");
    expect(g2).toBeGreaterThan(g1);

    // Active -> deactivated via upsertPrincipal -> active via upsertPrincipal
    dir.upsertPrincipal(makePrincipal({ status: "deactivated" }));
    const g3 = dir.getDeactivationGeneration("worker-1");
    expect(g3).toBeGreaterThan(g2);

    dir.upsertPrincipal(makePrincipal({ status: "active" }));
    const g4 = dir.getDeactivationGeneration("worker-1");
    expect(g4).toBeGreaterThan(g3);

    // Active -> deleted via upsertPrincipal -> active via upsertPrincipal
    dir.upsertPrincipal(makePrincipal({ status: "deleted" as unknown as Principal["status"] }));
    const g5 = dir.getDeactivationGeneration("worker-1");
    expect(g5).toBeGreaterThan(g4);
    const revDuringDeleted = oracle.getIdentityRevisionSync("worker-1");
    expect(
      oracle.verifyLiveIdentitySync({
        actorId: "worker-1",
        tenantId: "tenant-alpha",
        provisionedEpoch: g4,
        expectedIdentityRevision: revDuringDeleted,
      })
    ).toEqual({ valid: false, reasonCode: "stale_worker_handle_after_deactivation" });

    dir.upsertPrincipal(makePrincipal({ status: "active" }));
    const g6 = dir.getDeactivationGeneration("worker-1");
    expect(g6).toBeGreaterThan(g5);

    // Subject/provider change via upsertPrincipal advances generation
    dir.upsertPrincipal(makePrincipal({ subject: "rotated-sub", status: "active" }));
    const g7 = dir.getDeactivationGeneration("worker-1");
    expect(g7).toBeGreaterThan(g6);

    // Invalid malformed upsert fails closed before mutating
    const revBeforeBad = dir.revision;
    expect(() =>
      dir.upsertPrincipal({ ...makePrincipal(), status: "bogus" as unknown as Principal["status"] })
    ).toThrow(/invalid_principal/);
    expect(dir.revision).toBe(revBeforeBad);
    expect(dir.getDeactivationGeneration("worker-1")).toBe(g7);
  });

  it("C8-03: rejects cross-actor substitutePrincipal before mutation and rejects mismatched oracle identity", () => {
    const dir = new InMemoryAuthoritativeIdentityDirectory({
      principals: [
        makePrincipal({ actorId: "actor-a", subject: "sub-a" }),
        makePrincipal({ actorId: "actor-b", subject: "sub-b" }),
      ],
      memberships: [
        {
          tenantId: "tenant-alpha",
          userId: "actor-a",
          roleIds: ["system_outbox_worker"],
          status: "active",
          joinedAt: "2026-12-17T00:00:00.000Z",
        },
        {
          tenantId: "tenant-beta",
          userId: "actor-b",
          roleIds: ["system_outbox_worker"],
          status: "active",
          joinedAt: "2026-12-17T00:00:00.000Z",
        },
      ],
    });

    const revBefore = dir.revision;
    const revA = dir.getActorRevision("actor-a");
    const revB = dir.getActorRevision("actor-b");
    const genA = dir.getDeactivationGeneration("actor-a");

    expect(() =>
      dir.substitutePrincipal("actor-a", makePrincipal({ actorId: "actor-b", subject: "sub-b" }))
    ).toThrow(/worker_identity_mismatch/);

    expect(dir.revision).toBe(revBefore);
    expect(dir.getActorRevision("actor-a")).toBe(revA);
    expect(dir.getActorRevision("actor-b")).toBe(revB);
    expect(dir.getDeactivationGeneration("actor-a")).toBe(genA);

    // Same-actor substitution advances revision & generation without transferring memberships
    dir.substitutePrincipal("actor-a", makePrincipal({ actorId: "actor-a", subject: "sub-a-v2" }));
    expect(dir.revision).toBeGreaterThan(revBefore);
    expect(dir.getDeactivationGeneration("actor-a")).toBeGreaterThan(genA);

    const oracle = dir.getSyncFencingOracle();
    const postRevA = oracle.getIdentityRevisionSync("actor-a");
    const postGenA = oracle.getDeactivationGenerationSync("actor-a");
    expect(
      oracle.verifyLiveIdentitySync({
        actorId: "actor-a",
        tenantId: "tenant-beta",
        provisionedEpoch: postGenA,
        expectedIdentityRevision: postRevA,
      })
    ).toEqual({ valid: false, reasonCode: "membership_missing" });
  });
});
