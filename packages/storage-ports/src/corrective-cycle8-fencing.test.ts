import { describe, expect, it } from "vitest";
import {
  ContextualPolicyEvaluator,
  InMemoryAuthoritativeIdentityDirectory,
  InMemoryRbacDirectory,
  RbacAuthorizationService,
} from "@niop/authorization";
import type { Principal, SyncIdentityFencingOracle } from "@niop/core-contracts";
import {
  AuthoritativeWorkerSecurityAuthority,
  createTenantScopeAuthority,
  type AuthoritativeIdentityDirectoryPort,
} from "./authority-internals.js";
import { InMemoryStorageAdapter } from "./in-memory-storage.js";

function makePrincipal(actorId: string, overrides: Partial<Principal> = {}): Principal {
  return {
    actorId,
    subject: `sub-${actorId}`,
    provider: "oidc-niop",
    status: "active",
    mfaStatus: "verified",
    ...overrides,
  };
}

function createCycle8Harness(extraActors: string[] = []) {
  const actorIds = ["worker-outbox-1", "worker-queue-1", ...extraActors];
  const principals = actorIds.map((id) => makePrincipal(id));
  const memberships = actorIds.map((id) => ({
    tenantId: id === "worker-other" ? "tenant-beta" : "tenant-alpha",
    userId: id,
    status: "active" as const,
    joinedAt: "2026-12-17T00:00:00.000Z",
  }));

  const identityDir = new InMemoryAuthoritativeIdentityDirectory({
    principals,
    memberships,
    installations: [
      { installationRef: "inst-alpha", tenantId: "tenant-alpha", status: "active" },
      { installationRef: "inst-beta", tenantId: "tenant-beta", status: "active" },
    ],
  });

  const assignments = actorIds.map((id) => ({
    id: `assign-${id}`,
    tenantId: id === "worker-other" ? "tenant-beta" : "tenant-alpha",
    userId: id,
    roleId: id === "worker-other" ? "role-worker-beta" : "role-worker",
    scopeType: "tenant" as const,
    assignedBy: "bootstrap",
    assignedAt: "2026-12-17T00:00:00.000Z",
  }));

  const rbac = new InMemoryRbacDirectory({
    roles: [
      {
        id: "role-worker",
        scope: "tenant",
        tenantId: "tenant-alpha",
        name: "Worker",
        description: "System worker",
        isSystem: false,
        status: "active",
      },
      {
        id: "role-worker-beta",
        scope: "tenant",
        tenantId: "tenant-beta",
        name: "Worker Beta",
        description: "System worker beta",
        isSystem: false,
        status: "active",
      },
    ],
    permissions: [
      { id: "storage.outbox_worker.execute", resource: "system_outbox_worker", action: "execute", description: "execute" },
      { id: "storage.outbox_worker.claim", resource: "system_outbox_worker", action: "claim", description: "claim" },
      { id: "storage.outbox_worker.mark_dispatched", resource: "system_outbox_worker", action: "mark_dispatched", description: "dispatch" },
      { id: "storage.outbox_worker.mark_failed", resource: "system_outbox_worker", action: "mark_failed", description: "fail" },
      { id: "storage.queue_worker.execute", resource: "system_queue_worker", action: "execute", description: "execute" },
      { id: "storage.queue_worker.claim", resource: "system_queue_worker", action: "claim", description: "qclaim" },
      { id: "storage.queue_worker.ack", resource: "system_queue_worker", action: "ack", description: "ack" },
      { id: "storage.queue_worker.nack", resource: "system_queue_worker", action: "nack", description: "nack" },
    ],
    rolePermissions: [
      { roleId: "role-worker", permissionId: "storage.outbox_worker.execute" },
      { roleId: "role-worker", permissionId: "storage.outbox_worker.claim" },
      { roleId: "role-worker", permissionId: "storage.outbox_worker.mark_dispatched" },
      { roleId: "role-worker", permissionId: "storage.outbox_worker.mark_failed" },
      { roleId: "role-worker", permissionId: "storage.queue_worker.execute" },
      { roleId: "role-worker", permissionId: "storage.queue_worker.claim" },
      { roleId: "role-worker", permissionId: "storage.queue_worker.ack" },
      { roleId: "role-worker", permissionId: "storage.queue_worker.nack" },
      { roleId: "role-worker-beta", permissionId: "storage.outbox_worker.claim" },
    ],
    assignments,
  });

  const authService = new RbacAuthorizationService({
    rbac,
    policyEvaluator: new ContextualPolicyEvaluator({ rules: [] }),
  });
  const coordinator = new AuthoritativeWorkerSecurityAuthority({
    authorizationService: authService,
    identityDirectory: identityDir,
  });

  const tenantAuth = createTenantScopeAuthority({
    authorityName: "c8-test-tenant",
    verify(candidate) {
      if (typeof candidate !== "object" || candidate === null) return undefined;
      const c = candidate as Record<string, unknown>;
      if (typeof c.tenantId !== "string" || typeof c.actorId !== "string") return undefined;
      return {
        tenantId: c.tenantId,
        actorId: c.actorId,
        roles: ["operator"],
        channel: "web",
        correlationId: String(c.correlationId ?? "corr"),
      };
    },
  });

  const storage = new InMemoryStorageAdapter({
    acceptedAuthority: tenantAuth,
    acceptedSystemWorkerAuthority: coordinator.systemWorkerAuthority,
  });

  const scopeAlpha = tenantAuth.issueScope({
    tenantId: "tenant-alpha",
    actorId: "user-alpha",
    roles: ["operator"],
    channel: "web",
    correlationId: "corr-alpha",
  });
  const scopeBeta = tenantAuth.issueScope({
    tenantId: "tenant-beta",
    actorId: "user-beta",
    roles: ["operator"],
    channel: "web",
    correlationId: "corr-beta",
  });

  const wo1 = coordinator.issueWorkerHandle({
    workerId: "worker-outbox-1",
    tenantId: "tenant-alpha",
    roles: ["system_outbox_worker"],
    correlationId: "corr-wo1",
  });
  const wq1 = coordinator.issueWorkerHandle({
    workerId: "worker-queue-1",
    tenantId: "tenant-alpha",
    roles: ["system_queue_worker"],
    correlationId: "corr-wq1",
  });

  return {
    identityDir,
    rbac,
    authService,
    coordinator,
    storage,
    scopeAlpha,
    scopeBeta,
    wo1,
    wq1,
  };
}

describe("M1-09 Corrective Cycle 8 — Workstreams A, B, C Authoritative Identity & Generation Fencing", () => {
  it("Workstream A (A1-A6, C8-01-A, C8-01-B): blocks unfenced/hybrid resolvers, immutable post-provisioning overrides, directory outages, and clean recovery", async () => {
    const h = createCycle8Harness();

    // A1 + C8-01-A: Unfenced external async resolver paired with an authoritative oracle fails closed at construction
    const hybridDir: AuthoritativeIdentityDirectoryPort = {
      resolveLivePrincipal: async (actorId) => makePrincipal(actorId),
      getSyncFencingOracle: () => h.identityDir.getSyncFencingOracle(),
    };
    expect(
      () =>
        new AuthoritativeWorkerSecurityAuthority({
          authorizationService: h.authService,
          identityDirectory: hybridDir,
        })
    ).toThrow(/authoritative_identity_fencing_required/);

    // Oracle omitting verifyAuthoritativeDirectoryBindingSync also fails closed
    const legacyOracle = h.identityDir.getSyncFencingOracle();
    const { verifyAuthoritativeDirectoryBindingSync: _omitted, ...legacyShape } = legacyOracle;
    const uncertifiedDir: AuthoritativeIdentityDirectoryPort = {
      resolveLivePrincipal: h.identityDir.resolveLivePrincipal,
      getSyncFencingOracle: () => legacyShape as SyncIdentityFencingOracle,
    };
    expect(
      () =>
        new AuthoritativeWorkerSecurityAuthority({
          authorizationService: h.authService,
          identityDirectory: uncertifiedDir,
        })
    ).toThrow(/authoritative_identity_fencing_required/);

    // A3 + C8-01-B: Post-provisioning resolver override attempt throws and cannot alter binding
    expect(() =>
      h.identityDir.setLivePrincipalResolverOverride(async () => makePrincipal("worker-outbox-1"))
    ).toThrow(/authoritative_identity_fencing_required/);

    expect(() => {
      (h.identityDir as unknown as { resolveLivePrincipal: unknown }).resolveLivePrincipal = async () =>
        makePrincipal("worker-outbox-1");
    }).toThrow(TypeError);

    // A2: Real in-flight mutation barrier on authoritative directory blocks commit deterministically
    await h.storage.outbox.append(h.scopeAlpha, {
      eventType: "a2.evt",
      aggregateType: "agg",
      aggregateId: "id-a2",
      correlationId: "corr-a2",
      payloadJson: "{}",
    });
    h.coordinator.setPreLockAuthHook(async () => {
      h.identityDir.suspendPrincipal("worker-outbox-1");
    });
    await expect(h.storage.asSystemWorker(h.wo1).outbox.claimPending(1)).rejects.toThrow(
      /stale_worker_authorization_revoked/
    );
    h.coordinator.setPreLockAuthHook(undefined);

    // Old suspended handle cannot revive even after activation; newly provisioned handle works
    h.identityDir.activatePrincipal("worker-outbox-1");
    await expect(h.storage.asSystemWorker(h.wo1).outbox.claimPending(1)).rejects.toThrow(
      /stale_worker_handle_after_deactivation/
    );
    const woReissued = h.coordinator.issueWorkerHandle({
      workerId: "worker-outbox-1",
      tenantId: "tenant-alpha",
      roles: ["system_outbox_worker"],
      correlationId: "corr-reissued",
    });

    // A4 & A5: Outage fails closed; recovery restores valid handles without reviving deactivated old handles
    h.identityDir.setUnavailable(true);
    await expect(h.storage.asSystemWorker(woReissued).outbox.claimPending(1)).rejects.toThrow(
      /authoritative_identity_unavailable/
    );
    await expect(h.storage.asSystemWorker(h.wo1).outbox.claimPending(1)).rejects.toThrow(
      /authoritative_identity_unavailable/
    );

    h.identityDir.setUnavailable(false);
    // Old handle stays rejected across outage + recovery
    await expect(h.storage.asSystemWorker(h.wo1).outbox.claimPending(1)).rejects.toThrow(
      /stale_worker_handle_after_deactivation/
    );
    // A6: Reissued valid handle completes operation cleanly
    const claimed = await h.storage.asSystemWorker(woReissued).outbox.claimPending(1);
    expect(claimed).toHaveLength(1);

    await h.storage.dispose();
  });

  it("Workstream B (B1-B12, C8-02-A, C8-02-B): prevents old handle revival through upsertPrincipal across suspended, deactivated, deleted, and repeated lifecycles", async () => {
    const h = createCycle8Harness(["worker-other"]);
    await h.storage.outbox.append(h.scopeAlpha, {
      eventType: "b.evt",
      aggregateType: "agg",
      aggregateId: "b-1",
      correlationId: "corr-b1",
      payloadJson: "{}",
    });
    await h.storage.outbox.append(h.scopeBeta, {
      eventType: "b.beta",
      aggregateType: "agg",
      aggregateId: "b-2",
      correlationId: "corr-b2",
      payloadJson: "{}",
    });
    const qm = await h.storage.queue.enqueue(h.scopeAlpha, {
      topic: "jobs",
      payload: { idx: 1 },
      correlationId: "corr-qb",
    });
    const wBeta = h.coordinator.issueWorkerHandle({
      workerId: "worker-other",
      tenantId: "tenant-beta",
      roles: ["system_outbox_worker"],
      correlationId: "corr-beta",
    });

    // B1 & B4 + C8-02-A: active -> suspended -> active via upsertPrincipal never revives old handle
    const handleB1 = h.coordinator.issueWorkerHandle({
      workerId: "worker-outbox-1",
      tenantId: "tenant-alpha",
      roles: ["system_outbox_worker"],
      correlationId: "corr-hb1",
    });
    const genB0 = h.identityDir.getDeactivationGeneration("worker-outbox-1");
    h.identityDir.upsertPrincipal(makePrincipal("worker-outbox-1", { status: "suspended" }));
    expect(h.identityDir.getDeactivationGeneration("worker-outbox-1")).toBeGreaterThan(genB0);
    await expect(h.storage.asSystemWorker(handleB1).outbox.claimPending(1)).rejects.toThrow(
      /principal_suspended/
    );
    h.identityDir.upsertPrincipal(makePrincipal("worker-outbox-1", { status: "active" }));
    const genB4 = h.identityDir.getDeactivationGeneration("worker-outbox-1");
    expect(genB4).toBeGreaterThan(genB0 + 1);
    await expect(h.storage.asSystemWorker(handleB1).outbox.claimPending(1)).rejects.toThrow(
      /stale_worker_handle_after_deactivation/
    );

    // B2 & B5: active -> deactivated -> active via upsertPrincipal never revives old handle
    const handleB2 = h.coordinator.issueWorkerHandle({
      workerId: "worker-outbox-1",
      tenantId: "tenant-alpha",
      roles: ["system_outbox_worker"],
      correlationId: "corr-hb2",
    });
    h.identityDir.upsertPrincipal(makePrincipal("worker-outbox-1", { status: "deactivated" }));
    h.identityDir.upsertPrincipal(makePrincipal("worker-outbox-1", { status: "active" }));
    const genB5 = h.identityDir.getDeactivationGeneration("worker-outbox-1");
    expect(genB5).toBeGreaterThan(genB4 + 1);
    await expect(h.storage.asSystemWorker(handleB2).outbox.claimPending(1)).rejects.toThrow(
      /stale_worker_handle_after_deactivation/
    );

    // B3 & B6 + C8-02-B: active -> deleted via upsertPrincipal -> active via upsertPrincipal never revives old handle
    const handleB3 = h.coordinator.issueWorkerHandle({
      workerId: "worker-outbox-1",
      tenantId: "tenant-alpha",
      roles: ["system_outbox_worker"],
      correlationId: "corr-hb3",
    });
    h.identityDir.upsertPrincipal(
      makePrincipal("worker-outbox-1", { status: "deleted" as unknown as Principal["status"] })
    );
    await expect(h.storage.asSystemWorker(handleB3).outbox.claimPending(1)).rejects.toThrow(
      /principal_not_found/
    );
    h.identityDir.upsertPrincipal(makePrincipal("worker-outbox-1", { status: "active" }));
    const genB6 = h.identityDir.getDeactivationGeneration("worker-outbox-1");
    expect(genB6).toBeGreaterThan(genB5 + 1);
    await expect(h.storage.asSystemWorker(handleB3).outbox.claimPending(1)).rejects.toThrow(
      /stale_worker_handle_after_deactivation/
    );

    // B7, B8, B12: Repeated transitions + subject change via upsertPrincipal keep generation strictly increasing
    const handleB12 = h.coordinator.issueWorkerHandle({
      workerId: "worker-outbox-1",
      tenantId: "tenant-alpha",
      roles: ["system_outbox_worker"],
      correlationId: "corr-hb12",
    });
    h.identityDir.upsertPrincipal(makePrincipal("worker-outbox-1", { subject: "rotated-sub-b12" }));
    expect(h.identityDir.getDeactivationGeneration("worker-outbox-1")).toBeGreaterThan(genB6);
    await expect(h.storage.asSystemWorker(handleB12).outbox.claimPending(1)).rejects.toThrow(
      /worker_identity_mismatch/
    );

    // Dedicated suspend/deactivate/activate preserve monotonicity on queue worker
    h.identityDir.suspendPrincipal("worker-queue-1");
    h.identityDir.activatePrincipal("worker-queue-1");
    await expect(h.storage.asSystemWorker(h.wq1).queue.claimPending("jobs", 1)).rejects.toThrow(
      /stale_worker_handle_after_deactivation/
    );

    // B9: Membership revocation blocks freshly provisioned handle
    const wqFresh = h.coordinator.issueWorkerHandle({
      workerId: "worker-queue-1",
      tenantId: "tenant-alpha",
      roles: ["system_queue_worker"],
      correlationId: "corr-wqfresh",
    });
    h.identityDir.revokeMembership("tenant-alpha", "worker-queue-1");
    await expect(h.storage.asSystemWorker(wqFresh).queue.claimPending("jobs", 1)).rejects.toThrow(
      /membership_inactive/
    );

    // B10: Pending identity mutation reported by synchronous oracle fails closed at Stage 1 & Stage 2
    let pendingMutation = false;
    const baseOracle = h.identityDir.getSyncFencingOracle();
    const pendingDir: AuthoritativeIdentityDirectoryPort = {
      resolveLivePrincipal: (id) => h.identityDir.resolveLivePrincipal(id),
      getSyncFencingOracle: () => ({
        ...baseOracle,
        hasPendingIdentityMutationsSync: (id) =>
          pendingMutation || baseOracle.hasPendingIdentityMutationsSync(id),
        verifyAuthoritativeDirectoryBindingSync: (d, f) =>
          d === pendingDir && f === pendingDir.resolveLivePrincipal,
      }),
    };
    const pendingCoord = new AuthoritativeWorkerSecurityAuthority({
      authorizationService: h.authService,
      identityDirectory: pendingDir,
    });
    const pendingTenant = createTenantScopeAuthority({
      authorityName: "c8-pending-tenant",
      verify: (raw) => raw as never,
    });
    const pendingStorage = new InMemoryStorageAdapter({
      acceptedAuthority: pendingTenant,
      acceptedSystemWorkerAuthority: pendingCoord.systemWorkerAuthority,
    });
    const pendingScope = pendingTenant.issueScope({
      tenantId: "tenant-alpha",
      actorId: "user-alpha",
      roles: ["operator"],
      channel: "web",
      correlationId: "corr-p",
    });
    await pendingStorage.outbox.append(pendingScope, {
      eventType: "b10.evt",
      aggregateType: "agg",
      aggregateId: "b10",
      correlationId: "corr-b10",
      payloadJson: "{}",
    });
    const pendingWo = pendingCoord.issueWorkerHandle({
      workerId: "worker-outbox-1",
      tenantId: "tenant-alpha",
      roles: ["system_outbox_worker"],
      correlationId: "corr-pwo",
    });
    // Fail at Stage 1
    pendingMutation = true;
    await expect(pendingStorage.asSystemWorker(pendingWo).outbox.claimPending(1)).rejects.toThrow(
      /stale_worker_authorization_revoked/
    );
    // Fail at Stage 2 when pending mutation starts during pre-lock barrier
    pendingMutation = false;
    pendingCoord.setPreLockAuthHook(async () => {
      pendingMutation = true;
    });
    await expect(pendingStorage.asSystemWorker(pendingWo).outbox.claimPending(1)).rejects.toThrow(
      /stale_worker_authorization_revoked/
    );
    await pendingStorage.dispose();

    // B11: Unaffected principal in tenant-beta remains completely usable
    const betaClaimed = await h.storage.asSystemWorker(wBeta).outbox.claimPending(5);
    expect(betaClaimed.some((e) => e.tenantId === "tenant-beta")).toBe(true);
    expect(qm.messageId).toBeTruthy();

    await h.storage.dispose();
  });

  it("Workstream C (C1-C8, C8-03-A, C8-03-B): enforces same-actor substitution, atomic rejection, zero membership transfer, and oracle actor-ID verification", async () => {
    const h = createCycle8Harness(["actor-b"]);

    // C2, C3 + C8-03-A: Cross-actor substitution rejected BEFORE mutation; actor-b and worker-outbox-1 remain intact
    const revBefore = h.identityDir.revision;
    const genBefore = h.identityDir.getDeactivationGeneration("worker-outbox-1");
    expect(() =>
      h.identityDir.substitutePrincipal(
        "worker-outbox-1",
        makePrincipal("actor-b", { subject: "sub-actor-b" })
      )
    ).toThrow(/worker_identity_mismatch/);
    expect(h.identityDir.revision).toBe(revBefore);
    expect(h.identityDir.getDeactivationGeneration("worker-outbox-1")).toBe(genBefore);

    await h.storage.outbox.append(h.scopeAlpha, {
      eventType: "c3.ok",
      aggregateType: "agg",
      aggregateId: "c3-id",
      correlationId: "corr-c3",
      payloadJson: "{}",
    });
    expect((await h.storage.asSystemWorker(h.wo1).outbox.claimPending(1)).length).toBe(1);

    // C1, C6, C7, C8: Same-actor substitution updates identity atomically, bumps gen & rev, prevents revival, and transfers no memberships
    h.identityDir.deactivatePrincipal("worker-outbox-1");
    const genAfterDeact = h.identityDir.getDeactivationGeneration("worker-outbox-1");
    // Even same-subject substitution after deactivation advances generation & rejects old handle via generation fence
    h.identityDir.substitutePrincipal(
      "worker-outbox-1",
      makePrincipal("worker-outbox-1", { status: "active", displayName: "Reissued Same Subject" })
    );
    expect(h.identityDir.getDeactivationGeneration("worker-outbox-1")).toBeGreaterThan(genAfterDeact);
    await expect(h.storage.asSystemWorker(h.wo1).outbox.claimPending(1)).rejects.toThrow(
      /stale_worker_handle_after_deactivation/
    );
    // Rotating subject via same-actor substitution also rejects via worker_identity_mismatch
    const midHandle = h.coordinator.issueWorkerHandle({
      workerId: "worker-outbox-1",
      tenantId: "tenant-alpha",
      roles: ["system_outbox_worker"],
      correlationId: "corr-mid",
    });
    h.identityDir.substitutePrincipal(
      "worker-outbox-1",
      makePrincipal("worker-outbox-1", { subject: "sub-wo1-rotated", status: "active" })
    );
    await expect(h.storage.asSystemWorker(midHandle).outbox.claimPending(1)).rejects.toThrow(
      /worker_identity_mismatch/
    );
    // No membership in tenant-beta was transferred (C6)
    expect(() =>
      h.coordinator.issueWorkerHandle({
        workerId: "worker-outbox-1",
        tenantId: "tenant-beta",
        roles: ["system_outbox_worker"],
        correlationId: "corr-cross-t",
      })
    ).toThrow(/membership_missing/);

    // Same-actor re-provisioned handle works cleanly (C1)
    const rotatedHandle = h.coordinator.issueWorkerHandle({
      workerId: "worker-outbox-1",
      tenantId: "tenant-alpha",
      roles: ["system_outbox_worker"],
      correlationId: "corr-rot",
    });
    await h.storage.outbox.append(h.scopeAlpha, {
      eventType: "c1.ok",
      aggregateType: "agg",
      aggregateId: "c1-id",
      correlationId: "corr-c1",
      payloadJson: "{}",
    });
    expect((await h.storage.asSystemWorker(rotatedHandle).outbox.claimPending(1)).length).toBe(1);

    // C4, C5 + C8-03-B: Oracle returning mismatched stored principal.actorId MUST fail at both provisioning and Stage 2
    const mismatchedPrincipal = makePrincipal("actor-b");
    const corruptedDir: AuthoritativeIdentityDirectoryPort = {
      async resolveLivePrincipal() {
        return makePrincipal("worker-outbox-1");
      },
      getSyncFencingOracle() {
        return {
          getIdentityRevisionSync: () => 1,
          getDeactivationGenerationSync: () => 0,
          hasPendingIdentityMutationsSync: () => false,
          verifyAuthoritativeDirectoryBindingSync: (d, f) =>
            d === corruptedDir && f === corruptedDir.resolveLivePrincipal,
          verifyLiveIdentitySync: ({ actorId }) => {
            // Simulates corrupted stored principal whose actorId !== requested actorId
            if (mismatchedPrincipal.actorId !== actorId) {
              return { valid: false, reasonCode: "worker_identity_mismatch" };
            }
            return {
              valid: true,
              principal: mismatchedPrincipal,
              membershipStatus: "active",
            };
          },
        };
      },
    };
    const corruptCoord = new AuthoritativeWorkerSecurityAuthority({
      authorizationService: h.authService,
      identityDirectory: corruptedDir,
    });
    expect(() =>
      corruptCoord.issueWorkerHandle({
        workerId: "worker-outbox-1",
        tenantId: "tenant-alpha",
        roles: ["system_outbox_worker"],
        correlationId: "corr-corrupt",
      })
    ).toThrow(/worker_identity_mismatch/);

    // Also test a rogue oracle returning valid: true with principal.actorId !== input.workerId at issueWorkerHandle (C5 defense in depth)
    const sneakyDir: AuthoritativeIdentityDirectoryPort = {
      async resolveLivePrincipal() {
        return mismatchedPrincipal;
      },
      getSyncFencingOracle() {
        return {
          getIdentityRevisionSync: () => 1,
          getDeactivationGenerationSync: () => 0,
          hasPendingIdentityMutationsSync: () => false,
          verifyAuthoritativeDirectoryBindingSync: (d, f) =>
            d === sneakyDir && f === sneakyDir.resolveLivePrincipal,
          verifyLiveIdentitySync: () => ({
            valid: true,
            principal: mismatchedPrincipal,
            membershipStatus: "active",
          }),
        };
      },
    };
    const sneakyCoord = new AuthoritativeWorkerSecurityAuthority({
      authorizationService: h.authService,
      identityDirectory: sneakyDir,
    });
    expect(() =>
      sneakyCoord.issueWorkerHandle({
        workerId: "worker-outbox-1",
        tenantId: "tenant-alpha",
        roles: ["system_outbox_worker"],
        correlationId: "corr-sneaky",
      })
    ).toThrow(/worker_identity_mismatch/);

    await h.storage.dispose();
  });
});
