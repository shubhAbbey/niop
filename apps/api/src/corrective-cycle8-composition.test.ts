import { describe, expect, it } from "vitest";
import {
  ContextualPolicyEvaluator,
  InMemoryAuthoritativeIdentityDirectory,
  InMemoryRbacDirectory,
  RbacAuthorizationService,
} from "@niop/authorization";
import type { Principal } from "@niop/core-contracts";
import { createNiopApiStorageComposition } from "./storage-composition.js";

function createApiCycle8Harness() {
  const identityDir = new InMemoryAuthoritativeIdentityDirectory({
    principals: [
      {
        actorId: "wo-c8",
        subject: "sub-wo-c8",
        provider: "oidc-niop",
        status: "active",
        mfaStatus: "verified",
        credentialToken: "tok-wo-c8",
      },
      {
        actorId: "actor-c8-other",
        subject: "sub-other",
        provider: "oidc-niop",
        status: "active",
        mfaStatus: "verified",
        credentialToken: "tok-other",
      },
      {
        actorId: "user-c8",
        subject: "sub-user-c8",
        provider: "oidc-niop",
        status: "active",
        mfaStatus: "verified",
        credentialToken: "tok-user-c8",
      },
    ],
    externalIdentities: [
      {
        id: "ext-user-c8",
        provider: "oidc-niop",
        providerSubject: "sub-user-c8",
        actorId: "user-c8",
        tenantInstallationId: "inst-c8",
        verifiedAt: "2026-12-17T00:00:00.000Z",
        status: "active",
      },
      {
        id: "ext-wo-c8",
        provider: "oidc-niop",
        providerSubject: "sub-wo-c8",
        actorId: "wo-c8",
        tenantInstallationId: "inst-c8",
        verifiedAt: "2026-12-17T00:00:00.000Z",
        status: "active",
      },
    ],
    installations: [{ installationRef: "inst-c8", tenantId: "tenant-c8", status: "active" }],
    sessionInstallationBindings: { "tok-user-c8": "inst-c8", "tok-wo-c8": "inst-c8" },
    memberships: [
      {
        tenantId: "tenant-c8",
        userId: "user-c8",
        status: "active",
        joinedAt: "2026-12-17T00:00:00.000Z",
      },
      {
        tenantId: "tenant-c8",
        userId: "wo-c8",
        status: "active",
        joinedAt: "2026-12-17T00:00:00.000Z",
      },
    ],
    defaultInstallationByChannel: { web: "inst-c8" },
  });

  const rbac = new InMemoryRbacDirectory({
    roles: [
      {
        id: "role-wo-c8",
        scope: "tenant",
        tenantId: "tenant-c8",
        name: "wo-c8",
        description: "wo",
        isSystem: false,
        status: "active",
      },
    ],
    permissions: [
      { id: "storage.outbox_worker.execute", resource: "system_outbox_worker", action: "execute", description: "execute" },
      { id: "storage.outbox_worker.claim", resource: "system_outbox_worker", action: "claim", description: "claim" },
    ],
    rolePermissions: [
      { roleId: "role-wo-c8", permissionId: "storage.outbox_worker.execute" },
      { roleId: "role-wo-c8", permissionId: "storage.outbox_worker.claim" },
    ],
    assignments: [
      {
        id: "assign-wo-c8",
        tenantId: "tenant-c8",
        userId: "wo-c8",
        roleId: "role-wo-c8",
        scopeType: "tenant",
        assignedBy: "bootstrap",
        assignedAt: "2026-12-17T00:00:00.000Z",
      },
    ],
  });

  const authService = new RbacAuthorizationService({
    rbac,
    policyEvaluator: new ContextualPolicyEvaluator({ rules: [] }),
  });
  return { identityDir, rbac, authService };
}

describe("M1-09 Corrective Cycle 8 — apps/api End-to-End Composition Identity Fencing (C8-01, C8-02, C8-03)", () => {
  it("blocks hybrid unfenced identity resolver composition and enforces upsertPrincipal generation + same-actor substitution through apps/api", async () => {
    const h = createApiCycle8Harness();

    // C8-01 at apps/api boundary: hybrid resolver pointing async resolveLivePrincipal elsewhere fails closed
    expect(() =>
      createNiopApiStorageComposition({
        tenantContextResolver: h.identityDir,
        authorizationService: h.authService,
        systemWorkers: {
          authorizationService: h.authService,
          identityDirectory: {
            resolveLivePrincipal: async (actorId) => ({
              actorId,
              subject: "spoof",
              provider: "external-async",
              status: "active",
              mfaStatus: "verified",
            }),
            getSyncFencingOracle: () => h.identityDir.getSyncFencingOracle(),
          },
        },
      })
    ).toThrow(/authoritative_identity_fencing_required/);

    const comp = createNiopApiStorageComposition({
      tenantContextResolver: h.identityDir,
      authorizationService: h.authService,
      systemWorkers: {
        authorizationService: h.authService,
        identityDirectory: h.identityDir,
      },
    });

    const authWorker = await h.identityDir.resolvePrincipal({ mode: "bearer_token", tokenOrRef: "tok-wo-c8" });
    expect(authWorker?.actorId).toBe("wo-c8");

    // C8-01-B: attempting override on authoritative directory throws
    expect(() =>
      h.identityDir.setLivePrincipalResolverOverride(async () => authWorker)
    ).toThrow(/authoritative_identity_fencing_required/);

    // Provision handle through apps/api composition (wait: createNiopApiStorageComposition requires verified IdentityAuthenticationResult)
    const authModule = await import("@niop/authorization");
    const pipeline = new authModule.IdentityAuthenticationPipeline({
      identityProvider: h.identityDir,
      externalIdentityResolver: h.identityDir,
      tenantContextResolver: h.identityDir,
      channelInstallationBinding: h.identityDir,
    });
    const authUser = await pipeline.authenticate({
      credential: { mode: "bearer_token", tokenOrRef: "tok-user-c8" },
      channel: "web",
      correlationId: "corr-user-c8",
    });
    const authWo = await pipeline.authenticate({
      credential: { mode: "bearer_token", tokenOrRef: "tok-wo-c8" },
      channel: "web",
      correlationId: "corr-wo-c8",
    });

    const scope = await comp.services.issueTenantScope(authUser);
    await comp.services.storage.outbox.append(scope, {
      eventType: "api.c8",
      aggregateType: "agg",
      aggregateId: "1",
      correlationId: "corr-1",
      payloadJson: "{}",
    });

    const woHandle = await comp.provisionOutboxWorker(authWo);

    // C8-02: upsertPrincipal suspended -> active cannot revive woHandle
    h.identityDir.upsertPrincipal({
      actorId: "wo-c8",
      subject: "sub-wo-c8",
      provider: "oidc-niop",
      status: "suspended",
      mfaStatus: "verified",
    });
    h.identityDir.upsertPrincipal({
      actorId: "wo-c8",
      subject: "sub-wo-c8",
      provider: "oidc-niop",
      status: "active",
      mfaStatus: "verified",
    });
    await expect(woHandle.claimPending(1)).rejects.toThrow(/stale_worker_handle_after_deactivation/);

    // C8-03: cross-actor substitution rejected before mutation
    expect(() =>
      h.identityDir.substitutePrincipal("wo-c8", {
        actorId: "actor-c8-other",
        subject: "sub-other",
        provider: "oidc-niop",
        status: "active",
        mfaStatus: "verified",
      } as Principal)
    ).toThrow(/worker_identity_mismatch/);

    const woReissued = await comp.provisionOutboxWorker(authWo);
    const claimed = await woReissued.claimPending(1);
    expect(claimed).toHaveLength(1);

    await comp.shutdown();
  });
});
