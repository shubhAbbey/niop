import { describe, expect, it } from "vitest";
import {
  ContextualPolicyEvaluator,
  IdentityAuthenticationPipeline,
  InMemoryAuthoritativeIdentityDirectory,
  InMemoryRbacDirectory,
  RbacAuthorizationService,
} from "@niop/authorization";
import type {
  AuditEvent,
  AuditSinkPort,
  TenantContext,
} from "@niop/core-contracts";
import type { TenantBoundRecord } from "@niop/storage-ports";
import { createNiopApiApp } from "./main.js";
import { createNiopApiStorageComposition } from "./storage-composition.js";

interface ApiTestOrder extends TenantBoundRecord {
  readonly description: string;
}

function createApiCompositionHarness() {
  const resolver = new InMemoryAuthoritativeIdentityDirectory({
    providerId: "oidc-app",
    principals: [
      { actorId: "user-alpha", subject: "sub-alpha", provider: "oidc-app", status: "active", mfaStatus: "verified", credentialToken: "tok-alpha" },
      { actorId: "user-beta", subject: "sub-beta", provider: "oidc-app", status: "active", mfaStatus: "verified", credentialToken: "tok-beta" },
      { actorId: "worker-outbox", subject: "sub-outbox", provider: "oidc-app", status: "active", mfaStatus: "verified", credentialToken: "tok-outbox" },
      { actorId: "worker-queue", subject: "sub-queue", provider: "oidc-app", status: "active", mfaStatus: "verified", credentialToken: "tok-queue" },
    ],
    externalIdentities: [
      { id: "ext-a", provider: "oidc-app", providerSubject: "sub-alpha", actorId: "user-alpha", tenantInstallationId: "inst-alpha", verifiedAt: "2026-12-01T00:00:00Z", status: "active" },
      { id: "ext-b", provider: "oidc-app", providerSubject: "sub-beta", actorId: "user-beta", tenantInstallationId: "inst-beta", verifiedAt: "2026-12-01T00:00:00Z", status: "active" },
      { id: "ext-wo", provider: "oidc-app", providerSubject: "sub-outbox", actorId: "worker-outbox", tenantInstallationId: "inst-worker", verifiedAt: "2026-12-01T00:00:00Z", status: "active" },
      { id: "ext-wq", provider: "oidc-app", providerSubject: "sub-queue", actorId: "worker-queue", tenantInstallationId: "inst-worker", verifiedAt: "2026-12-01T00:00:00Z", status: "active" },
    ],
    installations: [
      { installationRef: "inst-alpha", tenantId: "tenant-alpha", status: "active" },
      { installationRef: "inst-beta", tenantId: "tenant-beta", status: "active" },
      { installationRef: "inst-worker", tenantId: "platform-workers", status: "active" },
    ],
    memberships: [
      { tenantId: "tenant-alpha", userId: "user-alpha", status: "active", joinedAt: "2026-12-01T00:00:00Z" },
      { tenantId: "tenant-beta", userId: "user-beta", status: "active", joinedAt: "2026-12-01T00:00:00Z" },
      { tenantId: "platform-workers", userId: "worker-outbox", status: "active", joinedAt: "2026-12-01T00:00:00Z" },
      { tenantId: "platform-workers", userId: "worker-queue", status: "active", joinedAt: "2026-12-01T00:00:00Z" },
    ],
    defaultInstallationByChannel: { web: "inst-alpha" },
    sessionInstallationBindings: {
      "tok-alpha": "inst-alpha",
      "tok-beta": "inst-beta",
      "tok-outbox": "inst-worker",
      "tok-queue": "inst-worker",
    },
    serverAssignedRoles: ["employee"],
  });

  const pipeline = new IdentityAuthenticationPipeline({
    identityProvider: resolver,
    externalIdentityResolver: resolver,
    tenantContextResolver: resolver,
    channelInstallationBinding: resolver,
  });

  const identityProvider = resolver;
  const externalIdentityResolver = resolver;
  const channelInstallationBinding = resolver;

  const rbac = new InMemoryRbacDirectory({
    permissions: [
      { id: "storage.outbox_worker.execute", resource: "system_outbox_worker", action: "execute", description: "Outbox worker" },
      { id: "storage.outbox_worker.claim", resource: "system_outbox_worker", action: "claim", description: "Outbox worker claim" },
      { id: "storage.outbox_worker.mark_dispatched", resource: "system_outbox_worker", action: "mark_dispatched", description: "Outbox worker dispatch" },
      { id: "storage.outbox_worker.mark_failed", resource: "system_outbox_worker", action: "mark_failed", description: "Outbox worker fail" },
      { id: "storage.queue_worker.execute", resource: "system_queue_worker", action: "execute", description: "Queue worker" },
      { id: "storage.queue_worker.claim", resource: "system_queue_worker", action: "claim", description: "Queue worker claim" },
      { id: "storage.queue_worker.ack", resource: "system_queue_worker", action: "ack", description: "Queue worker ack" },
      { id: "storage.queue_worker.nack", resource: "system_queue_worker", action: "nack", description: "Queue worker nack" },
      { id: "task.execute:email.send", resource: "background_task", action: "execute", description: "Run email task" },
    ],
    roles: [
      {
        id: "r-outbox",
        scope: "tenant",
        tenantId: "platform-workers",
        name: "Outbox",
        description: "Outbox",
        isSystem: true,
        status: "active",
      },
      {
        id: "r-queue",
        scope: "tenant",
        tenantId: "platform-workers",
        name: "Queue",
        description: "Queue",
        isSystem: true,
        status: "active",
      },
      {
        id: "r-alpha",
        scope: "tenant",
        tenantId: "tenant-alpha",
        name: "Alpha Operator",
        description: "Alpha Operator",
        isSystem: false,
        status: "active",
      },
    ],
    rolePermissions: [
      { roleId: "r-outbox", permissionId: "storage.outbox_worker.execute" },
      { roleId: "r-outbox", permissionId: "storage.outbox_worker.claim" },
      { roleId: "r-outbox", permissionId: "storage.outbox_worker.mark_dispatched" },
      { roleId: "r-outbox", permissionId: "storage.outbox_worker.mark_failed" },
      { roleId: "r-queue", permissionId: "storage.queue_worker.execute" },
      { roleId: "r-queue", permissionId: "storage.queue_worker.claim" },
      { roleId: "r-queue", permissionId: "storage.queue_worker.ack" },
      { roleId: "r-queue", permissionId: "storage.queue_worker.nack" },
      { roleId: "r-alpha", permissionId: "task.execute:email.send" },
    ],
    assignments: [
      {
        id: "a-wo",
        tenantId: "platform-workers",
        userId: "worker-outbox",
        roleId: "r-outbox",
        scopeType: "tenant",
        assignedBy: "bootstrap",
        assignedAt: "2026-12-01T00:00:00Z",
      },
      {
        id: "a-wq",
        tenantId: "platform-workers",
        userId: "worker-queue",
        roleId: "r-queue",
        scopeType: "tenant",
        assignedBy: "bootstrap",
        assignedAt: "2026-12-01T00:00:00Z",
      },
      {
        id: "a-ua",
        tenantId: "tenant-alpha",
        userId: "user-alpha",
        roleId: "r-alpha",
        scopeType: "tenant",
        assignedBy: "bootstrap",
        assignedAt: "2026-12-01T00:00:00Z",
      },
    ],
  });

  const authorizationService = new RbacAuthorizationService({
    rbac,
    policyEvaluator: new ContextualPolicyEvaluator(),
    entitlementService: {
      async isEntitled() {
        return true;
      },
    },
  });

  return {
    resolver,
    rbac,
    identityProvider,
    externalIdentityResolver,
    channelInstallationBinding,
    pipeline,
    authorizationService,
  };
}

describe("M1-09 Corrective Cycle 4 — Real apps/api Bootstrap & Composition Integration (D1, D2, D5, D9-D24)", () => {
  it("constructs ephemeral storage adapter & background executor through real apps/api bootstrap and enforces STO-004 production gate (D1, D2, D5, D24)", async () => {
    const h = createApiCompositionHarness();

    // D1, D2, D24: Real createNiopApiApp starts with trusted composition storage & background executor
    const app = createNiopApiApp({
      channelSigningSecret: "test-web-channel-secret-cycle4",
      identityProvider: h.identityProvider,
      externalIdentityResolver: h.externalIdentityResolver,
      tenantContextResolver: h.resolver,
      channelInstallationBinding: h.channelInstallationBinding,
      authorizationService: h.authorizationService,
    });

    expect(app.storage.capabilities.durability).toBe("ephemeral");
    expect(app.background.capabilities.durability).toBe("ephemeral");

    // D5: Consumer-facing NiopApiApp / storage / background / storageServices expose zero deactivation or worker-minting controls
    expect((app as unknown as Record<string, unknown>).deactivate).toBeUndefined();
    expect((app as unknown as Record<string, unknown>).revokeAuthorities).toBeUndefined();
    expect((app.storageServices as unknown as Record<string, unknown>).revokeAuthorities).toBeUndefined();
    expect((app.storageServices as unknown as Record<string, unknown>).provisionOutboxWorker).toBeUndefined();
    expect((app.storage as unknown as Record<string, unknown>).acceptedAuthority).toBeUndefined();
    expect((app.background as unknown as Record<string, unknown>).acceptedAuthority).toBeUndefined();

    // Authenticated tenant-alpha user obtains scoped repository & background execution via app.storageServices
    const authAlpha = await h.pipeline.authenticate({
      credential: { mode: "bearer_token", tokenOrRef: "tok-alpha" },
      channel: "web",
      correlationId: "corr-api-1",
    });
    const repoAlpha = await app.storageServices.openTenantRepository<ApiTestOrder>(authAlpha, "orders");
    expect(repoAlpha.tenantId).toBe("tenant-alpha");
    await repoAlpha.create({
      id: "ord-api-1",
      tenantId: "tenant-alpha",
      version: 1,
      description: "Provision laptop",
    });
    expect(await repoAlpha.get("ord-api-1")).toMatchObject({ id: "ord-api-1", tenantId: "tenant-alpha" });

    // Background execution receives trusted scope & authorizes via RBAC
    const executed: string[] = [];
    app.background.registerHandler("email.send", async (ctx) => {
      executed.push(`${ctx.tenantContext.tenantId}:${ctx.tenantContext.actorId}`);
      return { sent: true };
    });
    const scopeAlpha = await app.storageServices.issueTenantScope(authAlpha);
    const task = await app.background.submit(scopeAlpha, {
      taskType: "email.send",
      payload: { subject: "Welcome" },
    });
    await new Promise((r) => setTimeout(r, 30));
    const settled = await app.background.getTask(scopeAlpha, task.taskId);
    expect(settled?.status).toBe("completed");
    expect(executed).toEqual(["tenant-alpha:user-alpha"]);

    // Server shutdown cleanly revokes internal authority -> previously held scope fails closed (D12)
    await app.shutdown();
    await expect(repoAlpha.get("ord-api-1")).rejects.toThrow(/tenant_authority_deactivated|disposed/);

    // STO-004: Production mode fail-closed check rejects ephemeral adapter when enforceProductionStorageGuard=true
    expect(() =>
      createNiopApiApp({
        nodeEnv: "production",
        authMode: "oidc",
        channelSigningSecret: "prod-secret",
        identityProvider: h.identityProvider,
        externalIdentityResolver: h.externalIdentityResolver,
        tenantContextResolver: h.resolver,
        channelInstallationBinding: h.channelInstallationBinding,
        authorizationService: h.authorizationService,
        storageCompositionOptions: { enforceProductionStorageGuard: true },
      })
    ).toThrow(/ephemeral/i);
  });

  it("enforces tenant isolation, membership revocation, authority substitution failure, and RBAC-gated system workers through apps/api composition (D10-D23)", async () => {
    const h = createApiCompositionHarness();
    const auditEvents: AuditEvent[] = [];
    const auditSink: AuditSinkPort = {
      async record(event) {
        auditEvents.push(event);
      },
    };

    const comp = createNiopApiStorageComposition({
      tenantContextResolver: h.resolver,
      authorizationService: h.authorizationService,
      auditSink,
      systemWorkers: { authorizationService: h.authorizationService },
    });
    const otherComp = createNiopApiStorageComposition({
      tenantContextResolver: h.resolver,
      authorizationService: h.authorizationService,
    });

    const authAlpha = await h.pipeline.authenticate({
      credential: { mode: "bearer_token", tokenOrRef: "tok-alpha" },
      channel: "web",
      correlationId: "corr-a-iso",
    });
    const authBeta = await h.pipeline.authenticate({
      credential: { mode: "bearer_token", tokenOrRef: "tok-beta" },
      channel: "web",
      correlationId: "corr-b-iso",
    });
    const authOutbox = await h.pipeline.authenticate({
      credential: { mode: "bearer_token", tokenOrRef: "tok-outbox" },
      channel: "web",
      correlationId: "corr-wo",
    });
    const authQueue = await h.pipeline.authenticate({
      credential: { mode: "bearer_token", tokenOrRef: "tok-queue" },
      channel: "web",
      correlationId: "corr-wq",
    });

    const scopeAlpha = await comp.services.issueTenantScope(authAlpha);
    const scopeBeta = await comp.services.issueTenantScope(authBeta);
    const otherScopeAlpha = await otherComp.services.issueTenantScope(authAlpha);

    // Authority substitution fails closed (D13, D18)
    expect(() => comp.services.storage.forTenant("orders", otherScopeAlpha)).toThrow(
      /untrusted_scope_authority/
    );

    // Tenant alpha data isolated from beta (D10, D14)
    const repoA = comp.services.storage.forTenant<ApiTestOrder>("orders", scopeAlpha);
    await repoA.create({ id: "a-only", tenantId: "tenant-alpha", version: 1, description: "alpha" });
    const repoB = comp.services.storage.forTenant<ApiTestOrder>("orders", scopeBeta);
    expect(await repoB.get("a-only")).toBeUndefined();

    // System workers strictly isolated by role and audited with workerId + target tenantId (D19-D23)
    const outboxWorker = await comp.provisionOutboxWorker(authOutbox);
    const queueWorker = await comp.provisionQueueWorker(authQueue);
    await expect(comp.provisionOutboxWorker(authBeta)).rejects.toThrow();
    await expect(comp.provisionOutboxWorker(authQueue)).rejects.toThrow();
    await expect(comp.provisionQueueWorker(authOutbox)).rejects.toThrow();

    const ev = await comp.services.storage.outbox.append(scopeAlpha, {
      eventType: "invoice.issued",
      aggregateType: "invoice",
      aggregateId: "inv-1",
      correlationId: "corr-inv-1",
      payloadJson: '{"id":"inv-1"}',
    });
    const claimed = await outboxWorker.claimPending(5);
    expect(claimed).toHaveLength(1);
    await outboxWorker.markDispatched(ev.id, { claimToken: claimed[0].claimToken });

    const qm = await comp.services.storage.queue.enqueue(scopeAlpha, {
      topic: "billing",
      payload: { inv: "inv-1" },
      correlationId: "corr-q-1",
    });
    const qClaimed = await queueWorker.claimPending("billing", 5);
    expect(qClaimed).toHaveLength(1);
    await queueWorker.ack(qm.messageId, { claimToken: qClaimed[0].claimToken });

    expect(auditEvents.some((e) => e.action === "outbox.mark_dispatched.worker" && e.actorId === "worker-outbox" && e.tenantId === "tenant-alpha")).toBe(true);
    expect(auditEvents.some((e) => e.action === "queue.ack.worker" && e.actorId === "worker-queue" && e.tenantId === "tenant-alpha")).toBe(true);

    // Revoking alpha membership blocks subsequent scope issuance (D11)
    h.resolver.revokeMembership("tenant-alpha", "user-alpha");
    await expect(comp.services.issueTenantScope(authAlpha)).rejects.toThrow(/membership_inactive/);

    await comp.shutdown();
    await otherComp.shutdown();
  });

  it("eliminates importable composition/authority runtime files and enforces live operation-time worker revocation inside apps/api (A1-A5, B6-B16)", async () => {
    const h = createApiCompositionHarness();

    // Neither @niop/storage-ports nor apps/api dist ships standalone trusted-composition/authority-internals/storage-composition modules
    const fsMod = await import("node:fs");
    const pathMod = await import("node:path");
    expect(
      fsMod.existsSync(
        pathMod.resolve(import.meta.dirname, "../../../packages/storage-ports/dist/trusted-composition.js")
      )
    ).toBe(false);
    expect(
      fsMod.existsSync(
        pathMod.resolve(import.meta.dirname, "../../../packages/storage-ports/dist/authority-internals.js")
      )
    ).toBe(false);
    expect(
      fsMod.existsSync(pathMod.resolve(import.meta.dirname, "../dist/storage-composition.js"))
    ).toBe(false);

    // Public @niop/storage-ports root barrel omits createTrustedServerStorageComposition
    const builtPkg = await import("@niop/storage-ports");
    expect("createTrustedServerStorageComposition" in builtPkg).toBe(false);
    expect("claimExclusiveApiStorageCompositionFactory" in builtPkg).toBe(false);

    // Live worker revocation inside apps/api composition via authoritative M1-03 & M1-02 APIs
    const comp = createNiopApiStorageComposition({
      tenantContextResolver: h.resolver,
      authorizationService: h.authorizationService,
      systemWorkers: {
        authorizationService: h.authorizationService,
        identityDirectory: h.resolver,
      },
    });

    const authAlpha = await h.pipeline.authenticate({
      credential: { mode: "bearer_token", tokenOrRef: "tok-alpha" },
      channel: "web",
      correlationId: "corr-c5-a",
    });
    const authOutbox = await h.pipeline.authenticate({
      credential: { mode: "bearer_token", tokenOrRef: "tok-outbox" },
      channel: "web",
      correlationId: "corr-c5-wo",
    });
    const scopeAlpha = await comp.services.issueTenantScope(authAlpha);
    await comp.services.storage.outbox.append(scopeAlpha, {
      eventType: "c5.ev",
      aggregateType: "order",
      aggregateId: "o-c5",
      correlationId: "corr-o-c5",
      payloadJson: '{"c":5}',
    });

    const worker = await comp.provisionOutboxWorker(authOutbox);
    const claimed = await worker.claimPending(1);
    expect(claimed).toHaveLength(1);

    // Revoke claim permission live in M1-03 -> old provisioned handle fails closed on next claim
    h.rbac.revokePermission("storage.outbox_worker.claim");
    await expect(worker.claimPending(1)).rejects.toThrow(/unknown_permission|permission_denied/);

    // Still holds mark_dispatched until membership revoked in M1-02 -> membership revocation blocks mark_dispatched too
    h.resolver.revokeMembership("platform-workers", "worker-outbox");
    await expect(worker.markDispatched(claimed[0].id, { claimToken: claimed[0].claimToken })).rejects.toThrow(
      /membership_inactive/
    );

    await comp.shutdown();
  });
});
