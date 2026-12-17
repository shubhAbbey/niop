import { describe, expect, it } from "vitest";
import {
  ContextualPolicyEvaluator,
  IdentityAuthenticationPipeline,
  InMemoryAuthoritativeIdentityDirectory,
  InMemoryRbacDirectory,
  RbacAuthorizationService,
  TrustedTenantContextResolver,
} from "@niop/authorization";
import type {
  AuditEvent,
  AuditSinkPort,
  AuthorizationServicePort,
  FencedAuthorizationServicePort,
} from "@niop/core-contracts";
import { createNiopApiStorageComposition } from "./storage-composition.js";

function deferred<T = void>() {
  let resolve!: (value: T | PromiseLike<T>) => void;
  let reject!: (reason?: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

function createApiM102M103Harness(opts?: { readonly auditSink?: AuditSinkPort }) {
  const identityDir = new InMemoryAuthoritativeIdentityDirectory({
    providerId: "oidc-c7-api",
    principals: [
      { actorId: "alice", subject: "sub-alice", provider: "oidc-c7-api", status: "active", mfaStatus: "verified", credentialToken: "tok-alice" },
      { actorId: "wo-api", subject: "sub-wo", provider: "oidc-c7-api", status: "active", mfaStatus: "verified", credentialToken: "tok-wo" },
      { actorId: "wq-api", subject: "sub-wq", provider: "oidc-c7-api", status: "active", mfaStatus: "verified", credentialToken: "tok-wq" },
    ],
    externalIdentities: [
      { id: "e-a", provider: "oidc-c7-api", providerSubject: "sub-alice", actorId: "alice", tenantInstallationId: "inst-a", verifiedAt: "2026-12-01T00:00:00Z", status: "active" },
      { id: "e-wo", provider: "oidc-c7-api", providerSubject: "sub-wo", actorId: "wo-api", tenantInstallationId: "inst-plat", verifiedAt: "2026-12-01T00:00:00Z", status: "active" },
      { id: "e-wq", provider: "oidc-c7-api", providerSubject: "sub-wq", actorId: "wq-api", tenantInstallationId: "inst-plat", verifiedAt: "2026-12-01T00:00:00Z", status: "active" },
    ],
    installations: [
      { installationRef: "inst-a", tenantId: "tenant-a", status: "active" },
      { installationRef: "inst-plat", tenantId: "platform-ops", status: "active" },
    ],
    memberships: [
      { tenantId: "tenant-a", userId: "alice", status: "active", joinedAt: "2026-12-01T00:00:00Z" },
      { tenantId: "platform-ops", userId: "wo-api", status: "active", joinedAt: "2026-12-01T00:00:00Z" },
      { tenantId: "platform-ops", userId: "wq-api", status: "active", joinedAt: "2026-12-01T00:00:00Z" },
    ],
    defaultInstallationByChannel: { web: "inst-a", system_worker: "inst-plat" },
    sessionInstallationBindings: { "tok-alice": "inst-a", "tok-wo": "inst-plat", "tok-wq": "inst-plat" },
  });

  const pipeline = new IdentityAuthenticationPipeline({
    identityProvider: identityDir,
    externalIdentityResolver: identityDir,
    tenantContextResolver: identityDir,
    channelInstallationBinding: identityDir,
  });

  const rbac = new InMemoryRbacDirectory({
    permissions: [
      { id: "storage.outbox_worker.execute", resource: "system_outbox_worker", action: "execute", description: "exec" },
      { id: "storage.outbox_worker.claim", resource: "system_outbox_worker", action: "claim", description: "claim" },
      { id: "storage.outbox_worker.mark_dispatched", resource: "system_outbox_worker", action: "mark_dispatched", description: "dispatch" },
      { id: "storage.outbox_worker.mark_failed", resource: "system_outbox_worker", action: "mark_failed", description: "fail" },
      { id: "storage.queue_worker.execute", resource: "system_queue_worker", action: "execute", description: "exec" },
      { id: "storage.queue_worker.claim", resource: "system_queue_worker", action: "claim", description: "claim" },
      { id: "storage.queue_worker.ack", resource: "system_queue_worker", action: "ack", description: "ack" },
      { id: "storage.queue_worker.nack", resource: "system_queue_worker", action: "nack", description: "nack" },
    ],
    roles: [
      { id: "r-outbox", scope: "tenant", tenantId: "platform-ops", name: "Outbox", description: "Outbox", isSystem: true, status: "active" },
      { id: "r-queue", scope: "tenant", tenantId: "platform-ops", name: "Queue", description: "Queue", isSystem: true, status: "active" },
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
    ],
    assignments: [
      { id: "a-wo", tenantId: "platform-ops", userId: "wo-api", roleId: "r-outbox", scopeType: "tenant", assignedBy: "bootstrap", assignedAt: "2026-12-01T00:00:00Z" },
      { id: "a-wq", tenantId: "platform-ops", userId: "wq-api", roleId: "r-queue", scopeType: "tenant", assignedBy: "bootstrap", assignedAt: "2026-12-01T00:00:00Z" },
    ],
  });

  const authorizationService = new RbacAuthorizationService({
    rbac,
    policyEvaluator: new ContextualPolicyEvaluator(),
  });

  const audits: AuditEvent[] = [];
  const auditSink: AuditSinkPort = opts?.auditSink ?? {
    async record(ev) {
      audits.push(ev);
    },
  };

  return { identityDir, pipeline, rbac, authorizationService, audits, auditSink };
}

describe("M1-09 Corrective Cycle 7 — API Composition Authoritative M1-03 & M1-02 Attack Suites (B-ATTACK-01/02, C-ATTACK-01, Fail-Closed)", () => {
  it("fails closed when configuring remote/un-fenced authorization or identity services lacking synchronous oracles", () => {
    const h = createApiM102M103Harness();

    const remoteUnfencedAuth: AuthorizationServicePort = {
      async authorize() {
        return { allowed: true, reason: "remote_allow", policyIds: [] };
      },
    };
    expect(() =>
      createNiopApiStorageComposition({
        tenantContextResolver: h.identityDir,
        authorizationService: remoteUnfencedAuth,
        systemWorkers: {
          authorizationService: remoteUnfencedAuth as FencedAuthorizationServicePort,
          identityDirectory: h.identityDir,
        },
      })
    ).toThrow(/authoritative_authorization_fencing_required/);

    const nonMutableTenantResolver = new TrustedTenantContextResolver({
      installations: [{ installationRef: "inst-plat", tenantId: "platform-ops", status: "active" }],
      memberships: [],
    });
    expect(() =>
      createNiopApiStorageComposition({
        tenantContextResolver: nonMutableTenantResolver,
        authorizationService: h.authorizationService,
        systemWorkers: {
          authorizationService: h.authorizationService,
        },
      })
    ).toThrow(/authoritative_identity_fencing_required/);
  });

  it("B-ATTACK-01: fails closed on outbox.claimPending when real M1-03 revokes claim permission after allow and before storage commit", async () => {
    const h = createApiM102M103Harness();
    const comp = createNiopApiStorageComposition({
      tenantContextResolver: h.identityDir,
      authorizationService: h.authorizationService,
      auditSink: h.auditSink,
      systemWorkers: {
        authorizationService: h.authorizationService,
        identityDirectory: h.identityDir,
      },
    });

    const authAlice = await h.pipeline.authenticate({ credential: { mode: "bearer_token", tokenOrRef: "tok-alice" }, channel: "web", correlationId: "c-a" });
    const authWo = await h.pipeline.authenticate({ credential: { mode: "bearer_token", tokenOrRef: "tok-wo" }, channel: "web", correlationId: "c-wo" });

    const scopeA = await comp.services.issueTenantScope(authAlice);
    const ev = await comp.services.storage.outbox.append(scopeA, {
      eventType: "b.attack.01",
      aggregateType: "order",
      aggregateId: "ord-b1",
      correlationId: "corr-b1",
      payloadJson: '{"amount":100}',
    });

    const wo = await comp.provisionOutboxWorker(authWo);
    const entered = deferred<void>();
    const release = deferred<void>();
    comp.workerSecurityAuthority!.setPreLockAuthHook(async () => {
      entered.resolve();
      await release.promise;
    });

    const revBefore = h.rbac.revision;
    const claimP = wo.claimPending(5);
    await entered.promise;

    // Step 6: Revoke permission directly via authoritative M1-03 API while operation is paused post-allow
    const revAfter = h.rbac.revokePermission("storage.outbox_worker.claim");
    expect(revAfter).toBeGreaterThan(revBefore);
    expect(comp.workerSecurityAuthority!.authRevision).toBe(revAfter);

    release.resolve();
    await expect(claimP).rejects.toThrow(/stale_worker_authorization_revoked/);

    // Verify outbox record remained pending/unclaimed and non-secret audit recorded
    comp.workerSecurityAuthority!.setPreLockAuthHook(undefined);
    h.rbac.registerPermission({ id: "storage.outbox_worker.claim", resource: "system_outbox_worker", action: "claim", description: "claim" });
    h.rbac.grantRolePermission({ roleId: "r-outbox", permissionId: "storage.outbox_worker.claim" });
    const claimed = await wo.claimPending(5);
    expect(claimed.map((c) => c.id)).toEqual([ev.id]);

    expect(
      h.audits.some(
        (a) =>
          a.action === "worker.authorization_denied" &&
          a.outcome === "denied" &&
          a.actorId === "wo-api"
      )
    ).toBe(true);

    await comp.shutdown();
  });

  it("B-ATTACK-02: enforces exact per-operation M1-03 revocation fencing across queue.claim, outbox.markDispatched, outbox.markFailed, queue.ack, and queue.nack", async () => {
    const ops: Array<{
      kind: "queue.claim" | "outbox.mark_dispatched" | "outbox.mark_failed" | "queue.ack" | "queue.nack";
      perm: string;
    }> = [
      { kind: "queue.claim", perm: "storage.queue_worker.claim" },
      { kind: "outbox.mark_dispatched", perm: "storage.outbox_worker.mark_dispatched" },
      { kind: "outbox.mark_failed", perm: "storage.outbox_worker.mark_failed" },
      { kind: "queue.ack", perm: "storage.queue_worker.ack" },
      { kind: "queue.nack", perm: "storage.queue_worker.nack" },
    ];

    for (const tc of ops) {
      const h = createApiM102M103Harness();
      const comp = createNiopApiStorageComposition({
        tenantContextResolver: h.identityDir,
        authorizationService: h.authorizationService,
        auditSink: h.auditSink,
        systemWorkers: {
          authorizationService: h.authorizationService,
          identityDirectory: h.identityDir,
        },
      });

      const authAlice = await h.pipeline.authenticate({ credential: { mode: "bearer_token", tokenOrRef: "tok-alice" }, channel: "web", correlationId: "c-a" });
      const authWo = await h.pipeline.authenticate({ credential: { mode: "bearer_token", tokenOrRef: "tok-wo" }, channel: "web", correlationId: "c-wo" });
      const authWq = await h.pipeline.authenticate({ credential: { mode: "bearer_token", tokenOrRef: "tok-wq" }, channel: "web", correlationId: "c-wq" });

      const scopeA = await comp.services.issueTenantScope(authAlice);
      const ev = await comp.services.storage.outbox.append(scopeA, {
        eventType: "b2.ev",
        aggregateType: "order",
        aggregateId: "ord-b2",
        correlationId: "corr-b2",
        payloadJson: '{"x":1}',
      });
      const qm = await comp.services.storage.queue.enqueue(scopeA, {
        topic: "t-b2",
        payload: { x: 1 },
        correlationId: "corr-qb2",
      });

      const wo = await comp.provisionOutboxWorker(authWo);
      const wq = await comp.provisionQueueWorker(authWq);

      let evToken: string | undefined;
      if (tc.kind.startsWith("outbox.")) {
        evToken = (await wo.claimPending(1))[0]!.claimToken;
      }
      let qToken: string | undefined;
      if (tc.kind === "queue.ack" || tc.kind === "queue.nack") {
        qToken = (await wq.claimPending("t-b2", 1))[0]!.claimToken;
      }

      const entered = deferred<void>();
      const release = deferred<void>();
      comp.workerSecurityAuthority!.setPreLockAuthHook(async () => {
        entered.resolve();
        await release.promise;
      });

      const promise =
        tc.kind === "queue.claim"
          ? wq.claimPending("t-b2", 5)
          : tc.kind === "outbox.mark_dispatched"
            ? wo.markDispatched(ev.id, { claimToken: evToken })
            : tc.kind === "outbox.mark_failed"
              ? wo.markFailed(ev.id, "fail", { retryable: false, claimToken: evToken })
              : tc.kind === "queue.ack"
                ? wq.ack(qm.messageId, { claimToken: qToken })
                : wq.nack(qm.messageId, true, "retry", { claimToken: qToken });

      await entered.promise;
      h.rbac.revokePermission(tc.perm);
      release.resolve();
      await expect(promise).rejects.toThrow(/stale_worker_authorization_revoked/);

      // Authorizing/retaining another operation cannot substitute for the revoked permission
      comp.workerSecurityAuthority!.setPreLockAuthHook(undefined);
      if (tc.kind === "queue.ack") {
        // Worker still holds nack, NOT ack
        await expect(wq.ack(qm.messageId, { claimToken: qToken })).rejects.toThrow(/unknown_permission|permission_denied/);
        await wq.nack(qm.messageId, true, "still_ok", { claimToken: qToken });
      }
      await comp.shutdown();
    }
  });

  it("C-ATTACK-01: fails closed when authoritative M1-02 deactivates principal post-lookup before storage transition", async () => {
    const h = createApiM102M103Harness();
    const comp = createNiopApiStorageComposition({
      tenantContextResolver: h.identityDir,
      authorizationService: h.authorizationService,
      auditSink: h.auditSink,
      systemWorkers: {
        authorizationService: h.authorizationService,
        identityDirectory: h.identityDir,
      },
    });

    const authAlice = await h.pipeline.authenticate({ credential: { mode: "bearer_token", tokenOrRef: "tok-alice" }, channel: "web", correlationId: "c-a" });
    const authWo = await h.pipeline.authenticate({ credential: { mode: "bearer_token", tokenOrRef: "tok-wo" }, channel: "web", correlationId: "c-wo" });

    const scopeA = await comp.services.issueTenantScope(authAlice);
    const ev = await comp.services.storage.outbox.append(scopeA, {
      eventType: "c.attack.01",
      aggregateType: "order",
      aggregateId: "ord-c1",
      correlationId: "corr-c1",
      payloadJson: '{"x":9}',
    });

    const wo = await comp.provisionOutboxWorker(authWo);
    const entered = deferred<void>();
    const release = deferred<void>();
    comp.workerSecurityAuthority!.setPreLockAuthHook(async () => {
      entered.resolve();
      await release.promise;
    });

    const revBefore = h.identityDir.getActorRevision("wo-api");
    const genBefore = h.identityDir.getDeactivationGeneration("wo-api");
    const claimP = wo.claimPending(1);
    await entered.promise;

    // Step 5: Deactivate principal via authoritative M1-02 mutation API
    h.identityDir.deactivatePrincipal("wo-api");
    expect(h.identityDir.getActorRevision("wo-api")).toBeGreaterThan(revBefore);
    expect(h.identityDir.getDeactivationGeneration("wo-api")).toBeGreaterThan(genBefore);

    release.resolve();
    await expect(claimP).rejects.toThrow(/stale_worker_authorization_revoked|stale_worker_handle_after_deactivation/);

    // Non-secret audit emitted & record remains unclaimed until re-activated & newly provisioned
    expect(h.audits.some((a) => a.action === "worker.authorization_denied" && a.actorId === "wo-api")).toBe(true);
    comp.workerSecurityAuthority!.setPreLockAuthHook(undefined);
    h.identityDir.activatePrincipal("wo-api");
    await expect(wo.claimPending(1)).rejects.toThrow(/stale_worker_handle_after_deactivation/);

    const woNew = await comp.provisionOutboxWorker(
      await h.pipeline.authenticate({ credential: { mode: "bearer_token", tokenOrRef: "tok-wo" }, channel: "web", correlationId: "c-wo-2" })
    );
    const claimed = await woNew.claimPending(1);
    expect(claimed.map((c) => c.id)).toEqual([ev.id]);

    await comp.shutdown();
  });
});
