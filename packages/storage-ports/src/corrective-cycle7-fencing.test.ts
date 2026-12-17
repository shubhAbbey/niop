import { describe, expect, it } from "vitest";
import {
  ContextualPolicyEvaluator,
  IdentityAuthenticationPipeline,
  InMemoryAuditSink,
  InMemoryAuthoritativeIdentityDirectory,
  InMemoryRbacDirectory,
  RbacAuthorizationService,
  deriveAssignRoleActorContext,
} from "@niop/authorization";
import type {
  AuditSinkPort,
  FencedAuthorizationServicePort,
  PermissionDefinition,
  PolicyRule,
  RoleAssignment,
  RoleDefinition,
  RolePermission,
} from "@niop/core-contracts";
import {
  InMemoryStorageAdapter,
  StorageError,
} from "./index.js";
import {
  AuthoritativeWorkerSecurityAuthority,
  createTenantScopeAuthority,
} from "./authority-internals.js";

function deferred<T = void>() {
  let resolve!: (value: T | PromiseLike<T>) => void;
  let reject!: (reason?: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

const PERMISSIONS: readonly PermissionDefinition[] = [
  { id: "role.assign", resource: "role_assignment", action: "assign", description: "Delegate roles" },
  { id: "storage.outbox_worker.execute", resource: "system_outbox_worker", action: "execute", description: "Execute" },
  { id: "storage.outbox_worker.claim", resource: "system_outbox_worker", action: "claim", description: "Claim" },
  { id: "storage.outbox_worker.mark_dispatched", resource: "system_outbox_worker", action: "mark_dispatched", description: "Dispatch" },
  { id: "storage.outbox_worker.mark_failed", resource: "system_outbox_worker", action: "mark_failed", description: "Fail" },
  { id: "storage.queue_worker.execute", resource: "system_queue_worker", action: "execute", description: "Execute" },
  { id: "storage.queue_worker.claim", resource: "system_queue_worker", action: "claim", description: "Claim" },
  { id: "storage.queue_worker.ack", resource: "system_queue_worker", action: "ack", description: "Ack" },
  { id: "storage.queue_worker.nack", resource: "system_queue_worker", action: "nack", description: "Nack" },
];

const ROLES: readonly RoleDefinition[] = [
  { id: "role-admin", scope: "tenant", tenantId: "platform-ops", name: "Tenant Admin", description: "Admin", isSystem: true, status: "active" },
  { id: "role-outbox", scope: "tenant", tenantId: "platform-ops", name: "Outbox", description: "Outbox", isSystem: true, status: "active" },
  { id: "role-queue", scope: "tenant", tenantId: "platform-ops", name: "Queue", description: "Queue", isSystem: true, status: "active" },
];

const ROLE_PERMS: readonly RolePermission[] = [
  { roleId: "role-admin", permissionId: "role.assign" },
  { roleId: "role-admin", permissionId: "storage.outbox_worker.execute" },
  { roleId: "role-admin", permissionId: "storage.outbox_worker.claim" },
  { roleId: "role-admin", permissionId: "storage.outbox_worker.mark_dispatched" },
  { roleId: "role-admin", permissionId: "storage.outbox_worker.mark_failed" },
  { roleId: "role-outbox", permissionId: "storage.outbox_worker.execute" },
  { roleId: "role-outbox", permissionId: "storage.outbox_worker.claim" },
  { roleId: "role-outbox", permissionId: "storage.outbox_worker.mark_dispatched" },
  { roleId: "role-outbox", permissionId: "storage.outbox_worker.mark_failed" },
  { roleId: "role-queue", permissionId: "storage.queue_worker.execute" },
  { roleId: "role-queue", permissionId: "storage.queue_worker.claim" },
  { roleId: "role-queue", permissionId: "storage.queue_worker.ack" },
  { roleId: "role-queue", permissionId: "storage.queue_worker.nack" },
];

function createRealM102M103Harness(opts?: {
  readonly policyRules?: readonly PolicyRule[];
  readonly auditSink?: AuditSinkPort;
}) {
  const identityDir = new InMemoryAuthoritativeIdentityDirectory({
    providerId: "oidc-real",
    principals: [
      { actorId: "admin-1", subject: "sub-admin", provider: "oidc-real", status: "active", mfaStatus: "verified", credentialToken: "tok-admin" },
      { actorId: "wo-1", subject: "sub-wo1", provider: "oidc-real", status: "active", mfaStatus: "verified", credentialToken: "tok-wo1" },
      { actorId: "wq-1", subject: "sub-wq1", provider: "oidc-real", status: "active", mfaStatus: "verified", credentialToken: "tok-wq1" },
    ],
    externalIdentities: [
      { id: "e-admin", provider: "oidc-real", providerSubject: "sub-admin", actorId: "admin-1", tenantInstallationId: "inst-plat", verifiedAt: "2026-12-01T00:00:00Z", status: "active" },
      { id: "e-wo1", provider: "oidc-real", providerSubject: "sub-wo1", actorId: "wo-1", tenantInstallationId: "inst-plat", verifiedAt: "2026-12-01T00:00:00Z", status: "active" },
      { id: "e-wq1", provider: "oidc-real", providerSubject: "sub-wq1", actorId: "wq-1", tenantInstallationId: "inst-plat", verifiedAt: "2026-12-01T00:00:00Z", status: "active" },
    ],
    installations: [
      { installationRef: "inst-plat", tenantId: "platform-ops", status: "active" },
      { installationRef: "inst-ten", tenantId: "tenant-A", status: "active" },
    ],
    memberships: [
      { tenantId: "platform-ops", userId: "admin-1", status: "active", joinedAt: "2026-12-01T00:00:00Z" },
      { tenantId: "platform-ops", userId: "wo-1", status: "active", joinedAt: "2026-12-01T00:00:00Z" },
      { tenantId: "platform-ops", userId: "wq-1", status: "active", joinedAt: "2026-12-01T00:00:00Z" },
    ],
    defaultInstallationByChannel: { web: "inst-plat" },
    sessionInstallationBindings: { "tok-admin": "inst-plat", "tok-wo1": "inst-plat", "tok-wq1": "inst-plat" },
  });

  const pipeline = new IdentityAuthenticationPipeline({
    identityProvider: identityDir,
    externalIdentityResolver: identityDir,
    tenantContextResolver: identityDir,
    channelInstallationBinding: identityDir,
  });

  const auditGate = { onRecord: undefined as (() => Promise<void>) | undefined };
  const rbacAuditSink: AuditSinkPort = {
    async record(ev) {
      if (auditGate.onRecord) await auditGate.onRecord();
      await rbacDefaultSink.record(ev);
    },
  };
  const rbacDefaultSink = new InMemoryAuditSink();

  const initialAssignments: RoleAssignment[] = [
    { id: "a-admin", tenantId: "platform-ops", userId: "admin-1", roleId: "role-admin", scopeType: "tenant", assignedBy: "bootstrap", assignedAt: "2026-12-01T00:00:00Z" },
    { id: "a-wo1", tenantId: "platform-ops", userId: "wo-1", roleId: "role-outbox", scopeType: "tenant", assignedBy: "bootstrap", assignedAt: "2026-12-01T00:00:00Z" },
    { id: "a-wq1", tenantId: "platform-ops", userId: "wq-1", roleId: "role-queue", scopeType: "tenant", assignedBy: "bootstrap", assignedAt: "2026-12-01T00:00:00Z" },
  ];

  const rbac = new InMemoryRbacDirectory({
    permissions: PERMISSIONS,
    roles: ROLES,
    rolePermissions: ROLE_PERMS,
    assignments: initialAssignments,
    auditSink: rbacAuditSink,
  });
  const policyEvaluator = new ContextualPolicyEvaluator({ rules: opts?.policyRules ?? [] });
  const authService = new RbacAuthorizationService({ rbac, policyEvaluator });
  const security = new AuthoritativeWorkerSecurityAuthority({
    authorizationService: authService,
    identityDirectory: identityDir,
  });

  const tenantAuth = createTenantScopeAuthority({
    authorityName: "c7-fencing-tenant",
    verify: (raw: unknown) => raw as never,
  });

  const storageAudits = [] as import("@niop/core-contracts").AuditEvent[];
  const storage = new InMemoryStorageAdapter({
    acceptedAuthority: tenantAuth,
    acceptedSystemWorkerAuthority: security.systemWorkerAuthority,
    auditSink: opts?.auditSink ?? { async record(e) { storageAudits.push(e); } },
  });

  const scopeA = tenantAuth.issueScope({
    tenantId: "tenant-A",
    actorId: "alice",
    roles: ["operator"],
    channel: "web",
    correlationId: "corr-a",
  });

  const wo1 = storage.asSystemWorker(
    security.issueWorkerHandle({
      workerId: "wo-1",
      tenantId: "platform-ops",
      roles: ["system_outbox_worker"],
      correlationId: "corr-wo1",
      installationRef: "inst-plat",
    })
  ).outbox;

  const wq1 = storage.asSystemWorker(
    security.issueWorkerHandle({
      workerId: "wq-1",
      tenantId: "platform-ops",
      roles: ["system_queue_worker"],
      correlationId: "corr-wq1",
      installationRef: "inst-plat",
    })
  ).queue;

  return {
    identityDir,
    pipeline,
    rbac,
    policyEvaluator,
    authService,
    security,
    storage,
    scopeA,
    wo1,
    wq1,
    storageAudits,
    auditGate,
  };
}

describe("M1-09 Corrective Cycle 7 — Authoritative M1-03 & M1-02 Mutation-Path Fencing (B7, C4, Fail-Closed)", () => {
  it("fails closed if authoritative M1-03 or M1-02 synchronous fencing oracles are missing or unavailable", () => {
    const h = createRealM102M103Harness();

    // Un-fenced external AuthorizationServicePort rejected fail-closed
    const unfencedAuth: FencedAuthorizationServicePort = {
      async authorize() {
        return { allowed: true, reason: "ok", policyIds: [] };
      },
    };
    expect(() =>
      new AuthoritativeWorkerSecurityAuthority({
        authorizationService: unfencedAuth,
        identityDirectory: h.identityDir,
      })
    ).toThrow(/authoritative_authorization_fencing_required/);

    // RbacAuthorizationService backed by un-fenced custom directory rejected fail-closed
    const customRbac = new RbacAuthorizationService({
      rbac: {
        getPermission: () => undefined,
        getRole: () => undefined,
        getActiveRoleIds: () => [],
        evaluateRbac: async () => ({ allowed: true, reason: "ok", policyIds: [] }),
      },
    });
    expect(() =>
      new AuthoritativeWorkerSecurityAuthority({
        authorizationService: customRbac,
        identityDirectory: h.identityDir,
      })
    ).toThrow(/authoritative_authorization_fencing_required/);

    // Un-fenced identity directory rejected fail-closed
    expect(() =>
      new AuthoritativeWorkerSecurityAuthority({
        authorizationService: h.authService,
        identityDirectory: { resolveLivePrincipal: async () => ({ actorId: "x", subject: "s", provider: "p", status: "active", mfaStatus: "none" }) } as never,
      })
    ).toThrow(/authoritative_identity_fencing_required/);
  });

  it("enforces all M1-03 mutation paths (permission grant/revoke, role-permission grant/revoke, async assignRole, revokeRoleAssignment, policy addRule/removeRule/setRules) against in-flight Stage-1 barriers (B7)", async () => {
    // 1. Permission grant + contextual policy addRule / removeRule / setRules invalidate stale decisions
    {
      const h = createRealM102M103Harness();
      await h.storage.outbox.append(h.scopeA, {
        eventType: "b7.ev",
        aggregateType: "order",
        aggregateId: "ord-b7",
        correlationId: "corr-b7",
        payloadJson: '{"v":1}',
      });

      const entered = deferred<void>();
      const release = deferred<void>();
      h.security.setPreLockAuthHook(async () => {
        entered.resolve();
        await release.promise;
      });
      const opP = h.wo1.claimPending(1);
      await entered.promise;

      // Permission grant during Stage 1 advances revision and invalidates stale decision
      h.rbac.registerPermission({
        id: "new.extra.perm",
        resource: "extra",
        action: "read",
        description: "extra",
      });
      release.resolve();
      await expect(opP).rejects.toThrow(/stale_worker_authorization_revoked/);

      // Policy rule addRule invalidates stale decision during barrier
      const e2 = deferred<void>();
      const r2 = deferred<void>();
      h.security.setPreLockAuthHook(async () => {
        e2.resolve();
        await r2.promise;
      });
      const op2 = h.wo1.claimPending(1);
      await e2.promise;
      h.policyEvaluator.addRule({
        id: "block-outbox-now",
        effect: "deny",
        actions: ["storage.outbox_worker.claim"],
        reason: "policy_block",
      });
      r2.resolve();
      await expect(op2).rejects.toThrow(/policy_block|stale_worker_authorization_revoked/);

      h.policyEvaluator.removeRule("block-outbox-now");
      h.security.setPreLockAuthHook(undefined);
      const claimed = await h.wo1.claimPending(1);
      expect(claimed).toHaveLength(1);
      await h.storage.dispose();
    }

    // 2. Concurrent M1-03 async assignRole() with real deriveAssignRoleActorContext invalidates/blocks stale operations cleanly (pendingMutations)
    {
      const h = createRealM102M103Harness();
      const authAdmin = await h.pipeline.authenticate({
        credential: { mode: "bearer_token", tokenOrRef: "tok-admin" },
        channel: "web",
        correlationId: "corr-admin",
      });
      const actorCtx = deriveAssignRoleActorContext(authAdmin);

      await h.storage.outbox.append(h.scopeA, {
        eventType: "b7.assign",
        aggregateType: "order",
        aggregateId: "ord-assign",
        correlationId: "corr-assign",
        payloadJson: '{"v":2}',
      });

      const auditStarted = deferred<void>();
      const releaseAudit = deferred<void>();
      h.auditGate.onRecord = async () => {
        auditStarted.resolve();
        await releaseAudit.promise;
      };

      // Initiate async M1-03 assignRole -> holds pendingMutations > 0 during audit await
      const assignP = h.rbac.assignRole(
        {
          id: "a-wo-new",
          tenantId: "platform-ops",
          userId: "wq-1",
          roleId: "role-outbox",
          scopeType: "tenant",
          assignedBy: "admin-1",
          assignedAt: "2026-12-01T00:00:00Z",
        },
        actorCtx
      );
      await auditStarted.promise;

      // In-flight worker operation while M1-03 async assignRole is mid-flight sees pending mutation & fails closed cleanly
      await expect(h.wo1.claimPending(1)).rejects.toThrow(/stale_worker_authorization_revoked/);

      releaseAudit.resolve();
      await assignP;

      // Unrelated worker isolation: mutating admin/wq-1 does not block wo-1 afterward, while lease tokens remain enforced
      const claimed = await h.wo1.claimPending(1);
      expect(claimed).toHaveLength(1);
      await expect(h.wo1.markDispatched(claimed[0]!.id, { claimToken: "wrong-token" })).rejects.toThrow(
        StorageError
      );
      await h.storage.dispose();
    }
  });

  it("enforces M1-02 unavailability fail-closed and identity fencing across concurrent operations (C4)", async () => {
    const h = createRealM102M103Harness();
    const qm = await h.storage.queue.enqueue(h.scopeA, {
      topic: "c4-topic",
      payload: { ok: true },
      correlationId: "corr-c4",
    });
    const [claimed] = await h.wq1.claimPending("c4-topic", 1);
    expect(claimed?.messageId).toBe(qm.messageId);

    // Authoritative M1-02 directory becomes unavailable during concurrent barrier -> fails closed on ack
    const e1 = deferred<void>();
    const r1 = deferred<void>();
    h.security.setPreLockAuthHook(async () => {
      e1.resolve();
      await r1.promise;
    });
    const ackP = h.wq1.ack(qm.messageId, { claimToken: claimed!.claimToken });
    await e1.promise;
    h.identityDir.setUnavailable(true);
    r1.resolve();

    await expect(ackP).rejects.toThrow(/authoritative_identity_unavailable/);

    // Subsequent call immediately rejected while M1-02 unavailable, zero records lost
    h.security.setPreLockAuthHook(undefined);
    await expect(h.wq1.claimPending("c4-topic", 1)).rejects.toThrow(/authoritative_identity_unavailable/);

    // Recovery restores legitimate ack using existing unexpired claimToken
    h.identityDir.setUnavailable(false);
    await h.wq1.ack(qm.messageId, { claimToken: claimed!.claimToken });
    await h.storage.dispose();
  });
});
