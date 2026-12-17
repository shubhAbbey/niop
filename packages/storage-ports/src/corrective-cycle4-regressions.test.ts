import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";
import {
  ContextualPolicyEvaluator,
  IdentityAuthenticationPipeline,
  InMemoryChannelInstallationBinding,
  InMemoryExternalIdentityResolver,
  InMemoryMfaStatusProvider,
  InMemoryRbacDirectory,
  ProviderNeutralIdentityProvider,
  RbacAuthorizationService,
  deriveVerifiedTenantContext,
  type DetailedTenantContextResolverPort,
  type IdentityAuthenticationResult,
  type TenantResolutionOutcome,
} from "@niop/authorization";
import type {
  AuditEvent,
  AuditSinkPort,
  AuthorizationServicePort,
  Principal,
  TenantContext,
  TenantMembershipStatus,
} from "@niop/core-contracts";
import * as builtStoragePkg from "@niop/storage-ports";
import {
  InMemoryBackgroundExecutor,
  InMemoryStorageAdapter,
  StorageError,
  clonePlainStorageValue,
  computeCanonicalStorageDigest,
  type SystemOutboxWorkerPort,
  type SystemQueueWorkerPort,
  type TaskExecutionAuthorizer,
  type TenantBoundRecord,
  type TrustedTenantScope,
} from "./index.js";
import {
  createSystemWorkerAuthority,
  createTenantScopeAuthority,
  registerAsyncMembershipRevalidator,
  registerSystemWorkerLiveAuthorizer,
} from "./authority-internals.js";

function createTrustedServerStorageComposition(options: {
  readonly tenantContextResolver: DetailedTenantContextResolverPort;
  readonly systemWorkers?: { readonly authorizationService: AuthorizationServicePort };
  readonly auditSink?: AuditSinkPort;
  readonly authorizeBackgroundExecution?: TaskExecutionAuthorizer;
  readonly backgroundAuthorizationService?: AuthorizationServicePort;
}) {
  if (!options?.tenantContextResolver?.resolveDetailed) {
    throw new StorageError("invalid_tenant_context", "tenant_context_resolver_required");
  }
  const tenantEntries = new Map<string, { tenantContext: TenantContext; principal: Principal; installationRef: string }>();
  const workerEntries = new Map<string, { workerId: string; role: string; correlationId: string; tenantContext: TenantContext; principal: Principal; installationRef: string }>();
  const workerByHandle = new WeakMap<object, { workerId: string; role: string; correlationId: string; tenantContext: TenantContext; principal: Principal; installationRef: string }>();

  const tenantAuth = createTenantScopeAuthority({
    authorityName: "c4-test-auth",
    verify(candidate: unknown) {
      const r = candidate as Record<string, unknown> | undefined;
      const entry = typeof r?.issuanceId === "string" ? tenantEntries.get(r.issuanceId) : undefined;
      if (!entry || r?.tenantId !== entry.tenantContext.tenantId || r?.actorId !== entry.tenantContext.actorId) return undefined;
      return entry.tenantContext;
    },
  });
  registerAsyncMembershipRevalidator(tenantAuth, async (_ctx, rawSnapshot) => {
    const entry = typeof rawSnapshot.issuanceId === "string" ? tenantEntries.get(rawSnapshot.issuanceId) : undefined;
    if (!entry) return { valid: false, reasonCode: "trusted_tenant_scope_required" };
    const out = await options.tenantContextResolver.resolveDetailed(entry.principal, entry.installationRef, entry.tenantContext.correlationId, entry.tenantContext.channel);
    return out.ok ? { valid: true, tenantContext: out.context } : { valid: false, reasonCode: out.reasonCode };
  });

  const workerAuth = options.systemWorkers
    ? createSystemWorkerAuthority({
        workerSystemName: "c4-worker-auth",
        verifyWorker(candidate: unknown) {
          const r = candidate as Record<string, unknown> | undefined;
          const entry = typeof r?.issuanceId === "string" ? workerEntries.get(r.issuanceId) : undefined;
          return entry && r?.workerId === entry.workerId ? { workerId: entry.workerId, roles: [entry.role], correlationId: entry.correlationId } : undefined;
        },
      })
    : undefined;
  if (workerAuth && options.systemWorkers) {
    registerSystemWorkerLiveAuthorizer(workerAuth, async (req) => {
      const entry = workerByHandle.get(req.handle);
      if (!entry) return { allowed: false, reasonCode: "trusted_system_worker_required" };
      const out = await options.tenantContextResolver.resolveDetailed(entry.principal, entry.installationRef, entry.correlationId, "system_worker");
      if (!out.ok) return { allowed: false, reasonCode: out.reasonCode, tenantId: entry.tenantContext.tenantId };
      const dec = await options.systemWorkers!.authorizationService.authorize({
        tenantContext: out.context,
        action: req.permission,
        resourceType: req.resourceType,
        resourceId: req.resourceId,
        resourceTenantId: out.context.tenantId,
      });
      return dec.allowed ? { allowed: true, workerId: entry.workerId, correlationId: entry.correlationId } : { allowed: false, reasonCode: dec.reasonCode ?? dec.reason ?? "permission_denied", tenantId: out.context.tenantId };
    });
  }

  const storage = new InMemoryStorageAdapter({
    acceptedAuthority: tenantAuth,
    ...(workerAuth ? { acceptedSystemWorkerAuthority: workerAuth } : {}),
    ...(options.auditSink ? { auditSink: options.auditSink } : {}),
  });
  const background = new InMemoryBackgroundExecutor({
    acceptedAuthority: tenantAuth,
    idempotencyStore: storage.idempotency,
    ...(options.authorizeBackgroundExecution ? { authorizeExecution: options.authorizeBackgroundExecution } : {}),
    ...(options.backgroundAuthorizationService ? { authorizationService: options.backgroundAuthorizationService } : {}),
    ...(options.auditSink ? { auditSink: options.auditSink } : {}),
  });

  async function issueTenantScope(authResult: IdentityAuthenticationResult, opts?: { expectedTenantId?: string }): Promise<TrustedTenantScope> {
    let verified;
    try { verified = deriveVerifiedTenantContext(authResult); } catch { throw new StorageError("invalid_tenant_context", "untrusted_authentication_context"); }
    if (opts?.expectedTenantId && opts.expectedTenantId !== verified.tenantContext.tenantId) {
      throw new StorageError("tenant_scope_mismatch", "tenant_scope_mismatch");
    }
    const out = await options.tenantContextResolver.resolveDetailed(authResult.principal, verified.tenantInstallationId, verified.tenantContext.correlationId, verified.tenantContext.channel);
    if (!out.ok) throw new StorageError("invalid_tenant_context", out.reasonCode);
    const id = crypto.randomUUID();
    tenantEntries.set(id, { tenantContext: out.context, principal: clonePlainStorageValue(authResult.principal), installationRef: verified.tenantInstallationId });
    return tenantAuth.issueScope({ issuanceId: id, tenantId: out.context.tenantId, actorId: out.context.actorId });
  }

  async function provisionWorker(authResult: IdentityAuthenticationResult, role: "system_outbox_worker" | "system_queue_worker", action: string) {
    if (!workerAuth || !options.systemWorkers) throw new StorageError("unauthorized_access", "system_worker_authority_not_configured");
    let verified;
    try { verified = deriveVerifiedTenantContext(authResult); } catch { throw new StorageError("unauthorized_access", "untrusted_authentication_context"); }
    const out = await options.tenantContextResolver.resolveDetailed(authResult.principal, verified.tenantInstallationId, verified.tenantContext.correlationId, "system_worker");
    if (!out.ok) throw new StorageError("unauthorized_access", out.reasonCode);
    const dec = await options.systemWorkers.authorizationService.authorize({ tenantContext: out.context, action, resourceType: role, resourceId: verified.tenantContext.actorId, resourceTenantId: out.context.tenantId });
    if (!dec.allowed) throw new StorageError("unauthorized_access", dec.reasonCode ?? dec.reason ?? "permission_denied");
    const id = crypto.randomUUID();
    const entry = { workerId: out.context.actorId, role, correlationId: verified.tenantContext.correlationId, tenantContext: out.context, principal: clonePlainStorageValue(authResult.principal), installationRef: verified.tenantInstallationId };
    workerEntries.set(id, entry);
    const handle = workerAuth.issueHandle({ issuanceId: id, workerId: entry.workerId });
    workerByHandle.set(handle, entry);
    const ports = storage.asSystemWorker(handle);
    return role === "system_outbox_worker" ? (ports.outbox as SystemOutboxWorkerPort) : (ports.queue as SystemQueueWorkerPort);
  }

  return {
    services: {
      storage,
      background,
      issueTenantScope,
      async openTenantRepository<T extends TenantBoundRecord>(authResult: IdentityAuthenticationResult, collection: string) {
        const s = await issueTenantScope(authResult);
        return storage.forTenant<T>(collection, s);
      },
    },
    provisionOutboxWorker: (a: IdentityAuthenticationResult) => provisionWorker(a, "system_outbox_worker", "storage.outbox_worker.execute") as Promise<SystemOutboxWorkerPort>,
    provisionQueueWorker: (a: IdentityAuthenticationResult) => provisionWorker(a, "system_queue_worker", "storage.queue_worker.execute") as Promise<SystemQueueWorkerPort>,
    revokeAuthorities: () => { tenantAuth.deactivate(); workerAuth?.deactivate(); },
    shutdown: async () => { tenantAuth.deactivate(); workerAuth?.deactivate(); await background.shutdown({ abortRunning: true }); await storage.dispose(); },
  };
}

interface TestOrder extends TenantBoundRecord {
  readonly item: string;
}

function deferred<T = void>() {
  let resolve!: (value: T | PromiseLike<T>) => void;
  let reject!: (reason?: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

class LiveMutableMembershipResolver implements DetailedTenantContextResolverPort {
  private readonly installations = new Map<string, { tenantId: string; status: "active" | "suspended" }>();
  private readonly memberships = new Map<string, TenantMembershipStatus>();
  private readonly rolesByUser = new Map<string, string[]>();

  setInstallation(installationRef: string, tenantId: string, status: "active" | "suspended" = "active"): void {
    this.installations.set(installationRef, { tenantId, status });
  }

  setMembership(tenantId: string, userId: string, status: TenantMembershipStatus, roles: string[] = ["employee"]): void {
    this.memberships.set(`${tenantId}:${userId}`, status);
    this.rolesByUser.set(`${tenantId}:${userId}`, [...roles]);
  }

  revokeMembership(tenantId: string, userId: string): void {
    this.memberships.set(`${tenantId}:${userId}`, "removed");
  }

  async resolve(principal: Principal, installationRef: string, correlationId: string): Promise<TenantContext | undefined> {
    const out = await this.resolveDetailed(principal, installationRef, correlationId, "web");
    return out.ok ? out.context : undefined;
  }

  async resolveDetailed(
    principal: Principal,
    installationRef: string,
    correlationId: string,
    channel: string
  ): Promise<TenantResolutionOutcome> {
    if (!principal || principal.status !== "active") {
      return { ok: false, reasonCode: "principal_inactive" };
    }
    const inst = this.installations.get(installationRef);
    if (!inst || inst.status !== "active") {
      return { ok: false, reasonCode: "installation_mapping_missing" };
    }
    const key = `${inst.tenantId}:${principal.actorId}`;
    const status = this.memberships.get(key);
    if (!status) {
      return { ok: false, reasonCode: "membership_missing" };
    }
    if (status !== "active") {
      return { ok: false, reasonCode: "membership_inactive" };
    }
    return {
      ok: true,
      context: {
        tenantId: inst.tenantId,
        actorId: principal.actorId,
        roles: [...(this.rolesByUser.get(key) ?? ["employee"])],
        channel: channel.trim() || "web",
        correlationId,
      },
    };
  }
}

function createIdentityFixture() {
  const resolver = new LiveMutableMembershipResolver();
  resolver.setInstallation("inst-A", "tenant-A");
  resolver.setInstallation("inst-B", "tenant-B");
  resolver.setInstallation("inst-platform", "platform-ops");

  resolver.setMembership("tenant-A", "alice", "active", ["operator"]);
  resolver.setMembership("tenant-B", "bob", "active", ["operator"]);
  resolver.setMembership("platform-ops", "worker-outbox-1", "active", ["system_outbox_worker"]);
  resolver.setMembership("platform-ops", "worker-queue-1", "active", ["system_queue_worker"]);

  const principals = new Map<string, Principal>([
    [
      "token-alice",
      {
        actorId: "alice",
        subject: "sub-alice",
        provider: "oidc-test",
        status: "active",
        mfaStatus: "verified",
      },
    ],
    [
      "token-bob",
      {
        actorId: "bob",
        subject: "sub-bob",
        provider: "oidc-test",
        status: "active",
        mfaStatus: "verified",
      },
    ],
    [
      "token-worker-outbox",
      {
        actorId: "worker-outbox-1",
        subject: "sub-worker-outbox-1",
        provider: "oidc-test",
        status: "active",
        mfaStatus: "verified",
      },
    ],
    [
      "token-worker-queue",
      {
        actorId: "worker-queue-1",
        subject: "sub-worker-queue-1",
        provider: "oidc-test",
        status: "active",
        mfaStatus: "verified",
      },
    ],
  ]);

  const tokenToActor = new Map<string, string>([
    ["token-alice", "sub-alice"],
    ["token-bob", "sub-bob"],
    ["token-worker-outbox", "sub-worker-outbox-1"],
    ["token-worker-queue", "sub-worker-queue-1"],
  ]);

  const strictIdentityProvider = new ProviderNeutralIdentityProvider(
    "oidc-test",
    {
      async verify(input) {
        const subject = tokenToActor.get(input.tokenOrRef);
        return subject ? { verified: true, subject } : { verified: false, reasonCode: "invalid_credential" };
      },
    },
    async (_providerId, subject) => {
      for (const p of principals.values()) {
        if (p.subject === subject) return structuredClone(p);
      }
      return undefined;
    }
  );

  const externalIdentityResolver = new InMemoryExternalIdentityResolver([
    {
      id: "ext-alice",
      provider: "oidc-test",
      providerSubject: "sub-alice",
      actorId: "alice",
      tenantInstallationId: "inst-A",
      verifiedAt: "2026-12-01T00:00:00Z",
      status: "active",
    },
    {
      id: "ext-bob",
      provider: "oidc-test",
      providerSubject: "sub-bob",
      actorId: "bob",
      tenantInstallationId: "inst-B",
      verifiedAt: "2026-12-01T00:00:00Z",
      status: "active",
    },
    {
      id: "ext-worker-outbox",
      provider: "oidc-test",
      providerSubject: "sub-worker-outbox-1",
      actorId: "worker-outbox-1",
      tenantInstallationId: "inst-platform",
      verifiedAt: "2026-12-01T00:00:00Z",
      status: "active",
    },
    {
      id: "ext-worker-queue",
      provider: "oidc-test",
      providerSubject: "sub-worker-queue-1",
      actorId: "worker-queue-1",
      tenantInstallationId: "inst-platform",
      verifiedAt: "2026-12-01T00:00:00Z",
      status: "active",
    },
  ]);

  const channelInstallationBinding = new InMemoryChannelInstallationBinding({
    defaultInstallationByChannel: { web: "inst-A" },
    sessionInstallationBindings: {
      "token-alice": "inst-A",
      "token-bob": "inst-B",
      "token-worker-outbox": "inst-platform",
      "token-worker-queue": "inst-platform",
    },
  });

  const pipeline = new IdentityAuthenticationPipeline({
    identityProvider: strictIdentityProvider,
    externalIdentityResolver,
    tenantContextResolver: resolver,
    channelInstallationBinding,
    mfaStatusProvider: new InMemoryMfaStatusProvider(),
  });

  return { resolver, pipeline };
}

function createRbacFixture() {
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
      { id: "task.execute:sync.job", resource: "background_task", action: "execute", description: "Run sync job" },
    ],
    roles: [
      {
        id: "role_outbox_worker",
        scope: "tenant",
        tenantId: "platform-ops",
        name: "Outbox Worker",
        description: "Outbox only",
        isSystem: true,
        status: "active",
      },
      {
        id: "role_queue_worker",
        scope: "tenant",
        tenantId: "platform-ops",
        name: "Queue Worker",
        description: "Queue only",
        isSystem: true,
        status: "active",
      },
      {
        id: "role_operator_A",
        scope: "tenant",
        tenantId: "tenant-A",
        name: "Operator A",
        description: "Operator A",
        isSystem: false,
        status: "active",
      },
    ],
    rolePermissions: [
      { roleId: "role_outbox_worker", permissionId: "storage.outbox_worker.execute" },
      { roleId: "role_outbox_worker", permissionId: "storage.outbox_worker.claim" },
      { roleId: "role_outbox_worker", permissionId: "storage.outbox_worker.mark_dispatched" },
      { roleId: "role_outbox_worker", permissionId: "storage.outbox_worker.mark_failed" },
      { roleId: "role_queue_worker", permissionId: "storage.queue_worker.execute" },
      { roleId: "role_queue_worker", permissionId: "storage.queue_worker.claim" },
      { roleId: "role_queue_worker", permissionId: "storage.queue_worker.ack" },
      { roleId: "role_queue_worker", permissionId: "storage.queue_worker.nack" },
      { roleId: "role_operator_A", permissionId: "task.execute:sync.job" },
    ],
    assignments: [
      {
        id: "assign-outbox-1",
        tenantId: "platform-ops",
        userId: "worker-outbox-1",
        roleId: "role_outbox_worker",
        scopeType: "tenant",
        assignedBy: "bootstrap",
        assignedAt: "2026-12-01T00:00:00Z",
      },
      {
        id: "assign-queue-1",
        tenantId: "platform-ops",
        userId: "worker-queue-1",
        roleId: "role_queue_worker",
        scopeType: "tenant",
        assignedBy: "bootstrap",
        assignedAt: "2026-12-01T00:00:00Z",
      },
      {
        id: "assign-alice-A",
        tenantId: "tenant-A",
        userId: "alice",
        roleId: "role_operator_A",
        scopeType: "tenant",
        assignedBy: "bootstrap",
        assignedAt: "2026-12-01T00:00:00Z",
      },
    ],
  });

  return new RbacAuthorizationService({
    rbac,
    policyEvaluator: new ContextualPolicyEvaluator(),
    entitlementService: {
      async isEntitled() {
        return true;
      },
    },
  });
}

describe("M1-09 Corrective Cycle 4 — Trusted Application Composition Boundary (Package Surface D3-D23)", () => {
  it("keeps public API & generated declarations free of authority factories, internal resolvers, deactivation controls, and subpath bypasses (D3-D8)", async () => {
    // D3, D4, D5: Raw authority factories, introspection, and deactivation are never exported publicly
    const forbiddenPublicSymbols = [
      "createTrustedServerStorageComposition",
      "claimExclusiveApiStorageCompositionFactory",
      "createTenantScopeAuthority",
      "createTrustedStorageScope",
      "createSystemWorkerAuthority",
      "readTrustedStorageScope",
      "resolveAuthoritativeTenantScope",
      "resolveAuthoritativeSystemWorker",
      "revalidateSealedScope",
      "revalidateSealedScopeAsync",
      "registerAsyncMembershipRevalidator",
      "isSealedTenantAuthority",
      "isSealedSystemWorkerAuthority",
      "ManagedTenantScopeAuthority",
      "ManagedSystemWorkerAuthority",
    ] as const;

    const publicKeys = Object.keys(builtStoragePkg);
    for (const sym of forbiddenPublicSymbols) {
      expect(sym in builtStoragePkg).toBe(false);
      expect(publicKeys).not.toContain(sym);
      expect((builtStoragePkg as Readonly<Record<string, unknown>>)[sym]).toBeUndefined();
    }

    // D6: No subpath import exposes internal composition or authority helpers
    const subpathAttempts = [
      ["@niop/storage-ports", "authority-internals"].join("/"),
      ["@niop/storage-ports", "trusted-composition"].join("/"),
      ["@niop/storage-ports", "internal/api-composition"].join("/"),
      ["@niop/storage-ports", "dist/authority-internals.js"].join("/"),
      ["@niop/storage-ports", "dist/trusted-composition.js"].join("/"),
    ];
    for (const sub of subpathAttempts) {
      await expect(import(/* @vite-ignore */ sub)).rejects.toThrow();
    }

    // D7: Generated declaration files do not expose privileged composition internals
    // and internal module files do not exist in dist/
    const distDir = path.resolve(import.meta.dirname, "../dist");
    expect(fs.existsSync(path.join(distDir, "trusted-composition.js"))).toBe(false);
    expect(fs.existsSync(path.join(distDir, "trusted-composition.d.ts"))).toBe(false);
    expect(fs.existsSync(path.join(distDir, "authority-internals.js"))).toBe(false);
    expect(fs.existsSync(path.join(distDir, "authority-internals.d.ts"))).toBe(false);
    for (const dtsFile of ["index.d.ts", "storage-contracts.d.ts"]) {
      const content = fs.readFileSync(path.join(distDir, dtsFile), "utf8");
      for (const forbidden of [
        "createTenantScopeAuthority",
        "createTrustedStorageScope",
        "createSystemWorkerAuthority",
        "readTrustedStorageScope",
        "resolveAuthoritativeTenantScope",
        "resolveAuthoritativeSystemWorker",
        "SealedScopeSnapshot",
        "rawContextSnapshot",
        "authority-internals",
        "deactivate()",
      ]) {
        expect(content).not.toContain(forbidden);
      }
    }

    // D8: Arbitrary callback or structurally forged authority / scope is rejected fail-closed
    expect(() =>
      createTrustedServerStorageComposition({
        verify: () => ({ tenantId: "tenant-A", actorId: "alice", channel: "web", correlationId: "c1" }),
      } as unknown as Parameters<typeof createTrustedServerStorageComposition>[0])
    ).toThrow(StorageError);

    const forgedAuthority = {
      authorityName: "forged-authority",
      issueScope: () => ({ tenantId: "tenant-A", actorId: "alice", correlationId: "c1" }),
      deactivate: () => undefined,
    };
    expect(() =>
      new InMemoryStorageAdapter({ acceptedAuthority: forgedAuthority })
    ).toThrow(/accepted_tenant_authority_required/);
    expect(() =>
      new InMemoryBackgroundExecutor({ acceptedAuthority: forgedAuthority })
    ).toThrow(/accepted_tenant_authority_required/);

    const { resolver, pipeline } = createIdentityFixture();
    const rbacService = createRbacFixture();
    const comp = createTrustedServerStorageComposition({
      tenantContextResolver: resolver,
      backgroundAuthorizationService: rbacService,
    });

    // D5: Consumer-facing objects never expose authority, deactivate(), or worker minting
    expect((comp.services as unknown as Record<string, unknown>).deactivate).toBeUndefined();
    expect((comp.services as unknown as Record<string, unknown>).revokeAuthorities).toBeUndefined();
    expect((comp.services as unknown as Record<string, unknown>).provisionOutboxWorker).toBeUndefined();
    expect((comp.services as unknown as Record<string, unknown>).provisionQueueWorker).toBeUndefined();
    expect((comp.services.storage as unknown as Record<string, unknown>).deactivate).toBeUndefined();
    expect((comp.services.storage as unknown as Record<string, unknown>).acceptedAuthority).toBeUndefined();
    expect((comp.services.background as unknown as Record<string, unknown>).deactivate).toBeUndefined();
    expect((comp.services.background as unknown as Record<string, unknown>).acceptedAuthority).toBeUndefined();

    // Forged/unsealed IdentityAuthenticationResult fails closed
    const forgedAuthResult = {
      authenticated: true,
      principal: {
        actorId: "alice",
        subject: "sub-alice",
        provider: "oidc-test",
        status: "active",
        mfaStatus: "verified",
      },
      externalIdentity: {
        id: "ext-alice",
        provider: "oidc-test",
        providerSubject: "sub-alice",
        actorId: "alice",
        tenantInstallationId: "inst-A",
        verifiedAt: "2026-12-01T00:00:00Z",
        status: "active",
      },
      tenantContext: {
        tenantId: "tenant-A",
        actorId: "alice",
        roles: ["operator"],
        channel: "web",
        correlationId: "corr-forged",
      },
      mfaStatus: "verified",
    };
    await expect(
      comp.services.issueTenantScope(forgedAuthResult as unknown as Parameters<typeof comp.services.issueTenantScope>[0])
    ).rejects.toThrow(/untrusted_authentication_context/);

    // Even plain structurally identical scope object is rejected by storage & background executor
    const realAuthAlice = await pipeline.authenticate({
      credential: { mode: "bearer_token", tokenOrRef: "token-alice" },
      channel: "web",
      correlationId: "corr-alice-1",
    });
    const realScope = await comp.services.issueTenantScope(realAuthAlice);
    const plainClonedScope = { ...realScope };
    expect(() => comp.services.storage.forTenant<TestOrder>("orders", plainClonedScope)).toThrow(
      /trusted_tenant_scope_required/
    );
    await expect(
      comp.services.background.submit(plainClonedScope, { taskType: "sync.job", payload: {} })
    ).rejects.toThrow(/trusted_tenant_scope_required/);
    await comp.shutdown();
  });

  it("enforces tenant membership verification, cross-tenant rejection, revocation, deactivation, and authority substitution (D9-D14, D18)", async () => {
    const { resolver, pipeline } = createIdentityFixture();
    const rbacService = createRbacFixture();
    const comp1 = createTrustedServerStorageComposition({
      tenantContextResolver: resolver,
      backgroundAuthorizationService: rbacService,
    });
    const comp2 = createTrustedServerStorageComposition({
      tenantContextResolver: resolver,
      backgroundAuthorizationService: rbacService,
    });

    const authAlice = await pipeline.authenticate({
      credential: { mode: "bearer_token", tokenOrRef: "token-alice" },
      channel: "web",
      correlationId: "corr-alice-d9",
    });
    const authBob = await pipeline.authenticate({
      credential: { mode: "bearer_token", tokenOrRef: "token-bob" },
      channel: "web",
      correlationId: "corr-bob-d9",
    });

    // D9: Verified tenant A membership obtains a valid scope
    const scopeA = await comp1.services.issueTenantScope(authAlice);
    expect(scopeA.tenantId).toBe("tenant-A");
    expect((scopeA as unknown as Record<string, unknown>).deactivate).toBeUndefined();

    // D10: Alice cannot request tenant-B arbitrarily or switch installation without authorization
    await expect(
      comp1.services.issueTenantScope(authAlice, { expectedTenantId: "tenant-B" })
    ).rejects.toThrow(/tenant_scope_mismatch/);
    const crossInstAttempt = await pipeline.authenticate({
      credential: { mode: "bearer_token", tokenOrRef: "token-alice" },
      requestedInstallationRef: "inst-B",
      channel: "web",
      correlationId: "corr-cross-inst",
    });
    expect(crossInstAttempt.authenticated).toBe(false);

    // D14: Cross-tenant repository and object isolation
    const repoA = comp1.services.storage.forTenant<TestOrder>("orders", scopeA);
    await repoA.create({ id: "ord-a1", tenantId: "tenant-A", version: 1, item: "laptop" });
    await comp1.services.storage.objects.put(scopeA, "secret-a.txt", {
      contentType: "text/plain",
      contentSha256: computeCanonicalStorageDigest("alpha-secret"),
      body: new Uint8Array([1, 2, 3]),
    });

    const scopeB = await comp1.services.issueTenantScope(authBob);
    const repoB = comp1.services.storage.forTenant<TestOrder>("orders", scopeB);
    expect(await repoB.get("ord-a1")).toBeUndefined();
    await expect(repoB.create({ id: "ord-hack", tenantId: "tenant-A", version: 1, item: "hack" })).rejects.toThrow(
      /tenant_scope_mismatch/
    );
    expect(await comp1.services.storage.objects.get(scopeB, "secret-a.txt")).toBeUndefined();

    // D13 & D18: Scope minted by another composition authority fails closed (no authority substitution)
    const scopeAFromComp2 = await comp2.services.issueTenantScope(authAlice);
    expect(() => comp1.services.storage.forTenant("orders", scopeAFromComp2)).toThrow(
      /untrusted_scope_authority/
    );
    await expect(
      comp1.services.background.submit(scopeAFromComp2, { taskType: "sync.job", payload: {} })
    ).rejects.toThrow(/untrusted_scope_authority/);

    // D11: Revoked membership prevents issuing new scopes even with an earlier auth result
    resolver.revokeMembership("tenant-A", "alice");
    await expect(comp1.services.issueTenantScope(authAlice)).rejects.toThrow(/membership_inactive/);

    // D12: Deactivating the composition authority immediately invalidates previously issued scopes
    comp1.revokeAuthorities();
    await expect(repoB.get("anything")).rejects.toThrow(/tenant_authority_deactivated/);
    await expect(comp1.services.storage.objects.head(scopeB, "k")).rejects.toThrow(
      /tenant_authority_deactivated/
    );

    await comp1.shutdown();
    await comp2.shutdown();
  });

  it("propagates trusted scope to background execution and blocks handler execution on async membership revocation or authority deactivation (D15, D16, D17)", async () => {
    // D15 + D16: Live membership revocation during async authorization prevents handler execution
    {
      const { resolver, pipeline } = createIdentityFixture();
      const rbacService = createRbacFixture();
      const gate = deferred<void>();
      let handlerCalls = 0;
      const observedTenants: string[] = [];

      const comp = createTrustedServerStorageComposition({
        tenantContextResolver: resolver,
        authorizeBackgroundExecution: async () => {
          await gate.promise;
          return { allowed: true, reasonCode: "ok" };
        },
      });
      void rbacService;

      comp.services.background.registerHandler("sync.job", async (ctx) => {
        handlerCalls += 1;
        observedTenants.push(ctx.tenantContext.tenantId);
        return { ok: true };
      });

      const authAlice = await pipeline.authenticate({
        credential: { mode: "bearer_token", tokenOrRef: "token-alice" },
        channel: "web",
        correlationId: "corr-bg-ok",
      });
      const scopeA = await comp.services.issueTenantScope(authAlice);

      // First run succeeds and propagates tenant context (D15)
      gate.resolve();
      const rec1 = await comp.services.background.submit(scopeA, { taskType: "sync.job", payload: { n: 1 } });
      await comp.services.background.waitForTask(scopeA, rec1.taskId);
      expect(handlerCalls).toBe(1);
      expect(observedTenants).toEqual(["tenant-A"]);

      // Now revoke membership while a second task is awaiting authorization (D16)
      const gate2 = deferred<void>();
      let secondCalls = 0;
      const compRevoke = createTrustedServerStorageComposition({
        tenantContextResolver: resolver,
        authorizeBackgroundExecution: async () => {
          await gate2.promise;
          return { allowed: true, reasonCode: "ok" };
        },
      });
      compRevoke.services.background.registerHandler("sync.job", async () => {
        secondCalls += 1;
        return { ok: true };
      });
      const scopeForRevoke = await compRevoke.services.issueTenantScope(authAlice);
      const rec2 = await compRevoke.services.background.submit(scopeForRevoke, {
        taskType: "sync.job",
        payload: { n: 2 },
      });

      resolver.revokeMembership("tenant-A", "alice");
      gate2.resolve();
      const settled2 = await compRevoke.services.background.waitForTask(scopeForRevoke, rec2.taskId);
      expect(secondCalls).toBe(0);
      expect(settled2?.status).toBe("failed");
      expect(settled2?.failureCode).toBe("membership_inactive");

      await comp.shutdown();
      await compRevoke.shutdown();
    }

    // D17: Authority deactivation during asynchronous authorization prevents handler invocation
    {
      const { resolver, pipeline } = createIdentityFixture();
      const authGate = deferred<void>();
      let handlerCalls = 0;

      const comp = createTrustedServerStorageComposition({
        tenantContextResolver: resolver,
        authorizeBackgroundExecution: async () => {
          await authGate.promise;
          return { allowed: true, reasonCode: "ok" };
        },
      });
      comp.services.background.registerHandler("sync.job", async () => {
        handlerCalls += 1;
        return { ok: true };
      });

      const authAlice = await pipeline.authenticate({
        credential: { mode: "bearer_token", tokenOrRef: "token-alice" },
        channel: "web",
        correlationId: "corr-bg-deact",
      });
      const scopeA = await comp.services.issueTenantScope(authAlice);
      const submitted = await comp.services.background.submit(scopeA, {
        taskType: "sync.job",
        payload: { n: 3 },
      });

      comp.revokeAuthorities();
      authGate.resolve();
      const failedRecord = await comp.services.background.waitForTask(scopeA, submitted.taskId).catch(() => undefined);
      // After deactivation waitForTask rejects with tenant_authority_deactivated; verify 0 invocations after microtask turn
      await new Promise((r) => setTimeout(r, 20));
      void failedRecord;
      expect(handlerCalls).toBe(0);
      await comp.shutdown();
    }
  });

  it("enforces system-worker provisioning separation, fail-closed missing/wrong worker authority, and worker audit records (D4, D19-D23)", async () => {
    const { resolver, pipeline } = createIdentityFixture();
    const rbacAuth = createRbacFixture();
    const audits: AuditEvent[] = [];
    const auditSink: AuditSinkPort = {
      async record(event) {
        audits.push(event);
      },
    };

    // D21: Without systemWorkers configured, provisioning fails closed
    const compNoWorkers = createTrustedServerStorageComposition({
      tenantContextResolver: resolver,
      backgroundAuthorizationService: rbacAuth,
    });
    const outboxWorkerAuth = await pipeline.authenticate({
      credential: { mode: "bearer_token", tokenOrRef: "token-worker-outbox" },
      channel: "web",
      correlationId: "corr-wo-1",
    });
    const queueWorkerAuth = await pipeline.authenticate({
      credential: { mode: "bearer_token", tokenOrRef: "token-worker-queue" },
      channel: "web",
      correlationId: "corr-wq-1",
    });
    const aliceAuth = await pipeline.authenticate({
      credential: { mode: "bearer_token", tokenOrRef: "token-alice" },
      channel: "web",
      correlationId: "corr-alice-w",
    });

    await expect(compNoWorkers.provisionOutboxWorker(outboxWorkerAuth)).rejects.toThrow(
      /system_worker_authority_not_configured/
    );
    await expect(compNoWorkers.provisionQueueWorker(queueWorkerAuth)).rejects.toThrow(
      /system_worker_authority_not_configured/
    );
    expect(() =>
      compNoWorkers.services.storage.asSystemWorker({
        workerId: "forged-worker",
        correlationId: "c-forged",
      })
    ).toThrow(/system_worker_authority_not_configured/);
    await compNoWorkers.shutdown();

    // Now configure systemWorkers with M1-03 RBAC authorizationService
    const comp = createTrustedServerStorageComposition({
      tenantContextResolver: resolver,
      backgroundAuthorizationService: rbacAuth,
      auditSink,
      systemWorkers: { authorizationService: rbacAuth },
    });

    // D4 & D22: Normal user (alice) or wrong-role worker fails RBAC & role checks cleanly
    await expect(comp.provisionOutboxWorker(aliceAuth)).rejects.toThrow(StorageError);
    await expect(comp.provisionOutboxWorker(queueWorkerAuth)).rejects.toThrow(StorageError);
    await expect(comp.provisionQueueWorker(outboxWorkerAuth)).rejects.toThrow(StorageError);
    expect(() =>
      comp.services.storage.asSystemWorker({ workerId: "fake", correlationId: "fake" })
    ).toThrow(/trusted_system_worker_required/);

    // Provision valid single-role workers
    const outboxWorker = await comp.provisionOutboxWorker(outboxWorkerAuth);
    const queueWorker = await comp.provisionQueueWorker(queueWorkerAuth);

    // D19 & D20: Outbox worker port exposes zero queue operations and cannot pass as queue worker; vice versa
    expect((outboxWorker as unknown as Record<string, unknown>).ack).toBeUndefined();
    expect((outboxWorker as unknown as Record<string, unknown>).nack).toBeUndefined();
    expect((queueWorker as unknown as Record<string, unknown>).markDispatched).toBeUndefined();
    expect((queueWorker as unknown as Record<string, unknown>).markFailed).toBeUndefined();
    expect(() =>
      comp.services.storage.asSystemWorker(outboxWorker as unknown as { workerId: string; correlationId: string })
    ).toThrow(/trusted_system_worker_required/);
    expect(() =>
      comp.services.storage.asSystemWorker(queueWorker as unknown as { workerId: string; correlationId: string })
    ).toThrow(/trusted_system_worker_required/);

    // Enqueue / append under tenant-A scope and process via respective workers (D23)
    const scopeA = await comp.services.issueTenantScope(aliceAuth);
    const appended = await comp.services.storage.outbox.append(scopeA, {
      eventType: "order.created",
      aggregateType: "order",
      aggregateId: "ord-99",
      correlationId: "corr-ord-99",
      payloadJson: '{"id":"ord-99"}',
    });
    const queued = await comp.services.storage.queue.enqueue(scopeA, {
      topic: "notifications",
      payload: { hello: "world" },
      correlationId: "corr-q-99",
    });

    const claimedOutbox = await outboxWorker.claimPending(5);
    expect(claimedOutbox).toHaveLength(1);
    await outboxWorker.markDispatched(appended.id, { claimToken: claimedOutbox[0].claimToken });

    const claimedQueue = await queueWorker.claimPending("notifications", 5);
    expect(claimedQueue).toHaveLength(1);
    await queueWorker.ack(queued.messageId, { claimToken: claimedQueue[0].claimToken });

    const outboxAudit = audits.find((e) => e.action === "outbox.mark_dispatched.worker");
    expect(outboxAudit).toMatchObject({
      tenantId: "tenant-A",
      actorId: "worker-outbox-1",
      resourceId: appended.id,
      outcome: "succeeded",
    });

    const queueAudit = audits.find((e) => e.action === "queue.ack.worker");
    expect(queueAudit).toMatchObject({
      tenantId: "tenant-A",
      actorId: "worker-queue-1",
      resourceId: queued.messageId,
      outcome: "succeeded",
    });

    await comp.shutdown();
  });
});
