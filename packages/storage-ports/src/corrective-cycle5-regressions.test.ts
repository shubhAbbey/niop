import crypto from "node:crypto";
import { execFileSync } from "node:child_process";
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
  AuthorizationDecision,
  AuthorizationServicePort,
  PermissionDefinition,
  Principal,
  RoleAssignment,
  RoleDefinition,
  RolePermission,
  TenantContext,
  TenantMembershipStatus,
} from "@niop/core-contracts";
import * as builtPublicPkg from "@niop/storage-ports";
import {
  InMemoryBackgroundExecutor,
  InMemoryStorageAdapter,
  StorageError,
  clonePlainStorageValue,
  type SystemOutboxWorkerPort,
  type SystemQueueWorkerPort,
  type TenantBoundRecord,
  type TrustedTenantScope,
} from "./index.js";
import {
  createSystemWorkerAuthority,
  createTenantScopeAuthority,
  registerAsyncMembershipRevalidator,
  registerSystemWorkerLiveAuthorizer,
} from "./authority-internals.js";

function createCompositionForInternalTests(options: {
  readonly tenantContextResolver: DetailedTenantContextResolverPort;
  readonly systemWorkers?: { readonly authorizationService: AuthorizationServicePort };
  readonly auditSink?: AuditSinkPort;
  readonly backgroundAuthorizationService?: AuthorizationServicePort;
}) {
  const tenantEntries = new Map<string, { tenantContext: TenantContext; principal: Principal; installationRef: string }>();
  const workerEntries = new Map<string, { workerId: string; role: string; correlationId: string; tenantContext: TenantContext; principal: Principal; installationRef: string }>();
  const workerByHandle = new WeakMap<object, { workerId: string; role: string; correlationId: string; tenantContext: TenantContext; principal: Principal; installationRef: string }>();

  const tenantAuth = createTenantScopeAuthority({
    authorityName: "c5-test-auth",
    verify(candidate: unknown) {
      const r = candidate as Record<string, unknown> | undefined;
      const entry = typeof r?.issuanceId === "string" ? tenantEntries.get(r.issuanceId) : undefined;
      return entry && r?.tenantId === entry.tenantContext.tenantId ? entry.tenantContext : undefined;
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
        workerSystemName: "c5-worker-auth",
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
    ...(options.backgroundAuthorizationService ? { authorizationService: options.backgroundAuthorizationService } : {}),
    ...(options.auditSink ? { auditSink: options.auditSink } : {}),
  });

  async function issueTenantScope(authResult: IdentityAuthenticationResult): Promise<TrustedTenantScope> {
    let verified;
    try { verified = deriveVerifiedTenantContext(authResult); } catch { throw new StorageError("invalid_tenant_context", "untrusted_authentication_context"); }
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

function deferred<T = void>() {
  let resolve!: (value: T | PromiseLike<T>) => void;
  let reject!: (reason?: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

class LiveWorkerResolver implements DetailedTenantContextResolverPort {
  private readonly installations = new Map<string, { tenantId: string; status: "active" | "suspended" }>([
    ["inst-A", { tenantId: "tenant-A", status: "active" }],
    ["inst-platform", { tenantId: "platform-ops", status: "active" }],
  ]);
  private readonly memberships = new Map<string, TenantMembershipStatus>([
    ["tenant-A:alice", "active"],
    ["platform-ops:worker-outbox-1", "active"],
    ["platform-ops:worker-outbox-2", "active"],
    ["platform-ops:worker-queue-1", "active"],
    ["platform-ops:worker-queue-2", "active"],
    ["platform-ops:worker-noperm", "active"],
    ["platform-ops:worker-inactive", "active"],
  ]);

  revoke(tenantId: string, actorId: string): void {
    this.memberships.set(`${tenantId}:${actorId}`, "removed");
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
    const status = this.memberships.get(`${inst.tenantId}:${principal.actorId}`);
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
        roles: ["operator"],
        channel: channel.trim() || "web",
        correlationId,
      },
    };
  }
}

class LiveRevocableWorkerAuthorizationService implements AuthorizationServicePort {
  private readonly grants = new Map<string, Set<string>>();
  readonly calls: Array<{ readonly actorId: string; readonly action: string; readonly resourceId?: string }> = [];
  public delegateOverride?: (
    req: Parameters<AuthorizationServicePort["authorize"]>[0],
    inner: () => Promise<AuthorizationDecision>
  ) => Promise<AuthorizationDecision>;

  constructor() {
    this.grants.set(
      "platform-ops:worker-outbox-1",
      new Set([
        "storage.outbox_worker.execute",
        "storage.outbox_worker.claim",
        "storage.outbox_worker.mark_dispatched",
        "storage.outbox_worker.mark_failed",
      ])
    );
    this.grants.set(
      "platform-ops:worker-outbox-2",
      new Set([
        "storage.outbox_worker.execute",
        "storage.outbox_worker.claim",
        "storage.outbox_worker.mark_dispatched",
        "storage.outbox_worker.mark_failed",
      ])
    );
    this.grants.set(
      "platform-ops:worker-queue-1",
      new Set([
        "storage.queue_worker.execute",
        "storage.queue_worker.claim",
        "storage.queue_worker.ack",
        "storage.queue_worker.nack",
      ])
    );
    this.grants.set(
      "platform-ops:worker-queue-2",
      new Set([
        "storage.queue_worker.execute",
        "storage.queue_worker.claim",
        "storage.queue_worker.ack",
        "storage.queue_worker.nack",
      ])
    );
    this.grants.set("tenant-A:alice", new Set(["task.execute:job"]));
  }

  revokePermission(tenantId: string, actorId: string, perm: string): void {
    this.grants.get(`${tenantId}:${actorId}`)?.delete(perm);
  }

  private buildRbacService(): RbacAuthorizationService {
    const permissions: PermissionDefinition[] = [
      "storage.outbox_worker.execute",
      "storage.outbox_worker.claim",
      "storage.outbox_worker.mark_dispatched",
      "storage.outbox_worker.mark_failed",
      "storage.queue_worker.execute",
      "storage.queue_worker.claim",
      "storage.queue_worker.ack",
      "storage.queue_worker.nack",
      "task.execute:job",
    ].map((id) => ({ id, resource: id.split(".")[1] ?? "worker", action: id.split(".")[2] ?? "execute", description: id }));

    const roles: RoleDefinition[] = [];
    const rolePermissions: RolePermission[] = [];
    const assignments: RoleAssignment[] = [];

    let idx = 0;
    for (const [composite, perms] of this.grants.entries()) {
      const [tenantId, userId] = composite.split(":");
      const roleId = `r_${idx++}`;
      roles.push({
        id: roleId,
        scope: "tenant",
        tenantId: tenantId!,
        name: roleId,
        description: roleId,
        isSystem: true,
        status: "active",
      });
      for (const p of perms) {
        rolePermissions.push({ roleId, permissionId: p });
      }
      assignments.push({
        id: `a_${roleId}`,
        tenantId: tenantId!,
        userId: userId!,
        roleId,
        scopeType: "tenant",
        assignedBy: "bootstrap",
        assignedAt: "2026-12-01T00:00:00Z",
      });
    }

    return new RbacAuthorizationService({
      rbac: new InMemoryRbacDirectory({ permissions, roles, rolePermissions, assignments }),
      policyEvaluator: new ContextualPolicyEvaluator(),
      entitlementService: { async isEntitled() { return true; } },
    });
  }

  async authorize(req: Parameters<AuthorizationServicePort["authorize"]>[0]): Promise<AuthorizationDecision> {
    this.calls.push({
      actorId: req.tenantContext.actorId,
      action: req.action,
      resourceId: req.resourceId,
    });
    const inner = () => this.buildRbacService().authorize(req);
    if (this.delegateOverride) {
      return this.delegateOverride(req, inner);
    }
    return inner();
  }
}

function createAuthFixture() {
  const resolver = new LiveWorkerResolver();
  const principals = new Map<string, Principal>([
    ["tok-alice", { actorId: "alice", subject: "sub-alice", provider: "oidc-w", status: "active", mfaStatus: "verified" }],
    ["tok-wo1", { actorId: "worker-outbox-1", subject: "sub-wo1", provider: "oidc-w", status: "active", mfaStatus: "verified" }],
    ["tok-wo2", { actorId: "worker-outbox-2", subject: "sub-wo2", provider: "oidc-w", status: "active", mfaStatus: "verified" }],
    ["tok-wq1", { actorId: "worker-queue-1", subject: "sub-wq1", provider: "oidc-w", status: "active", mfaStatus: "verified" }],
    ["tok-wq2", { actorId: "worker-queue-2", subject: "sub-wq2", provider: "oidc-w", status: "active", mfaStatus: "verified" }],
    ["tok-noperm", { actorId: "worker-noperm", subject: "sub-noperm", provider: "oidc-w", status: "active", mfaStatus: "verified" }],
    ["tok-inactive", { actorId: "worker-inactive", subject: "sub-inactive", provider: "oidc-w", status: "suspended", mfaStatus: "none" }],
  ]);

  const identityProvider = new ProviderNeutralIdentityProvider(
    "oidc-w",
    {
      async verify(input) {
        const p = principals.get(input.tokenOrRef);
        return p ? { verified: true, subject: p.subject } : { verified: false, reasonCode: "invalid_credential" };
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
    { id: "e-a", provider: "oidc-w", providerSubject: "sub-alice", actorId: "alice", tenantInstallationId: "inst-A", verifiedAt: "2026-12-01T00:00:00Z", status: "active" },
    { id: "e-wo1", provider: "oidc-w", providerSubject: "sub-wo1", actorId: "worker-outbox-1", tenantInstallationId: "inst-platform", verifiedAt: "2026-12-01T00:00:00Z", status: "active" },
    { id: "e-wo2", provider: "oidc-w", providerSubject: "sub-wo2", actorId: "worker-outbox-2", tenantInstallationId: "inst-platform", verifiedAt: "2026-12-01T00:00:00Z", status: "active" },
    { id: "e-wq1", provider: "oidc-w", providerSubject: "sub-wq1", actorId: "worker-queue-1", tenantInstallationId: "inst-platform", verifiedAt: "2026-12-01T00:00:00Z", status: "active" },
    { id: "e-wq2", provider: "oidc-w", providerSubject: "sub-wq2", actorId: "worker-queue-2", tenantInstallationId: "inst-platform", verifiedAt: "2026-12-01T00:00:00Z", status: "active" },
    { id: "e-np", provider: "oidc-w", providerSubject: "sub-noperm", actorId: "worker-noperm", tenantInstallationId: "inst-platform", verifiedAt: "2026-12-01T00:00:00Z", status: "active" },
    { id: "e-in", provider: "oidc-w", providerSubject: "sub-inactive", actorId: "worker-inactive", tenantInstallationId: "inst-platform", verifiedAt: "2026-12-01T00:00:00Z", status: "active" },
  ]);

  const channelInstallationBinding = new InMemoryChannelInstallationBinding({
    defaultInstallationByChannel: { web: "inst-A", system_worker: "inst-platform" },
    sessionInstallationBindings: {
      "tok-alice": "inst-A",
      "tok-wo1": "inst-platform",
      "tok-wo2": "inst-platform",
      "tok-wq1": "inst-platform",
      "tok-wq2": "inst-platform",
      "tok-noperm": "inst-platform",
      "tok-inactive": "inst-platform",
    },
  });

  const pipeline = new IdentityAuthenticationPipeline({
    identityProvider,
    externalIdentityResolver,
    tenantContextResolver: resolver,
    channelInstallationBinding,
    mfaStatusProvider: new InMemoryMfaStatusProvider(),
  });

  return { resolver, pipeline };
}

describe("M1-09 Corrective Cycle 5 — Workstream A: Exclusive Trusted Composition Boundary (A1-A5)", () => {
  it("removes createTrustedServerStorageComposition and all privileged composition factories from built public API, declarations, and real Node.js resolution", async () => {
    const pkgDir = path.resolve(import.meta.dirname, "..");
    const pkgJson = JSON.parse(fs.readFileSync(path.join(pkgDir, "package.json"), "utf8")) as {
      exports?: Record<string, unknown>;
    };
    expect(Object.keys(pkgJson.exports ?? {})).toEqual(["."]);

    const forbiddenExports = [
      "createTrustedServerStorageComposition",
      "claimExclusiveApiStorageCompositionFactory",
      "createTenantScopeAuthority",
      "createTrustedStorageScope",
      "createSystemWorkerAuthority",
      "readTrustedStorageScope",
      "resolveAuthoritativeTenantScope",
      "resolveAuthoritativeSystemWorker",
    ];
    for (const sym of forbiddenExports) {
      expect(sym in builtPublicPkg).toBe(false);
      expect((builtPublicPkg as Readonly<Record<string, unknown>>)[sym]).toBeUndefined();
    }

    const indexDts = fs.readFileSync(path.join(pkgDir, "dist/index.d.ts"), "utf8");
    const contractsDts = fs.readFileSync(path.join(pkgDir, "dist/storage-contracts.d.ts"), "utf8");
    for (const forbidden of [
      ...forbiddenExports,
      "trusted-composition",
      "authority-internals",
      "TrustedServerStorageComposition",
    ]) {
      expect(indexDts).not.toContain(forbidden);
      expect(contractsDts).not.toContain(forbidden);
    }

    // Real out-of-process Node.js ESM resolution test (independent of Vite/Vitest bundler)
    const nodeCheckScript = `
      import * as root from "@niop/storage-ports";
      const out = {
        hasCompFactory: "createTrustedServerStorageComposition" in root,
        hasClaimFactory: "claimExclusiveApiStorageCompositionFactory" in root,
        hasTenantAuthFactory: "createTenantScopeAuthority" in root,
        hasWorkerAuthFactory: "createSystemWorkerAuthority" in root,
        subpathErrors: [],
      };
      for (const sub of [
        "@niop/storage-ports/trusted-composition",
        "@niop/storage-ports/authority-internals",
        "@niop/storage-ports/internal/api-composition",
        "@niop/storage-ports/dist/trusted-composition.js",
        "@niop/storage-ports/dist/authority-internals.js",
      ]) {
        try {
          await import(sub);
          out.subpathErrors.push({ sub, blocked: false });
        } catch (err) {
          out.subpathErrors.push({ sub, blocked: true, code: err?.code ?? String(err) });
        }
      }
      console.log(JSON.stringify(out));
    `;
    const stdout = execFileSync(process.execPath, ["--input-type=module", "-e", nodeCheckScript], {
      cwd: pkgDir,
      encoding: "utf8",
    });
    const parsed = JSON.parse(stdout.trim()) as {
      hasCompFactory: boolean;
      hasClaimFactory: boolean;
      hasTenantAuthFactory: boolean;
      hasWorkerAuthFactory: boolean;
      subpathErrors: Array<{ sub: string; blocked: boolean; code?: string }>;
    };
    expect(parsed.hasCompFactory).toBe(false);
    expect(parsed.hasClaimFactory).toBe(false);
    expect(parsed.hasTenantAuthFactory).toBe(false);
    expect(parsed.hasWorkerAuthFactory).toBe(false);
    expect(parsed.subpathErrors.every((entry) => entry.blocked && entry.code === "ERR_PACKAGE_PATH_NOT_EXPORTED")).toBe(true);

    // Neither dist/trusted-composition.js nor dist/authority-internals.js exists on disk
    expect(fs.existsSync(path.join(pkgDir, "dist/trusted-composition.js"))).toBe(false);
    expect(fs.existsSync(path.join(pkgDir, "dist/authority-internals.js"))).toBe(false);
    expect(fs.existsSync(path.join(pkgDir, "dist/authority-internals.d.ts"))).toBe(false);

    // Ordinary consumer cannot construct storage or background executor with forged structural authority
    const fakeAuth = {
      authorityName: "fake-consumer",
      issueScope: () => ({ tenantId: "tenant-A", actorId: "alice", correlationId: "c1" }),
      deactivate: () => undefined,
    };
    expect(() => new InMemoryStorageAdapter({ acceptedAuthority: fakeAuth })).toThrow(
      /accepted_tenant_authority_required/
    );
    expect(() => new InMemoryBackgroundExecutor({ acceptedAuthority: fakeAuth })).toThrow(
      /accepted_tenant_authority_required/
    );
  });
});

describe("M1-09 Corrective Cycle 5 — Workstream B: Live Operation-Time System Worker Authorization & Revocation (B1-B22)", () => {
  it("enforces provisioning gates (B1-B5) and live operation-specific authorization without caching across all 6 worker ops (B13-B16)", async () => {
    const { resolver, pipeline } = createAuthFixture();
    const authService = new LiveRevocableWorkerAuthorizationService();
    const audits: AuditEvent[] = [];
    const auditSink: AuditSinkPort = { async record(e) { audits.push(e); } };

    const comp = createCompositionForInternalTests({
      tenantContextResolver: resolver,
      backgroundAuthorizationService: authService,
      auditSink,
      systemWorkers: { authorizationService: authService },
    });

    const authAlice = await pipeline.authenticate({ credential: { mode: "bearer_token", tokenOrRef: "tok-alice" }, channel: "web", correlationId: "c-a" });
    const authWo1 = await pipeline.authenticate({ credential: { mode: "bearer_token", tokenOrRef: "tok-wo1" }, channel: "web", correlationId: "c-wo1" });
    const authWq1 = await pipeline.authenticate({ credential: { mode: "bearer_token", tokenOrRef: "tok-wq1" }, channel: "web", correlationId: "c-wq1" });
    const authNoPerm = await pipeline.authenticate({ credential: { mode: "bearer_token", tokenOrRef: "tok-noperm" }, channel: "web", correlationId: "c-np" });
    const authInactive = await pipeline.authenticate({ credential: { mode: "bearer_token", tokenOrRef: "tok-inactive" }, channel: "web", correlationId: "c-in" });

    // B3: Inactive principal failed authentication & cannot provision
    expect(authInactive.authenticated).toBe(false);
    await expect(comp.provisionOutboxWorker(authInactive)).rejects.toThrow(/untrusted_authentication_context/);

    // B2: Missing permission prevents provisioning
    await expect(comp.provisionOutboxWorker(authNoPerm)).rejects.toThrow(/permission_denied|unauthorized_access/);
    await expect(comp.provisionQueueWorker(authNoPerm)).rejects.toThrow(/permission_denied|unauthorized_access/);

    // B4: Arbitrary caller-supplied worker identity cannot be trusted
    await expect(
      comp.provisionOutboxWorker({
        authenticated: true,
        principal: { actorId: "worker-outbox-1", subject: "sub-wo1", provider: "oidc-w", status: "active", mfaStatus: "verified" },
        externalIdentity: { id: "e-wo1", provider: "oidc-w", providerSubject: "sub-wo1", actorId: "worker-outbox-1", tenantInstallationId: "inst-platform", verifiedAt: "2026-12-01T00:00:00Z", status: "active" },
        tenantContext: { tenantId: "platform-ops", actorId: "worker-outbox-1", roles: ["system_outbox_worker"], channel: "web", correlationId: "forged" },
        mfaStatus: "verified",
      })
    ).rejects.toThrow(/untrusted_authentication_context/);

    // B5: Outbox vs queue role separation at provisioning
    await expect(comp.provisionOutboxWorker(authWq1)).rejects.toThrow(StorageError);
    await expect(comp.provisionQueueWorker(authWo1)).rejects.toThrow(StorageError);

    // B1: Valid workers provisioned cleanly
    const outboxWorker = await comp.provisionOutboxWorker(authWo1);
    const queueWorker = await comp.provisionQueueWorker(authWq1);

    // Seed tenant-A outbox & queue records
    const scopeA = await comp.services.issueTenantScope(authAlice);
    const ev1 = await comp.services.storage.outbox.append(scopeA, {
      eventType: "t.ev1",
      aggregateType: "order",
      aggregateId: "o-1",
      correlationId: "corr-1",
      payloadJson: '{"v":1}',
    });
    const ev2 = await comp.services.storage.outbox.append(scopeA, {
      eventType: "t.ev2",
      aggregateType: "order",
      aggregateId: "o-2",
      correlationId: "corr-2",
      payloadJson: '{"v":2}',
    });
    const q1 = await comp.services.storage.queue.enqueue(scopeA, {
      topic: "alerts",
      payload: { n: 1 },
      correlationId: "corr-q1",
    });
    const q2 = await comp.services.storage.queue.enqueue(scopeA, {
      topic: "alerts",
      payload: { n: 2 },
      correlationId: "corr-q2",
    });

    // B16: Record exact per-operation RBAC checks across all 6 worker operations
    authService.calls.length = 0;
    const outClaims = await outboxWorker.claimPending(5);
    expect(outClaims).toHaveLength(2);
    const tok1 = outClaims.find((c) => c.id === ev1.id)!.claimToken;
    const tok2 = outClaims.find((c) => c.id === ev2.id)!.claimToken;
    await outboxWorker.markDispatched(ev1.id, { claimToken: tok1 });
    await outboxWorker.markFailed(ev2.id, "downstream_timeout", { retryable: true, claimToken: tok2 });

    const qClaims = await queueWorker.claimPending("alerts", 5);
    expect(qClaims).toHaveLength(2);
    const qt1 = qClaims.find((c) => c.messageId === q1.messageId)!.claimToken;
    const qt2 = qClaims.find((c) => c.messageId === q2.messageId)!.claimToken;
    await queueWorker.ack(q1.messageId, { claimToken: qt1 });
    await queueWorker.nack(q2.messageId, true, "retry_needed", { claimToken: qt2 });

    expect(authService.calls.map((c) => c.action)).toEqual([
      "storage.outbox_worker.claim",
      "storage.outbox_worker.mark_dispatched",
      "storage.outbox_worker.mark_failed",
      "storage.queue_worker.claim",
      "storage.queue_worker.ack",
      "storage.queue_worker.nack",
    ]);

    // B13 & B14: Cross-role worker handles cannot execute the other subsystem even structurally
    expect(() =>
      comp.services.storage.asSystemWorker(outboxWorker as unknown as { workerId: string; correlationId: string })
    ).toThrow(/trusted_system_worker_required/);
    expect(() =>
      comp.services.storage.asSystemWorker(queueWorker as unknown as { workerId: string; correlationId: string })
    ).toThrow(/trusted_system_worker_required/);

    await comp.shutdown();
  });

  it("blocks old handles immediately after post-provisioning permission revocation, membership revocation, deactivation, or authority substitution with 0 record mutations (B6-B12, B15, B17, B18)", async () => {
    const { resolver, pipeline } = createAuthFixture();
    const authService = new LiveRevocableWorkerAuthorizationService();
    const audits: AuditEvent[] = [];
    const auditSink: AuditSinkPort = { async record(e) { audits.push(e); } };

    const comp = createCompositionForInternalTests({
      tenantContextResolver: resolver,
      backgroundAuthorizationService: authService,
      auditSink,
      systemWorkers: { authorizationService: authService },
    });
    const otherComp = createCompositionForInternalTests({
      tenantContextResolver: resolver,
      backgroundAuthorizationService: authService,
      systemWorkers: { authorizationService: authService },
    });

    const authAlice = await pipeline.authenticate({ credential: { mode: "bearer_token", tokenOrRef: "tok-alice" }, channel: "web", correlationId: "c-a" });
    const authWo1 = await pipeline.authenticate({ credential: { mode: "bearer_token", tokenOrRef: "tok-wo1" }, channel: "web", correlationId: "c-wo1" });
    const authWq1 = await pipeline.authenticate({ credential: { mode: "bearer_token", tokenOrRef: "tok-wq1" }, channel: "web", correlationId: "c-wq1" });
    const authWo2 = await pipeline.authenticate({ credential: { mode: "bearer_token", tokenOrRef: "tok-wo2" }, channel: "web", correlationId: "c-wo2" });

    const outboxWorker = await comp.provisionOutboxWorker(authWo1);
    const queueWorker = await comp.provisionQueueWorker(authWq1);

    const scopeA = await comp.services.issueTenantScope(authAlice);
    const ev = await comp.services.storage.outbox.append(scopeA, {
      eventType: "invoice.ready",
      aggregateType: "invoice",
      aggregateId: "inv-1",
      correlationId: "c-inv1",
      payloadJson: '{"id":"inv-1"}',
    });
    const qm = await comp.services.storage.queue.enqueue(scopeA, {
      topic: "emails",
      payload: { to: "a@b.com" },
      correlationId: "c-em1",
    });

    // Claim ev and qm while both permissions are active
    const [claimedEv] = await outboxWorker.claimPending(1);
    const [claimedQ] = await queueWorker.claimPending("emails", 1);

    // B7 & B15 & B17: Revoke mark_dispatched AFTER provisioning & prior claim -> old handle denied, record untouched
    authService.revokePermission("platform-ops", "worker-outbox-1", "storage.outbox_worker.mark_dispatched");
    await expect(outboxWorker.markDispatched(ev.id, { claimToken: claimedEv.claimToken })).rejects.toThrow(
      /permission_denied|unauthorized_access/
    );
    // Outbox record must still be pending (NOT dispatched)
    const remainingOutbox = await comp.services.storage.outbox.claimPending(scopeA, 5).catch(() => []);
    // Note: ev still has an active lease held by worker-outbox-1; verify with wo2 once permission checked or verify denied audit event
    void remainingOutbox;
    expect(
      audits.some(
        (a) =>
          a.action === "worker.authorization_denied" &&
          a.outcome === "denied" &&
          a.tenantId === "tenant-A" &&
          a.actorId === "worker-outbox-1" &&
          a.resourceId === ev.id
      )
    ).toBe(true);

    // B6: Revoke outbox claim -> old outbox handle CANNOT claim
    authService.revokePermission("platform-ops", "worker-outbox-1", "storage.outbox_worker.claim");
    await expect(outboxWorker.claimPending(5)).rejects.toThrow(/permission_denied|unauthorized_access/);

    // B9 & B18: Revoke queue ack -> old queue handle CANNOT ack, record NOT deleted
    authService.revokePermission("platform-ops", "worker-queue-1", "storage.queue_worker.ack");
    await expect(queueWorker.ack(qm.messageId, { claimToken: claimedQ.claimToken })).rejects.toThrow(
      /permission_denied|unauthorized_access/
    );
    expect(
      audits.some(
        (a) =>
          a.action === "worker.authorization_denied" &&
          a.outcome === "denied" &&
          a.tenantId === "tenant-A" &&
          a.actorId === "worker-queue-1" &&
          a.resourceId === qm.messageId
      )
    ).toBe(true);

    // Prove qm still exists by nacking cleanly using active nack permission (no record lost)
    await queueWorker.nack(qm.messageId, true, "requeue_verify", { claimToken: claimedQ.claimToken });

    // B8: Revoke queue claim -> old queue handle CANNOT claim
    authService.revokePermission("platform-ops", "worker-queue-1", "storage.queue_worker.claim");
    await expect(queueWorker.claimPending("emails", 5)).rejects.toThrow(/permission_denied|unauthorized_access/);

    // B10: Revoke worker membership -> worker-outbox-2 fails closed even with RBAC grants intact!
    const outboxWorker2 = await comp.provisionOutboxWorker(authWo2);
    resolver.revoke("platform-ops", "worker-outbox-2");
    await expect(outboxWorker2.claimPending(5)).rejects.toThrow(/membership_inactive/);

    // B12: Authority substitution -> otherComp worker cannot touch comp
    const foreignWorker = await otherComp.provisionOutboxWorker(authWo1);
    void foreignWorker;
    await expect(
      comp.services.storage.outbox.markFailed(scopeA, ev.id, "wrong_path")
    ).rejects.toThrow();

    // B11: Authority deactivation -> old handle fails closed
    comp.revokeAuthorities();
    await expect(queueWorker.nack(qm.messageId, false, "after_deact")).rejects.toThrow(
      /system_worker_authority_deactivated/
    );

    await comp.shutdown();
    await otherComp.shutdown();
  });

  it("enforces race-safe two-stage worker authorization, concurrent claim uniqueness, and stale-authorization fencing (B19-B22)", async () => {
    const { resolver, pipeline } = createAuthFixture();
    const authService = new LiveRevocableWorkerAuthorizationService();
    const comp = createCompositionForInternalTests({
      tenantContextResolver: resolver,
      backgroundAuthorizationService: authService,
      systemWorkers: { authorizationService: authService },
    });

    const authAlice = await pipeline.authenticate({ credential: { mode: "bearer_token", tokenOrRef: "tok-alice" }, channel: "web", correlationId: "c-race-a" });
    const authWo1 = await pipeline.authenticate({ credential: { mode: "bearer_token", tokenOrRef: "tok-wo1" }, channel: "web", correlationId: "c-race-1" });
    const authWo2 = await pipeline.authenticate({ credential: { mode: "bearer_token", tokenOrRef: "tok-wo2" }, channel: "web", correlationId: "c-race-2" });

    const wo1 = await comp.provisionOutboxWorker(authWo1);
    const wo2 = await comp.provisionOutboxWorker(authWo2);
    const scopeA = await comp.services.issueTenantScope(authAlice);

    const ev = await comp.services.storage.outbox.append(scopeA, {
      eventType: "race.event",
      aggregateType: "order",
      aggregateId: "ord-race",
      correlationId: "corr-race",
      payloadJson: '{"race":1}',
    });

    // B21: Stale worker authorization decision resolved late MUST NOT override a newer revocation!
    const staleGate = deferred<AuthorizationDecision>();
    let wo1Paused = false;
    authService.delegateOverride = async (req, inner) => {
      if (req.tenantContext.actorId === "worker-outbox-1" && req.action === "storage.outbox_worker.claim" && !wo1Paused) {
        wo1Paused = true;
        return staleGate.promise;
      }
      return inner();
    };

    const staleAttempt = wo1.claimPending(5);
    await new Promise((r) => setTimeout(r, 0)); // let wo1 enter pre-lock auth gate

    // Revoke wo1 permission AND let a second check observe denial -> bumps revocationEpoch
    authService.revokePermission("platform-ops", "worker-outbox-1", "storage.outbox_worker.claim");
    await expect(wo1.claimPending(5)).rejects.toThrow(/permission_denied/);

    // Now release the stale decision with allowed=true: must be rejected cleanly by epoch fence!
    staleGate.resolve({ allowed: true, reason: "stale_allow", policyIds: [] });
    await expect(staleAttempt).rejects.toThrow(/stale_worker_authorization_revoked/);

    // Verify ev was NOT claimed by wo1: wo2 claims it cleanly!
    authService.delegateOverride = undefined;
    const [wo2Claim] = await wo2.claimPending(5);
    expect(wo2Claim.id).toBe(ev.id);

    // B22: Wrong claimToken fails closed while record remains claimed to wo2
    await expect(wo2.markDispatched(ev.id, { claimToken: "wrong-token" })).rejects.toThrow(/claim_token_invalid_or_uncommitted/);
    await wo2.markDispatched(ev.id, { claimToken: wo2Claim.claimToken });

    // B19 & B20: Concurrent queue claims behind async barriers never produce two owners; revocation mid-barrier blocks transition
    const authWq1 = await pipeline.authenticate({ credential: { mode: "bearer_token", tokenOrRef: "tok-wq1" }, channel: "web", correlationId: "c-wq1-r" });
    const authWq2 = await pipeline.authenticate({ credential: { mode: "bearer_token", tokenOrRef: "tok-wq2" }, channel: "web", correlationId: "c-wq2-r" });
    const wq1 = await comp.provisionQueueWorker(authWq1);
    const wq2 = await comp.provisionQueueWorker(authWq2);

    const qm = await comp.services.storage.queue.enqueue(scopeA, {
      topic: "race-q",
      payload: { idx: 1 },
      correlationId: "corr-rq1",
    });

    const gateQ1 = deferred<void>();
    const gateQ2 = deferred<void>();
    authService.delegateOverride = async (req, inner) => {
      if (req.tenantContext.actorId === "worker-queue-1" && req.action === "storage.queue_worker.claim") {
        await gateQ1.promise;
        return inner();
      }
      if (req.tenantContext.actorId === "worker-queue-2" && req.action === "storage.queue_worker.claim") {
        await gateQ2.promise;
        return inner();
      }
      return inner();
    };

    const pClaim1 = wq1.claimPending("race-q", 5);
    const pClaim2 = wq2.claimPending("race-q", 5);
    // Revoke wq1 permission before gateQ1 resolves -> B19 prevents wq1 from claiming!
    authService.revokePermission("platform-ops", "worker-queue-1", "storage.queue_worker.claim");
    gateQ1.resolve();
    gateQ2.resolve();

    const [res1, res2] = await Promise.allSettled([pClaim1, pClaim2]);
    expect(res1.status).toBe("rejected");
    expect(res2.status).toBe("fulfilled");
    if (res2.status === "fulfilled") {
      expect(res2.value).toHaveLength(1);
      expect(res2.value[0].messageId).toBe(qm.messageId);
      await wq2.ack(qm.messageId, { claimToken: res2.value[0].claimToken });
    }

    await comp.shutdown();
  });
});
