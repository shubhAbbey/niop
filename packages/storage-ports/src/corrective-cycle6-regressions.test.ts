import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { pathToFileURL } from "node:url";
import { describe, expect, it } from "vitest";
import {
  ContextualPolicyEvaluator,
  InMemoryAuthoritativeIdentityDirectory,
  InMemoryRbacDirectory,
  RbacAuthorizationService,
} from "@niop/authorization";
import type {
  AuditEvent,
  AuditSinkPort,
  PermissionDefinition,
  Principal,
  RoleAssignment,
  RoleDefinition,
  RolePermission,
} from "@niop/core-contracts";
import * as builtPublicPkg from "@niop/storage-ports";
import {
  InMemoryBackgroundExecutor,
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

const WORKER_PERMISSIONS: readonly PermissionDefinition[] = [
  { id: "storage.outbox_worker.execute", resource: "system_outbox_worker", action: "execute", description: "Outbox execute" },
  { id: "storage.outbox_worker.claim", resource: "system_outbox_worker", action: "claim", description: "Outbox claim" },
  { id: "storage.outbox_worker.mark_dispatched", resource: "system_outbox_worker", action: "mark_dispatched", description: "Outbox mark dispatched" },
  { id: "storage.outbox_worker.mark_failed", resource: "system_outbox_worker", action: "mark_failed", description: "Outbox mark failed" },
  { id: "storage.queue_worker.execute", resource: "system_queue_worker", action: "execute", description: "Queue execute" },
  { id: "storage.queue_worker.claim", resource: "system_queue_worker", action: "claim", description: "Queue claim" },
  { id: "storage.queue_worker.ack", resource: "system_queue_worker", action: "ack", description: "Queue ack" },
  { id: "storage.queue_worker.nack", resource: "system_queue_worker", action: "nack", description: "Queue nack" },
];

const WORKER_ROLES: readonly RoleDefinition[] = [
  {
    id: "role-outbox-worker",
    scope: "tenant",
    tenantId: "platform-ops",
    name: "System Outbox Worker",
    description: "Outbox worker role",
    isSystem: true,
    status: "active",
  },
  {
    id: "role-queue-worker",
    scope: "tenant",
    tenantId: "platform-ops",
    name: "System Queue Worker",
    description: "Queue worker role",
    isSystem: true,
    status: "active",
  },
];

const WORKER_ROLE_PERMISSIONS: readonly RolePermission[] = [
  { roleId: "role-outbox-worker", permissionId: "storage.outbox_worker.execute" },
  { roleId: "role-outbox-worker", permissionId: "storage.outbox_worker.claim" },
  { roleId: "role-outbox-worker", permissionId: "storage.outbox_worker.mark_dispatched" },
  { roleId: "role-outbox-worker", permissionId: "storage.outbox_worker.mark_failed" },
  { roleId: "role-queue-worker", permissionId: "storage.queue_worker.execute" },
  { roleId: "role-queue-worker", permissionId: "storage.queue_worker.claim" },
  { roleId: "role-queue-worker", permissionId: "storage.queue_worker.ack" },
  { roleId: "role-queue-worker", permissionId: "storage.queue_worker.nack" },
];

function createWorkerHarness(options?: {
  readonly auditSink?: AuditSinkPort;
}) {
  const tenantAuth = createTenantScopeAuthority({
    authorityName: "c6-tenant-authority",
    verify(candidate: unknown) {
      const c = candidate as Record<string, unknown> | undefined;
      if (!c || typeof c.tenantId !== "string" || typeof c.actorId !== "string") {
        return undefined;
      }
      return {
        tenantId: c.tenantId,
        actorId: c.actorId,
        roles: ["operator"],
        channel: "web",
        correlationId: typeof c.correlationId === "string" ? c.correlationId : "corr-t",
      };
    },
  });

  const principals: Principal[] = [
    {
      actorId: "worker-outbox-1",
      subject: "sub-outbox-1",
      provider: "oidc-niop",
      status: "active",
      mfaStatus: "verified",
    },
    {
      actorId: "worker-outbox-2",
      subject: "sub-outbox-2",
      provider: "oidc-niop",
      status: "active",
      mfaStatus: "verified",
    },
    {
      actorId: "worker-queue-1",
      subject: "sub-queue-1",
      provider: "oidc-niop",
      status: "active",
      mfaStatus: "verified",
    },
  ];

  const assignments: RoleAssignment[] = [
    {
      id: "assign-wo1",
      tenantId: "platform-ops",
      userId: "worker-outbox-1",
      roleId: "role-outbox-worker",
      scopeType: "tenant",
      assignedBy: "bootstrap",
      assignedAt: "2026-12-01T00:00:00Z",
    },
    {
      id: "assign-wo2",
      tenantId: "platform-ops",
      userId: "worker-outbox-2",
      roleId: "role-outbox-worker",
      scopeType: "tenant",
      assignedBy: "bootstrap",
      assignedAt: "2026-12-01T00:00:00Z",
    },
    {
      id: "assign-wq1",
      tenantId: "platform-ops",
      userId: "worker-queue-1",
      roleId: "role-queue-worker",
      scopeType: "tenant",
      assignedBy: "bootstrap",
      assignedAt: "2026-12-01T00:00:00Z",
    },
  ];

  const identityDir = new InMemoryAuthoritativeIdentityDirectory({
    providerId: "oidc-niop",
    principals,
    installations: [{ installationRef: "inst-platform", tenantId: "platform-ops", status: "active" }],
    memberships: [
      { tenantId: "platform-ops", userId: "worker-outbox-1", status: "active", joinedAt: "2026-12-01T00:00:00Z" },
      { tenantId: "platform-ops", userId: "worker-outbox-2", status: "active", joinedAt: "2026-12-01T00:00:00Z" },
      { tenantId: "platform-ops", userId: "worker-queue-1", status: "active", joinedAt: "2026-12-01T00:00:00Z" },
    ],
  });

  const rbac = new InMemoryRbacDirectory({
    permissions: WORKER_PERMISSIONS,
    roles: WORKER_ROLES,
    rolePermissions: WORKER_ROLE_PERMISSIONS,
    assignments,
  });
  const policyEvaluator = new ContextualPolicyEvaluator();
  const authService = new RbacAuthorizationService({
    rbac,
    policyEvaluator,
  });

  const security = new AuthoritativeWorkerSecurityAuthority({
    workerSystemName: "c6-coordinator",
    authorizationService: authService,
    identityDirectory: identityDir,
  });

  const audits: AuditEvent[] = [];
  const auditSink: AuditSinkPort = options?.auditSink ?? {
    async record(ev) {
      audits.push(ev);
    },
  };

  const storage = new InMemoryStorageAdapter({
    acceptedAuthority: tenantAuth,
    acceptedSystemWorkerAuthority: security.systemWorkerAuthority,
    auditSink,
  });

  const scopeTenantA = tenantAuth.issueScope({
    tenantId: "tenant-A",
    actorId: "alice",
    correlationId: "corr-tenant-a",
  });

  const wo1Handle = security.issueWorkerHandle({
    workerId: "worker-outbox-1",
    tenantId: "platform-ops",
    roles: ["system_outbox_worker"],
    correlationId: "corr-wo1",
    installationRef: "inst-platform",
  });
  const wo2Handle = security.issueWorkerHandle({
    workerId: "worker-outbox-2",
    tenantId: "platform-ops",
    roles: ["system_outbox_worker"],
    correlationId: "corr-wo2",
    installationRef: "inst-platform",
  });
  const wq1Handle = security.issueWorkerHandle({
    workerId: "worker-queue-1",
    tenantId: "platform-ops",
    roles: ["system_queue_worker"],
    correlationId: "corr-wq1",
    installationRef: "inst-platform",
  });

  return {
    tenantAuth,
    identityDir,
    rbac,
    policyEvaluator,
    authService,
    security,
    storage,
    audits,
    scopeTenantA,
    wo1Handle,
    wo2Handle,
    wq1Handle,
    wo1: storage.asSystemWorker(wo1Handle).outbox,
    wo2: storage.asSystemWorker(wo2Handle).outbox,
    wq1: storage.asSystemWorker(wq1Handle).queue,
  };
}

describe("M1-09 Corrective Cycle 6 — Workstream A: Subprocess file:// & Public Distribution Boundary (A4)", () => {
  it("eliminates standalone authority-internals/trusted-composition dist JS/d.ts artifacts and blocks all fresh Node file:// & package bypasses", async () => {
    const pkgDir = path.resolve(import.meta.dirname, "..");
    const distDir = path.join(pkgDir, "dist");

    const distEntries = fs.readdirSync(distDir);
    const jsEntries = distEntries.filter((name) => name.endsWith(".js"));
    expect(jsEntries).toEqual(["index.js"]);
    expect(distEntries).not.toContain("authority-internals.js");
    expect(distEntries).not.toContain("authority-internals.d.ts");
    expect(distEntries).not.toContain("trusted-composition.js");
    expect(distEntries).not.toContain("trusted-composition.d.ts");

    const dtsEntries = distEntries.filter((name) => name.endsWith(".d.ts"));
    for (const dtsFile of dtsEntries) {
      const content = fs.readFileSync(path.join(distDir, dtsFile), "utf8");
      for (const forbidden of [
        "createTenantScopeAuthority",
        "createSystemWorkerAuthority",
        "claimExclusiveApiStorageCompositionFactory",
        "createTrustedServerStorageComposition",
        "AuthoritativeWorkerSecurityAuthority",
        "readTrustedStorageScope",
        "authority-internals",
        "trusted-composition",
      ]) {
        expect(content).not.toContain(forbidden);
      }
    }

    const indexUrl = pathToFileURL(path.join(distDir, "index.js")).href;
    const missingAuthUrl = pathToFileURL(path.join(distDir, "authority-internals.js")).href;
    const missingCompUrl = pathToFileURL(path.join(distDir, "trusted-composition.js")).href;
    const missingInMemUrl = pathToFileURL(path.join(distDir, "in-memory-storage.js")).href;

    const probeScript = `
      const pkg = await import("@niop/storage-ports");
      const fileIndex = await import(${JSON.stringify(indexUrl)});
      const results = {
        pkgKeysWithAuth: Object.keys(pkg).filter((k) =>
          /Authority|Composition|readTrustedStorageScope|createTenantScope|createSystemWorker/i.test(k)
        ),
        fileIndexSameModule: pkg.InMemoryStorageAdapter === fileIndex.InMemoryStorageAdapter,
        directFileImports: {},
        subpathImports: {},
        unsealedAdapterThrew: false,
        unsealedBgThrew: false,
      };
      for (const [label, target] of [
        ["authority-internals.js", ${JSON.stringify(missingAuthUrl)}],
        ["trusted-composition.js", ${JSON.stringify(missingCompUrl)}],
        ["in-memory-storage.js", ${JSON.stringify(missingInMemUrl)}],
      ]) {
        try {
          await import(target);
          results.directFileImports[label] = "UNEXPECTED_SUCCESS";
        } catch (err) {
          results.directFileImports[label] = err?.code ?? String(err);
        }
      }
      for (const spec of [
        "@niop/storage-ports/authority-internals",
        "@niop/storage-ports/trusted-composition",
        "@niop/storage-ports/internal/api-composition",
        "@niop/storage-ports/dist/authority-internals.js",
        "@niop/storage-ports/dist/trusted-composition.js",
      ]) {
        try {
          await import(spec);
          results.subpathImports[spec] = "UNEXPECTED_SUCCESS";
        } catch (err) {
          results.subpathImports[spec] = err?.code ?? String(err);
        }
      }
      try {
        new pkg.InMemoryStorageAdapter({ acceptedAuthority: { authorityName: "forged", issueScope: () => ({ tenantId: "t", actorId: "a", correlationId: "c" }) } });
      } catch (err) {
        results.unsealedAdapterThrew = err?.reason === "accepted_tenant_authority_required";
      }
      try {
        new pkg.InMemoryBackgroundExecutor({ acceptedAuthority: { authorityName: "forged", issueScope: () => ({ tenantId: "t", actorId: "a", correlationId: "c" }) } });
      } catch (err) {
        results.unsealedBgThrew = err?.reason === "accepted_tenant_authority_required";
      }
      console.log(JSON.stringify(results));
    `;

    const out = execFileSync(process.execPath, ["--input-type=module", "-e", probeScript], {
      cwd: pkgDir,
      encoding: "utf8",
    });
    const parsed = JSON.parse(out.trim()) as {
      pkgKeysWithAuth: string[];
      fileIndexSameModule: boolean;
      directFileImports: Record<string, string>;
      subpathImports: Record<string, string>;
      unsealedAdapterThrew: boolean;
      unsealedBgThrew: boolean;
    };

    expect(parsed.pkgKeysWithAuth).toEqual([]);
    expect(parsed.fileIndexSameModule).toBe(true);
    expect(parsed.directFileImports["authority-internals.js"]).toBe("ERR_MODULE_NOT_FOUND");
    expect(parsed.directFileImports["trusted-composition.js"]).toBe("ERR_MODULE_NOT_FOUND");
    expect(parsed.directFileImports["in-memory-storage.js"]).toBe("ERR_MODULE_NOT_FOUND");
    for (const code of Object.values(parsed.subpathImports)) {
      expect(code).toBe("ERR_PACKAGE_PATH_NOT_EXPORTED");
    }
    expect(parsed.unsealedAdapterThrew).toBe(true);
    expect(parsed.unsealedBgThrew).toBe(true);
    expect("AuthoritativeWorkerSecurityAuthority" in builtPublicPkg).toBe(false);
    expect(() =>
      new InMemoryBackgroundExecutor({ acceptedAuthority: {} as never })
    ).toThrow(StorageError);
  });
});

describe("M1-09 Corrective Cycle 6/7 — Workstream B: Authoritative M1-03 Revocation & Fencing (B1-B22)", () => {
  it("rejects outbox claimPending on Stage-1 M1-03 permission, role-assignment, and membership revocation barriers without mutating outbox state (B1-B3)", async () => {
    for (const scenario of ["permission", "role", "membership"] as const) {
      const h = createWorkerHarness();
      const ev = await h.storage.outbox.append(h.scopeTenantA, {
        eventType: "b1.order",
        aggregateType: "order",
        aggregateId: `ord-${scenario}`,
        correlationId: "corr-b1",
        payloadJson: '{"ok":true}',
      });

      const stage1Entered = deferred<void>();
      const releaseStage1 = deferred<void>();
      h.security.setPreLockAuthHook(async () => {
        stage1Entered.resolve();
        await releaseStage1.promise;
      });

      const opPromise = h.wo1.claimPending(5);
      await stage1Entered.promise;

      if (scenario === "permission") {
        h.rbac.revokePermission("storage.outbox_worker.claim");
      } else if (scenario === "role") {
        h.rbac.revokeRoleAssignment("platform-ops", "assign-wo1");
      } else {
        h.identityDir.revokeMembership("platform-ops", "worker-outbox-1");
      }

      releaseStage1.resolve();
      await expect(opPromise).rejects.toThrow(/stale_worker_authorization_revoked/);

      h.security.setPreLockAuthHook(undefined);
      if (scenario !== "permission") {
        const claimedByWo2 = await h.wo2.claimPending(5);
        expect(claimedByWo2.map((c) => c.id)).toEqual([ev.id]);
      }
      expect(
        h.audits.some(
          (a) =>
            a.action === "worker.authorization_denied" &&
            a.outcome === "denied" &&
            a.actorId === "worker-outbox-1"
        )
      ).toBe(true);
      await h.storage.dispose();
    }
  });

  it("rejects outbox markDispatched and markFailed when revoked via real M1-03/M1-02 APIs during Stage-1 barriers (B4-B5)", async () => {
    for (const op of ["markDispatched", "markFailed"] as const) {
      for (const cause of ["permission", "role", "membership"] as const) {
        const h = createWorkerHarness();
        const ev = await h.storage.outbox.append(h.scopeTenantA, {
          eventType: "b4.order",
          aggregateType: "order",
          aggregateId: `ord-${op}-${cause}`,
          correlationId: "corr-b45",
          payloadJson: '{"ok":true}',
        });
        const [claimed] = await h.wo1.claimPending(1);
        expect(claimed?.id).toBe(ev.id);

        const entered = deferred<void>();
        const release = deferred<void>();
        h.security.setPreLockAuthHook(async () => {
          entered.resolve();
          await release.promise;
        });

        const promise =
          op === "markDispatched"
            ? h.wo1.markDispatched(ev.id, { claimToken: claimed!.claimToken })
            : h.wo1.markFailed(ev.id, "downstream_err", {
                retryable: false,
                claimToken: claimed!.claimToken,
              });

        await entered.promise;
        if (cause === "permission") {
          h.rbac.revokePermission(
            op === "markDispatched"
              ? "storage.outbox_worker.mark_dispatched"
              : "storage.outbox_worker.mark_failed"
          );
        } else if (cause === "role") {
          h.rbac.revokeRoleAssignment("platform-ops", "assign-wo1");
        } else {
          h.identityDir.revokeMembership("platform-ops", "worker-outbox-1");
        }
        release.resolve();

        await expect(promise).rejects.toThrow(/stale_worker_authorization_revoked/);

        if (cause === "membership") {
          h.security.setPreLockAuthHook(undefined);
          h.identityDir.setMembershipStatus("platform-ops", "worker-outbox-1", "active");
          await h.wo1.markDispatched(ev.id, { claimToken: claimed!.claimToken });
        }
        await h.storage.dispose();
      }
    }
  });

  it("rejects queue claimPending, ack, and nack on Stage-1 permission, role-assignment, and membership revocation barriers (B6-B8)", async () => {
    for (const op of ["claim", "ack", "nack"] as const) {
      for (const cause of ["permission", "role", "membership"] as const) {
        const h = createWorkerHarness();
        const qm = await h.storage.queue.enqueue(h.scopeTenantA, {
          topic: "jobs",
          payload: { n: 1 },
          correlationId: "corr-qb",
        });

        let claimToken: string | undefined;
        if (op !== "claim") {
          const [claimed] = await h.wq1.claimPending("jobs", 1);
          claimToken = claimed!.claimToken;
        }

        const entered = deferred<void>();
        const release = deferred<void>();
        h.security.setPreLockAuthHook(async () => {
          entered.resolve();
          await release.promise;
        });

        const promise =
          op === "claim"
            ? h.wq1.claimPending("jobs", 5)
            : op === "ack"
              ? h.wq1.ack(qm.messageId, { claimToken })
              : h.wq1.nack(qm.messageId, true, "retry_err", { claimToken });

        await entered.promise;
        if (cause === "permission") {
          h.rbac.revokePermission(
            op === "claim"
              ? "storage.queue_worker.claim"
              : op === "ack"
                ? "storage.queue_worker.ack"
                : "storage.queue_worker.nack"
          );
        } else if (cause === "role") {
          h.rbac.revokeRoleAssignment("platform-ops", "assign-wq1");
        } else {
          h.identityDir.revokeMembership("platform-ops", "worker-queue-1");
        }
        release.resolve();

        await expect(promise).rejects.toThrow(/stale_worker_authorization_revoked/);

        if (cause === "permission" || cause === "membership") {
          h.security.setPreLockAuthHook(undefined);
          if (cause === "permission") {
            h.rbac.registerPermission({
              id: `storage.queue_worker.${op}`,
              resource: "system_queue_worker",
              action: op,
              description: "re-registered",
            });
            h.rbac.grantRolePermission({
              roleId: "role-queue-worker",
              permissionId: `storage.queue_worker.${op}`,
            });
          } else {
            h.identityDir.setMembershipStatus("platform-ops", "worker-queue-1", "active");
          }

          if (op === "claim") {
            const [claimedNow] = await h.wq1.claimPending("jobs", 5);
            expect(claimedNow?.messageId).toBe(qm.messageId);
          } else {
            await h.wq1.ack(qm.messageId, { claimToken });
          }
        }
        await h.storage.dispose();
      }
    }
  });

  it("closes Stage-2 lock-handoff revocation windows inside OUTBOX_LOCK_KEY and QUEUE_LOCK_KEY without deadlock (B9-B15)", async () => {
    {
      const lockEntered = deferred<void>();
      const releaseOutboxLock = deferred<void>();
      const audits: AuditEvent[] = [];
      let blockAppendAudit = false;

      const h = createWorkerHarness({
        auditSink: {
          async record(ev) {
            audits.push(ev);
            if (blockAppendAudit && ev.action === "outbox.append") {
              lockEntered.resolve();
              await releaseOutboxLock.promise;
            }
          },
        },
      });

      const firstEv = await h.storage.outbox.append(h.scopeTenantA, {
        eventType: "b9.first",
        aggregateType: "order",
        aggregateId: "ord-1",
        correlationId: "corr-b9-1",
        payloadJson: '{"v":1}',
      });

      blockAppendAudit = true;
      const lockedAppendPromise = h.storage.outbox.append(h.scopeTenantA, {
        eventType: "b9.lockholder",
        aggregateType: "order",
        aggregateId: "ord-lock",
        correlationId: "corr-b9-lock",
        payloadJson: '{"lock":true}',
      });
      await lockEntered.promise;
      blockAppendAudit = false;

      const stage1Complete = deferred<void>();
      h.security.setPreLockAuthHook(async () => {
        stage1Complete.resolve();
      });
      const wo1ClaimPromise = h.wo1.claimPending(5);
      await stage1Complete.promise;
      await Promise.resolve();
      await Promise.resolve();

      h.rbac.revokePermission("storage.outbox_worker.claim");
      releaseOutboxLock.resolve();

      await lockedAppendPromise;
      await expect(wo1ClaimPromise).rejects.toThrow(/stale_worker_authorization_revoked/);

      expect(
        audits.some(
          (a) =>
            a.action === "worker.authorization_denied" &&
            a.outcome === "denied" &&
            a.actorId === "worker-outbox-1"
        )
      ).toBe(true);
      expect(firstEv.status).toBe("pending");
      await h.storage.dispose();
    }

    {
      const qLockEntered = deferred<void>();
      const releaseQueueLock = deferred<void>();
      const qAudits: AuditEvent[] = [];
      let blockEnqueueAudit = false;

      const h = createWorkerHarness({
        auditSink: {
          async record(ev) {
            qAudits.push(ev);
            if (blockEnqueueAudit && ev.action === "queue.enqueue") {
              qLockEntered.resolve();
              await releaseQueueLock.promise;
            }
          },
        },
      });

      const qm = await h.storage.queue.enqueue(h.scopeTenantA, {
        topic: "billing",
        payload: { id: "q1" },
        correlationId: "corr-qb9-1",
      });
      const [claimed] = await h.wq1.claimPending("billing", 1);
      expect(claimed?.messageId).toBe(qm.messageId);

      blockEnqueueAudit = true;
      const lockedEnqueuePromise = h.storage.queue.enqueue(h.scopeTenantA, {
        topic: "billing",
        payload: { id: "q-lock" },
        correlationId: "corr-qb9-lock",
      });
      await qLockEntered.promise;
      blockEnqueueAudit = false;

      const qStage1Done = deferred<void>();
      h.security.setPreLockAuthHook(async () => {
        qStage1Done.resolve();
      });
      const ackPromise = h.wq1.ack(qm.messageId, { claimToken: claimed!.claimToken });
      await qStage1Done.promise;
      await Promise.resolve();
      await Promise.resolve();

      h.rbac.revokeRolePermission("role-queue-worker", "storage.queue_worker.ack");
      releaseQueueLock.resolve();

      await lockedEnqueuePromise;
      await expect(ackPromise).rejects.toThrow(/stale_worker_authorization_revoked/);

      expect(
        qAudits.some(
          (a) =>
            a.action === "worker.authorization_denied" &&
            a.outcome === "denied" &&
            a.actorId === "worker-queue-1" &&
            a.resourceId === qm.messageId
        )
      ).toBe(true);
      await h.storage.dispose();
    }
  });

  it("enforces role deprecation, policy rules, worker isolation, and non-secret denial audits directly via M1-03 (B16-B22)", async () => {
    const h = createWorkerHarness();
    const ev = await h.storage.outbox.append(h.scopeTenantA, {
      eventType: "b16.ev",
      aggregateType: "order",
      aggregateId: "ord-16",
      correlationId: "corr-b16",
      payloadJson: '{"secretCheck":"ok"}',
    });

    h.rbac.setRoleStatus("role-outbox-worker", "deprecated");
    await expect(h.wo1.claimPending(1)).rejects.toThrow(/missing_permission|permission_denied/);
    h.rbac.setRoleStatus("role-outbox-worker", "active");

    h.policyEvaluator.setRules([
      {
        id: "deny-outbox-claim-maintenance",
        effect: "deny",
        actions: ["storage.outbox_worker.claim"],
        reason: "maintenance_window_deny",
      },
    ]);
    await expect(h.wo1.claimPending(1)).rejects.toThrow(/maintenance_window_deny/);
    h.policyEvaluator.setRules([]);

    h.rbac.revokeRoleAssignment("platform-ops", "assign-wo2");
    await expect(h.wo2.claimPending(1)).rejects.toThrow(/missing_permission|permission_denied/);
    const wo1Claimed = await h.wo1.claimPending(1);
    expect(wo1Claimed.map((r) => r.id)).toEqual([ev.id]);

    const deniedAudits = h.audits.filter((a) => a.action === "worker.authorization_denied");
    expect(deniedAudits.length).toBeGreaterThan(0);
    for (const a of deniedAudits) {
      const serialized = JSON.stringify(a);
      expect(serialized).not.toContain("Bearer ");
      expect(serialized).not.toContain("secretCheck");
      expect(a.outcome).toBe("denied");
    }

    await h.storage.dispose();
  });
});

describe("M1-09 Corrective Cycle 6/7 — Workstream C: Authoritative M1-02 Live Worker Identity Resolution (C1-C12)", () => {
  it("fails closed across all 6 worker operations when M1-02 live principal is deactivated/suspended (C1) or deleted (C2)", async () => {
    for (const mode of ["deactivated", "suspended", "deleted"] as const) {
      const h = createWorkerHarness();
      const ev1 = await h.storage.outbox.append(h.scopeTenantA, {
        eventType: "c1.out",
        aggregateType: "order",
        aggregateId: "ord-c1-1",
        correlationId: "corr-c1-1",
        payloadJson: '{"ok":1}',
      });
      const ev2 = await h.storage.outbox.append(h.scopeTenantA, {
        eventType: "c1.out",
        aggregateType: "order",
        aggregateId: "ord-c1-2",
        correlationId: "corr-c1-2",
        payloadJson: '{"ok":2}',
      });
      const [cEv1, cEv2] = await h.wo1.claimPending(2);
      expect(cEv1?.id).toBe(ev1.id);
      expect(cEv2?.id).toBe(ev2.id);

      const q1 = await h.storage.queue.enqueue(h.scopeTenantA, {
        topic: "alerts",
        payload: { n: 1 },
        correlationId: "corr-q1",
      });
      const q2 = await h.storage.queue.enqueue(h.scopeTenantA, {
        topic: "alerts",
        payload: { n: 2 },
        correlationId: "corr-q2",
      });
      const [cq1, cq2] = await h.wq1.claimPending("alerts", 2);
      expect(cq1?.messageId).toBe(q1.messageId);
      expect(cq2?.messageId).toBe(q2.messageId);

      if (mode === "deleted") {
        h.identityDir.deletePrincipal("worker-outbox-1");
        h.identityDir.deletePrincipal("worker-queue-1");
      } else if (mode === "suspended") {
        h.identityDir.suspendPrincipal("worker-outbox-1");
        h.identityDir.suspendPrincipal("worker-queue-1");
      } else {
        h.identityDir.deactivatePrincipal("worker-outbox-1");
        h.identityDir.deactivatePrincipal("worker-queue-1");
      }

      const expectedErr =
        mode === "deleted"
          ? /principal_not_found/
          : mode === "suspended"
            ? /principal_suspended/
            : /principal_deactivated/;

      await expect(h.wo1.claimPending(5)).rejects.toThrow(expectedErr);
      await expect(h.wo1.markDispatched(ev1.id, { claimToken: cEv1!.claimToken })).rejects.toThrow(expectedErr);
      await expect(h.wo1.markFailed(ev2.id, "fail", { claimToken: cEv2!.claimToken })).rejects.toThrow(expectedErr);

      await expect(h.wq1.claimPending("alerts", 5)).rejects.toThrow(expectedErr);
      await expect(h.wq1.ack(q1.messageId, { claimToken: cq1!.claimToken })).rejects.toThrow(expectedErr);
      await expect(h.wq1.nack(q2.messageId, true, "fail", { claimToken: cq2!.claimToken })).rejects.toThrow(expectedErr);

      expect(h.audits.filter((a) => a.action === "worker.authorization_denied").length).toBe(6);
      await h.storage.dispose();
    }
  });

  it("rejects M1-03 role removal (C3), M1-02 substitution (C4), ambiguous (C5), malformed (C6), unavailable (C7), and forged handle (C8)", async () => {
    {
      const h = createWorkerHarness();
      h.rbac.revokeRoleAssignment("platform-ops", "assign-wo1");
      await expect(h.wo1.claimPending(1)).rejects.toThrow(/missing_permission|permission_denied/);

      h.identityDir.substitutePrincipal("worker-outbox-2", {
        actorId: "worker-outbox-2",
        subject: "DIFFERENT_SUBJECT",
        provider: "oidc-niop",
        status: "active",
        mfaStatus: "verified",
      });
      await expect(h.wo2.claimPending(1)).rejects.toThrow(/worker_identity_mismatch/);
      await h.storage.dispose();
    }

    // Unfenced async resolver overrides on InMemoryAuthoritativeIdentityDirectory are rejected fail-closed (Cycle 8 C8-01).
    {
      const h = createWorkerHarness();
      expect(() =>
        h.identityDir.setLivePrincipalResolverOverride(async () => ({
          actorId: "worker-outbox-1",
          subject: "sub-outbox-1",
          provider: "oidc-niop",
          status: "active",
          mfaStatus: "verified",
        }))
      ).toThrow(/authoritative_identity_fencing_required/);
      await h.storage.dispose();
    }

    // M1-02 directory unavailability (C7) + forged handle rejection (C8)
    {
      const h = createWorkerHarness();
      h.identityDir.setUnavailable(true);
      await expect(h.wo1.claimPending(1)).rejects.toThrow(/authoritative_identity_unavailable/);

      expect(() =>
        h.storage.asSystemWorker({
          workerId: "worker-outbox-2",
          correlationId: "corr-forged",
        })
      ).toThrow(/trusted_system_worker_required/);
      await h.storage.dispose();
    }

    // Defensive `#validateResolvedPrincipal` still rejects ambiguous/malformed payloads even on a bound adapter (C5, C6)
    for (const badMode of ["ambiguous", "malformed"] as const) {
      const rbac = new InMemoryRbacDirectory({
        roles: [
          {
            id: "role-wo",
            scope: "tenant",
            tenantId: "tenant-alpha",
            name: "wo",
            description: "wo",
            isSystem: false,
            status: "active",
          },
        ],
        permissions: [
          { id: "storage.outbox_worker.claim", resource: "system_outbox_worker", action: "claim", description: "claim" },
        ],
        rolePermissions: [{ roleId: "role-wo", permissionId: "storage.outbox_worker.claim" }],
        assignments: [
          {
            id: "a-wo",
            tenantId: "tenant-alpha",
            userId: "wo-def",
            roleId: "role-wo",
            scopeType: "tenant",
            assignedBy: "bootstrap",
            assignedAt: "2026-12-17T00:00:00.000Z",
          },
        ],
      });
      const auth = new RbacAuthorizationService({
        rbac,
        policyEvaluator: new ContextualPolicyEvaluator({ rules: [] }),
      });
      const validPrincipal: Principal = {
        actorId: "wo-def",
        subject: "sub-def",
        provider: "oidc-niop",
        status: "active",
        mfaStatus: "verified",
      };
      let phase: "provision" | "attack" = "provision";
      const customDir = {
        async resolveLivePrincipal(_actorId: string) {
          if (phase === "provision") return validPrincipal;
          if (badMode === "malformed") {
            return { actorId: "wo-def", status: "UNKNOWN_STATUS" } as unknown as Principal;
          }
          return [validPrincipal, validPrincipal] as unknown as Principal;
        },
        getSyncFencingOracle() {
          return {
            getIdentityRevisionSync: () => 1,
            getDeactivationGenerationSync: () => 0,
            hasPendingIdentityMutationsSync: () => false,
            verifyAuthoritativeDirectoryBindingSync: (dir: object, fn: unknown) =>
              dir === customDir && fn === customDir.resolveLivePrincipal,
            verifyLiveIdentitySync: () => ({
              valid: true as const,
              principal: validPrincipal,
              membershipStatus: "active" as const,
            }),
          };
        },
      };
      const coord = new AuthoritativeWorkerSecurityAuthority({
        authorizationService: auth,
        identityDirectory: customDir,
      });
      const tenantAuth = createTenantScopeAuthority({ authorityName: "def-auth", verify: () => undefined });
      const st = new InMemoryStorageAdapter({
        acceptedAuthority: tenantAuth,
        acceptedSystemWorkerAuthority: coord.systemWorkerAuthority,
      });
      const wh = coord.issueWorkerHandle({
        workerId: "wo-def",
        tenantId: "tenant-alpha",
        roles: ["system_outbox_worker"],
        correlationId: "corr-def",
      });
      phase = "attack";
      await expect(st.asSystemWorker(wh).outbox.claimPending(1)).rejects.toThrow(/worker_identity_invalid/);
      await st.dispose();
    }
  });

  it("rejects concurrent M1-02 deactivation during Stage-1 barrier (C9) and does not silently revive stale handles on reactivation (C11, C12)", async () => {
    const h = createWorkerHarness();
    const ev = await h.storage.outbox.append(h.scopeTenantA, {
      eventType: "c9.ev",
      aggregateType: "order",
      aggregateId: "ord-c9",
      correlationId: "corr-c9",
      payloadJson: '{"ok":true}',
    });

    const entered = deferred<void>();
    const release = deferred<void>();
    h.security.setPreLockAuthHook(async () => {
      entered.resolve();
      await release.promise;
    });
    const opP = h.wo1.claimPending(5);
    await entered.promise;
    h.identityDir.deactivatePrincipal("worker-outbox-1");
    release.resolve();
    await expect(opP).rejects.toThrow(/stale_worker_authorization_revoked/);

    h.security.setPreLockAuthHook(undefined);
    h.identityDir.activatePrincipal("worker-outbox-1");

    // Old pre-deactivation handle remains invalid permanently (C11)
    await expect(h.wo1.claimPending(5)).rejects.toThrow(/stale_worker_handle_after_deactivation/);

    const freshHandle = h.security.issueWorkerHandle({
      workerId: "worker-outbox-1",
      tenantId: "platform-ops",
      roles: ["system_outbox_worker"],
      correlationId: "corr-wo1-reprovisioned",
      installationRef: "inst-platform",
    });
    const freshOutboxWorker = h.storage.asSystemWorker(freshHandle).outbox;
    const claimed = await freshOutboxWorker.claimPending(5);
    expect(claimed.map((c) => c.id)).toEqual([ev.id]);

    h.identityDir.revokeMembership("platform-ops", "worker-outbox-1");
    await expect(
      freshOutboxWorker.markDispatched(ev.id, { claimToken: claimed[0]!.claimToken })
    ).rejects.toThrow(/membership_inactive/);

    await h.storage.dispose();
  });
});
