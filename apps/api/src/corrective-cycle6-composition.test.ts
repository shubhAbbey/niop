import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { pathToFileURL } from "node:url";
import { describe, expect, it } from "vitest";
import {
  ContextualPolicyEvaluator,
  IdentityAuthenticationPipeline,
  InMemoryAuthoritativeIdentityDirectory,
  InMemoryRbacDirectory,
  RbacAuthorizationService,
} from "@niop/authorization";
import { createNiopApiApp } from "./main.js";
import { createNiopApiStorageComposition } from "./storage-composition.js";

function createHarness() {
  const identityDir = new InMemoryAuthoritativeIdentityDirectory({
    providerId: "oidc-c6",
    principals: [
      { actorId: "alice", subject: "sub-alice", provider: "oidc-c6", status: "active", mfaStatus: "verified", credentialToken: "tok-alice" },
      { actorId: "worker-outbox", subject: "sub-wo", provider: "oidc-c6", status: "active", mfaStatus: "verified", credentialToken: "tok-wo" },
    ],
    externalIdentities: [
      { id: "ext-alice", provider: "oidc-c6", providerSubject: "sub-alice", actorId: "alice", tenantInstallationId: "inst-c6", verifiedAt: "2026-12-01T00:00:00Z", status: "active" },
      { id: "ext-wo", provider: "oidc-c6", providerSubject: "sub-wo", actorId: "worker-outbox", tenantInstallationId: "inst-platform", verifiedAt: "2026-12-01T00:00:00Z", status: "active" },
    ],
    installations: [
      { installationRef: "inst-c6", tenantId: "tenant-c6", status: "active" },
      { installationRef: "inst-platform", tenantId: "platform-ops", status: "active" },
    ],
    memberships: [
      { tenantId: "tenant-c6", userId: "alice", status: "active", joinedAt: "2026-12-01T00:00:00Z" },
      { tenantId: "platform-ops", userId: "worker-outbox", status: "active", joinedAt: "2026-12-01T00:00:00Z" },
    ],
    defaultInstallationByChannel: { web: "inst-c6", system_worker: "inst-platform" },
    sessionInstallationBindings: { "tok-alice": "inst-c6", "tok-wo": "inst-platform" },
  });

  const pipeline = new IdentityAuthenticationPipeline({
    identityProvider: identityDir,
    externalIdentityResolver: identityDir,
    tenantContextResolver: identityDir,
    channelInstallationBinding: identityDir,
  });

  const rbac = new InMemoryRbacDirectory({
    permissions: [
      { id: "storage.outbox_worker.execute", resource: "system_outbox_worker", action: "execute", description: "Exec" },
      { id: "storage.outbox_worker.claim", resource: "system_outbox_worker", action: "claim", description: "Claim" },
      { id: "storage.outbox_worker.mark_dispatched", resource: "system_outbox_worker", action: "mark_dispatched", description: "Dispatch" },
      { id: "storage.outbox_worker.mark_failed", resource: "system_outbox_worker", action: "mark_failed", description: "Fail" },
    ],
    roles: [
      { id: "r-wo", scope: "tenant", tenantId: "platform-ops", name: "Outbox", description: "Outbox", isSystem: true, status: "active" },
    ],
    rolePermissions: [
      { roleId: "r-wo", permissionId: "storage.outbox_worker.execute" },
      { roleId: "r-wo", permissionId: "storage.outbox_worker.claim" },
      { roleId: "r-wo", permissionId: "storage.outbox_worker.mark_dispatched" },
      { roleId: "r-wo", permissionId: "storage.outbox_worker.mark_failed" },
    ],
    assignments: [
      { id: "a-wo", tenantId: "platform-ops", userId: "worker-outbox", roleId: "r-wo", scopeType: "tenant", assignedBy: "bootstrap", assignedAt: "2026-12-01T00:00:00Z" },
    ],
  });
  const authorizationService = new RbacAuthorizationService({
    rbac,
    policyEvaluator: new ContextualPolicyEvaluator(),
  });

  return { identityDir, pipeline, rbac, authorizationService };
}

describe("M1-09 Corrective Cycle 6/7 — apps/api Exclusive Composition & Authoritative M1-02/M1-03 Fencing (A1-A4, C11)", () => {
  it("proves in a fresh Node.js subprocess that apps/api dist/ exposes only main.js public API and no standalone composition or authority bypasses", () => {
    const apiRoot = path.resolve(import.meta.dirname, "..");
    const repoRoot = path.resolve(apiRoot, "../..");
    const apiDistDir = path.join(apiRoot, "dist");
    const storageDistDir = path.join(repoRoot, "packages/storage-ports/dist");

    expect(fs.readdirSync(apiDistDir)).toEqual(["main.js"]);
    expect(fs.existsSync(path.join(apiDistDir, "storage-composition.js"))).toBe(false);
    expect(fs.existsSync(path.join(storageDistDir, "trusted-composition.js"))).toBe(false);
    expect(fs.existsSync(path.join(storageDistDir, "authority-internals.js"))).toBe(false);

    const mainDistUrl = pathToFileURL(path.join(apiDistDir, "main.js")).href;
    const missingApiCompUrl = pathToFileURL(path.join(apiDistDir, "storage-composition.js")).href;
    const missingPkgCompUrl = pathToFileURL(path.join(storageDistDir, "trusted-composition.js")).href;
    const missingPkgAuthUrl = pathToFileURL(path.join(storageDistDir, "authority-internals.js")).href;

    const probe = `
      const mainMod = await import(${JSON.stringify(mainDistUrl)});
      const mainKeys = Object.keys(mainMod).sort();
      const missing = {};
      for (const [label, target] of [
        ["api/dist/storage-composition.js", ${JSON.stringify(missingApiCompUrl)}],
        ["storage-ports/dist/trusted-composition.js", ${JSON.stringify(missingPkgCompUrl)}],
        ["storage-ports/dist/authority-internals.js", ${JSON.stringify(missingPkgAuthUrl)}],
      ]) {
        try {
          await import(target);
          missing[label] = "UNEXPECTED_SUCCESS";
        } catch (err) {
          missing[label] = err?.code ?? String(err);
        }
      }
      let prodBlocked = false;
      try {
        mainMod.createNiopApiApp({
          nodeEnv: "production",
          authMode: "oidc",
          identityProvider: { providerId: "oidc", isDevelopmentSimulator: false, verifyCredential: async () => ({ authenticated: false, reasonCode: "x" }) },
          externalIdentityResolver: { resolve: async () => undefined },
          tenantContextResolver: { resolve: async () => undefined, resolveDetailed: async () => ({ ok: false, reasonCode: "x" }) },
          channelInstallationBinding: { resolveInstallation: async () => ({ allowed: false, reasonCode: "x" }) },
          storageCompositionOptions: { enforceProductionStorageGuard: true },
        });
      } catch (err) {
        prodBlocked = String(err?.message ?? err).includes("ephemeral_storage_forbidden_in_production");
      }
      console.log(JSON.stringify({ mainKeys, missing, prodBlocked }));
    `;

    const stdout = execFileSync(process.execPath, ["--input-type=module", "-e", probe], {
      cwd: apiRoot,
      encoding: "utf8",
    });
    const parsed = JSON.parse(stdout.trim()) as {
      mainKeys: string[];
      missing: Record<string, string>;
      prodBlocked: boolean;
    };

    expect(parsed.mainKeys).toEqual(["createNiopApiApp"]);
    expect(parsed.missing["api/dist/storage-composition.js"]).toBe("ERR_MODULE_NOT_FOUND");
    expect(parsed.missing["storage-ports/dist/trusted-composition.js"]).toBe("ERR_MODULE_NOT_FOUND");
    expect(parsed.missing["storage-ports/dist/authority-internals.js"]).toBe("ERR_MODULE_NOT_FOUND");
    expect(parsed.prodBlocked).toBe(true);
  });

  it("supports legitimate API composition without a single-use latch, rejects forged auth/resolvers, and enforces M1-02 deactivation + C11 non-revival", async () => {
    const h = createHarness();

    expect(() =>
      createNiopApiStorageComposition({
        tenantContextResolver: {} as never,
      })
    ).toThrow(/tenant_context_resolver_required/);

    const app1 = createNiopApiApp({ nodeEnv: "test", channelSigningSecret: "s1" });
    const app2 = createNiopApiApp({ nodeEnv: "test", channelSigningSecret: "s2" });
    expect(app1.storageServices.storage.capabilities.durability).toBe("ephemeral");
    expect(app2.storageServices.storage.capabilities.durability).toBe("ephemeral");
    await app1.shutdown();
    await app2.shutdown();

    const comp = createNiopApiStorageComposition({
      tenantContextResolver: h.identityDir,
      authorizationService: h.authorizationService,
      systemWorkers: {
        authorizationService: h.authorizationService,
        identityDirectory: h.identityDir,
      },
    });

    const authAlice = await h.pipeline.authenticate({
      credential: { mode: "bearer_token", tokenOrRef: "tok-alice" },
      channel: "web",
      correlationId: "corr-a-c6",
    });
    const authWorker = await h.pipeline.authenticate({
      credential: { mode: "bearer_token", tokenOrRef: "tok-wo" },
      channel: "web",
      correlationId: "corr-wo-c6",
    });

    await expect(
      comp.provisionOutboxWorker({
        authenticated: true,
        principal: { actorId: "worker-outbox", subject: "sub-wo", provider: "oidc-c6", status: "active", mfaStatus: "verified" },
        externalIdentity: { id: "x", provider: "oidc-c6", providerSubject: "sub-wo", actorId: "worker-outbox", tenantInstallationId: "inst-platform", verifiedAt: "2026-12-01T00:00:00Z", status: "active" },
        tenantContext: { tenantId: "platform-ops", actorId: "worker-outbox", roles: ["system_outbox_worker"], channel: "web", correlationId: "forged" },
        mfaStatus: "verified",
      })
    ).rejects.toThrow(/untrusted_authentication_context/);

    const scopeA = await comp.services.issueTenantScope(authAlice);
    await comp.services.storage.outbox.append(scopeA, {
      eventType: "c6.api.ev",
      aggregateType: "order",
      aggregateId: "ord-api-c6",
      correlationId: "corr-ev",
      payloadJson: '{"ok":true}',
    });

    const worker = await comp.provisionOutboxWorker(authWorker);

    // Live principal deactivation via real M1-02 InMemoryAuthoritativeIdentityDirectory invalidates handle
    h.identityDir.deactivatePrincipal("worker-outbox");
    await expect(worker.claimPending(1)).rejects.toThrow(/stale_worker_handle_after_deactivation|principal_deactivated/);

    // Reactivating principal in M1-02 does NOT silently revive old worker handle (C11)
    h.identityDir.activatePrincipal("worker-outbox");
    await expect(worker.claimPending(1)).rejects.toThrow(/stale_worker_handle_after_deactivation/);

    const freshWorker = await comp.provisionOutboxWorker(authWorker);
    const claimed = await freshWorker.claimPending(1);
    expect(claimed).toHaveLength(1);

    await comp.shutdown();
  });
});
