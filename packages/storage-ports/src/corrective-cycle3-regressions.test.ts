import fs from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";
import type { TenantContext } from "@niop/core-contracts";
import * as publicRoot from "@niop/storage-ports";
import * as srcPublicRoot from "./index.js";
import {
  InMemoryBackgroundExecutor,
  InMemoryStorageAdapter,
  computeCanonicalStorageDigest,
  type TenantBoundRecord,
} from "./index.js";
import { createTenantScopeAuthority } from "./authority-internals.js";

interface TestOrder extends TenantBoundRecord {
  readonly kind: string;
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

describe("M1-09 Corrective Cycle 3 — Public Authority Isolation & Snapshot Boundary (Tests A13-A20)", () => {
  it("removes readTrustedStorageScope and all internal authority resolvers/factories from the public package API (A13, A14, A15, A16, A19, A20)", async () => {
    // A13 & A14: Internal introspection & authority resolvers/factories absent from actual public package root
    const forbiddenPublicExports = [
      "readTrustedStorageScope",
      "resolveAuthoritativeTenantScope",
      "resolveAuthoritativeSystemWorker",
      "revalidateSealedScope",
      "isSealedTenantAuthority",
      "isSealedSystemWorkerAuthority",
      "createTenantScopeAuthority",
      "createTrustedStorageScope",
      "createSystemWorkerAuthority",
    ] as const;

    const publicKeys = Object.keys(publicRoot);
    const srcPublicKeys = Object.keys(srcPublicRoot);
    for (const sym of forbiddenPublicExports) {
      expect(sym in publicRoot).toBe(false);
      expect(publicKeys).not.toContain(sym);
      expect((publicRoot as Readonly<Record<string, unknown>>)[sym]).toBeUndefined();
      expect(sym in srcPublicRoot).toBe(false);
      expect(srcPublicKeys).not.toContain(sym);
      expect((srcPublicRoot as Readonly<Record<string, unknown>>)[sym]).toBeUndefined();
    }

    // A15 & A16: Consumer holding a valid scope and public adapters cannot access internal authority,
    // deactivate(), issueScope(), or a canary field inside the raw context snapshot.
    const rawContextWithCanary = {
      tenantId: "tenant-alpha",
      actorId: "alice",
      roles: ["operator"],
      channel: "web",
      correlationId: "corr-canary",
      canarySecret: "CANARY_RAW_SECRET_DO_NOT_EXPOSE",
      nestedRaw: { internalToken: "CANARY_NESTED_SECRET" },
    };

    const authority = createTenantScopeAuthority({
      authorityName: "trusted-server-composition",
      verify(raw: unknown): TenantContext | undefined {
        const r = raw as Record<string, unknown> | undefined;
        if (!r || r.tenantId !== "tenant-alpha" || r.actorId !== "alice") {
          return undefined;
        }
        return {
          tenantId: "tenant-alpha",
          actorId: "alice",
          roles: ["operator"],
          channel: "web",
          correlationId: String(r.correlationId ?? "corr-alpha"),
        };
      },
    });

    const scope = authority.issueScope(rawContextWithCanary);
    const adapter = new InMemoryStorageAdapter({ acceptedAuthority: authority });
    const exec = new InMemoryBackgroundExecutor({
      acceptedAuthority: authority,
      authorizeExecution: async () => ({ allowed: true, reasonCode: "ok" }),
    });
    exec.registerHandler("canary.job", async () => ({ ok: true }));

    // Scope surface reveals ONLY public TenantScope fields — zero authority/rawContext/canary leakage
    expect(Object.keys(scope).sort()).toEqual(["actorId", "correlationId", "tenantId"]);
    const scopeJson = JSON.stringify(scope);
    expect(scopeJson).not.toContain("CANARY_RAW_SECRET_DO_NOT_EXPOSE");
    expect(scopeJson).not.toContain("CANARY_NESTED_SECRET");
    expect(scopeJson).not.toContain("deactivate");
    expect(scopeJson).not.toContain("issueScope");
    expect(scopeJson).not.toContain("rawContextSnapshot");
    expect((scope as unknown as Record<string, unknown>).authority).toBeUndefined();
    expect((scope as unknown as Record<string, unknown>).canarySecret).toBeUndefined();

    // Adapter & Executor expose zero public properties referencing acceptedAuthority
    expect((adapter as unknown as Record<string, unknown>).acceptedAuthority).toBeUndefined();
    expect((exec as unknown as Record<string, unknown>).acceptedAuthority).toBeUndefined();

    const submitted = await exec.submit(scope, { taskType: "canary.job", payload: { ok: true } });
    const taskJson = JSON.stringify(submitted);
    expect(taskJson).not.toContain("CANARY_RAW_SECRET_DO_NOT_EXPOSE");
    expect(taskJson).not.toContain("CANARY_NESTED_SECRET");
    await exec.waitForTask(scope, submitted.taskId);
    await exec.shutdown();

    // A17: Legitimate operations still work cleanly through the accepted authority
    const repo = adapter.forTenant<TestOrder>("orders", scope);
    await repo.create({
      id: "ord-c3",
      tenantId: "tenant-alpha",
      version: 1,
      kind: "compute",
    });
    expect(await repo.get("ord-c3")).toMatchObject({ id: "ord-c3", tenantId: "tenant-alpha" });
    const objMeta = await adapter.objects.put(scope, "doc.txt", {
      contentType: "text/plain",
      contentSha256: computeCanonicalStorageDigest("hello"),
      body: new Uint8Array([1, 2, 3]),
    });
    expect(objMeta.revision).toBe(1);
    await adapter.dispose();

    // A19: Restricted subpath imports cannot bypass package exports
    const internalSubpath = ["@niop/storage-ports", "authority-internals"].join("/");
    const internalDistSubpath = ["@niop/storage-ports", "dist/authority-internals.js"].join("/");
    await expect(import(/* @vite-ignore */ internalSubpath)).rejects.toThrow();
    await expect(import(/* @vite-ignore */ internalDistSubpath)).rejects.toThrow();

    // A20: Compiled public declarations do not expose internal snapshot or authority helpers
    const distDir = path.resolve(import.meta.dirname, "../dist");
    const distIndexDts = path.join(distDir, "index.d.ts");
    const distContractsDts = path.join(distDir, "storage-contracts.d.ts");
    expect(fs.existsSync(distIndexDts)).toBe(true);
    expect(fs.existsSync(distContractsDts)).toBe(true);

    const indexDts = fs.readFileSync(distIndexDts, "utf8");
    const contractsDts = fs.readFileSync(distContractsDts, "utf8");
    for (const forbiddenDtsSymbol of [
      "readTrustedStorageScope",
      "SealedScopeSnapshot",
      "rawContextSnapshot",
      "authority-internals",
      "resolveAuthoritativeTenantScope",
      "resolveAuthoritativeSystemWorker",
      "createTenantScopeAuthority",
      "createTrustedStorageScope",
      "createSystemWorkerAuthority",
    ]) {
      expect(indexDts).not.toContain(forbiddenDtsSymbol);
      expect(contractsDts).not.toContain(forbiddenDtsSymbol);
    }
  });

  it("preserves execution-time background membership and authority deactivation checks cleanly (A18)", async () => {
    const activeTenants = new Map<string, string>([["alice", "tenant-A"]]);
    const auth = createTenantScopeAuthority({
      authorityName: "revalidation-auth",
      verify(raw: unknown): TenantContext | undefined {
        const r = raw as Record<string, unknown> | undefined;
        if (!r || typeof r.actorId !== "string" || typeof r.tenantId !== "string") {
          return undefined;
        }
        if (activeTenants.get(r.actorId) !== r.tenantId) {
          return undefined;
        }
        return {
          tenantId: r.tenantId,
          actorId: r.actorId,
          roles: ["operator"],
          channel: "web",
          correlationId: "corr-reval",
        };
      },
    });

    const authWaitGate = deferred<void>();
    let handlerCount = 0;

    const exec = new InMemoryBackgroundExecutor({
      acceptedAuthority: auth,
      authorizeExecution: async () => {
        await authWaitGate.promise;
        return { allowed: true, reasonCode: "ok" };
      },
    });
    exec.registerHandler("protected.job", async () => {
      handlerCount += 1;
      return { ok: true };
    });

    const scope = auth.issueScope({ tenantId: "tenant-A", actorId: "alice" });
    await exec.submit(scope, { taskType: "protected.job", payload: {} });

    // Revoke membership & deactivate authority while task awaits authorization
    activeTenants.delete("alice");
    auth.deactivate();
    authWaitGate.resolve();

    await exec.waitForIdle();
    expect(handlerCount).toBe(0);
    await exec.shutdown();
  });
});
